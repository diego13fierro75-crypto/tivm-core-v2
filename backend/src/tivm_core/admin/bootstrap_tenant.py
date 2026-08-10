"""Create the first tenant OWNER in one migrator transaction."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid5

import sqlalchemy as sa
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from tivm_core.core.config import get_settings
from tivm_core.db.session import create_migration_engine
from tivm_core.modules.iam.models import Principal, Tenant

SOURCE = "BOOTSTRAP"
ALLOWED_SUCCESS_RESULTS = {"APPLIED", "NO_CHANGE"}
REQUIRED_DATABASE_REVISION = "20260801_0011"


class BootstrapConflict(RuntimeError):
    """A safe functional conflict or database drift stopped bootstrap."""


@dataclass(frozen=True)
class BootstrapArguments:
    """Validated bootstrap input without connection details."""

    operation_id: UUID
    principal_id: UUID
    principal_email: str
    principal_display_name: str
    tenant_id: UUID
    tenant_slug: str
    tenant_display_name: str
    tenant_legal_name: str | None
    reason: str


def _uuidv7(value: str, field_name: str) -> UUID:
    parsed = UUID(value)
    if parsed.version != 7:
        raise argparse.ArgumentTypeError(f"{field_name} must be UUIDv7")
    return parsed


def _operation_uuid(value: str) -> UUID:
    parsed = UUID(value)
    if parsed.int == 0:
        raise argparse.ArgumentTypeError("operation-id must not be nil")
    return parsed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tivm_core.admin.bootstrap_tenant",
        description="Create or replay the initial tenant OWNER atomically.",
    )
    parser.add_argument("--operation-id", required=True, type=_operation_uuid)
    parser.add_argument(
        "--principal-id", required=True, type=lambda value: _uuidv7(value, "principal-id")
    )
    parser.add_argument("--principal-email", required=True)
    parser.add_argument("--principal-display-name", required=True)
    parser.add_argument(
        "--tenant-id", required=True, type=lambda value: _uuidv7(value, "tenant-id")
    )
    parser.add_argument("--tenant-slug", required=True)
    parser.add_argument("--tenant-display-name", required=True)
    parser.add_argument("--tenant-legal-name")
    parser.add_argument("--reason", required=True)
    return parser


def _validated_arguments(namespace: argparse.Namespace) -> BootstrapArguments:
    principal = Principal(
        id=namespace.principal_id,
        email=namespace.principal_email,
        display_name=namespace.principal_display_name,
    )
    tenant = Tenant(
        id=namespace.tenant_id,
        slug=namespace.tenant_slug,
        display_name=namespace.tenant_display_name,
        legal_name=namespace.tenant_legal_name,
    )
    reason = namespace.reason.strip()
    if not 1 <= len(reason) <= 500:
        raise ValueError("reason must contain between 1 and 500 characters")
    return BootstrapArguments(
        operation_id=namespace.operation_id,
        principal_id=principal.id,
        principal_email=principal.email,
        principal_display_name=principal.display_name,
        tenant_id=tenant.id,
        tenant_slug=tenant.slug,
        tenant_display_name=tenant.display_name,
        tenant_legal_name=tenant.legal_name,
        reason=reason,
    )


def _subcorrelation(operation_id: UUID, label: str) -> UUID:
    return uuid5(operation_id, label)


def _require_database_contract(connection: Connection) -> None:
    revision, user = connection.execute(
        sa.text("SELECT (SELECT version_num FROM alembic_version), current_user")
    ).one()
    if revision != REQUIRED_DATABASE_REVISION or user != "tivm_core_migrator":
        raise BootstrapConflict("database contract mismatch")


def _create_or_compare_principal(connection: Connection, values: BootstrapArguments) -> bool:
    stored = (
        connection.execute(
            sa.text(
                "SELECT id, email, display_name, status FROM iam.principals "
                "WHERE id=:principal_id OR email_normalized=lower(:email) FOR UPDATE"
            ),
            {"principal_id": values.principal_id, "email": values.principal_email},
        )
        .mappings()
        .all()
    )
    if stored:
        if len(stored) != 1 or dict(stored[0]) != {
            "id": values.principal_id,
            "email": values.principal_email,
            "display_name": values.principal_display_name,
            "status": "ACTIVE",
        }:
            raise BootstrapConflict("principal conflicts with existing state")
        return False
    connection.execute(
        sa.text(
            "INSERT INTO iam.principals (id,email,display_name,status) "
            "VALUES (:principal_id,:email,:display_name,'ACTIVE')"
        ),
        {
            "principal_id": values.principal_id,
            "email": values.principal_email,
            "display_name": values.principal_display_name,
        },
    )
    return True


def _create_or_compare_tenant(connection: Connection, values: BootstrapArguments) -> bool:
    stored = (
        connection.execute(
            sa.text(
                "SELECT id, slug, display_name, legal_name, status FROM iam.tenants "
                "WHERE id=:tenant_id OR slug=:slug FOR UPDATE"
            ),
            {"tenant_id": values.tenant_id, "slug": values.tenant_slug},
        )
        .mappings()
        .all()
    )
    if stored:
        if len(stored) != 1 or dict(stored[0]) != {
            "id": values.tenant_id,
            "slug": values.tenant_slug,
            "display_name": values.tenant_display_name,
            "legal_name": values.tenant_legal_name,
            "status": "ACTIVE",
        }:
            raise BootstrapConflict("tenant conflicts with existing state")
        return False
    connection.execute(
        sa.text(
            "INSERT INTO iam.tenants (id,slug,display_name,legal_name,status) "
            "VALUES (:tenant_id,:slug,:display_name,:legal_name,'ACTIVE')"
        ),
        {
            "tenant_id": values.tenant_id,
            "slug": values.tenant_slug,
            "display_name": values.tenant_display_name,
            "legal_name": values.tenant_legal_name,
        },
    )
    return True


def _call(connection: Connection, statement: str, parameters: dict[str, Any]) -> dict[str, Any]:
    return dict(connection.execute(sa.text(statement), parameters).mappings().one())


def _expect(result: dict[str, Any], allowed: set[str]) -> bool:
    code = result["result_code"]
    if code not in allowed:
        raise BootstrapConflict("bootstrap lifecycle conflict")
    return code == "APPLIED"


def bootstrap(connection: Connection, values: BootstrapArguments) -> dict[str, Any]:
    """Apply or replay the complete bootstrap within the caller's transaction."""
    _require_database_contract(connection)
    applied = _create_or_compare_principal(connection, values)
    applied = _create_or_compare_tenant(connection, values) or applied
    common = {
        "tenant_id": values.tenant_id,
        "actor_id": values.principal_id,
        "source": SOURCE,
        "reason": values.reason,
    }
    provision = _call(
        connection,
        "SELECT * FROM iam.internal_provision_tenant_system_roles("
        ":tenant_id,:actor_id,:source,:reason,:correlation_id)",
        {
            **common,
            "correlation_id": _subcorrelation(values.operation_id, "provision-system-roles"),
        },
    )
    applied = _expect(provision, ALLOWED_SUCCESS_RESULTS | {"ROLES_ALREADY_PROVISIONED"}) or applied
    invite = _call(
        connection,
        "SELECT * FROM iam.internal_invite_membership("
        ":tenant_id,:principal_id,:actor_id,:source,:reason,:correlation_id)",
        {
            **common,
            "principal_id": values.principal_id,
            "correlation_id": _subcorrelation(values.operation_id, "invite-membership"),
        },
    )
    applied = _expect(invite, ALLOWED_SUCCESS_RESULTS) or applied
    membership_id = invite["membership_id"]
    activate = _call(
        connection,
        "SELECT * FROM iam.internal_activate_membership("
        ":tenant_id,:principal_id,:membership_id,:expected_version,:actor_id,"
        ":source,:reason,:correlation_id)",
        {
            **common,
            "principal_id": values.principal_id,
            "membership_id": membership_id,
            "expected_version": invite["version_no"],
            "correlation_id": _subcorrelation(values.operation_id, "activate-membership"),
        },
    )
    applied = _expect(activate, ALLOWED_SUCCESS_RESULTS) or applied
    assign = _call(
        connection,
        "SELECT * FROM iam.internal_assign_membership_role("
        ":tenant_id,:principal_id,:membership_id,:role_id,:expected_version,"
        ":actor_id,:source,:reason,:correlation_id)",
        {
            **common,
            "principal_id": values.principal_id,
            "membership_id": membership_id,
            "role_id": provision["owner_role_id"],
            "expected_version": activate["version_no"],
            "correlation_id": _subcorrelation(values.operation_id, "assign-owner"),
        },
    )
    applied = _expect(assign, ALLOWED_SUCCESS_RESULTS) or applied
    return {
        "result": "APPLIED" if applied else "NO_CHANGE",
        "operation_id": str(values.operation_id),
        "tenant_id": str(values.tenant_id),
        "principal_id": str(values.principal_id),
        "membership_id": str(membership_id),
    }


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    try:
        values = _validated_arguments(parser.parse_args(argv))
    except (ValueError, argparse.ArgumentTypeError) as exc:
        parser.error(str(exc))
    engine = create_migration_engine(get_settings())
    try:
        with engine.begin() as connection:
            result = bootstrap(connection, values)
    except BootstrapConflict:
        print(json.dumps({"result": "CONFLICT"}), file=sys.stderr)
        return 3
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) == "P0001":
            print(json.dumps({"result": "CONFLICT"}), file=sys.stderr)
            return 3
        print(json.dumps({"result": "INTERNAL_ERROR"}), file=sys.stderr)
        return 4
    except SQLAlchemyError:
        print(json.dumps({"result": "INTERNAL_ERROR"}), file=sys.stderr)
        return 4
    finally:
        engine.dispose()
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
