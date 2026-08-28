"""Create the first tenant OWNER in one migrator transaction."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO
from uuid import UUID, uuid5

import sqlalchemy as sa
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from tivm_core.core.config import get_settings
from tivm_core.db.session import create_migration_engine
from tivm_core.modules.iam.models import Principal, Tenant
from tivm_core.modules.iam.passwords import hash_password, validate_password, verify_password

SOURCE = "BOOTSTRAP"
ALLOWED_SUCCESS_RESULTS = {"APPLIED", "NO_CHANGE"}
ALEMBIC_CONFIG_PATH = Path(__file__).resolve().parents[3] / "alembic.ini"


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
    platform_admin: bool = False


@dataclass(frozen=True, slots=True)
class InitialPassword:
    """Secreto de bootstrap validado y excluido de representaciones accidentales."""

    value: str = field(repr=False)

    def __post_init__(self) -> None:
        validate_password(self.value)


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
    parser.add_argument(
        "--platform-admin",
        action="store_true",
        help=(
            "grant PLATFORM_ADMIN only during a new initial bootstrap; "
            "existing principals must use tivm_core.admin.grant_platform_admin"
        ),
    )
    parser.add_argument(
        "--initial-password-stdin",
        action="store_true",
        help="read the initial OWNER password from one stdin line instead of prompting",
    )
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
        platform_admin=namespace.platform_admin,
    )


def _subcorrelation(operation_id: UUID, label: str) -> UUID:
    return uuid5(operation_id, label)


def _read_initial_password(
    *,
    from_stdin: bool,
    stdin: TextIO | None = None,
) -> InitialPassword:
    """Lee el secreto sin argumentos CLI y conserva espacios significativos."""
    if from_stdin:
        stream = sys.stdin if stdin is None else stdin
        password = stream.readline()
        if password.endswith("\n"):
            password = password[:-1]
            if password.endswith("\r"):
                password = password[:-1]
        if stream.read(1) != "":
            raise ValueError("stdin must contain exactly one password line")
    else:
        password = getpass.getpass("Initial OWNER password: ")
        confirmation = getpass.getpass("Confirm initial OWNER password: ")
        if password != confirmation:
            raise ValueError("initial passwords do not match")
    return InitialPassword(password)


def _required_database_revision() -> str:
    scripts = ScriptDirectory.from_config(Config(ALEMBIC_CONFIG_PATH))
    heads = scripts.get_heads()
    if len(heads) != 1:
        raise BootstrapConflict("database contract mismatch")
    return heads[0]


def _require_database_contract(connection: Connection) -> None:
    required_revision = _required_database_revision()
    revision, user = connection.execute(
        sa.text("SELECT (SELECT version_num FROM alembic_version), current_user")
    ).one()
    if revision != required_revision or user != "tivm_core_migrator":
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


def _create_or_verify_credential(
    connection: Connection,
    principal_id: UUID,
    initial_password: InitialPassword,
) -> bool:
    stored_hash = connection.scalar(
        sa.text(
            "SELECT password_hash FROM iam.password_credentials "
            "WHERE principal_id=:principal_id FOR UPDATE"
        ),
        {"principal_id": principal_id},
    )
    if stored_hash is not None:
        if not verify_password(stored_hash, initial_password.value).valid:
            raise BootstrapConflict("credential conflicts with existing state")
        return False
    connection.execute(
        sa.text(
            "INSERT INTO iam.password_credentials "
            "(principal_id,password_hash,must_change_password) "
            "VALUES (:principal_id,:password_hash,false)"
        ),
        {
            "principal_id": principal_id,
            "password_hash": hash_password(initial_password.value),
        },
    )
    return True


def _ensure_platform_admin(connection: Connection, principal_id: UUID) -> bool:
    role = connection.scalar(
        sa.text("SELECT platform_role FROM iam.principals WHERE id=:principal_id FOR UPDATE"),
        {"principal_id": principal_id},
    )
    if role == "PLATFORM_ADMIN":
        return False
    if role != "NONE":
        raise BootstrapConflict("principal platform role conflicts with existing state")
    connection.execute(
        sa.text(
            "UPDATE iam.principals SET platform_role='PLATFORM_ADMIN',"
            "version_no=version_no+1,updated_at=CURRENT_TIMESTAMP WHERE id=:principal_id"
        ),
        {"principal_id": principal_id},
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


def _audit_platform_admin(connection: Connection, values: BootstrapArguments) -> bool:
    correlation_id = _subcorrelation(values.operation_id, "grant-platform-admin")
    stored = (
        connection.execute(
            sa.text(
                "SELECT actor_principal_id,tenant_id,subject_id,event_type "
                "FROM iam.platform_audit_events "
                "WHERE correlation_id=:correlation_id"
            ),
            {"correlation_id": correlation_id},
        )
        .mappings()
        .one_or_none()
    )
    expected = {
        "actor_principal_id": values.principal_id,
        "tenant_id": None,
        "subject_id": values.principal_id,
        "event_type": "PLATFORM_ADMIN_GRANTED",
    }
    if stored is not None:
        if dict(stored) != expected:
            raise BootstrapConflict("platform admin audit conflicts with existing state")
        return False
    connection.execute(
        sa.text(
            "INSERT INTO iam.platform_audit_events("
            "actor_principal_id,tenant_id,subject_id,event_type,previous_status,new_status,"
            "correlation_id) VALUES (:principal_id,NULL,:principal_id,"
            "'PLATFORM_ADMIN_GRANTED','NONE','PLATFORM_ADMIN',:correlation_id)"
        ),
        {
            "principal_id": values.principal_id,
            "correlation_id": correlation_id,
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


def bootstrap(
    connection: Connection,
    values: BootstrapArguments,
    initial_password: InitialPassword,
) -> dict[str, Any]:
    """Apply or replay the complete bootstrap within the caller's transaction."""
    _require_database_contract(connection)
    principal_applied = _create_or_compare_principal(connection, values)
    if values.platform_admin and not principal_applied:
        raise BootstrapConflict(
            "existing principals must use the dedicated platform admin grant command"
        )
    applied = principal_applied
    credential_applied = _create_or_verify_credential(
        connection, values.principal_id, initial_password
    )
    applied = credential_applied or applied
    platform_admin_applied = values.platform_admin and _ensure_platform_admin(
        connection, values.principal_id
    )
    applied = platform_admin_applied or applied
    applied = _create_or_compare_tenant(connection, values) or applied
    if values.platform_admin:
        applied = _audit_platform_admin(connection, values) or applied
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
        "credential_result": "APPLIED" if credential_applied else "NO_CHANGE",
        "platform_admin_result": "APPLIED" if platform_admin_applied else "NO_CHANGE",
    }


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    try:
        namespace = parser.parse_args(argv)
        values = _validated_arguments(namespace)
        initial_password = _read_initial_password(from_stdin=namespace.initial_password_stdin)
    except (ValueError, argparse.ArgumentTypeError) as exc:
        parser.error(str(exc))
    engine = create_migration_engine(get_settings())
    try:
        with engine.begin() as connection:
            result = bootstrap(connection, values, initial_password)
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
