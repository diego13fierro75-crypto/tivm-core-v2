"""Grant PLATFORM_ADMIN to one existing principal in one migrator transaction."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from tivm_core.core.config import get_settings
from tivm_core.db.session import create_migration_engine

REQUIRED_DATABASE_REVISION = "20260823_0026"


class PlatformAdminGrantConflict(RuntimeError):
    """A safe conflict stopped the global role grant."""


@dataclass(frozen=True, slots=True)
class GrantArguments:
    """Validated identifiers for an offline global role grant."""

    operation_id: UUID
    principal_id: UUID


def _non_nil_uuid(value: str, field_name: str) -> UUID:
    parsed = UUID(value)
    if parsed.int == 0:
        raise argparse.ArgumentTypeError(f"{field_name} must not be nil")
    return parsed


def _principal_uuid(value: str) -> UUID:
    parsed = _non_nil_uuid(value, "principal-id")
    if parsed.version != 7:
        raise argparse.ArgumentTypeError("principal-id must be UUIDv7")
    return parsed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m tivm_core.admin.grant_platform_admin",
        description="Grant the global PLATFORM_ADMIN role to an existing ACTIVE principal.",
    )
    parser.add_argument(
        "--operation-id",
        required=True,
        type=lambda value: _non_nil_uuid(value, "operation-id"),
    )
    parser.add_argument("--principal-id", required=True, type=_principal_uuid)
    return parser


def _require_database_contract(connection: Connection) -> None:
    revision, user = connection.execute(
        sa.text("SELECT (SELECT version_num FROM alembic_version),current_user")
    ).one()
    if revision != REQUIRED_DATABASE_REVISION or user != "tivm_core_migrator":
        raise PlatformAdminGrantConflict("database contract mismatch")


def _result(values: GrantArguments, result: str, audit_event_id: UUID | None) -> dict[str, Any]:
    return {
        "result": result,
        "operation_id": str(values.operation_id),
        "principal_id": str(values.principal_id),
        "platform_role": "PLATFORM_ADMIN",
        "audit_event_id": str(audit_event_id) if audit_event_id is not None else None,
    }


def grant_platform_admin(connection: Connection, values: GrantArguments) -> dict[str, Any]:
    """Apply or replay one global grant without touching tenant lifecycle state."""
    _require_database_contract(connection)
    principal = (
        connection.execute(
            sa.text(
                "SELECT status,platform_role FROM iam.principals WHERE id=:principal_id FOR UPDATE"
            ),
            {"principal_id": values.principal_id},
        )
        .mappings()
        .one_or_none()
    )
    if principal is None or principal["status"] != "ACTIVE":
        raise PlatformAdminGrantConflict("principal is not ACTIVE")
    if principal["platform_role"] == "PLATFORM_ADMIN":
        return _result(values, "NO_CHANGE", None)
    if principal["platform_role"] != "NONE":
        raise PlatformAdminGrantConflict("principal platform role is incompatible")

    updated = connection.execute(
        sa.text(
            "UPDATE iam.principals SET platform_role='PLATFORM_ADMIN',"
            "version_no=version_no+1,updated_at=CURRENT_TIMESTAMP "
            "WHERE id=:principal_id AND status='ACTIVE' AND platform_role='NONE'"
        ),
        {"principal_id": values.principal_id},
    )
    if updated.rowcount != 1:
        raise PlatformAdminGrantConflict("principal changed concurrently")
    audit_event_id = connection.scalar(
        sa.text(
            "INSERT INTO iam.platform_audit_events("
            "actor_principal_id,tenant_id,subject_id,event_type,previous_status,new_status,"
            "correlation_id) VALUES (:principal_id,NULL,:principal_id,"
            "'PLATFORM_ADMIN_GRANTED','NONE','PLATFORM_ADMIN',:correlation_id) "
            "RETURNING event_id"
        ),
        {"principal_id": values.principal_id, "correlation_id": values.operation_id},
    )
    if audit_event_id is None:
        raise PlatformAdminGrantConflict("global audit event was not persisted")
    return _result(values, "APPLIED", audit_event_id)


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    namespace = parser.parse_args(argv)
    values = GrantArguments(
        operation_id=namespace.operation_id,
        principal_id=namespace.principal_id,
    )
    engine = create_migration_engine(get_settings())
    try:
        with engine.begin() as connection:
            result = grant_platform_admin(connection, values)
    except PlatformAdminGrantConflict:
        print(json.dumps({"result": "CONFLICT"}), file=sys.stderr)
        return 3
    except DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) in {"23505", "23514", "P0001"}:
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
