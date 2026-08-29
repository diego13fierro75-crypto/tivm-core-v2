"""Comando local migrator-only para bootstrap/recuperación global."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from uuid import UUID

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from tivm_core.core.config import get_settings
from tivm_core.db.session import create_migration_engine

ALEMBIC_CONFIG_PATH = Path(__file__).resolve().parents[3] / "alembic.ini"


class PlatformAuthorizationBootstrapError(RuntimeError):
    pass


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Bootstrap or recover platform authorization")
    parser.add_argument("operation", choices=("bootstrap", "recover"))
    parser.add_argument("--target-principal-id", type=UUID, required=True)
    parser.add_argument("--correlation-id", type=UUID, required=True)
    parser.add_argument("--reason", required=True)
    return parser


def _fingerprint(operation: str, target: UUID, reason: str) -> bytes:
    payload = {
        "command": "GRANT_PLATFORM_CAPABILITY",
        "mode": operation.upper(),
        "version": 1,
        "target_principal_id": str(target),
        "capability": "platform.authorization.manage",
        "reason": reason,
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    ).digest()


def execute(operation: str, target: UUID, correlation: UUID, reason: str) -> tuple[str, UUID, int]:
    reason = reason.strip()
    if not 1 <= len(reason) <= 1000:
        raise ValueError("reason must contain between 1 and 1000 characters")
    scripts = ScriptDirectory.from_config(Config(ALEMBIC_CONFIG_PATH))
    heads = scripts.get_heads()
    if len(heads) != 1:
        raise PlatformAuthorizationBootstrapError("database contract mismatch")
    function = {
        "bootstrap": "iam.bootstrap_platform_authorization",
        "recover": "iam.recover_platform_authorization",
    }[operation]
    engine = create_migration_engine(get_settings())
    try:
        with engine.begin() as connection:
            revision, user = connection.execute(
                text("SELECT (SELECT version_num FROM alembic_version),session_user")
            ).one()
            if revision != heads[0] or user != "tivm_core_migrator":
                raise PlatformAuthorizationBootstrapError("database contract mismatch")
            row = connection.execute(
                text(
                    f"SELECT result,assignment_id,version_no FROM {function}("
                    ":target,:correlation,:fingerprint,:reason)"
                ),
                {
                    "target": target,
                    "correlation": correlation,
                    "fingerprint": _fingerprint(operation, target, reason),
                    "reason": reason,
                },
            ).one()
        return str(row.result), row.assignment_id, row.version_no
    except SQLAlchemyError as exc:
        raise PlatformAuthorizationBootstrapError("platform authorization failed") from exc
    finally:
        engine.dispose()


def main() -> int:
    args = _parser().parse_args()
    result, assignment_id, version = execute(
        args.operation, args.target_principal_id, args.correlation_id, args.reason
    )
    print(
        json.dumps({"result": result, "assignment_id": str(assignment_id), "version_no": version})
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
