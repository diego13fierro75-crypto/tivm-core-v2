"""Comandos oficiales de grant/revoke de autorización global."""

import hashlib
import json
from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.role_models import PLATFORM_CAPABILITY_CODES
from tivm_core.modules.iam.session_tokens import digest_token


class PlatformAuthorizationPersistenceError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class PlatformAuthorizationResult:
    result: str
    assignment_id: UUID
    version_no: int


def command_fingerprint(command: str, payload: dict[str, object]) -> bytes:
    body = {"command": command, "version": 1, "payload": payload}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    ).digest()


def grant_platform_capability(
    connection: Connection,
    raw_session_token: str,
    target_principal_id: UUID,
    capability_code: str,
    correlation_id: UUID,
    reason: str,
) -> PlatformAuthorizationResult:
    if capability_code not in PLATFORM_CAPABILITY_CODES:
        raise ValueError("unknown platform capability")
    payload = {
        "target_principal_id": str(target_principal_id),
        "capability": capability_code,
        "reason": reason,
    }
    return _execute(
        connection,
        "SELECT result,assignment_id,version_no "
        "FROM iam.grant_platform_capability("
        ":digest,:target,:code,:correlation,:fingerprint,:reason)",
        {
            "digest": digest_token(raw_session_token),
            "target": target_principal_id,
            "code": capability_code,
            "correlation": correlation_id,
            "fingerprint": command_fingerprint("GRANT_PLATFORM_CAPABILITY", payload),
            "reason": reason,
        },
    )


def revoke_platform_capability(
    connection: Connection,
    raw_session_token: str,
    assignment_id: UUID,
    expected_version: int,
    correlation_id: UUID,
    reason: str,
) -> PlatformAuthorizationResult:
    payload = {
        "assignment_id": str(assignment_id),
        "expected_version": expected_version,
        "reason": reason,
    }
    return _execute(
        connection,
        "SELECT result,assignment_id,version_no "
        "FROM iam.revoke_platform_capability("
        ":digest,:assignment,:version,:correlation,:fingerprint,:reason)",
        {
            "digest": digest_token(raw_session_token),
            "assignment": assignment_id,
            "version": expected_version,
            "correlation": correlation_id,
            "fingerprint": command_fingerprint("REVOKE_PLATFORM_CAPABILITY", payload),
            "reason": reason,
        },
    )


def _execute(
    connection: Connection, statement: str, values: dict[str, object]
) -> PlatformAuthorizationResult:
    if not connection.in_transaction():
        raise RuntimeError("platform authorization requires an active transaction")
    try:
        row = connection.execute(text(statement), values).mappings().one()
    except DBAPIError as exc:
        raise PlatformAuthorizationPersistenceError("platform authorization unavailable") from exc
    return PlatformAuthorizationResult(**row)
