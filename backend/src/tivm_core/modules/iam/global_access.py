"""Resolución fail-closed de capabilities globales por petición."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.role_models import PLATFORM_CAPABILITY_CODES
from tivm_core.modules.iam.session_tokens import digest_token


class GlobalAccessPersistenceError(RuntimeError):
    """La autorización global no pudo resolverse de forma confiable."""


@dataclass(frozen=True, slots=True)
class GlobalAccessContext:
    session_id: UUID
    principal_id: UUID
    security_epoch: int
    capability_codes: frozenset[str]


def resolve_global_access(
    connection: Connection, raw_session_token: str
) -> GlobalAccessContext | None:
    """Resuelve asignaciones ACTIVE sin usar tenant roles ni platform_role."""
    if not connection.in_transaction():
        raise RuntimeError("global access requires an active transaction")
    try:
        row = (
            connection.execute(
                text(
                    "SELECT session_id,principal_id,security_epoch,capability_codes "
                    "FROM iam.resolve_global_access(:digest)"
                ),
                {"digest": digest_token(raw_session_token)},
            )
            .mappings()
            .one_or_none()
        )
    except (DBAPIError, ValueError) as exc:
        raise GlobalAccessPersistenceError("global access persistence unavailable") from exc
    if row is None:
        return None
    codes = row["capability_codes"]
    if (
        not isinstance(row["session_id"], UUID)
        or not isinstance(row["principal_id"], UUID)
        or not isinstance(row["security_epoch"], int)
        or row["security_epoch"] < 1
        or not isinstance(codes, (list, tuple))
        or tuple(codes) != tuple(sorted(set(codes)))
        or not set(codes).issubset(PLATFORM_CAPABILITY_CODES)
    ):
        raise GlobalAccessPersistenceError("global access persistence unavailable")
    return GlobalAccessContext(
        session_id=row["session_id"],
        principal_id=row["principal_id"],
        security_epoch=row["security_epoch"],
        capability_codes=frozenset(codes),
    )
