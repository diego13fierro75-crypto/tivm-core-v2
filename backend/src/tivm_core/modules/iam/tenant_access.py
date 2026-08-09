"""Frontera Python mínima para autorización tenant derivada de sesión."""

from dataclasses import dataclass
from uuid import UUID

from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError

from tivm_core.modules.iam.role_models import CAPABILITY_CODES
from tivm_core.modules.iam.session_tokens import digest_token


class TenantAccessPersistenceError(RuntimeError):
    """Fallo genérico de persistencia o de una invariancia de autorización."""


@dataclass(frozen=True, slots=True)
class AccessibleTenant:
    """Tenant visible para una sesión, sin estado interno de autorización."""

    tenant_id: UUID
    tenant_slug: str
    tenant_display_name: str


@dataclass(frozen=True, slots=True)
class TenantAccessContext:
    """Contexto tenant inmutable, resuelto de nuevo para cada request."""

    principal_id: UUID
    tenant_id: UUID
    tenant_slug: str
    tenant_display_name: str
    membership_id: UUID
    authorization_version: int
    capability_codes: frozenset[str]


def _valid_text(value: object, *, maximum: int) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= maximum


def _map_accessible_tenant(row: object) -> AccessibleTenant:
    mapping = row._mapping  # type: ignore[attr-defined]
    if not (
        isinstance(mapping["tenant_id"], UUID)
        and _valid_text(mapping["tenant_slug"], maximum=63)
        and _valid_text(mapping["tenant_display_name"], maximum=200)
    ):
        raise TenantAccessPersistenceError("tenant access persistence unavailable")
    return AccessibleTenant(
        tenant_id=mapping["tenant_id"],
        tenant_slug=mapping["tenant_slug"],
        tenant_display_name=mapping["tenant_display_name"],
    )


def list_accessible_tenants(
    connection: Connection, raw_session_token: str
) -> tuple[AccessibleTenant, ...]:
    """Lista tenants accesibles sin establecer ni seleccionar contexto tenant."""
    session_digest = digest_token(raw_session_token)
    try:
        rows = connection.execute(
            text(
                "SELECT tenant_id,tenant_slug,tenant_display_name "
                "FROM iam.list_accessible_tenants(:session_token_digest)"
            ),
            {"session_token_digest": session_digest},
        ).all()
    except DBAPIError as exc:
        raise TenantAccessPersistenceError("tenant access persistence unavailable") from exc

    tenants = tuple(_map_accessible_tenant(row) for row in rows)
    ordering = tuple((tenant.tenant_slug, tenant.tenant_id) for tenant in tenants)
    if ordering != tuple(sorted(ordering)) or len({tenant.tenant_id for tenant in tenants}) != len(
        tenants
    ):
        raise TenantAccessPersistenceError("tenant access persistence unavailable")
    return tenants


def begin_tenant_access(
    connection: Connection,
    raw_session_token: str,
    tenant_id: UUID,
) -> TenantAccessContext | None:
    """Autoriza tenant y establece su GUC local mediante la función 0010."""
    if not isinstance(tenant_id, UUID):
        raise ValueError("tenant_id must be a UUID")
    if not connection.in_transaction():
        raise RuntimeError("tenant access requires an active transaction")
    session_digest = digest_token(raw_session_token)
    try:
        row = (
            connection.execute(
                text(
                    "SELECT principal_id,tenant_id,tenant_slug,tenant_display_name,"
                    "membership_id,authorization_version,capability_codes "
                    "FROM iam.begin_tenant_access(:session_token_digest,:tenant_id)"
                ),
                {"session_token_digest": session_digest, "tenant_id": tenant_id},
            )
            .mappings()
            .one_or_none()
        )
    except DBAPIError as exc:
        raise TenantAccessPersistenceError("tenant access persistence unavailable") from exc
    if row is None:
        return None

    raw_codes = row["capability_codes"]
    if not isinstance(raw_codes, (list, tuple)) or not all(
        isinstance(code, str) for code in raw_codes
    ):
        raise TenantAccessPersistenceError("tenant access persistence unavailable")
    codes = tuple(raw_codes)
    if (
        codes != tuple(sorted(set(codes)))
        or not set(codes).issubset(CAPABILITY_CODES)
        or not isinstance(row["principal_id"], UUID)
        or not isinstance(row["tenant_id"], UUID)
        or row["tenant_id"] != tenant_id
        or not _valid_text(row["tenant_slug"], maximum=63)
        or not _valid_text(row["tenant_display_name"], maximum=200)
        or not isinstance(row["membership_id"], UUID)
        or not isinstance(row["authorization_version"], int)
        or row["authorization_version"] < 1
    ):
        raise TenantAccessPersistenceError("tenant access persistence unavailable")

    return TenantAccessContext(
        principal_id=row["principal_id"],
        tenant_id=row["tenant_id"],
        tenant_slug=row["tenant_slug"],
        tenant_display_name=row["tenant_display_name"],
        membership_id=row["membership_id"],
        authorization_version=row["authorization_version"],
        capability_codes=frozenset(codes),
    )
