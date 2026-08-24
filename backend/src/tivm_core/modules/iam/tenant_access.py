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
    membership_id: UUID | None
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
        or (row["membership_id"] is not None and not isinstance(row["membership_id"], UUID))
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


@dataclass(frozen=True, slots=True)
class PlatformTenant:
    tenant_id: UUID
    tenant_slug: str
    tenant_display_name: str
    tenant_status: str
    version_no: int


@dataclass(frozen=True, slots=True)
class TenantDeletionPreview:
    tenant_id: UUID
    tenant_slug: str
    tenant_display_name: str
    tenant_status: str
    counts: dict[str, int]
    active_imports: int


@dataclass(frozen=True, slots=True)
class TenantDeletionResult:
    operation_status: str
    tenant_id: UUID
    tenant_slug: str
    tenant_display_name: str
    counts: dict[str, int]
    artifact_references: tuple[str, ...]
    import_act_references: tuple[str, ...]


def _tenant_counts(value: object) -> dict[str, int]:
    if not isinstance(value, dict) or not all(
        isinstance(key, str)
        and isinstance(count, int)
        and not isinstance(count, bool)
        and count >= 0
        for key, count in value.items()
    ):
        raise TenantAccessPersistenceError("tenant deletion counts unavailable")
    return dict(sorted(value.items()))


def resolve_platform_admin(connection: Connection, raw_session_token: str) -> UUID | None:
    try:
        value = connection.scalar(
            text("SELECT iam.resolve_platform_admin(:digest)"),
            {"digest": digest_token(raw_session_token)},
        )
    except DBAPIError as exc:
        raise TenantAccessPersistenceError("platform access persistence unavailable") from exc
    if value is not None and not isinstance(value, UUID):
        raise TenantAccessPersistenceError("platform access persistence unavailable")
    return value


def list_platform_tenants(
    connection: Connection, raw_session_token: str
) -> tuple[PlatformTenant, ...]:
    try:
        rows = connection.execute(
            text(
                "SELECT tenant_id,tenant_slug,tenant_display_name,tenant_status,version_no "
                "FROM iam.list_platform_tenants(:digest)"
            ),
            {"digest": digest_token(raw_session_token)},
        ).mappings()
    except DBAPIError as exc:
        raise TenantAccessPersistenceError("platform access persistence unavailable") from exc
    result = tuple(PlatformTenant(**dict(row)) for row in rows)
    if any(item.version_no < 1 for item in result):
        raise TenantAccessPersistenceError("platform access persistence unavailable")
    return result


def preview_platform_tenant_deletion(
    connection: Connection,
    raw_session_token: str,
    tenant_id: UUID,
) -> TenantDeletionPreview | None:
    row = (
        connection.execute(
            text(
                "SELECT tenant_id,tenant_slug,tenant_display_name,tenant_status,counts,"
                "active_imports FROM iam.preview_platform_tenant_deletion(:digest,:tenant_id)"
            ),
            {"digest": digest_token(raw_session_token), "tenant_id": tenant_id},
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        return None
    counts = _tenant_counts(row["counts"])
    if not isinstance(row["active_imports"], int) or row["active_imports"] < 0:
        raise TenantAccessPersistenceError("tenant deletion preview unavailable")
    return TenantDeletionPreview(
        tenant_id=row["tenant_id"],
        tenant_slug=row["tenant_slug"],
        tenant_display_name=row["tenant_display_name"],
        tenant_status=row["tenant_status"],
        counts=counts,
        active_imports=row["active_imports"],
    )


def delete_platform_tenant(
    connection: Connection,
    raw_session_token: str,
    *,
    tenant_id: UUID,
    confirmation_text: str,
    reason: str,
    correlation_id: UUID,
) -> TenantDeletionResult | None:
    row = (
        connection.execute(
            text(
                "SELECT operation_status,tenant_id,tenant_slug,tenant_display_name,counts,"
                "artifact_references,import_act_references FROM iam.delete_platform_tenant("
                ":digest,:tenant_id,:confirmation_text,:reason,:correlation_id)"
            ),
            {
                "digest": digest_token(raw_session_token),
                "tenant_id": tenant_id,
                "confirmation_text": confirmation_text,
                "reason": reason,
                "correlation_id": correlation_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    if row is None:
        return None
    artifact_references = row["artifact_references"]
    act_references = row["import_act_references"]
    if (
        row["operation_status"] not in {"DB_DELETED", "COMPLETED"}
        or not isinstance(artifact_references, list)
        or not all(isinstance(value, str) for value in artifact_references)
        or not isinstance(act_references, list)
        or not all(isinstance(value, str) for value in act_references)
    ):
        raise TenantAccessPersistenceError("tenant deletion result unavailable")
    return TenantDeletionResult(
        operation_status=row["operation_status"],
        tenant_id=row["tenant_id"],
        tenant_slug=row["tenant_slug"],
        tenant_display_name=row["tenant_display_name"],
        counts=_tenant_counts(row["counts"]),
        artifact_references=tuple(artifact_references),
        import_act_references=tuple(act_references),
    )


def complete_platform_tenant_deletion(
    connection: Connection,
    raw_session_token: str,
    correlation_id: UUID,
) -> bool:
    return bool(
        connection.scalar(
            text("SELECT iam.complete_platform_tenant_deletion(:digest,:correlation_id)"),
            {"digest": digest_token(raw_session_token), "correlation_id": correlation_id},
        )
    )


def create_platform_tenant(
    connection: Connection,
    raw_session_token: str,
    *,
    slug: str,
    display_name: str,
    legal_name: str | None,
    correlation_id: UUID,
) -> PlatformTenant | None:
    row = (
        connection.execute(
            text(
                "SELECT tenant_id,tenant_slug,tenant_display_name,tenant_status,version_no "
                "FROM iam.create_platform_tenant("
                ":digest,:slug,:display_name,:legal_name,:correlation)"
            ),
            {
                "digest": digest_token(raw_session_token),
                "slug": slug,
                "display_name": display_name,
                "legal_name": legal_name,
                "correlation": correlation_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    return PlatformTenant(**dict(row)) if row is not None else None


def set_platform_tenant_status(
    connection: Connection,
    raw_session_token: str,
    *,
    tenant_id: UUID,
    tenant_status: str,
    expected_version: int,
    correlation_id: UUID,
) -> PlatformTenant | None:
    row = (
        connection.execute(
            text(
                "SELECT tenant_id,tenant_slug,tenant_display_name,tenant_status,version_no "
                "FROM iam.set_platform_tenant_status("
                ":digest,:tenant_id,:tenant_status,:expected_version,:correlation)"
            ),
            {
                "digest": digest_token(raw_session_token),
                "tenant_id": tenant_id,
                "tenant_status": tenant_status,
                "expected_version": expected_version,
                "correlation": correlation_id,
            },
        )
        .mappings()
        .one_or_none()
    )
    return PlatformTenant(**dict(row)) if row is not None else None


def record_platform_action(
    connection: Connection,
    raw_session_token: str,
    *,
    tenant_id: UUID,
    subject_id: UUID,
    event_type: str,
    previous_status: str | None,
    new_status: str | None,
    correlation_id: UUID,
) -> bool:
    return bool(
        connection.scalar(
            text(
                "SELECT iam.record_platform_action(:digest,:tenant_id,:subject_id,:event_type,"
                ":previous_status,:new_status,:correlation)"
            ),
            {
                "digest": digest_token(raw_session_token),
                "tenant_id": tenant_id,
                "subject_id": subject_id,
                "event_type": event_type,
                "previous_status": previous_status,
                "new_status": new_status,
                "correlation": correlation_id,
            },
        )
    )
