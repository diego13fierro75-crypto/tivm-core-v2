"""Servicios transaccionales de activos sin conexión ni commit propios."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.orm import Session

from tivm_core.modules.asset_identity.identity import (
    InvalidAssetIdentifier,
    normalize_identifier,
)
from tivm_core.modules.asset_identity.models import (
    Asset,
    AssetCommandReceipt,
    AssetEvent,
    AssetEventType,
    AssetIdentifier,
    AssetIdentifierType,
    AssetStatus,
    AssetType,
)
from tivm_core.modules.iam.tenant_access import TenantAccessContext

FINGERPRINT_VERSION = 1
MANUAL_SOURCE = "MANUAL"
MAX_PAGE_SIZE = 100


class AssetServiceError(RuntimeError):
    """Base de errores funcionales sin detalles de persistencia."""


class AssetNotFound(AssetServiceError):
    pass


class AssetConflict(AssetServiceError):
    pass


class CorrelationConflict(AssetConflict):
    pass


class VersionConflict(AssetConflict):
    pass


class IdentifierConflict(AssetConflict):
    pass


class InvalidAssetInput(AssetServiceError):
    pass


@dataclass(frozen=True, slots=True)
class IdentifierInput:
    identifier_type: AssetIdentifierType
    raw_value: str
    source_system: str = MANUAL_SOURCE
    source_reference: str | None = None


@dataclass(frozen=True, slots=True)
class AssetPage:
    items: tuple[Asset, ...]
    next_cursor: str | None


@dataclass(frozen=True, slots=True)
class AssetIdentityCandidate:
    asset_id: UUID
    asset_status: AssetStatus
    identifier_status: str


@dataclass(frozen=True, slots=True)
class AssetResolutionCandidates:
    """Resultado read-only para que Ingestion no escriba el dominio Asset."""

    strong: tuple[AssetIdentityCandidate, ...]
    weak_asset_ids: tuple[UUID, ...]


def _require_transaction(session: Session) -> None:
    if not session.in_transaction():
        raise RuntimeError("asset service requires an active transaction")


def _canonical_text(value: str | None) -> str | None:
    return None if value is None else value.strip()


def _fingerprint(
    command_type: str,
    access: TenantAccessContext,
    payload: dict[str, object],
) -> bytes:
    envelope = {
        "actor_principal_id": str(access.principal_id),
        "command_type": command_type,
        "fingerprint_version": FINGERPRINT_VERSION,
        "payload": payload,
        "tenant_id": str(access.tenant_id),
    }
    encoded = json.dumps(
        envelope,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return hashlib.sha256(encoded).digest()


def _command_lock(session: Session, tenant_id: UUID, correlation_id: UUID) -> None:
    session.execute(
        sa.text(
            "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(:command_key, 0))"
        ),
        {"command_key": f"asset-command:{tenant_id}:{correlation_id}"},
    )


def _strong_identifier_lock(
    session: Session,
    tenant_id: UUID,
    source_system: str,
    normalized_value: str,
) -> None:
    session.execute(
        sa.text(
            "SELECT pg_catalog.pg_advisory_xact_lock("
            "pg_catalog.hashtextextended(:identifier_key, 0))"
        ),
        {"identifier_key": f"asset-strong:{tenant_id}:{source_system}:{normalized_value}"},
    )


def _load_receipt(
    session: Session,
    tenant_id: UUID,
    correlation_id: UUID,
) -> AssetCommandReceipt | None:
    return session.scalar(
        sa.select(AssetCommandReceipt).where(
            AssetCommandReceipt.tenant_id == tenant_id,
            AssetCommandReceipt.correlation_id == correlation_id,
        )
    )


def _get_asset(session: Session, tenant_id: UUID, asset_id: UUID, *, lock: bool = False) -> Asset:
    statement = sa.select(Asset).where(Asset.tenant_id == tenant_id, Asset.id == asset_id)
    if lock:
        statement = statement.with_for_update()
    asset = session.scalar(statement)
    if asset is None:
        raise AssetNotFound("asset not found")
    return asset


def find_asset_resolution_candidates(
    session: Session,
    access: TenantAccessContext,
    *,
    source_system: str,
    source_asset_id: str | None,
    weak_identifiers: tuple[tuple[AssetIdentifierType, str], ...],
) -> AssetResolutionCandidates:
    """Lee vínculos observados sin crear, adjuntar, fusionar ni restaurar activos."""
    _require_transaction(session)
    namespace = source_system.strip()
    if not namespace or len(namespace) > 64:
        raise InvalidAssetInput("invalid source system")

    strong: tuple[AssetIdentityCandidate, ...] = ()
    if source_asset_id is not None:
        try:
            normalized_source_id = normalize_identifier(
                AssetIdentifierType.SOURCE_ASSET_ID, source_asset_id
            )
        except InvalidAssetIdentifier as exc:
            raise InvalidAssetInput(str(exc)) from exc
        rows = session.execute(
            sa.select(
                AssetIdentifier.asset_id,
                Asset.status,
                AssetIdentifier.status,
            )
            .join(
                Asset,
                sa.and_(
                    Asset.tenant_id == AssetIdentifier.tenant_id,
                    Asset.id == AssetIdentifier.asset_id,
                ),
            )
            .where(
                AssetIdentifier.tenant_id == access.tenant_id,
                AssetIdentifier.source_system == namespace,
                AssetIdentifier.identifier_type == AssetIdentifierType.SOURCE_ASSET_ID,
                AssetIdentifier.normalized_value == normalized_source_id,
            )
        ).all()
        strong = tuple(
            AssetIdentityCandidate(asset_id, AssetStatus(asset_status), identifier_status)
            for asset_id, asset_status, identifier_status in rows
        )

    normalized_weak: set[tuple[AssetIdentifierType, str]] = set()
    for identifier_type, raw_value in weak_identifiers:
        if identifier_type is AssetIdentifierType.SOURCE_ASSET_ID:
            continue
        try:
            normalized_weak.add((identifier_type, normalize_identifier(identifier_type, raw_value)))
        except InvalidAssetIdentifier:
            continue
    weak_ids: set[UUID] = set()
    for identifier_type, normalized_value in normalized_weak:
        weak_ids.update(
            session.scalars(
                sa.select(AssetIdentifier.asset_id)
                .join(
                    Asset,
                    sa.and_(
                        Asset.tenant_id == AssetIdentifier.tenant_id,
                        Asset.id == AssetIdentifier.asset_id,
                    ),
                )
                .where(
                    AssetIdentifier.tenant_id == access.tenant_id,
                    AssetIdentifier.identifier_type == identifier_type,
                    AssetIdentifier.normalized_value == normalized_value,
                    AssetIdentifier.status == "ACTIVE",
                    Asset.status == AssetStatus.ACTIVE,
                )
            )
        )
    return AssetResolutionCandidates(strong=strong, weak_asset_ids=tuple(sorted(weak_ids)))


def ensure_import_observed_asset(
    session: Session,
    access: TenantAccessContext,
    *,
    source_namespace: str,
    source_asset_id: str,
    display_name: str,
    observed_identifiers: tuple[IdentifierInput, ...],
    source_reference: str,
    correlation_id: UUID,
) -> Asset | None:
    """Crea un HOST solo cuando una identidad fuerte de fuente aún no existe.

    El lock y la segunda lectura hacen que dos imports concurrentes no creen dos
    activos para el mismo identificador fuerte. Los identificadores débiles se
    conservan como provenance, pero nunca deciden la creación ni la correlación.
    """
    _require_transaction(session)
    namespace = source_namespace.strip()
    if not namespace or len(namespace) > 64:
        raise InvalidAssetInput("invalid source system")
    try:
        normalized_source_id = normalize_identifier(
            AssetIdentifierType.SOURCE_ASSET_ID, source_asset_id
        )
    except InvalidAssetIdentifier as exc:
        raise InvalidAssetInput(str(exc)) from exc
    _strong_identifier_lock(session, access.tenant_id, namespace, normalized_source_id)
    existing = session.scalar(
        sa.select(AssetIdentifier.id).where(
            AssetIdentifier.tenant_id == access.tenant_id,
            AssetIdentifier.source_system == namespace,
            AssetIdentifier.identifier_type == AssetIdentifierType.SOURCE_ASSET_ID,
            AssetIdentifier.normalized_value == normalized_source_id,
        )
    )
    if existing is not None:
        return None

    valid_observed: list[IdentifierInput] = []
    for item in observed_identifiers:
        if item.identifier_type is AssetIdentifierType.SOURCE_ASSET_ID:
            continue
        try:
            normalize_identifier(item.identifier_type, item.raw_value)
        except InvalidAssetIdentifier:
            continue
        valid_observed.append(item)
    return create_asset(
        session,
        access,
        display_name=display_name,
        environment=None,
        location=None,
        identifiers=(
            IdentifierInput(
                AssetIdentifierType.SOURCE_ASSET_ID,
                source_asset_id,
                namespace,
                source_reference,
            ),
            *valid_observed,
        ),
        correlation_id=correlation_id,
    )


def _replay_or_none(
    session: Session,
    access: TenantAccessContext,
    correlation_id: UUID,
    command_type: str,
    fingerprint: bytes,
) -> Asset | None:
    _command_lock(session, access.tenant_id, correlation_id)
    receipt = _load_receipt(session, access.tenant_id, correlation_id)
    if receipt is None:
        return None
    if (
        receipt.command_type != command_type
        or receipt.fingerprint_version != FINGERPRINT_VERSION
        or receipt.request_fingerprint != fingerprint
    ):
        raise CorrelationConflict("correlation id was used for another command")
    return _get_asset(session, access.tenant_id, receipt.asset_id)


def _receipt(
    access: TenantAccessContext,
    correlation_id: UUID,
    command_type: str,
    fingerprint: bytes,
    asset: Asset,
) -> AssetCommandReceipt:
    return AssetCommandReceipt(
        tenant_id=access.tenant_id,
        correlation_id=correlation_id,
        command_type=command_type,
        request_fingerprint=fingerprint,
        fingerprint_version=FINGERPRINT_VERSION,
        asset_id=asset.id,
        result_version=asset.version_no,
    )


def _event(
    access: TenantAccessContext,
    asset: Asset,
    correlation_id: UUID,
    sequence: int,
    event_type: AssetEventType,
    previous_version: int | None,
    request_payload: dict[str, object],
    changes: dict[str, object],
    reason: str | None = None,
) -> AssetEvent:
    return AssetEvent(
        tenant_id=access.tenant_id,
        asset_id=asset.id,
        correlation_id=correlation_id,
        event_sequence=sequence,
        event_type=event_type,
        actor_principal_id=access.principal_id,
        previous_version=previous_version,
        new_version=asset.version_no,
        request_payload=request_payload,
        changes=changes,
        reason=reason,
    )


def _normalized_inputs(
    inputs: tuple[IdentifierInput, ...],
) -> tuple[tuple[IdentifierInput, str], ...]:
    normalized: list[tuple[IdentifierInput, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in inputs:
        try:
            value = normalize_identifier(item.identifier_type, item.raw_value)
        except InvalidAssetIdentifier as exc:
            raise InvalidAssetInput(str(exc)) from exc
        source_system = item.source_system.strip()
        if not source_system or len(source_system) > 64:
            raise InvalidAssetInput("invalid source system")
        key = (source_system, item.identifier_type.value, value)
        if key in seen:
            raise InvalidAssetInput("duplicate identifier in request")
        seen.add(key)
        normalized.append(
            (
                IdentifierInput(
                    identifier_type=item.identifier_type,
                    raw_value=item.raw_value,
                    source_system=source_system,
                    source_reference=item.source_reference,
                ),
                value,
            )
        )
    return tuple(sorted(normalized, key=lambda pair: (pair[0].identifier_type.value, pair[1])))


def attach_asset_identifier(
    session: Session,
    access: TenantAccessContext,
    asset: Asset,
    item: IdentifierInput,
    normalized_value: str,
    correlation_id: UUID,
    event_sequence: int,
) -> AssetIdentifier | None:
    """Adjunta un identificador sin deducir ni fusionar identidad canónica."""
    _require_transaction(session)
    if item.identifier_type is AssetIdentifierType.SOURCE_ASSET_ID:
        _strong_identifier_lock(session, access.tenant_id, item.source_system, normalized_value)
        existing = session.scalar(
            sa.select(AssetIdentifier).where(
                AssetIdentifier.tenant_id == access.tenant_id,
                AssetIdentifier.source_system == item.source_system,
                AssetIdentifier.identifier_type == AssetIdentifierType.SOURCE_ASSET_ID,
                AssetIdentifier.normalized_value == normalized_value,
            )
        )
        if existing is not None:
            if existing.asset_id == asset.id:
                return None
            raise IdentifierConflict("strong identifier belongs to another asset")

    identifier = AssetIdentifier(
        tenant_id=access.tenant_id,
        asset_id=asset.id,
        source_system=item.source_system,
        identifier_type=item.identifier_type,
        raw_value=item.raw_value.strip(),
        normalized_value=normalized_value,
        source_reference=item.source_reference,
        correlation_id=correlation_id,
        created_by_principal_id=access.principal_id,
    )
    session.add(identifier)
    session.add(
        _event(
            access,
            asset,
            correlation_id,
            event_sequence,
            AssetEventType.ASSET_IDENTIFIER_ATTACHED,
            asset.version_no,
            {
                "identifier_type": item.identifier_type.value,
                "source_reference": item.source_reference,
                "source_system": item.source_system,
                "value": normalized_value,
            },
            {"identifier_attached": normalized_value},
        )
    )
    return identifier


def create_asset(
    session: Session,
    access: TenantAccessContext,
    *,
    display_name: str,
    environment: str | None,
    location: str | None,
    identifiers: tuple[IdentifierInput, ...],
    correlation_id: UUID,
) -> Asset:
    _require_transaction(session)
    display = display_name.strip()
    if not display:
        raise InvalidAssetInput("display name is required")
    normalized_identifiers = _normalized_inputs(identifiers)
    canonical = {
        "asset_type": AssetType.HOST.value,
        "display_name": display,
        "environment": _canonical_text(environment),
        "identifiers": [
            {
                "identifier_type": item.identifier_type.value,
                "source_system": item.source_system,
                "value": normalized,
            }
            for item, normalized in normalized_identifiers
        ],
        "location": _canonical_text(location),
    }
    command_type = "CREATE_ASSET"
    fingerprint = _fingerprint(command_type, access, canonical)
    replay = _replay_or_none(session, access, correlation_id, command_type, fingerprint)
    if replay is not None:
        return replay

    asset = Asset(
        tenant_id=access.tenant_id,
        asset_type=AssetType.HOST,
        display_name=display,
        environment=_canonical_text(environment),
        location=_canonical_text(location),
        created_by_principal_id=access.principal_id,
        updated_by_principal_id=access.principal_id,
    )
    session.add(asset)
    session.flush()
    session.add(_receipt(access, correlation_id, command_type, fingerprint, asset))
    session.flush()
    session.add(
        _event(
            access,
            asset,
            correlation_id,
            1,
            AssetEventType.ASSET_CREATED,
            None,
            canonical,
            {"asset_type": AssetType.HOST.value, "display_name": display},
        )
    )
    for sequence, (item, normalized) in enumerate(normalized_identifiers, start=2):
        attach_asset_identifier(session, access, asset, item, normalized, correlation_id, sequence)
    session.flush()
    session.refresh(asset)
    return asset


def get_asset(session: Session, access: TenantAccessContext, asset_id: UUID) -> Asset:
    _require_transaction(session)
    return _get_asset(session, access.tenant_id, asset_id)


def list_assets(
    session: Session,
    access: TenantAccessContext,
    *,
    limit: int,
    cursor: str | None,
    status: AssetStatus | None,
    asset_type: AssetType | None,
    criticality_level: int | None,
    unclassified: bool | None,
    environment: str | None,
    location: str | None,
    search: str | None,
) -> AssetPage:
    _require_transaction(session)
    if limit < 1 or limit > MAX_PAGE_SIZE:
        raise InvalidAssetInput("invalid page limit")
    statement = sa.select(Asset).where(Asset.tenant_id == access.tenant_id)
    if cursor is not None:
        statement = statement.where(Asset.id > _decode_cursor(cursor))
    if status is not None:
        statement = statement.where(Asset.status == status)
    if asset_type is not None:
        statement = statement.where(Asset.asset_type == asset_type)
    if criticality_level is not None:
        statement = statement.where(Asset.criticality_level == criticality_level)
    if unclassified is True:
        statement = statement.where(Asset.criticality_level.is_(None))
    elif unclassified is False:
        statement = statement.where(Asset.criticality_level.is_not(None))
    if environment is not None:
        statement = statement.where(Asset.environment == environment.strip())
    if location is not None:
        statement = statement.where(Asset.location == location.strip())
    if search is not None:
        term = search.strip().lower()
        if not term or len(term) > 200:
            raise InvalidAssetInput("invalid search")
        identifier_match = sa.exists().where(
            AssetIdentifier.tenant_id == access.tenant_id,
            AssetIdentifier.asset_id == Asset.id,
            AssetIdentifier.normalized_value.contains(term),
        )
        statement = statement.where(Asset.display_name_normalized.contains(term) | identifier_match)
    rows = tuple(session.scalars(statement.order_by(Asset.id).limit(limit + 1)).all())
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = _encode_cursor(page[-1].id) if has_more and page else None
    return AssetPage(page, next_cursor)


def list_identifiers(
    session: Session, access: TenantAccessContext, asset_id: UUID
) -> tuple[AssetIdentifier, ...]:
    return tuple(
        session.scalars(
            sa.select(AssetIdentifier)
            .where(
                AssetIdentifier.tenant_id == access.tenant_id,
                AssetIdentifier.asset_id == asset_id,
            )
            .order_by(AssetIdentifier.id)
        ).all()
    )


def _mutating_asset(
    session: Session,
    access: TenantAccessContext,
    correlation_id: UUID,
    command_type: str,
    canonical: dict[str, object],
    asset_id: UUID,
) -> tuple[Asset | None, bytes]:
    fingerprint = _fingerprint(command_type, access, canonical)
    replay = _replay_or_none(session, access, correlation_id, command_type, fingerprint)
    if replay is not None:
        return replay, fingerprint
    return None, fingerprint


def _lock_version(
    session: Session,
    access: TenantAccessContext,
    asset_id: UUID,
    expected_version: int,
) -> Asset:
    asset = _get_asset(session, access.tenant_id, asset_id, lock=True)
    if asset.version_no != expected_version:
        raise VersionConflict("asset version is stale")
    return asset


def update_asset_context(
    session: Session,
    access: TenantAccessContext,
    asset_id: UUID,
    *,
    updates: dict[str, str | None],
    expected_version: int,
    correlation_id: UUID,
) -> Asset:
    _require_transaction(session)
    allowed = {"display_name", "environment", "location"}
    if not updates or not set(updates).issubset(allowed):
        raise InvalidAssetInput("invalid context update")
    normalized = {key: _canonical_text(value) for key, value in updates.items()}
    if normalized.get("display_name") == "":
        raise InvalidAssetInput("display name is required")
    canonical: dict[str, object] = {
        "asset_id": str(asset_id),
        "expected_version": expected_version,
        "updates": normalized,
    }
    replay, fingerprint = _mutating_asset(
        session, access, correlation_id, "UPDATE_ASSET_CONTEXT", canonical, asset_id
    )
    if replay is not None:
        return replay
    asset = _lock_version(session, access, asset_id, expected_version)
    before = {key: getattr(asset, key) for key in normalized}
    for key, value in normalized.items():
        setattr(asset, key, value)
    asset.version_no += 1
    asset.updated_at = datetime.now(UTC)
    asset.updated_by_principal_id = access.principal_id
    session.flush()
    session.add(_receipt(access, correlation_id, "UPDATE_ASSET_CONTEXT", fingerprint, asset))
    session.flush()
    session.add(
        _event(
            access,
            asset,
            correlation_id,
            1,
            AssetEventType.ASSET_CONTEXT_UPDATED,
            expected_version,
            canonical,
            {key: {"from": before[key], "to": normalized[key]} for key in normalized},
        )
    )
    session.flush()
    session.refresh(asset)
    return asset


def set_asset_criticality(
    session: Session,
    access: TenantAccessContext,
    asset_id: UUID,
    *,
    confidentiality: int | None,
    integrity: int | None,
    availability: int | None,
    expected_version: int,
    correlation_id: UUID,
) -> Asset:
    _require_transaction(session)
    values = (confidentiality, integrity, availability)
    if not (
        all(value is None for value in values)
        or all(isinstance(value, int) and 1 <= value <= 4 for value in values)
    ):
        raise InvalidAssetInput("invalid criticality")
    desired = {
        "confidentiality": confidentiality,
        "integrity": integrity,
        "availability": availability,
    }
    canonical: dict[str, object] = {
        "asset_id": str(asset_id),
        "expected_version": expected_version,
        **desired,
    }
    command = "SET_ASSET_CRITICALITY"
    replay, fingerprint = _mutating_asset(
        session, access, correlation_id, command, canonical, asset_id
    )
    if replay is not None:
        return replay
    asset = _lock_version(session, access, asset_id, expected_version)
    before = {
        "confidentiality": asset.confidentiality,
        "integrity": asset.integrity,
        "availability": asset.availability,
    }
    for key, value in desired.items():
        setattr(asset, key, value)
    asset.version_no += 1
    asset.updated_at = datetime.now(UTC)
    asset.updated_by_principal_id = access.principal_id
    session.flush()
    session.add(_receipt(access, correlation_id, command, fingerprint, asset))
    session.flush()
    session.add(
        _event(
            access,
            asset,
            correlation_id,
            1,
            AssetEventType.ASSET_CRITICALITY_UPDATED,
            expected_version,
            canonical,
            {key: {"from": before[key], "to": desired[key]} for key in desired},
        )
    )
    session.flush()
    session.refresh(asset)
    return asset


def _change_lifecycle(
    session: Session,
    access: TenantAccessContext,
    asset_id: UUID,
    *,
    expected_version: int,
    reason: str,
    correlation_id: UUID,
    restore: bool,
) -> Asset:
    _require_transaction(session)
    normalized_reason = reason.strip()
    if not 1 <= len(normalized_reason) <= 500:
        raise InvalidAssetInput("invalid lifecycle reason")
    command = "RESTORE_ASSET" if restore else "ARCHIVE_ASSET"
    canonical: dict[str, object] = {
        "asset_id": str(asset_id),
        "expected_version": expected_version,
        "reason": normalized_reason,
    }
    replay, fingerprint = _mutating_asset(
        session, access, correlation_id, command, canonical, asset_id
    )
    if replay is not None:
        return replay
    asset = _lock_version(session, access, asset_id, expected_version)
    expected_status = AssetStatus.ARCHIVED if restore else AssetStatus.ACTIVE
    if asset.status != expected_status:
        raise AssetConflict("invalid asset lifecycle state")
    previous_status = asset.status
    now = datetime.now(UTC)
    asset.status = AssetStatus.ACTIVE if restore else AssetStatus.ARCHIVED
    asset.archived_at = None if restore else now
    asset.archived_by_principal_id = None if restore else access.principal_id
    asset.archive_reason = None if restore else normalized_reason
    asset.updated_at = now
    asset.updated_by_principal_id = access.principal_id
    asset.version_no += 1
    session.flush()
    session.add(_receipt(access, correlation_id, command, fingerprint, asset))
    session.flush()
    session.add(
        _event(
            access,
            asset,
            correlation_id,
            1,
            AssetEventType.ASSET_RESTORED if restore else AssetEventType.ASSET_ARCHIVED,
            expected_version,
            canonical,
            {"status": {"from": previous_status, "to": asset.status}},
            normalized_reason,
        )
    )
    session.flush()
    session.refresh(asset)
    return asset


def archive_asset(
    session: Session,
    access: TenantAccessContext,
    asset_id: UUID,
    *,
    expected_version: int,
    reason: str,
    correlation_id: UUID,
) -> Asset:
    return _change_lifecycle(
        session,
        access,
        asset_id,
        expected_version=expected_version,
        reason=reason,
        correlation_id=correlation_id,
        restore=False,
    )


def restore_asset(
    session: Session,
    access: TenantAccessContext,
    asset_id: UUID,
    *,
    expected_version: int,
    reason: str,
    correlation_id: UUID,
) -> Asset:
    return _change_lifecycle(
        session,
        access,
        asset_id,
        expected_version=expected_version,
        reason=reason,
        correlation_id=correlation_id,
        restore=True,
    )


def _encode_cursor(asset_id: UUID) -> str:
    return base64.urlsafe_b64encode(asset_id.bytes).rstrip(b"=").decode("ascii")


def _decode_cursor(value: str) -> UUID:
    try:
        padding = "=" * (-len(value) % 4)
        decoded = base64.b64decode(value + padding, altchars=b"-_", validate=True)
        if len(decoded) != 16:
            raise ValueError
        return UUID(bytes=decoded)
    except (ValueError, TypeError) as exc:
        raise InvalidAssetInput("invalid cursor") from exc
