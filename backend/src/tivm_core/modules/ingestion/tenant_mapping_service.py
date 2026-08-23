"""Lifecycle tenant-aware de mappings genéricos y dry-run sin publicación."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import sqlalchemy as sa
from pydantic import ValidationError
from sqlalchemy.orm import Session

from tivm_core.modules.iam.tenant_access import TenantAccessContext
from tivm_core.modules.ingestion.models import (
    ImportBatch,
    IngestionArtifact,
    ProfileField,
    ProfileRun,
)
from tivm_core.modules.ingestion.service import (
    IngestionNotFound,
    IngestionVersionConflict,
    InvalidBatchTransition,
    InvalidIngestionInput,
    _require_transaction,
    add_staging_issue,
)
from tivm_core.modules.ingestion.states import (
    BatchState,
    IssuePhase,
    IssueSeverity,
    ProfileRunState,
)
from tivm_core.modules.ingestion.storage import ArtifactIntegrityError, LocalArtifactStorage
from tivm_core.modules.ingestion.tenant_mapping import (
    MAX_DRY_RUN_RECORDS,
    MappingDescriptorV1,
    MappingDslError,
    canonical_descriptor,
    descriptor_sha256,
    extract_generic_records,
    map_generic_records,
    normalize_mapping_key,
)
from tivm_core.modules.ingestion.validation_service import validate_record_contract
from tivm_core.modules.source_management.builtin import (
    GENERIC_CONTRACTS,
    GENERIC_FILE_SOURCE_CODE,
    GENERIC_FILE_SOURCE_SYSTEM_ID,
)
from tivm_core.modules.source_management.models import (
    MappingVersionStatus,
    SourceContract,
    SourceContractStatus,
    SourceInstance,
    SourceInstanceStatus,
    SourceSystem,
    SourceSystemStatus,
    TenantMappingVersion,
)


@dataclass(frozen=True, slots=True)
class DryRunResult:
    sampled: int
    valid: int
    invalid: int
    warning_count: int
    error_count: int
    record_count: int
    issues: tuple[tuple[str, str | None, str, bool], ...]


@dataclass(frozen=True, slots=True)
class MappingContext:
    batch: ImportBatch
    profile: ProfileRun
    mapping: TenantMappingVersion | None


def _latest_profile(session: Session, access: TenantAccessContext, batch_id: UUID) -> ProfileRun:
    profile = session.scalar(
        sa.select(ProfileRun)
        .where(ProfileRun.tenant_id == access.tenant_id, ProfileRun.batch_id == batch_id)
        .order_by(ProfileRun.run_sequence.desc())
        .limit(1)
    )
    if profile is None:
        raise IngestionNotFound("profile not found")
    if profile.state != ProfileRunState.SUCCEEDED or profile.structural_signature_sha256 is None:
        raise InvalidBatchTransition("successful profile is required")
    return profile


def _generic_contract_id(format_kind: str) -> UUID:
    definition = GENERIC_CONTRACTS.get(format_kind)
    if definition is None:
        raise InvalidIngestionInput("format does not support tenant mappings")
    return definition[0]


def _ensure_generic_contract(
    session: Session,
    *,
    batch: ImportBatch,
    artifact: IngestionArtifact,
) -> SourceContract:
    contract_id = _generic_contract_id(artifact.detected_format_kind)
    contract = session.scalar(
        sa.select(SourceContract).where(
            SourceContract.id == contract_id,
            SourceContract.status == SourceContractStatus.ACTIVE,
            SourceContract.format_kind == artifact.detected_format_kind,
        )
    )
    if contract is None:
        raise IngestionNotFound("generic source contract not found")
    if batch.source_contract_id is None:
        batch.source_contract_id = contract.id
    elif batch.source_contract_id != contract.id:
        raise InvalidBatchTransition("import source contract is incompatible with generic format")
    return contract


def _select_unique_instance(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
) -> SourceInstance | None:
    if batch.source_instance_id is not None:
        instance = session.scalar(
            sa.select(SourceInstance).where(
                SourceInstance.tenant_id == access.tenant_id,
                SourceInstance.id == batch.source_instance_id,
                SourceInstance.source_contract_id == batch.source_contract_id,
                SourceInstance.status == SourceInstanceStatus.ACTIVE,
            )
        )
        if instance is None:
            raise InvalidBatchTransition("source instance is inactive or incompatible")
        return instance
    instances = tuple(
        session.scalars(
            sa.select(SourceInstance)
            .where(
                SourceInstance.tenant_id == access.tenant_id,
                SourceInstance.source_contract_id == batch.source_contract_id,
                SourceInstance.status == SourceInstanceStatus.ACTIVE,
            )
            .order_by(SourceInstance.namespace, SourceInstance.id)
            .limit(2)
        )
    )
    if len(instances) != 1:
        return None
    instance = instances[0]
    batch.source_instance_id = instance.id
    batch.source_selection_method = "AUTO_UNIQUE"
    batch.source_selected_at = datetime.now(UTC)
    batch.source_selected_by_principal_id = None
    return instance


def bind_profile_scope(
    session: Session,
    access: TenantAccessContext,
    *,
    batch: ImportBatch,
    artifact: IngestionArtifact,
    profile: ProfileRun,
    content: bytes,
) -> bool:
    """Asigna contrato genérico y reutiliza solo un mapping ACTIVE de firma exacta."""
    if artifact.detection_outcome != "PROFILING_ONLY":
        return False
    _ensure_generic_contract(session, batch=batch, artifact=artifact)
    source_is_resolved = _select_unique_instance(session, access, batch=batch) is not None
    mapping = session.scalar(
        sa.select(TenantMappingVersion).where(
            TenantMappingVersion.tenant_id == access.tenant_id,
            TenantMappingVersion.source_contract_id == batch.source_contract_id,
            TenantMappingVersion.format_kind == profile.format_kind,
            TenantMappingVersion.structural_signature_version
            == profile.structural_signature_version,
            TenantMappingVersion.structural_signature_sha256 == profile.structural_signature_sha256,
            TenantMappingVersion.status == MappingVersionStatus.ACTIVE,
        )
    )
    if mapping is None:
        batch.tenant_mapping_version_id = None
        return False
    descriptor = _parse_descriptor(mapping.descriptor)
    records = extract_generic_records(
        content,
        format_kind=artifact.detected_format_kind,
        profile_summary=profile.summary,
        descriptor=descriptor,
    )
    batch.tenant_mapping_version_id = mapping.id
    batch.total_records = len(records)
    return source_is_resolved


def get_mapping_context(
    session: Session, access: TenantAccessContext, import_id: UUID
) -> MappingContext:
    _require_transaction(session)
    batch = session.scalar(
        sa.select(ImportBatch).where(
            ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id
        )
    )
    if batch is None:
        raise IngestionNotFound("import not found")
    profile = _latest_profile(session, access, batch.id)
    mapping = None
    if batch.tenant_mapping_version_id is not None:
        mapping = session.scalar(
            sa.select(TenantMappingVersion).where(
                TenantMappingVersion.tenant_id == access.tenant_id,
                TenantMappingVersion.id == batch.tenant_mapping_version_id,
            )
        )
    return MappingContext(batch, profile, mapping)


def _mapping_scope(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_batch_version: int,
) -> tuple[ImportBatch, IngestionArtifact, ProfileRun, SourceContract]:
    row = session.execute(
        sa.select(ImportBatch, IngestionArtifact)
        .join(
            IngestionArtifact,
            sa.and_(
                IngestionArtifact.tenant_id == ImportBatch.tenant_id,
                IngestionArtifact.id == ImportBatch.artifact_id,
            ),
        )
        .where(ImportBatch.tenant_id == access.tenant_id, ImportBatch.id == import_id)
        .with_for_update(of=ImportBatch)
    ).one_or_none()
    if row is None:
        raise IngestionNotFound("import not found")
    batch, artifact = row
    if batch.version_no != expected_batch_version:
        raise IngestionVersionConflict("import version changed")
    if batch.state not in {BatchState.AWAITING_MAPPING, BatchState.PROFILED}:
        raise InvalidBatchTransition("import is not available for mapping")
    if artifact.detection_outcome != "PROFILING_ONLY":
        raise InvalidBatchTransition("builtin import does not accept a tenant mapping")
    profile = _latest_profile(session, access, batch.id)
    if profile.artifact_sha256 != artifact.sha256:
        raise InvalidBatchTransition("profile and artifact differ")
    contract = _ensure_generic_contract(session, batch=batch, artifact=artifact)
    return batch, artifact, profile, contract


def _parse_descriptor(payload: dict[str, object]) -> MappingDescriptorV1:
    try:
        return MappingDescriptorV1.model_validate(payload)
    except ValidationError as exc:
        raise InvalidIngestionInput("invalid mapping descriptor") from exc


def save_draft(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    expected_batch_version: int,
    mapping_key: str,
    normalized_schema_version: int,
    descriptor_payload: dict[str, object],
    mapping_id: UUID | None = None,
    expected_mapping_version: int | None = None,
) -> TenantMappingVersion:
    _require_transaction(session)
    batch, artifact, profile, contract = _mapping_scope(
        session,
        access,
        import_id=import_id,
        expected_batch_version=expected_batch_version,
    )
    descriptor = _parse_descriptor(descriptor_payload)
    key = normalize_mapping_key(mapping_key)
    if normalized_schema_version not in {1, 2}:
        raise InvalidIngestionInput("normalized schema version is unsupported")
    paths = set(
        session.scalars(
            sa.select(ProfileField.field_path).where(
                ProfileField.tenant_id == access.tenant_id,
                ProfileField.profile_run_id == profile.id,
            )
        )
    )
    _validate_paths(descriptor, format_kind=artifact.detected_format_kind, paths=paths)
    digest = descriptor_sha256(descriptor)
    now = datetime.now(UTC)
    if mapping_id is not None:
        mapping = session.scalar(
            sa.select(TenantMappingVersion)
            .where(
                TenantMappingVersion.tenant_id == access.tenant_id,
                TenantMappingVersion.id == mapping_id,
            )
            .with_for_update()
        )
        if mapping is None:
            raise IngestionNotFound("mapping not found")
        if mapping.status != MappingVersionStatus.DRAFT:
            raise InvalidBatchTransition("only draft mappings can be edited")
        if expected_mapping_version is None or mapping.version_no != expected_mapping_version:
            raise IngestionVersionConflict("mapping version changed")
        if (
            mapping.source_contract_id != contract.id
            or mapping.format_kind != profile.format_kind
            or mapping.structural_signature_version != profile.structural_signature_version
            or mapping.structural_signature_sha256 != profile.structural_signature_sha256
            or mapping.mapping_key != key
        ):
            raise InvalidBatchTransition("mapping draft scope is immutable")
        mapping.descriptor_schema_version = descriptor.dsl_version
        mapping.descriptor = canonical_descriptor(descriptor)
        mapping.descriptor_sha256 = digest
        mapping.normalized_schema_version = normalized_schema_version
        mapping.updated_at = now
        mapping.version_no += 1
    else:
        previous = session.scalar(
            sa.select(sa.func.max(TenantMappingVersion.version)).where(
                TenantMappingVersion.tenant_id == access.tenant_id,
                TenantMappingVersion.source_contract_id == contract.id,
                TenantMappingVersion.mapping_key == key,
            )
        )
        mapping = TenantMappingVersion(
            tenant_id=access.tenant_id,
            source_contract_id=contract.id,
            format_kind=profile.format_kind,
            structural_signature_version=profile.structural_signature_version,
            structural_signature_sha256=profile.structural_signature_sha256,
            mapping_key=key,
            version=(previous or 0) + 1,
            descriptor_schema_version=descriptor.dsl_version,
            descriptor=canonical_descriptor(descriptor),
            descriptor_sha256=digest,
            normalized_schema_version=normalized_schema_version,
            created_by_principal_id=access.principal_id,
        )
        session.add(mapping)
    session.flush()
    batch.version_no += 1
    batch.updated_at = now
    return mapping


def _validate_paths(descriptor: MappingDescriptorV1, *, format_kind: str, paths: set[str]) -> None:
    for rule in descriptor.rules:
        if rule.source not in paths:
            raise InvalidIngestionInput("mapping source path is absent from profile")
    if format_kind == "CSV":
        if descriptor.record_path is not None:
            raise InvalidIngestionInput("CSV mapping has an implicit record path")
    elif descriptor.record_path is None or descriptor.record_path not in paths:
        raise InvalidIngestionInput("mapping record path is absent from profile")


def _unmapped_field_count(descriptor: MappingDescriptorV1, paths: set[str]) -> int:
    promoted = {rule.source for rule in descriptor.rules}
    if descriptor.record_path is not None:
        promoted.add(descriptor.record_path)
    return len(paths - promoted)


def _load_mapping(
    session: Session,
    access: TenantAccessContext,
    *,
    mapping_id: UUID,
    for_update: bool = False,
) -> TenantMappingVersion:
    query = sa.select(TenantMappingVersion).where(
        TenantMappingVersion.tenant_id == access.tenant_id,
        TenantMappingVersion.id == mapping_id,
    )
    if for_update:
        query = query.with_for_update()
    mapping = session.scalar(query)
    if mapping is None:
        raise IngestionNotFound("mapping not found")
    return mapping


def dry_run_mapping(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    mapping_id: UUID,
    storage: LocalArtifactStorage,
) -> DryRunResult:
    _require_transaction(session)
    context = get_mapping_context(session, access, import_id)
    mapping = _load_mapping(session, access, mapping_id=mapping_id)
    if (
        mapping.source_contract_id != context.batch.source_contract_id
        or mapping.format_kind != context.profile.format_kind
        or mapping.structural_signature_version != context.profile.structural_signature_version
        or mapping.structural_signature_sha256 != context.profile.structural_signature_sha256
        or mapping.status not in {MappingVersionStatus.DRAFT, MappingVersionStatus.ACTIVE}
    ):
        raise InvalidBatchTransition("mapping is incompatible with import profile")
    artifact = session.scalar(
        sa.select(IngestionArtifact).where(
            IngestionArtifact.tenant_id == access.tenant_id,
            IngestionArtifact.id == context.batch.artifact_id,
        )
    )
    if artifact is None:
        raise IngestionNotFound("artifact not found")
    instance = _select_unique_instance(session, access, batch=context.batch)
    if instance is None:
        raise InvalidBatchTransition("an explicit compatible source instance is required")
    source_system = session.scalar(
        sa.select(SourceSystem).where(
            SourceSystem.id == GENERIC_FILE_SOURCE_SYSTEM_ID,
            SourceSystem.code == GENERIC_FILE_SOURCE_CODE,
            SourceSystem.status == SourceSystemStatus.ACTIVE,
        )
    )
    if source_system is None:
        raise IngestionNotFound("generic source system not found")
    try:
        content = storage.read_verified(
            artifact.storage_reference,
            tenant_id=access.tenant_id,
            expected_sha256=artifact.sha256,
            expected_byte_size=artifact.byte_size,
        )
    except ArtifactIntegrityError as exc:
        raise InvalidBatchTransition("artifact integrity verification failed") from exc
    descriptor = _parse_descriptor(mapping.descriptor)
    paths = set(
        session.scalars(
            sa.select(ProfileField.field_path).where(
                ProfileField.tenant_id == access.tenant_id,
                ProfileField.profile_run_id == context.profile.id,
            )
        )
    )
    _validate_paths(descriptor, format_kind=artifact.detected_format_kind, paths=paths)
    try:
        records = extract_generic_records(
            content,
            format_kind=artifact.detected_format_kind,
            profile_summary=context.profile.summary,
            descriptor=descriptor,
        )
        mapped = map_generic_records(
            records[:MAX_DRY_RUN_RECORDS],
            descriptor=descriptor,
            normalized_schema_version=mapping.normalized_schema_version,
            source_system=source_system.code,
            source_namespace=instance.namespace,
            mapping_version=mapping.version,
        )
    except MappingDslError as exc:
        raise InvalidIngestionInput(exc.safe_message) from exc
    valid = 0
    invalid = 0
    warnings = 0
    errors = 0
    issues: list[tuple[str, str | None, str, bool]] = []
    for item in mapped:
        warnings += sum(issue.warning for issue in item.issues)
        errors += sum(not issue.warning for issue in item.issues)
        issues.extend(
            (issue.code, issue.field_path, issue.safe_message, issue.warning)
            for issue in item.issues
        )
        if item.normalized is None:
            invalid += 1
            continue
        result = validate_record_contract(item.normalized)
        if result.valid:
            valid += 1
        else:
            invalid += 1
        for issue in result.issues:
            is_warning = issue.severity != "ERROR"
            warnings += is_warning
            errors += not is_warning
            issues.append((issue.code, issue.field_path, issue.safe_message, is_warning))
    unmapped_count = _unmapped_field_count(descriptor, paths)
    if unmapped_count:
        warnings += 1
        issues.append(
            (
                "PROFILE_FIELDS_NOT_PROMOTED",
                None,
                "Profile fields remain documented but are not promoted by this mapping.",
                True,
            )
        )
    return DryRunResult(
        sampled=len(mapped),
        valid=valid,
        invalid=invalid,
        warning_count=warnings,
        error_count=errors,
        record_count=len(records),
        issues=tuple(issues[:100]),
    )


def activate_mapping(
    session: Session,
    access: TenantAccessContext,
    *,
    import_id: UUID,
    mapping_id: UUID,
    expected_batch_version: int,
    expected_mapping_version: int,
    storage: LocalArtifactStorage,
) -> tuple[TenantMappingVersion, DryRunResult, ImportBatch]:
    _require_transaction(session)
    batch, artifact, profile, contract = _mapping_scope(
        session,
        access,
        import_id=import_id,
        expected_batch_version=expected_batch_version,
    )
    mapping = _load_mapping(session, access, mapping_id=mapping_id, for_update=True)
    if mapping.version_no != expected_mapping_version:
        raise IngestionVersionConflict("mapping version changed")
    if mapping.status != MappingVersionStatus.DRAFT:
        raise InvalidBatchTransition("only a draft mapping can be activated")
    if (
        mapping.source_contract_id != contract.id
        or mapping.format_kind != profile.format_kind
        or mapping.structural_signature_version != profile.structural_signature_version
        or mapping.structural_signature_sha256 != profile.structural_signature_sha256
    ):
        raise InvalidBatchTransition("mapping is incompatible with import profile")
    dry_run = dry_run_mapping(
        session,
        access,
        import_id=import_id,
        mapping_id=mapping.id,
        storage=storage,
    )
    if dry_run.sampled == 0 or dry_run.valid == 0:
        raise InvalidIngestionInput("mapping dry-run produced no valid records")
    now = datetime.now(UTC)
    mapping.status = MappingVersionStatus.ACTIVE
    mapping.activated_by_principal_id = access.principal_id
    mapping.activated_at = now
    mapping.updated_at = now
    mapping.version_no += 1
    batch.tenant_mapping_version_id = mapping.id
    batch.total_records = dry_run.record_count
    batch.updated_at = now
    batch.version_no += 1
    if batch.source_instance_id is not None:
        batch.state = BatchState.PROFILED
    paths = set(
        session.scalars(
            sa.select(ProfileField.field_path).where(
                ProfileField.tenant_id == access.tenant_id,
                ProfileField.profile_run_id == profile.id,
            )
        )
    )
    unmapped_count = _unmapped_field_count(_parse_descriptor(mapping.descriptor), paths)
    if unmapped_count:
        add_staging_issue(
            session,
            access,
            batch_id=batch.id,
            phase=IssuePhase.MAP,
            issue_code="PROFILE_FIELDS_NOT_PROMOTED",
            severity=IssueSeverity.WARNING,
            safe_message=("Profile fields remain documented but are not promoted by this mapping."),
            details={"field_count": unmapped_count},
        )
    session.flush()
    return mapping, dry_run, batch


def retire_mapping(
    session: Session,
    access: TenantAccessContext,
    *,
    mapping_id: UUID,
    expected_mapping_version: int,
) -> TenantMappingVersion:
    _require_transaction(session)
    mapping = _load_mapping(session, access, mapping_id=mapping_id, for_update=True)
    if mapping.version_no != expected_mapping_version:
        raise IngestionVersionConflict("mapping version changed")
    if mapping.status != MappingVersionStatus.ACTIVE:
        raise InvalidBatchTransition("only an active mapping can be retired")
    now = datetime.now(UTC)
    mapping.status = MappingVersionStatus.RETIRED
    mapping.retired_by_principal_id = access.principal_id
    mapping.retired_at = now
    mapping.updated_at = now
    mapping.version_no += 1
    session.flush()
    return mapping
