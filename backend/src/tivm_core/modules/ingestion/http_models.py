"""Contratos HTTP saneados para imports versionados, resolución y publicación."""

from datetime import datetime
from decimal import Decimal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class OpenvasSourceResponse(StrictModel):
    id: UUID
    namespace: str
    display_name: str


class OpenvasSourceListResponse(StrictModel):
    items: tuple[OpenvasSourceResponse, ...]


class OpenvasDryRunResponse(StrictModel):
    recognition_status: str
    contract_key: str | None
    contract_version: int | None
    adapter_status: str
    logical_records: int
    canonical_records: int
    processable_records: int
    not_processable_records: int
    issue_count: int
    issue_code_counts: dict[str, int]
    publishable: bool


class OpenvasPublishedRowResponse(StrictModel):
    staging_record_id: UUID
    asset_id: UUID
    finding_id: UUID
    observation_id: UUID
    classification: str
    finding_type: str
    replay_state: str


class OpenvasPublicationResponse(StrictModel):
    contract_key: str
    contract_version: int
    batch_id: UUID
    snapshot_id: UUID
    snapshot_state: str
    logical_records: int
    staging_records: int
    canonical_records: int
    processable_records: int
    not_processable_records: int
    issue_count: int
    issue_code_counts: dict[str, int]
    actionable_count: int
    informational_count: int
    assets_created: int
    assets_reused: int
    definitions_created: int
    definitions_reused: int
    findings_created: int
    findings_reused: int
    observations_created: int
    observations_reused: int
    duplicate_count: int
    not_published_count: int
    state: str
    rows: tuple[OpenvasPublishedRowResponse, ...]


class SourceAvailabilityResponse(StrictModel):
    source_system_id: UUID
    source_code: str
    source_display_name: str
    source_contract_id: UUID
    contract_code: str
    contract_version: int
    format_kind: str
    parser_key: str | None
    parser_version: str | None
    mapping_version: int
    source_instance_id: UUID | None
    namespace: str | None


class SourceListResponse(StrictModel):
    items: tuple[SourceAvailabilityResponse, ...]


class ImportBatchResponse(StrictModel):
    id: UUID
    state: str
    source_instance_id: UUID | None
    source_contract_id: UUID | None
    processing_generation: int
    total_records: int
    parsed_records: int
    valid_records: int
    invalid_records: int
    unresolved_records: int
    ambiguous_records: int
    conflict_records: int
    quarantined_records: int
    ready_records: int
    published_records: int
    duplicate_records: int
    cancelled_records: int
    last_error_code: str | None
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None
    version_no: int
    replay: bool = False


class ImportListResponse(StrictModel):
    items: tuple[ImportBatchResponse, ...]
    next_cursor: str | None


class IntakeFormatPolicyResponse(StrictModel):
    format_kind: str
    extensions: tuple[str, ...]
    intake_status: str
    safe_code: str | None = None


class IntakePolicyResponse(StrictModel):
    maximum_bytes: int
    formats: tuple[IntakeFormatPolicyResponse, ...]
    backend_detection_authoritative: bool = True


class IntakeArtifactResponse(StrictModel):
    id: UUID
    original_filename: str
    byte_size: int
    sha256: str
    declared_media_type: str | None
    detected_media_type: str
    detected_format_kind: str
    detection_outcome: str
    detected_profile_key: str | None
    detected_profile_version: str | None
    status: str
    quarantine_reason: str | None
    received_at: datetime


class ImportIntakeResponse(StrictModel):
    id: UUID
    state: str
    version_no: int
    artifact: IntakeArtifactResponse
    source_contract_id: UUID | None
    source_instance_id: UUID | None
    source_selection_method: str | None
    processing_path: str
    next_action: str
    original_download_available: bool
    replay: bool = False


class SourceCandidateResponse(StrictModel):
    source_instance_id: UUID
    source_code: str
    display_name: str
    namespace: str


class SourceCandidateListResponse(StrictModel):
    detected_source_code: str | None
    detected_source_display_name: str | None
    can_create_default: bool
    items: tuple[SourceCandidateResponse, ...]


class SelectImportSourceRequest(StrictModel):
    source_instance_id: UUID
    expected_version: int = Field(ge=1)
    automatic_unique: bool = False


class CreateDefaultImportSourceRequest(StrictModel):
    expected_version: int = Field(ge=1)


class StartProfileRequest(StrictModel):
    expected_version: int = Field(ge=1)


class CancelImportRequest(StrictModel):
    reason: str = Field(min_length=3, max_length=1000)


class ProfileRunResponse(StrictModel):
    id: UUID
    import_id: UUID
    run_sequence: int
    state: str
    batch_state: str
    format_kind: str
    structure_kind: str
    profiler_key: str
    profiler_version: str
    record_count: int
    field_count: int
    value_count: int
    warning_count: int
    error_count: int
    summary: dict[str, object]
    safe_error_code: str | None
    started_at: datetime
    finished_at: datetime | None
    version_no: int
    replay: bool = False


class ProfileFieldResponse(StrictModel):
    id: UUID
    field_sequence: int
    scope: str
    field_path: str
    source_name: str | None
    ordinal: int | None
    field_kind: str
    inferred_type: str
    requiredness: str
    total_count: int
    present_count: int
    null_count: int
    empty_count: int
    whitespace_count: int
    not_applicable_count: int
    na_count: int
    none_count: int
    textual_null_count: int
    missing_count: int
    unknown_count: int
    invalid_count: int
    distinct_count: int
    distinct_count_is_exact: bool
    min_cardinality: int | None
    max_cardinality: int | None
    type_counts: dict[str, object]
    safe_examples: tuple[str, ...]


class ProfileFieldListResponse(StrictModel):
    items: tuple[ProfileFieldResponse, ...]
    next_cursor: str | None


class ProfileSummaryResponse(StrictModel):
    profile: ProfileRunResponse
    absence_count: int
    invalid_count: int
    issue_info_count: int
    issue_warning_count: int
    issue_error_count: int


class SaveTenantMappingRequest(StrictModel):
    expected_batch_version: int = Field(ge=1)
    mapping_id: UUID | None = None
    expected_mapping_version: int | None = Field(default=None, ge=1)
    mapping_key: str = Field(min_length=1, max_length=100)
    normalized_schema_version: int = Field(ge=1, le=2)
    descriptor: dict[str, object]


class MappingActionRequest(StrictModel):
    expected_batch_version: int = Field(ge=1)
    expected_mapping_version: int = Field(ge=1)


class RetireMappingRequest(StrictModel):
    expected_mapping_version: int = Field(ge=1)


class TenantMappingResponse(StrictModel):
    id: UUID
    source_contract_id: UUID
    format_kind: str
    structural_signature_version: int
    structural_signature_sha256: str
    mapping_key: str
    version: int
    descriptor_schema_version: int
    descriptor: dict[str, object]
    descriptor_sha256: str
    normalized_schema_version: int
    status: str
    created_at: datetime
    updated_at: datetime
    activated_at: datetime | None
    retired_at: datetime | None
    version_no: int


class MappingContextResponse(StrictModel):
    import_id: UUID
    batch_state: str
    batch_version: int
    source_contract_id: UUID | None
    source_instance_id: UUID | None
    mapping: TenantMappingResponse | None
    exact_signature_reused: bool
    can_process: bool


class MappingDryRunIssueResponse(StrictModel):
    code: str
    field_path: str | None
    safe_message: str
    severity: str


class MappingDryRunResponse(StrictModel):
    sampled: int
    valid: int
    invalid: int
    warning_count: int
    error_count: int
    record_count: int
    issues: tuple[MappingDryRunIssueResponse, ...]


class MappingActivationResponse(StrictModel):
    mapping: TenantMappingResponse
    dry_run: MappingDryRunResponse
    import_state: str
    import_version: int


class ProcessImportRequest(StrictModel):
    expected_version: int = Field(ge=1)


class ProcessImportResponse(StrictModel):
    import_id: UUID
    state: str
    version_no: int
    parser_run_id: UUID | None
    parser_state: str | None
    safe_error_code: str | None
    replay: bool


class TechnicalAccountingResponse(StrictModel):
    profile_records: int
    batch_records: int
    parser_records: int
    staging_records: int
    reconciled: bool


class TechnicalPreviewResponse(StrictModel):
    import_id: UUID
    state: str
    version_no: int
    parser_run_id: UUID
    records_read: int
    valid_records: int
    rejected_records: int
    not_processable_records: int
    informational_records: int
    warning_count: int
    error_count: int
    sensitive_evidence_records: int
    sanitized_evidence_records: int
    severity_counts: dict[str, int]
    accounting: TechnicalAccountingResponse
    snapshot_id: UUID | None
    snapshot_state: str | None
    snapshot_sha256: str | None
    mapping_version_id: UUID | None
    tenant_mapping_version_id: UUID | None
    normalization_key: str | None
    normalization_version: str | None
    historical_comparison: str = "PENDING"


class StagingRecordPreviewResponse(StrictModel):
    id: UUID
    import_id: UUID
    record_sequence: int
    validation_state: str
    resolution_state: str
    publication_state: str
    final_disposition: str | None
    resolved_asset_id: UUID | None
    source_record_id: str | None
    source_occurrence_id: str | None
    comparison_result: str | None
    is_informational: bool
    safe_issue_severity: str | None
    safe_issue_code: str | None
    safe_issue_message: str | None
    preview: dict[str, object]
    created_at: datetime


class StagingRecordListResponse(StrictModel):
    items: tuple[StagingRecordPreviewResponse, ...]
    next_cursor: str | None
    total: int | None = None


class QuarantineImportSourceResponse(StrictModel):
    display_name: str
    code: str
    namespace: str
    source_instance_id: UUID | None


class QuarantineImportOriginResponse(StrictModel):
    import_id: UUID
    artifact_id: UUID
    original_filename: str


class QuarantineImportRecordResponse(StrictModel):
    id: UUID
    record_sequence: int
    raw_locator: dict[str, object]
    source_record_id: str | None
    source_occurrence_id: str | None
    title: str | None
    description: str | None
    validation_state: str
    resolution_state: str
    publication_state: str
    final_disposition: str | None
    resolved_asset_id: UUID | None
    resolved_asset_name: str | None
    resolved_asset_type: str | None
    issue_severity: str | None
    issue_code: str | None
    issue_message: str | None
    issue_field: str | None
    issue_details: dict[str, object]
    created_at: datetime
    updated_at: datetime
    source: QuarantineImportSourceResponse
    origin: QuarantineImportOriginResponse
    received_asset_identifiers: tuple[str, ...] = ()
    parser: str | None = None
    mapping: str | None = None


class QuarantineImportRecordListResponse(StrictModel):
    items: tuple[QuarantineImportRecordResponse, ...]
    next_cursor: str | None
    total: int


class QuarantineImportRecordEvidenceResponse(StrictModel):
    normalized_payload: dict[str, object]
    raw_record_sha256: str


class StagingIssueResponse(StrictModel):
    id: UUID
    staging_record_id: UUID | None
    phase: str
    issue_code: str
    severity: str
    field_path: str | None
    safe_message: str
    disposition_effect: str | None
    occurred_at: datetime


class StagingIssueListResponse(StrictModel):
    items: tuple[StagingIssueResponse, ...]
    next_cursor: str | None


class ScannerReportSeverityCountsResponse(StrictModel):
    critical: int
    high: int
    medium: int
    low: int
    unknown: int


class ScannerReportSummaryResponse(StrictModel):
    import_id: UUID
    original_filename: str
    source_code: str
    source_display_name: str
    requested_by_display_name: str
    status: str
    created_at: datetime
    completed_at: datetime | None
    total_records: int
    valid_records: int
    rejected_records: int
    published_records: int
    quarantined_records: int
    unresolved_records: int
    ambiguous_records: int
    conflict_records: int
    cancelled_records: int
    resolved_assets_count: int
    severity_counts: ScannerReportSeverityCountsResponse
    records_with_cve: int
    records_without_cve: int
    distinct_cve_count: int
    sensitive_evidence_records: int
    unsafe_url_not_promoted_count: int
    informational_records: int
    new_records: int
    reobserved_records: int
    evidence_variant_records: int
    duplicate_records: int
    not_processable_records: int
    findings_published_count: int
    act_available: bool
    integrity_error_code: str | None = None


class ScannerReportListResponse(StrictModel):
    items: tuple[ScannerReportSummaryResponse, ...]
    next_cursor: str | None


class ScannerReportTechnicalContextResponse(StrictModel):
    observed_from: datetime | None
    observed_to: datetime | None
    records_with_ip: int
    distinct_ip_count: int
    records_with_hostname: int
    distinct_hostname_count: int
    records_with_port: int
    distinct_port_count: int
    records_with_protocol: int
    distinct_protocol_count: int
    records_with_nominal_service: int
    distinct_nominal_service_count: int
    qod_min: Decimal | None
    qod_max: Decimal | None
    cvss_min: Decimal | None
    cvss_max: Decimal | None


class ScannerReportEvidenceCountsResponse(StrictModel):
    credentials: int
    command_output: int
    long_banner_or_raw_response: int
    internal_url: int
    internal_path: int
    redaction_applied: int


class ScannerReportServiceContextResponse(StrictModel):
    port: int | None
    protocol: str | None
    service: str | None


class ScannerReportAssetResponse(StrictModel):
    resolved_asset_id: UUID
    display_name: str
    preferred_display_name: str
    source_asset_ids: tuple[str, ...]
    observed_ips: tuple[str, ...]
    observed_hostnames: tuple[str, ...]
    service_contexts: tuple[ScannerReportServiceContextResponse, ...]
    severity_counts: ScannerReportSeverityCountsResponse
    published_findings_count: int
    new_count: int
    reobserved_count: int
    informational_count: int


class ScannerReportIssueSummaryResponse(StrictModel):
    severity: str
    issue_code: str
    count: int


class ScannerReportDetailResponse(StrictModel):
    summary: ScannerReportSummaryResponse
    technical_context: ScannerReportTechnicalContextResponse
    evidence_sensitivity_counts: ScannerReportEvidenceCountsResponse
    assets: tuple[ScannerReportAssetResponse, ...]
    issues: tuple[ScannerReportIssueSummaryResponse, ...]
    messages: tuple[str, ...]


class ImportActResponse(StrictModel):
    id: UUID
    import_id: UUID
    sha256: str
    byte_size: int
    document_version: int
    generated_at: datetime
    generated_by_principal_id: UUID


class ResolveAssetsRequest(StrictModel):
    expected_version: int = Field(ge=1)


class AssetResolutionCountsResponse(StrictModel):
    total: int
    matched: int
    unresolved: int
    ambiguous: int
    conflict: int
    quarantined: int
    ready: int


class AssetResolutionRecordResponse(StrictModel):
    id: UUID
    record_sequence: int
    resolution_state: str
    publication_state: str
    resolved_asset_id: UUID | None


class ResolveAssetsResponse(StrictModel):
    import_id: UUID
    previous_state: str
    current_state: str
    version_no: int
    counts: AssetResolutionCountsResponse
    records: tuple[AssetResolutionRecordResponse, ...]
    replay: bool


class PrepareHistoricalComparisonRequest(StrictModel):
    expected_version: int = Field(ge=1)


class ClassificationReviewItemResponse(StrictModel):
    id: UUID
    import_id: UUID
    source_instance_id: UUID
    source_definition_key: str
    source_definition_name: str
    proposed_classification: str
    final_classification: str | None
    source_record_count: int
    decided_by_principal_id: UUID | None
    decided_at: datetime | None
    decision_reason: str | None
    correlation_id: UUID | None
    version_no: int


class ClassificationReviewListResponse(StrictModel):
    import_id: UUID
    batch_state: str
    batch_version_no: int
    pending_count: int
    items: tuple[ClassificationReviewItemResponse, ...]


class ResolveClassificationReviewRequest(StrictModel):
    final_classification: str = Field(pattern="^(ACTIONABLE|INFORMATIONAL)$")
    reason: str = Field(min_length=1, max_length=1000)
    expected_batch_version: int = Field(ge=1)
    expected_review_version: int = Field(ge=1)


class ResolveClassificationReviewResponse(StrictModel):
    import_id: UUID
    batch_state: str
    batch_version_no: int
    pending_count: int
    review: ClassificationReviewItemResponse
    snapshot_id: UUID | None
    replay: bool


class HistoricalComparisonCountsResponse(StrictModel):
    total: int
    new: int
    reobserved: int
    evidence_variant: int
    duplicate: int
    rejected: int
    not_processable: int
    informational: int
    matched_assets: int
    unmatched_assets: int
    warnings: int


class HistoricalComparisonRecordResponse(StrictModel):
    staging_record_id: UUID
    record_sequence: int
    result: str
    is_informational: bool
    matched_finding_id: UUID | None
    reason_code: str | None


class HistoricalComparisonResponse(StrictModel):
    id: UUID
    import_id: UUID
    technical_snapshot_id: UUID
    snapshot_sha256: str
    comparison_sha256: str
    state: str
    version_no: int
    counts: HistoricalComparisonCountsResponse
    records: tuple[HistoricalComparisonRecordResponse, ...]


class ApproveImportRequest(StrictModel):
    expected_version: int = Field(ge=1)
    comparison_id: UUID
    accept_warnings: bool = False


class ImportApprovalResponse(StrictModel):
    id: UUID
    import_id: UUID
    comparison_id: UUID
    technical_snapshot_id: UUID
    approved_by_principal_id: UUID
    approved_at: datetime
    warnings_accepted: bool
    state: str
    version_no: int
    replay: bool


class PublishImportRequest(StrictModel):
    expected_version: int = Field(ge=1)


class PublicationCountsResponse(StrictModel):
    ready: int
    published: int
    not_publishable: int
    quarantined: int
    failed: int
    new: int
    reobserved: int
    evidence_variant: int
    duplicate: int
    rejected: int
    not_processable: int
    reconciled: bool


class PublicationRecordResponse(StrictModel):
    staging_record_id: UUID
    previous_publication_state: str
    publication_state: str
    final_disposition: str
    observation_id: UUID | None
    finding_id: UUID | None
    comparison_result: str


class ImportReconciliationResponse(StrictModel):
    id: UUID
    expected_records: int
    new_count: int
    reobserved_count: int
    evidence_variant_count: int
    duplicate_count: int
    rejected_count: int
    not_processable_count: int
    informational_count: int
    findings_created: int
    findings_reused: int
    observations_created: int
    matched_assets_count: int
    unmatched_assets_count: int
    reconciled: bool


class PublishImportResponse(StrictModel):
    import_id: UUID
    previous_state: str
    current_state: str
    version_no: int
    replay: bool
    counts: PublicationCountsResponse
    records: tuple[PublicationRecordResponse, ...]
    reconciliation: ImportReconciliationResponse
