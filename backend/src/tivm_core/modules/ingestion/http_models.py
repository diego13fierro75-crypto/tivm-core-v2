"""Contratos HTTP saneados para imports JSON TIVM v1, resolución y publicación."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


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
    source_instance_id: UUID
    source_contract_id: UUID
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


class StagingRecordPreviewResponse(StrictModel):
    id: UUID
    record_sequence: int
    validation_state: str
    resolution_state: str
    publication_state: str
    final_disposition: str | None
    source_record_id: str | None
    source_occurrence_id: str | None
    preview: dict[str, object]
    created_at: datetime


class StagingRecordListResponse(StrictModel):
    items: tuple[StagingRecordPreviewResponse, ...]
    next_cursor: str | None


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


class PublishImportRequest(StrictModel):
    expected_version: int = Field(ge=1)


class PublicationCountsResponse(StrictModel):
    ready: int
    published: int
    not_publishable: int
    quarantined: int
    failed: int


class PublicationRecordResponse(StrictModel):
    staging_record_id: UUID
    previous_publication_state: str
    publication_state: str
    final_disposition: str
    observation_id: UUID | None
    finding_id: UUID | None


class PublishImportResponse(StrictModel):
    import_id: UUID
    previous_state: str
    current_state: str
    version_no: int
    replay: bool
    counts: PublicationCountsResponse
    records: tuple[PublicationRecordResponse, ...]
