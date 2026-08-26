export type Principal = {
  id: string;
  email: string;
  display_name: string;
  status: string;
  platform_admin?: boolean;
};

export type Tenant = {
  id: string;
  slug: string;
  display_name: string;
};

export type TenantListResponse = { items: Tenant[] };
export type TenantAccessResponse = { tenant: Tenant; capabilities: string[] };
export type PlatformTenant = Tenant & { status: string; version_no: number };
export type PlatformTenantListResponse = { items: PlatformTenant[] };
export type TenantDeletionPreview = {
  tenant_id: string;
  tenant_slug: string;
  tenant_display_name: string;
  tenant_status: string;
  confirmation_text: string;
  counts: Record<string, number>;
  active_imports: number;
};
export type TenantDeletionResponse = {
  tenant_id: string;
  tenant_slug: string;
  result: "APPLIED" | "NO_CHANGE";
  counts: Record<string, number>;
};

export type SourceCatalogItem = {
  source_system_id: string;
  source_code: string;
  source_display_name: string;
  source_contract_id: string;
  contract_code: string;
  contract_version: number;
  format_kind: string;
};

export type SourceInstance = {
  id: string;
  source_system_id: string;
  source_contract_id: string;
  source_code: string;
  contract_code: string;
  namespace: string;
  display_name: string;
  status: "ACTIVE" | "DISABLED";
  version_no: number;
};

export type AssetIdentifier = {
  id: string;
  identifier_type: string;
  source_system: string;
  raw_value: string;
  normalized_value: string;
  first_observed_at: string;
  last_observed_at: string;
  status: string;
};

export type Asset = {
  id: string;
  asset_type: string;
  display_name: string;
  environment: string | null;
  location: string | null;
  status: string;
  confidentiality: number | null;
  integrity: number | null;
  availability: number | null;
  criticality_level: number | null;
  created_at: string;
  updated_at: string;
  archived_at: string | null;
  archive_reason: string | null;
  version_no: number;
  identifiers: AssetIdentifier[];
  actionable_count: number;
  informational_count: number;
  observation_count: number;
  first_observed_at: string | null;
  last_observed_at: string | null;
  exposure_count: number;
  port_exposure_count: number;
  portless_exposure_count: number;
  portless_exposure_observation_count: number;
  missing_network_context_count: number;
  exposures: AssetExposure[];
  sources: AssetSource[];
  recent_observations: AssetRecentObservation[];
  imports: AssetImport[];
};

export type AssetExposure = { protocol: string | null; port: number | null; service: string | null; source_system: string; source_namespace: string; first_observed_at: string | null; last_observed_at: string | null; observation_count: number; finding_count: number };
export type AssetSource = { source_system: string; source_namespace: string; first_observed_at: string | null; last_observed_at: string | null; import_count: number };
export type AssetRecentObservation = { id: string; observed_at: string | null; source_system: string; source_namespace: string; finding_id: string | null; service_port: number | null; service_protocol: string | null; source_occurrence_id: string | null; evidence_reference: string | null; finding_title: string | null; finding_type: "ACTIONABLE" | "INFORMATIONAL" | null; finding_severity: string | null };
export type AssetImport = { import_batch_id: string; artifact_id: string | null; source_system: string; source_namespace: string; first_observed_at: string | null; last_observed_at: string | null };

export type AssetListResponse = { items: Asset[]; next_cursor: string | null };

export type FindingReference = {
  identifier_type: string;
  namespace: string;
  raw_value: string;
  normalized_value: string;
  match_status: string;
  vulnerability_id: string | null;
};

export type FindingAsset = {
  id: string;
  display_name: string;
  asset_type: string;
  status: string;
  environment: string | null;
  location: string | null;
  criticality: number | null;
  identifiers: { identifier_type: string; value: string }[];
};

export type FindingExposure = {
  protocol: string | null;
  port: number | null;
  service: string | null;
  observation_count: number;
  sources: string[];
};

export type FindingSource = {
  source_system: string;
  source_namespace: string;
  first_observed_at: string | null;
  last_observed_at: string | null;
  observation_count: number;
  import_ids: string[];
  artifact_ids: string[];
};

export type Finding = {
  id: string;
  asset_id: string;
  finding_type: "ACTIONABLE" | "INFORMATIONAL";
  identity_status: string;
  identity_basis: string;
  deduplication_version: number;
  technical_key: string | null;
  title: string | null;
  technical_severity?: string | null;
  record_status: string;
  first_observed_at: string | null;
  last_observed_at: string | null;
  first_received_at: string;
  last_received_at: string;
  version_no: number;
  asset: FindingAsset;
  primary_reference: FindingReference | null;
  observation_count: number;
  source_count: number;
  exposures: FindingExposure[];
  sources: FindingSource[];
  plugin_references: FindingReference[];
  references: FindingReference[];
};

export type FindingListResponse = { items: Finding[]; next_cursor: string | null };

export type FindingSummary = {
  total: number;
  unknown: number;
  low: number;
  medium: number;
  high: number;
  critical: number;
};

export type InformationalFindingSummary = {
  total: number;
  assets: number;
  observations: number;
  sources: number;
};

export type Observation = {
  id: string;
  asset_id: string | null;
  finding_id: string | null;
  correlation_id: string;
  observation_sequence: number;
  publication_status: string;
  resolution_reason: string | null;
  source_system: string;
  source_namespace: string;
  source_record_id: string | null;
  source_occurrence_id: string | null;
  plugin_namespace: string | null;
  plugin_id: string | null;
  service_port: number | null;
  service_protocol: string | null;
  affected_service: string | null;
  import_batch_id: string | null;
  artifact_id: string | null;
  reported_title: string | null;
  reported_classification: string | null;
  normalized_finding_type: string | null;
  reported_severity: string | null;
  normalized_technical_severity: string | null;
  reported_cvss_version: string | null;
  reported_cvss_vector: string | null;
  reported_cvss_base_score: string | number | null;
  reported_cvss_source: string | null;
  source_first_seen_at: string | null;
  source_last_seen_at: string | null;
  observed_at: string | null;
  received_at: string;
  evidence_payload: Record<string, unknown> | null;
  evidence_reference: string | null;
  evidence_sha256: string;
};

export type ObservationListResponse = {
  items: Observation[];
  next_cursor: string | null;
};

export type QuarantineSource = {
  display_name: string;
  code: string;
  namespace: string;
  source_instance_id: string | null;
};

export type QuarantineOrigin = {
  import_id: string | null;
  artifact_id: string | null;
  original_filename: string | null;
};

export type QuarantineAsset = {
  id: string;
  display_name: string;
  asset_type: string;
  identifier: string | null;
};

export type QuarantineObservation = {
  id: string;
  publication_status: "UNRESOLVED" | "QUARANTINED";
  resolution_reason: string;
  reported_title: string | null;
  source_occurrence_id: string | null;
  source_record_id: string | null;
  service_protocol: string | null;
  service_port: number | null;
  affected_service: string | null;
  observed_at: string | null;
  received_at: string;
  updated_at: string | null;
  normalized_finding_type: string | null;
  reported_classification: string | null;
  plugin_namespace: string | null;
  plugin_id: string | null;
  evidence_reference: string | null;
  evidence_sha256: string;
  source: QuarantineSource;
  origin: QuarantineOrigin;
  asset: QuarantineAsset | null;
  received_asset_identifiers: string[];
  parser: string | null;
  mapping: string | null;
  rules_version: string | null;
};

export type QuarantineObservationListResponse = {
  items: QuarantineObservation[];
  next_cursor: string | null;
  total: number;
};

export type QuarantineObservationSummary = {
  total: number;
  unresolved: number;
  quarantined: number;
};

export type QuarantineObservationEvidence = {
  evidence_payload: Record<string, unknown> | null;
  evidence_reference: string | null;
  evidence_sha256: string;
};

export type FieldPresence<T> = {
  state: string;
  value?: T;
};

export type ScannerSeverityCounts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  unknown: number;
};

export type ScannerReportSummary = {
  import_id: string;
  original_filename: string;
  source_code: string;
  source_display_name: string;
  requested_by_display_name: string;
  status: string;
  created_at: string;
  completed_at: string | null;
  total_records: number;
  valid_records: number;
  rejected_records: number;
  published_records: number;
  quarantined_records: number;
  unresolved_records: number;
  ambiguous_records: number;
  conflict_records: number;
  cancelled_records: number;
  resolved_assets_count: number;
  severity_counts: ScannerSeverityCounts;
  records_with_cve: number;
  records_without_cve: number;
  distinct_cve_count: number;
  sensitive_evidence_records: number;
  unsafe_url_not_promoted_count: number;
  informational_records: number;
  new_records: number;
  reobserved_records: number;
  evidence_variant_records: number;
  duplicate_records: number;
  not_processable_records: number;
  findings_published_count: number;
  act_available: boolean;
};

export type ScannerReportListResponse = {
  items: ScannerReportSummary[];
  next_cursor: string | null;
};

export type ScannerTechnicalContext = {
  observed_from: string | null;
  observed_to: string | null;
  records_with_ip: number;
  distinct_ip_count: number;
  records_with_hostname: number;
  distinct_hostname_count: number;
  records_with_port: number;
  distinct_port_count: number;
  records_with_protocol: number;
  distinct_protocol_count: number;
  records_with_nominal_service: number;
  distinct_nominal_service_count: number;
  qod_min: string | number | null;
  qod_max: string | number | null;
  cvss_min: string | number | null;
  cvss_max: string | number | null;
};

export type ScannerEvidenceCounts = {
  credentials: number;
  command_output: number;
  long_banner_or_raw_response: number;
  internal_url: number;
  internal_path: number;
  redaction_applied: number;
};

export type ScannerServiceContext = {
  port: number | null;
  protocol: string | null;
  service: string | null;
};

export type ScannerReportAsset = {
  resolved_asset_id: string;
  display_name: string;
  preferred_display_name: string;
  source_asset_ids: string[];
  observed_ips: string[];
  observed_hostnames: string[];
  service_contexts: ScannerServiceContext[];
  severity_counts: ScannerSeverityCounts;
  published_findings_count: number;
  new_count: number;
  reobserved_count: number;
  informational_count: number;
};

export type ScannerReportIssueSummary = {
  severity: string;
  issue_code: string;
  count: number;
};

export type ScannerReportDetail = {
  summary: ScannerReportSummary;
  technical_context: ScannerTechnicalContext;
  evidence_sensitivity_counts: ScannerEvidenceCounts;
  assets: ScannerReportAsset[];
  issues: ScannerReportIssueSummary[];
  messages: string[];
};

export type ObservedAssetIdentifierPreview = {
  identifier_type: string;
  value: FieldPresence<string>;
};

export type ScannerRecordPreview = {
  source_asset_id?: FieldPresence<string>;
  observed_asset_identifiers?: ObservedAssetIdentifierPreview[];
  reported_title?: FieldPresence<string>;
  reported_severity?: FieldPresence<string>;
  normalized_technical_severity_candidate?: string | null;
  finding_type_candidate?: string | null;
  plugin_id?: FieldPresence<string>;
  plugin_name?: FieldPresence<string>;
  cves?: string[];
  cve_count?: number;
  cvss_base_score?: FieldPresence<string | number>;
  qod_value?: FieldPresence<string | number>;
  qod_type?: FieldPresence<string>;
  service_context?: {
    port?: FieldPresence<number>;
    protocol?: FieldPresence<string>;
    service?: FieldPresence<string>;
  };
  sensitive_evidence?: boolean;
  evidence_sanitized?: boolean;
  parser_error?: string;
};

export type ScannerStagingRecord = {
  import_id: string;
  id: string;
  record_sequence: number;
  validation_state: string;
  resolution_state: string;
  publication_state: string;
  final_disposition: string | null;
  resolved_asset_id: string | null;
  source_record_id: string | null;
  source_occurrence_id: string | null;
  comparison_result: string | null;
  is_informational: boolean;
  safe_issue_severity: string | null;
  safe_issue_code: string | null;
  safe_issue_message: string | null;
  preview: ScannerRecordPreview;
  created_at: string;
};

export type ImportAct = {
  id: string;
  import_id: string;
  sha256: string;
  byte_size: number;
  document_version: number;
  generated_at: string;
  generated_by_principal_id: string;
};

export type ScannerRecordListResponse = {
  items: ScannerStagingRecord[];
  next_cursor: string | null;
  total?: number | null;
};

export type QuarantineImportRecord = {
  id: string;
  record_sequence: number;
  raw_locator: Record<string, unknown>;
  source_record_id: string | null;
  source_occurrence_id: string | null;
  title: string | null;
  description: string | null;
  validation_state: string;
  resolution_state: string;
  publication_state: string;
  final_disposition: string | null;
  resolved_asset_id: string | null;
  resolved_asset_name: string | null;
  resolved_asset_type: string | null;
  issue_severity: string | null;
  issue_code: string | null;
  issue_message: string | null;
  issue_field: string | null;
  issue_details: Record<string, unknown>;
  created_at: string;
  updated_at: string;
  source: QuarantineSource;
  origin: { import_id: string; artifact_id: string; original_filename: string };
  received_asset_identifiers: string[];
  parser: string | null;
  mapping: string | null;
};

export type QuarantineImportRecordListResponse = {
  items: QuarantineImportRecord[];
  next_cursor: string | null;
  total: number;
};

export type QuarantineImportRecordEvidence = {
  normalized_payload: Record<string, unknown>;
  raw_record_sha256: string;
};

export type ScannerIssue = {
  id: string;
  staging_record_id: string | null;
  phase: string;
  issue_code: string;
  severity: string;
  field_path: string | null;
  safe_message: string;
  disposition_effect: string | null;
  occurred_at: string;
};

export type ScannerIssueListResponse = {
  items: ScannerIssue[];
  next_cursor: string | null;
};

export type IntakeFormatPolicy = {
  format_kind: string;
  extensions: string[];
  intake_status: string;
  safe_code: string | null;
};

export type IntakePolicy = {
  maximum_bytes: number;
  formats: IntakeFormatPolicy[];
  backend_detection_authoritative: boolean;
};

export type IntakeArtifact = {
  id: string;
  original_filename: string;
  byte_size: number;
  sha256: string;
  declared_media_type: string | null;
  detected_media_type: string;
  detected_format_kind: string;
  detection_outcome: string;
  detected_profile_key: string | null;
  detected_profile_version: string | null;
  status: string;
  quarantine_reason: string | null;
  received_at: string;
};

export type ImportIntake = {
  id: string;
  state: string;
  version_no: number;
  artifact: IntakeArtifact;
  source_contract_id: string | null;
  source_instance_id: string | null;
  source_selection_method: string | null;
  processing_path: string;
  next_action: string;
  original_download_available: boolean;
  replay: boolean;
};

export type ImportBatchResult = {
  id: string;
  state: string;
  version_no: number;
  replay: boolean;
};

export type SourceCandidate = {
  source_instance_id: string;
  source_code: string;
  display_name: string;
  namespace: string;
};

export type SourceCandidateListResponse = {
  detected_source_code: string | null;
  detected_source_display_name: string | null;
  can_create_default: boolean;
  items: SourceCandidate[];
};

export type ImportProfileRun = {
  id: string;
  import_id: string;
  run_sequence: number;
  state: string;
  batch_state: string;
  format_kind: string;
  structure_kind: string;
  profiler_key: string;
  profiler_version: string;
  record_count: number;
  field_count: number;
  value_count: number;
  warning_count: number;
  error_count: number;
  summary: Record<string, unknown>;
  safe_error_code: string | null;
  started_at: string;
  finished_at: string | null;
  version_no: number;
  replay: boolean;
};

export type ImportProfileField = {
  id: string;
  field_sequence: number;
  scope: string;
  field_path: string;
  source_name: string | null;
  ordinal: number | null;
  field_kind: string;
  inferred_type: string;
  requiredness: string;
  total_count: number;
  present_count: number;
  null_count: number;
  empty_count: number;
  whitespace_count: number;
  not_applicable_count: number;
  na_count: number;
  none_count: number;
  textual_null_count: number;
  missing_count: number;
  unknown_count: number;
  invalid_count: number;
  distinct_count: number;
  distinct_count_is_exact: boolean;
  min_cardinality: number | null;
  max_cardinality: number | null;
  type_counts: Record<string, unknown>;
  safe_examples: string[];
};

export type ImportProfileFieldList = {
  items: ImportProfileField[];
  next_cursor: string | null;
};

export type ImportProfileSummary = {
  profile: ImportProfileRun;
  absence_count: number;
  invalid_count: number;
  issue_info_count: number;
  issue_warning_count: number;
  issue_error_count: number;
};

export type MappingTransform = {
  op: string;
  delimiter?: string;
  format?: string;
};

export type MappingRule = {
  source: string;
  target: string;
  required: boolean;
  transforms: MappingTransform[];
};

export type MappingDescriptor = {
  dsl_version: 1;
  record_path?: string;
  rules: MappingRule[];
};

export type TenantMapping = {
  id: string;
  source_contract_id: string;
  format_kind: string;
  structural_signature_version: number;
  structural_signature_sha256: string;
  mapping_key: string;
  version: number;
  descriptor_schema_version: number;
  descriptor: MappingDescriptor;
  descriptor_sha256: string;
  normalized_schema_version: number;
  status: string;
  created_at: string;
  updated_at: string;
  activated_at: string | null;
  retired_at: string | null;
  version_no: number;
};

export type MappingContext = {
  import_id: string;
  batch_state: string;
  batch_version: number;
  source_contract_id: string | null;
  source_instance_id: string | null;
  mapping: TenantMapping | null;
  exact_signature_reused: boolean;
  can_process: boolean;
};

export type MappingDryRun = {
  sampled: number;
  valid: number;
  invalid: number;
  warning_count: number;
  error_count: number;
  record_count: number;
  issues: Array<{
    code: string;
    field_path: string | null;
    safe_message: string;
    severity: string;
  }>;
};

export type MappingActivation = {
  mapping: TenantMapping;
  dry_run: MappingDryRun;
  import_state: string;
  import_version: number;
};

export type ProcessImportResult = {
  import_id: string;
  state: string;
  version_no: number;
  parser_run_id: string | null;
  parser_state: string | null;
  safe_error_code: string | null;
  replay: boolean;
};

export type ClassificationReview = {
  id: string;
  import_id: string;
  source_instance_id: string;
  source_definition_key: string;
  source_definition_name: string;
  proposed_classification: "REVIEW_REQUIRED";
  final_classification: "ACTIONABLE" | "INFORMATIONAL" | null;
  source_record_count: number;
  decided_by_principal_id: string | null;
  decided_at: string | null;
  decision_reason: string | null;
  correlation_id: string | null;
  version_no: number;
};

export type ClassificationReviewList = {
  import_id: string;
  batch_state: string;
  batch_version_no: number;
  pending_count: number;
  items: ClassificationReview[];
};

export type ClassificationReviewResolution = {
  import_id: string;
  batch_state: string;
  batch_version_no: number;
  pending_count: number;
  review: ClassificationReview;
  snapshot_id: string | null;
  replay: boolean;
};

export type TechnicalPreview = {
  import_id: string;
  state: string;
  version_no: number;
  parser_run_id: string;
  records_read: number;
  valid_records: number;
  rejected_records: number;
  not_processable_records: number;
  informational_records: number;
  warning_count: number;
  error_count: number;
  sensitive_evidence_records: number;
  sanitized_evidence_records: number;
  severity_counts: Record<string, number>;
  accounting: {
    profile_records: number;
    batch_records: number;
    parser_records: number;
    staging_records: number;
    reconciled: boolean;
  };
  snapshot_id: string | null;
  snapshot_state: string | null;
  snapshot_sha256: string | null;
  mapping_version_id: string | null;
  tenant_mapping_version_id: string | null;
  normalization_key: string | null;
  normalization_version: string | null;
  historical_comparison: "PENDING" | "READY";
};

export type AssetResolutionResult = {
  import_id: string;
  previous_state: string;
  current_state: string;
  version_no: number;
  counts: {
    total: number;
    matched: number;
    unresolved: number;
    ambiguous: number;
    conflict: number;
    quarantined: number;
    ready: number;
  };
};

export type HistoricalComparison = {
  id: string;
  import_id: string;
  technical_snapshot_id: string;
  snapshot_sha256: string;
  comparison_sha256: string;
  state: string;
  version_no: number;
  counts: {
    total: number;
    new: number;
    reobserved: number;
    evidence_variant: number;
    duplicate: number;
    rejected: number;
    not_processable: number;
    informational: number;
    matched_assets: number;
    unmatched_assets: number;
    warnings: number;
  };
  records: Array<{
    staging_record_id: string;
    record_sequence: number;
    result: string;
    is_informational: boolean;
    matched_finding_id: string | null;
    reason_code: string | null;
  }>;
};

export type ImportApproval = {
  id: string;
  import_id: string;
  comparison_id: string;
  technical_snapshot_id: string;
  approved_by_principal_id: string;
  approved_at: string;
  warnings_accepted: boolean;
  state: string;
  version_no: number;
  replay: boolean;
};

export type ImportPublication = {
  import_id: string;
  previous_state: string;
  current_state: string;
  version_no: number;
  replay: boolean;
  counts: {
    ready: number;
    published: number;
    not_publishable: number;
    quarantined: number;
    failed: number;
    new: number;
    reobserved: number;
    evidence_variant: number;
    duplicate: number;
    rejected: number;
    not_processable: number;
    reconciled: boolean;
  };
  reconciliation: {
    id: string;
    expected_records: number;
    new_count: number;
    reobserved_count: number;
    evidence_variant_count: number;
    duplicate_count: number;
    rejected_count: number;
    not_processable_count: number;
    informational_count: number;
    findings_created: number;
    findings_reused: number;
    observations_created: number;
    matched_assets_count: number;
    unmatched_assets_count: number;
    reconciled: boolean;
  };
};

export type RemediationLoginResponse = {
  state: "CREDENTIAL_REMEDIATION_REQUIRED";
};
