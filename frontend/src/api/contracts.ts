export type Principal = {
  id: string;
  email: string;
  display_name: string;
  status: string;
};

export type TenantSummary = {
  id: string;
  slug: string;
  display_name: string;
};

export type TenantListResponse = { items: TenantSummary[] };
export type TenantAccessResponse = { tenant: TenantSummary; capabilities: string[] };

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
};

export type AssetListResponse = { items: Asset[]; next_cursor: string | null };

export type FindingReference = {
  identifier_type: string;
  namespace: string;
  raw_value: string;
  normalized_value: string;
  match_status: string;
  vulnerability_id: string | null;
};

export type Finding = {
  id: string;
  asset_id: string;
  finding_type: "ACTIONABLE" | "INFORMATIONAL";
  identity_status: string;
  identity_basis: string;
  title: string | null;
  technical_severity: string | null;
  record_status: string;
  first_observed_at: string | null;
  last_observed_at: string | null;
  first_received_at: string;
  last_received_at: string;
  version_no: number;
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

export type RemediationLoginResponse = {
  state: "CREDENTIAL_REMEDIATION_REQUIRED";
};
