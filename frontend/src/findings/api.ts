import { apiGet, buildQuery } from "../api/client";
import type {
  Finding,
  FindingListResponse,
  FindingSummary,
  InformationalFindingSummary,
  ObservationListResponse,
} from "../api/contracts";

export type FindingKind = "actionable" | "informational";
export type FindingFilters = {
  cursor?: string;
  search?: string;
  source_system?: string;
  identity_status?: string;
  technical_severity?: string;
  unclassified?: boolean;
  record_status?: string;
  asset_id?: string;
  environment?: string;
  location?: string;
  received_from?: string;
  received_to?: string;
  has_cve?: boolean;
  include_archived_assets?: boolean;
  sort?: string;
};

function collection(kind: FindingKind): string {
  return kind === "actionable" ? "findings" : "informational-findings";
}

export function listFindings(
  tenantId: string,
  kind: FindingKind,
  filters: FindingFilters,
  signal?: AbortSignal,
) {
  const values = kind === "informational" ? { ...filters, technical_severity: undefined } : filters;
  return apiGet<FindingListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/${collection(kind)}${buildQuery({ limit: 50, ...values })}`,
    signal,
  );
}

export function getFinding(tenantId: string, kind: FindingKind, findingId: string, signal?: AbortSignal) {
  return apiGet<Finding>(
    `/tenants/${encodeURIComponent(tenantId)}/${collection(kind)}/${encodeURIComponent(findingId)}`,
    signal,
  );
}

export function getFindingSummary(
  tenantId: string,
  filters: FindingFilters,
  signal?: AbortSignal,
) {
  return apiGet<FindingSummary>(
    `/tenants/${encodeURIComponent(tenantId)}/findings/summary${buildQuery(filters)}`,
    signal,
  );
}

export function getInformationalFindingSummary(
  tenantId: string,
  filters: FindingFilters,
  signal?: AbortSignal,
) {
  return apiGet<InformationalFindingSummary>(
    `/tenants/${encodeURIComponent(tenantId)}/informational-findings/summary${buildQuery(filters)}`,
    signal,
  );
}

export function listFindingObservations(
  tenantId: string,
  kind: FindingKind,
  findingId: string,
  cursor?: string,
  signal?: AbortSignal,
) {
  return apiGet<ObservationListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/${collection(kind)}/${encodeURIComponent(findingId)}/observations${buildQuery({ cursor, limit: 50 })}`,
    signal,
  );
}

export function listUnresolvedObservations(
  tenantId: string,
  filters: { cursor?: string; publication_status?: string; source_system?: string },
  signal?: AbortSignal,
) {
  return apiGet<ObservationListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/observations${buildQuery({ limit: 50, ...filters })}`,
    signal,
  );
}

export interface OpenvasPublishedObservation {
  finding_type: string;
  observation: {
    id: string;
    asset_id: string;
    finding_id: string;
    source_namespace: string;
    source_occurrence_id: string;
    plugin_id: string;
    reported_title: string | null;
    normalized_finding_type: string;
    reported_severity: string | null;
    observed_at: string | null;
    received_at: string;
  };
  lineages: Array<{
    staging_record_id: string;
    snapshot_id: string;
    batch_id: string;
    published_classification: string;
    replay_state: string;
    decision: string;
    port_state: string;
    port_value: number | null;
    protocol_state: string;
    protocol_value: string | null;
    timestamp: Record<string, unknown>;
    issue_codes: string[];
  }>;
  decision: string;
  decision_basis: "IMPORT_LINEAGE" | "LATEST_LINEAGE";
  decision_staging_record_id: string;
  decision_batch_id: string;
}

export function getOpenvasPublishedObservation(
  tenantId: string,
  observationId: string,
  lineage: string | null,
  signal?: AbortSignal,
) {
  const context = lineage ? `?lineage=${encodeURIComponent(lineage)}` : "";
  return apiGet<OpenvasPublishedObservation>(
    `/tenants/${encodeURIComponent(tenantId)}/observations/published/${encodeURIComponent(observationId)}${context}`,
    signal,
  );
}

export function listAssetFindings(
  tenantId: string,
  assetId: string,
  kind: FindingKind,
  signal?: AbortSignal,
) {
  const suffix = kind === "actionable" ? "findings" : "informational-findings";
  return apiGet<FindingListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/assets/${encodeURIComponent(assetId)}/${suffix}?limit=50`,
    signal,
  );
}
