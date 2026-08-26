import { apiGet, buildQuery } from "../api/client";
import type {
  QuarantineImportRecord,
  QuarantineImportRecordEvidence,
  QuarantineImportRecordListResponse,
  QuarantineObservation,
  QuarantineObservationEvidence,
  QuarantineObservationListResponse,
  QuarantineObservationSummary,
} from "../api/contracts";

export type QuarantineFilters = {
  search?: string;
  source?: string;
  status?: string;
  record_type?: "ALL" | "IMPORT_RECORD" | "OBSERVATION";
  sort?: "received_desc" | "received_asc" | "source_asc" | "status_asc" | "reason_asc";
  received_from?: string;
  received_to?: string;
  asset_resolved?: "true" | "false";
  import_id?: string;
  reason?: string;
};

function values(filters: QuarantineFilters, kind: "record" | "observation") {
  const observationStates = new Set(["UNRESOLVED", "QUARANTINED"]);
  return {
    search: filters.search,
    source: filters.source,
    status: kind === "observation" && filters.status && !observationStates.has(filters.status)
      ? undefined : filters.status,
    sort: filters.sort,
    received_from: filters.received_from ? `${filters.received_from}T00:00:00Z` : undefined,
    received_to: filters.received_to ? `${filters.received_to}T23:59:59.999Z` : undefined,
    asset_resolved: filters.asset_resolved,
    import_id: filters.import_id,
    reason: filters.reason,
  };
}

export function listQuarantineImportRecords(tenantId: string, filters: QuarantineFilters,
  cursor?: string, signal?: AbortSignal) {
  return apiGet<QuarantineImportRecordListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/quarantine-import-records${buildQuery({ limit: 50, ...values(filters, "record"), cursor })}`,
    signal,
  );
}

export function listQuarantineObservations(tenantId: string, filters: QuarantineFilters,
  cursor?: string, signal?: AbortSignal) {
  return apiGet<QuarantineObservationListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/quarantine-observations${buildQuery({ limit: 50, ...values(filters, "observation"), cursor })}`,
    signal,
  );
}

export function getQuarantineObservationSummary(tenantId: string, filters: QuarantineFilters,
  signal?: AbortSignal) {
  return apiGet<QuarantineObservationSummary>(
    `/tenants/${encodeURIComponent(tenantId)}/quarantine-observations/summary${buildQuery(values(filters, "observation"))}`,
    signal,
  );
}

export function getQuarantineImportRecord(tenantId: string, id: string, signal?: AbortSignal) {
  return apiGet<QuarantineImportRecord>(
    `/tenants/${encodeURIComponent(tenantId)}/quarantine-import-records/${encodeURIComponent(id)}`,
    signal,
  );
}

export function getQuarantineObservation(tenantId: string, id: string, signal?: AbortSignal) {
  return apiGet<QuarantineObservation>(
    `/tenants/${encodeURIComponent(tenantId)}/quarantine-observations/${encodeURIComponent(id)}`,
    signal,
  );
}

export function getQuarantineImportEvidence(tenantId: string, id: string, signal?: AbortSignal) {
  return apiGet<QuarantineImportRecordEvidence>(
    `/tenants/${encodeURIComponent(tenantId)}/quarantine-import-records/${encodeURIComponent(id)}/evidence`, signal,
  );
}

export function getQuarantineObservationEvidence(tenantId: string, id: string, signal?: AbortSignal) {
  return apiGet<QuarantineObservationEvidence>(
    `/tenants/${encodeURIComponent(tenantId)}/quarantine-observations/${encodeURIComponent(id)}/evidence`, signal,
  );
}
