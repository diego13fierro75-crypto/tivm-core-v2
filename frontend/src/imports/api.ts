import { apiGet, apiRaw, buildQuery, jsonHeaders, readCsrfToken } from "../api/client";
import type {
  AssetResolutionResult,
  ClassificationReviewList,
  ClassificationReviewResolution,
  HistoricalComparison,
  ImportApproval,
  ImportAct,
  ImportBatchResult,
  ImportIntake,
  ImportPublication,
  ImportProfileFieldList,
  ImportProfileRun,
  ImportProfileSummary,
  IntakePolicy,
  MappingActivation,
  MappingContext,
  MappingDescriptor,
  MappingDryRun,
  ProcessImportResult,
  ScannerIssueListResponse,
  ScannerRecordListResponse,
  ScannerReportDetail,
  ScannerReportListResponse,
  SourceCandidateListResponse,
  TenantMapping,
  TechnicalPreview,
} from "../api/contracts";
import { ApiError } from "../api/errors";

export interface OpenvasSource {
  id: string;
  namespace: string;
  display_name: string;
}

export interface OpenvasDryRun {
  recognition_status: string;
  contract_key: string | null;
  contract_version: number | null;
  adapter_status: string;
  logical_records: number;
  canonical_records: number;
  processable_records: number;
  not_processable_records: number;
  issue_count: number;
  issue_code_counts: Record<string, number>;
  publishable: boolean;
}

export interface OpenvasPublication {
  contract_key: string;
  contract_version: number;
  batch_id: string;
  snapshot_id: string;
  snapshot_state: string;
  logical_records: number;
  staging_records: number;
  canonical_records: number;
  processable_records: number;
  not_processable_records: number;
  issue_count: number;
  issue_code_counts: Record<string, number>;
  actionable_count: number;
  informational_count: number;
  assets_created: number;
  assets_reused: number;
  definitions_created: number;
  definitions_reused: number;
  findings_created: number;
  findings_reused: number;
  observations_created: number;
  observations_reused: number;
  duplicate_count: number;
  not_published_count: number;
  state: string;
  rows: Array<{
    staging_record_id: string;
    asset_id: string;
    finding_id: string;
    observation_id: string;
    classification: string;
    finding_type: string;
    replay_state: string;
  }>;
}

export function listOpenvasSources(tenantId: string, signal?: AbortSignal) {
  return apiGet<{ items: OpenvasSource[] }>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/openvas/sources`, signal,
  );
}

export function getOpenvasPublication(tenantId: string, batchId: string, signal?: AbortSignal) {
  return apiGet<OpenvasPublication>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(batchId)}/openvas`, signal,
  );
}

async function postOpenvasFile<T>(
  tenantId: string, action: "dry-run" | "publish", sourceInstanceId: string, file: File,
  confirmed = false,
): Promise<T> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const body = new FormData();
  body.append("artifact", file, file.name);
  body.append("source_instance_id", sourceInstanceId);
  if (action === "publish") body.append("confirmed", String(confirmed));
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/openvas/${action}`,
    { method: "POST", headers: { "X-CSRF-Token": csrf }, body },
  );
  return (await response.json()) as T;
}

export function dryRunOpenvas(tenantId: string, sourceInstanceId: string, file: File) {
  return postOpenvasFile<OpenvasDryRun>(tenantId, "dry-run", sourceInstanceId, file);
}

export function publishOpenvas(tenantId: string, sourceInstanceId: string, file: File) {
  return postOpenvasFile<OpenvasPublication>(tenantId, "publish", sourceInstanceId, file, true);
}

export function listScannerReports(
  tenantId: string,
  statusGroup: "ALL" | "IN_PROGRESS" | "COMPLETED" | "CANCELLED" = "ALL",
  cursor?: string,
  signal?: AbortSignal,
) {
  return apiGet<ScannerReportListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/scanner-reports${buildQuery({ limit: 50, status_group: statusGroup, cursor })}`,
    signal,
  );
}

export async function cancelImport(
  tenantId: string,
  importId: string,
  reason: string,
  correlationId: string,
): Promise<ImportBatchResult> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/cancel`,
    {
      method: "POST",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": correlationId,
      }),
      body: JSON.stringify({ reason }),
    },
  );
  return (await response.json()) as ImportBatchResult;
}

export function getScannerReport(tenantId: string, importId: string, signal?: AbortSignal) {
  return apiGet<ScannerReportDetail>(
    `/tenants/${encodeURIComponent(tenantId)}/scanner-reports/${encodeURIComponent(importId)}`,
    signal,
  );
}

export function listImportRecords(
  tenantId: string,
  importId: string,
  cursor?: string,
  signal?: AbortSignal,
) {
  return apiGet<ScannerRecordListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/records${buildQuery({ limit: 50, cursor })}`,
    signal,
  );
}

export function listNonPublishedImportRecords(
  tenantId: string,
  cursor?: string,
  signal?: AbortSignal,
) {
  return apiGet<ScannerRecordListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/non-published-records${buildQuery({ limit: 50, cursor })}`,
    signal,
  );
}

export function listImportIssues(
  tenantId: string,
  importId: string,
  cursor?: string,
  signal?: AbortSignal,
) {
  return apiGet<ScannerIssueListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/issues${buildQuery({ limit: 100, cursor })}`,
    signal,
  );
}

export function getIntakePolicy(tenantId: string, signal?: AbortSignal) {
  return apiGet<IntakePolicy>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/intake-policy`,
    signal,
  );
}

export async function uploadImport(tenantId: string, file: File): Promise<ImportIntake> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const body = new FormData();
  body.append("artifact", file, file.name);
  const response = await apiRaw(`/tenants/${encodeURIComponent(tenantId)}/imports`, {
    method: "POST",
    headers: {
      "X-CSRF-Token": csrf,
      "X-Correlation-ID": crypto.randomUUID(),
    },
    body,
  });
  return (await response.json()) as ImportIntake;
}

export function getImportIntake(
  tenantId: string,
  importId: string,
  signal?: AbortSignal,
) {
  return apiGet<ImportIntake>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/intake`,
    signal,
  );
}

export function listSourceCandidates(
  tenantId: string,
  importId: string,
  signal?: AbortSignal,
) {
  return apiGet<SourceCandidateListResponse>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/source-candidates`,
    signal,
  );
}

export async function selectImportSource(
  tenantId: string,
  importId: string,
  sourceInstanceId: string,
  expectedVersion: number,
  automaticUnique = false,
): Promise<void> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/source-selection`,
    {
      method: "POST",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify({
        source_instance_id: sourceInstanceId,
        expected_version: expectedVersion,
        automatic_unique: automaticUnique,
      }),
    },
  );
}

export async function createDefaultImportSource(
  tenantId: string,
  importId: string,
  expectedVersion: number,
): Promise<ImportBatchResult> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/source-instance`,
    {
      method: "POST",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify({ expected_version: expectedVersion }),
    },
  );
  return (await response.json()) as ImportBatchResult;
}

export async function startImportProfile(
  tenantId: string,
  importId: string,
  expectedVersion: number,
): Promise<ImportProfileRun> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/profile`,
    {
      method: "POST",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify({ expected_version: expectedVersion }),
    },
  );
  return (await response.json()) as ImportProfileRun;
}

export function getImportProfileSummary(
  tenantId: string,
  importId: string,
  signal?: AbortSignal,
) {
  return apiGet<ImportProfileSummary>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/profile/summary`,
    signal,
  );
}

export function listImportProfileFields(
  tenantId: string,
  importId: string,
  cursor?: string,
  signal?: AbortSignal,
) {
  return apiGet<ImportProfileFieldList>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/profile/fields${buildQuery({ limit: 50, cursor })}`,
    signal,
  );
}

export function getImportMapping(
  tenantId: string,
  importId: string,
  signal?: AbortSignal,
) {
  return apiGet<MappingContext>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/mapping`,
    signal,
  );
}

export async function saveImportMapping(
  tenantId: string,
  importId: string,
  input: {
    expectedBatchVersion: number;
    mappingId?: string;
    expectedMappingVersion?: number;
    mappingKey: string;
    normalizedSchemaVersion: number;
    descriptor: MappingDescriptor;
  },
): Promise<TenantMapping> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/mapping`,
    {
      method: "PUT",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify({
        expected_batch_version: input.expectedBatchVersion,
        mapping_id: input.mappingId,
        expected_mapping_version: input.expectedMappingVersion,
        mapping_key: input.mappingKey,
        normalized_schema_version: input.normalizedSchemaVersion,
        descriptor: input.descriptor,
      }),
    },
  );
  return (await response.json()) as TenantMapping;
}

export async function validateImportMapping(
  tenantId: string,
  importId: string,
  mappingId: string,
): Promise<MappingDryRun> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/mapping/${encodeURIComponent(mappingId)}/validate`,
    {
      method: "POST",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify({}),
    },
  );
  return (await response.json()) as MappingDryRun;
}

export async function activateImportMapping(
  tenantId: string,
  importId: string,
  mappingId: string,
  expectedBatchVersion: number,
  expectedMappingVersion: number,
): Promise<MappingActivation> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/mapping/${encodeURIComponent(mappingId)}/activate`,
    {
      method: "POST",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify({
        expected_batch_version: expectedBatchVersion,
        expected_mapping_version: expectedMappingVersion,
      }),
    },
  );
  return (await response.json()) as MappingActivation;
}

export async function processImport(
  tenantId: string,
  importId: string,
  expectedVersion: number,
): Promise<ProcessImportResult> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/process`,
    {
      method: "POST",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify({ expected_version: expectedVersion }),
    },
  );
  return (await response.json()) as ProcessImportResult;
}

export function getTechnicalPreview(
  tenantId: string,
  importId: string,
  signal?: AbortSignal,
) {
  return apiGet<TechnicalPreview>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/technical-preview`,
    signal,
  );
}

export function getClassificationReviews(
  tenantId: string,
  importId: string,
  signal?: AbortSignal,
) {
  return apiGet<ClassificationReviewList>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/classification-reviews`,
    signal,
  );
}

export async function resolveClassificationReview(
  tenantId: string,
  importId: string,
  reviewId: string,
  finalClassification: "ACTIONABLE" | "INFORMATIONAL",
  reason: string,
  expectedBatchVersion: number,
  expectedReviewVersion: number,
): Promise<ClassificationReviewResolution> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/classification-reviews/${encodeURIComponent(reviewId)}`,
    {
      method: "PUT",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify({
        final_classification: finalClassification,
        reason,
        expected_batch_version: expectedBatchVersion,
        expected_review_version: expectedReviewVersion,
      }),
    },
  );
  return (await response.json()) as ClassificationReviewResolution;
}

export async function resolveImportAssets(
  tenantId: string,
  importId: string,
  expectedVersion: number,
): Promise<AssetResolutionResult> {
  return postImportAction<AssetResolutionResult>(
    tenantId,
    importId,
    "resolve-assets",
    { expected_version: expectedVersion },
  );
}

export async function prepareHistoricalComparison(
  tenantId: string,
  importId: string,
  expectedVersion: number,
): Promise<HistoricalComparison> {
  return postImportAction<HistoricalComparison>(
    tenantId,
    importId,
    "historical-comparison",
    { expected_version: expectedVersion },
  );
}

export function getHistoricalComparison(
  tenantId: string,
  importId: string,
  signal?: AbortSignal,
) {
  return apiGet<HistoricalComparison>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/historical-comparison`,
    signal,
  );
}

export async function approveImport(
  tenantId: string,
  importId: string,
  comparisonId: string,
  expectedVersion: number,
  acceptWarnings: boolean,
): Promise<ImportApproval> {
  return postImportAction<ImportApproval>(
    tenantId,
    importId,
    "approve",
    {
      comparison_id: comparisonId,
      expected_version: expectedVersion,
      accept_warnings: acceptWarnings,
    },
  );
}

export async function publishImport(
  tenantId: string,
  importId: string,
  expectedVersion: number,
): Promise<ImportPublication> {
  return postImportAction<ImportPublication>(
    tenantId,
    importId,
    "publish",
    { expected_version: expectedVersion },
  );
}

export async function generateImportAct(
  tenantId: string,
  importId: string,
): Promise<ImportAct> {
  return postImportAction<ImportAct>(tenantId, importId, "act", {});
}

export function getImportAct(tenantId: string, importId: string, signal?: AbortSignal) {
  return apiGet<ImportAct>(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/act`,
    signal,
  );
}

async function postImportAction<T>(
  tenantId: string,
  importId: string,
  action: string,
  payload: Record<string, unknown>,
): Promise<T> {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/${action}`,
    {
      method: "POST",
      headers: jsonHeaders({
        "X-CSRF-Token": csrf,
        "X-Correlation-ID": crypto.randomUUID(),
      }),
      body: JSON.stringify(payload),
    },
  );
  return (await response.json()) as T;
}

export async function downloadOriginal(
  tenantId: string,
  importId: string,
  fallbackFilename: string,
): Promise<void> {
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/original`,
    { headers: { "X-Correlation-ID": crypto.randomUUID() } },
  );
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fallbackFilename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export async function downloadImportAct(tenantId: string, importId: string): Promise<void> {
  const response = await apiRaw(
    `/tenants/${encodeURIComponent(tenantId)}/imports/${encodeURIComponent(importId)}/act/download`,
    { headers: { "X-Correlation-ID": crypto.randomUUID() } },
  );
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `acta-importacion-${importId}-v2.pdf`;
  anchor.click();
  URL.revokeObjectURL(url);
}
