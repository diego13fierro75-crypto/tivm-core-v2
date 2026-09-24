import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { jsonResponse, principal, renderApp, requestUrl, tenant } from "../test/test-utils";

const importId = "01a00c87-b90d-7eb1-b386-59c1ea655f90";
const assetId = "00000000-0000-7000-8000-000000000030";

const summary = {
  import_id: importId,
  original_filename: "greenbone-report.xml",
  source_code: "GREENBONE_GVM_XML",
  source_display_name: "Greenbone GVM XML",
  requested_by_display_name: "Diego",
  status: "COMPLETED",
  created_at: "2026-08-16T21:43:36Z",
  completed_at: "2026-08-16T21:43:40Z",
  total_records: 194,
  valid_records: 194,
  rejected_records: 0,
  published_records: 194,
  quarantined_records: 0,
  unresolved_records: 0,
  ambiguous_records: 0,
  conflict_records: 0,
  cancelled_records: 0,
  resolved_assets_count: 2,
  severity_counts: { critical: 32, high: 32, medium: 121, low: 9, unknown: 0 },
  records_with_cve: 143,
  records_without_cve: 51,
  distinct_cve_count: 176,
  sensitive_evidence_records: 61,
  unsafe_url_not_promoted_count: 57,
  informational_records: 0,
  new_records: 194,
  reobserved_records: 0,
  evidence_variant_records: 0,
  duplicate_records: 0,
  not_processable_records: 0,
  findings_published_count: 194,
  act_available: true,
};

const tenableSummary = {
  ...summary,
  original_filename: "Advanced Network Scan.csv",
  source_code: "TENABLE_NESSUS_CSV",
  source_display_name: "Tenable Nessus CSV",
  total_records: 1019,
  valid_records: 1019,
  published_records: 1019,
  resolved_assets_count: 3,
  informational_records: 291,
  new_records: 887,
  evidence_variant_records: 132,
  findings_published_count: 887,
};

const detail = {
  summary,
  technical_context: {
    observed_from: "2026-08-12T15:02:24Z",
    observed_to: "2026-08-12T15:41:19Z",
    records_with_ip: 194,
    distinct_ip_count: 2,
    records_with_hostname: 0,
    distinct_hostname_count: 0,
    records_with_port: 190,
    distinct_port_count: 19,
    records_with_protocol: 194,
    distinct_protocol_count: 1,
    records_with_nominal_service: 0,
    distinct_nominal_service_count: 0,
    qod_min: "70",
    qod_max: "99",
    cvss_min: "2.6",
    cvss_max: "10.0",
  },
  evidence_sensitivity_counts: {
    credentials: 18,
    command_output: 5,
    long_banner_or_raw_response: 3,
    internal_url: 39,
    internal_path: 8,
    redaction_applied: 61,
  },
  assets: [
    {
      resolved_asset_id: assetId,
      display_name: "Smoke D1F Greenbone technical",
      preferred_display_name: "192.0.2.10",
      source_asset_ids: ["scanner-asset-1"],
      observed_ips: ["192.0.2.10"],
      observed_hostnames: [],
      service_contexts: [{ port: 443, protocol: "tcp", service: null }],
      severity_counts: { critical: 20, high: 10, medium: 30, low: 4, unknown: 0 },
      published_findings_count: 64,
    },
  ],
  issues: [
    { severity: "WARNING", issue_code: "SENSITIVE_URL_NOT_PROMOTED", count: 57 },
  ],
  messages: [
    "Este import no generó informativos.",
    "Todos los registros fueron resueltos y publicados.",
    "No existen registros en cuarentena para este import.",
  ],
};

function fetchForReports(
  capabilities = ["imports.read"],
  listSummary = summary,
) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = requestUrl(input);
    if (url.endsWith("/auth/me")) return jsonResponse(principal);
    if (url.endsWith("/access")) return jsonResponse({ tenant, capabilities });
    if (url.includes("/scanner-reports?")) {
      return jsonResponse({ items: [listSummary], next_cursor: null });
    }
    if (url.endsWith(`/scanner-reports/${importId}`)) return jsonResponse(detail);
    if (url.includes(`/imports/${importId}/records?`)) {
      return jsonResponse({
        items: [
          {
            id: "00000000-0000-7000-8000-000000000040",
            record_sequence: 1,
            validation_state: "VALID",
            resolution_state: "MATCHED",
            publication_state: "PUBLISHED",
            final_disposition: "PUBLISHED",
            resolved_asset_id: assetId,
            source_record_id: "record-1",
            source_occurrence_id: "record-1",
            created_at: "2026-08-16T21:43:36Z",
            preview: {
              reported_title: { state: "PRESENT", value: "TLS scanner finding" },
              plugin_id: { state: "PRESENT", value: "1.3.6.1.4.1" },
              normalized_technical_severity_candidate: "CRITICAL",
              cves: ["CVE-2026-10001"],
              cvss_base_score: { state: "PRESENT", value: 9.8 },
              qod_value: { state: "PRESENT", value: 95 },
              qod_type: { state: "PRESENT", value: "remote_banner" },
              observed_asset_identifiers: [
                { identifier_type: "IP_ADDRESS", value: { state: "PRESENT", value: "192.0.2.10" } },
              ],
              service_context: {
                port: { state: "PRESENT", value: 443 },
                protocol: { state: "PRESENT", value: "tcp" },
                service: { state: "ABSENT" },
              },
              sensitive_evidence: true,
              evidence_payload: "TOP-SECRET-EVIDENCE",
              detection_details: "RAW-DETECTION-DETAIL",
              evidence_sha256: "DO-NOT-RENDER-HASH",
            },
          },
        ],
        next_cursor: null,
      });
    }
    if (url.includes(`/imports/${importId}/issues?`)) {
      return jsonResponse({
        items: [
          {
            id: "00000000-0000-7000-8000-000000000050",
            staging_record_id: null,
            phase: "PARSE",
            issue_code: "SENSITIVE_URL_NOT_PROMOTED",
            severity: "WARNING",
            field_path: "result.nvt.refs",
            safe_message: "A non-public or sensitive URL was retained only as evidence metadata.",
            disposition_effect: null,
            occurred_at: "2026-08-16T21:43:36Z",
          },
        ],
        next_cursor: null,
      });
    }
    throw new Error(`Unexpected request: ${url}`);
  });
}

describe("scanner reports", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("shows the completed Tenable report and its evidence variants", async () => {
    vi.stubGlobal("fetch", fetchForReports(["imports.read"], tenableSummary));
    renderApp(`/tenants/${tenant.id}/imports`);

    expect(await screen.findByRole("heading", { name: "Reportes importados" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Reportes importados" })).toBeInTheDocument();
    expect(await screen.findByText("Tenable Nessus CSV")).toBeInTheDocument();
    expect(screen.getByText("TENABLE_NESSUS_CSV")).toBeInTheDocument();
    expect(screen.getByTitle("COMPLETED")).toHaveTextContent("Completada");
    expect(screen.getByText("Variantes de evidencia")).toBeInTheDocument();
    expect(screen.getByText("132")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /ago 2026/i })).toHaveAttribute(
      "href",
      `/tenants/${tenant.id}/imports/${importId}`,
    );
  });

  it("shows published OpenVAS decisions in Reports and Completed, outside In progress", async () => {
    const published = {
      ...summary,
      original_filename: "synthetic-openvas.csv",
      source_code: "GREENBONE_OPENVAS",
      source_display_name: "OpenVAS",
      total_records: 216,
      valid_records: 216,
      published_records: 216,
      new_records: 216,
      reobserved_records: 0,
      duplicate_records: 0,
      informational_records: 62,
      act_available: false,
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse({ tenant, capabilities: ["imports.read"] });
      if (url.includes("/scanner-reports?")) {
        return jsonResponse({ items: url.includes("status_group=IN_PROGRESS") ? [] : [published], next_cursor: null });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();
    renderApp(`/tenants/${tenant.id}/imports`);

    expect(await screen.findByText("synthetic-openvas.csv")).toBeInTheDocument();
    expect(screen.getByTitle("COMPLETED")).toHaveTextContent("Publicada");
    expect(screen.getByText("Publicación finalizada")).toBeInTheDocument();
    expect(screen.getByText("NEW 216 · REOBSERVED 0")).toBeInTheDocument();
    expect(screen.getByText("DUPLICATE 0")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "En proceso" }));
    expect(await screen.findByText("Sin importaciones en esta categoría")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Completados" }));
    expect(await screen.findByText("synthetic-openvas.csv")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([input]) => requestUrl(input).includes("status_group=COMPLETED"))).toBe(true);
  });

  it("renders safe detail, assets and records without sensitive evidence", async () => {
    vi.stubGlobal("fetch", fetchForReports());
    renderApp(`/tenants/${tenant.id}/imports/${importId}`);

    expect(await screen.findByRole("heading", { name: "greenbone-report.xml" })).toBeInTheDocument();
    expect(await screen.findByText("TLS scanner finding")).toBeInTheDocument();
    expect(screen.getAllByText("192.0.2.10").length).toBeGreaterThan(0);
    expect(screen.getByText("CVE-2026-10001")).toBeInTheDocument();
    expect(screen.queryByText("TOP-SECRET-EVIDENCE")).not.toBeInTheDocument();
    expect(screen.queryByText("RAW-DETECTION-DETAIL")).not.toBeInTheDocument();
    expect(screen.queryByText("DO-NOT-RENDER-HASH")).not.toBeInTheDocument();
  });

  it("hides imports and blocks the route without imports.read", async () => {
    vi.stubGlobal("fetch", fetchForReports([]));
    renderApp(`/tenants/${tenant.id}/imports`);

    expect(await screen.findByRole("heading", { name: "Acceso insuficiente" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: /Importaciones/ })).not.toBeInTheDocument();
  });

  it("custodies an import using backend-authoritative detection", async () => {
    document.cookie = "__Host-vulnplatform_csrf=csrf-import; Path=/; Secure";
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) {
        return jsonResponse({
          tenant,
          capabilities: [
            "imports.read",
            "imports.upload",
            "imports.original.download",
          ],
        });
      }
      if (url.endsWith("/imports/intake-policy")) {
        return jsonResponse({
          maximum_bytes: 10_485_760,
          backend_detection_authoritative: true,
          formats: [
            { format_kind: "JSON", extensions: [".json"], intake_status: "ACCEPTED" },
            {
              format_kind: "XLS",
              extensions: [".xls"],
              intake_status: "REJECTED",
              safe_code: "XLS_SUPPORT_NOT_ENABLED",
            },
          ],
        });
      }
      if (url.endsWith("/imports") && init?.method === "POST") {
        expect(init.body).toBeInstanceOf(FormData);
        expect(new Headers(init.headers).get("X-CSRF-Token")).toBe("csrf-import");
        expect(new Headers(init.headers).get("X-Correlation-ID")).toBeTruthy();
        return jsonResponse(
          {
            id: importId,
            state: "STORED",
            version_no: 2,
            artifact: {
              id: "00000000-0000-7000-8000-000000000099",
              original_filename: "scanner.data",
              byte_size: 20,
              sha256: "a".repeat(64),
              declared_media_type: "application/octet-stream",
              detected_media_type: "application/json",
              detected_format_kind: "JSON",
              detection_outcome: "PROFILING_ONLY",
              detected_profile_key: null,
              detected_profile_version: null,
              status: "STORED",
              quarantine_reason: null,
              received_at: "2026-08-17T01:00:00Z",
            },
            source_contract_id: null,
            source_instance_id: null,
            source_selection_method: null,
            processing_path: "PROFILING_ONLY",
            next_action: "PROFILE",
            original_download_available: true,
            replay: false,
          },
          201,
        );
      }
      if (url.endsWith(`/imports/${importId}/source-candidates`)) {
        return jsonResponse({ items: [] });
      }
      if (url.endsWith(`/imports/${importId}/profile`) && init?.method === "POST") {
        expect(new Headers(init.headers).get("X-CSRF-Token")).toBe("csrf-import");
        expect(JSON.parse(String(init.body))).toEqual({ expected_version: 2 });
        return jsonResponse({
          id: "00000000-0000-7000-8000-000000000088",
          import_id: importId,
          run_sequence: 1,
          state: "SUCCEEDED",
          batch_state: "AWAITING_MAPPING",
          format_kind: "JSON",
          structure_kind: "STRUCTURAL",
          profiler_key: "tivm-import-profiler",
          profiler_version: "1.0.0",
          record_count: 1,
          field_count: 2,
          value_count: 2,
          warning_count: 0,
          error_count: 0,
          summary: { known_contract: false },
          safe_error_code: null,
          started_at: "2026-08-17T02:00:00Z",
          finished_at: "2026-08-17T02:00:01Z",
          version_no: 2,
          replay: false,
        });
      }
      if (url.endsWith(`/imports/${importId}/profile/summary`)) {
        return jsonResponse({
          profile: {
            id: "00000000-0000-7000-8000-000000000088",
            import_id: importId,
            run_sequence: 1,
            state: "SUCCEEDED",
            batch_state: "AWAITING_MAPPING",
            format_kind: "JSON",
            structure_kind: "STRUCTURAL",
            profiler_key: "tivm-import-profiler",
            profiler_version: "1.0.0",
            record_count: 1,
            field_count: 2,
            value_count: 2,
            warning_count: 0,
            error_count: 0,
            summary: { known_contract: false },
            safe_error_code: null,
            started_at: "2026-08-17T02:00:00Z",
            finished_at: "2026-08-17T02:00:01Z",
            version_no: 2,
            replay: false,
          },
          absence_count: 1,
          invalid_count: 0,
          issue_info_count: 0,
          issue_warning_count: 0,
          issue_error_count: 0,
        });
      }
      if (url.includes(`/imports/${importId}/profile/fields?`)) {
        return jsonResponse({
          items: [{
            id: "00000000-0000-7000-8000-000000000077",
            field_sequence: 1,
            scope: "JSON",
            field_path: "$.items",
            source_name: null,
            ordinal: null,
            field_kind: "PATH",
            inferred_type: "ARRAY",
            requiredness: "UNKNOWN",
            total_count: 1,
            present_count: 1,
            null_count: 0,
            empty_count: 0,
            whitespace_count: 0,
            not_applicable_count: 0,
            na_count: 0,
            none_count: 0,
            textual_null_count: 0,
            missing_count: 0,
            unknown_count: 0,
            invalid_count: 0,
            distinct_count: 1,
            distinct_count_is_exact: true,
            min_cardinality: 0,
            max_cardinality: 0,
            type_counts: { ARRAY: 1 },
            safe_examples: [],
          }],
          next_cursor: null,
        });
      }
      if (url.endsWith(`/imports/${importId}/intake`)) {
        return jsonResponse({
          id: importId,
          state: "AWAITING_MAPPING",
          version_no: 5,
          artifact: {
            id: "00000000-0000-7000-8000-000000000099",
            original_filename: "scanner.data",
            byte_size: 20,
            sha256: "a".repeat(64),
            declared_media_type: "application/octet-stream",
            detected_media_type: "application/json",
            detected_format_kind: "JSON",
            detection_outcome: "PROFILING_ONLY",
            detected_profile_key: null,
            detected_profile_version: null,
            status: "STORED",
            quarantine_reason: null,
            received_at: "2026-08-17T01:00:00Z",
          },
          source_contract_id: null,
          source_instance_id: null,
          source_selection_method: null,
          processing_path: "MAPPING_REQUIRED",
          next_action: "AWAIT_MAPPING",
          original_download_available: true,
          replay: false,
        });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();
    renderApp(`/tenants/${tenant.id}/imports/legacy/new`);

    expect(await screen.findByRole("heading", { name: "Importar archivo" })).toBeInTheDocument();
    const input = screen.getByLabelText(/Archivo de scanner o tabular/);
    await user.upload(input, new File(['{"items":[]}'], "scanner.data"));
    await user.click(screen.getByRole("button", { name: "Cargar y custodiar" }));

    expect(await screen.findByText("Recepción completada")).toBeInTheDocument();
    expect(screen.getByText("Backend TIVM")).toBeInTheDocument();
    expect(screen.getByText("PROFILING_ONLY")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Descargar original" })).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Analizar archivo" }));

    expect(await screen.findByText("$.items")).toBeInTheDocument();
    expect(screen.getByText(/AWAITING_MAPPING: el formato genérico/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /aprobar|publicar/i })).not.toBeInTheDocument();
  });
});
