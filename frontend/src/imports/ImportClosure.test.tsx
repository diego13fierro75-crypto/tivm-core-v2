import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";

import { jsonResponse, principal, renderApp, requestUrl, tenant } from "../test/test-utils";

const importId = "01a030a9-ae20-75c3-9508-28f6477fdbed";

afterEach(() => vi.restoreAllMocks());

it("shows a completed import and downloads its protected original and Acta", async () => {
  const summary = {
    import_id: importId,
    original_filename: "scanner-final.csv",
    source_code: "GENERIC_CSV",
    source_display_name: "CSV genérico",
    requested_by_display_name: "principal-importador",
    status: "COMPLETED",
    created_at: "2026-08-23T20:00:00Z",
    completed_at: "2026-08-23T20:01:00Z",
    total_records: 2,
    valid_records: 2,
    rejected_records: 0,
    published_records: 2,
    quarantined_records: 0,
    unresolved_records: 0,
    ambiguous_records: 0,
    conflict_records: 0,
    cancelled_records: 0,
    resolved_assets_count: 1,
    severity_counts: { critical: 0, high: 2, medium: 0, low: 0, unknown: 0 },
    records_with_cve: 0,
    records_without_cve: 2,
    distinct_cve_count: 0,
    sensitive_evidence_records: 0,
    unsafe_url_not_promoted_count: 0,
    informational_records: 0,
    new_records: 1,
    reobserved_records: 1,
    evidence_variant_records: 0,
    duplicate_records: 0,
    not_processable_records: 0,
    findings_published_count: 1,
    act_available: true,
  };
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = requestUrl(input);
    if (url.endsWith("/auth/me")) return jsonResponse(principal);
    if (url.endsWith("/access")) {
      return jsonResponse({
        tenant,
        capabilities: ["imports.read", "imports.publish", "imports.original.download"],
      });
    }
    if (url.endsWith(`/scanner-reports/${importId}`)) {
      return jsonResponse({
        summary,
        technical_context: {
          observed_from: null, observed_to: null, records_with_ip: 2,
          distinct_ip_count: 1, records_with_hostname: 0, distinct_hostname_count: 0,
          records_with_port: 2, distinct_port_count: 1, records_with_protocol: 2,
          distinct_protocol_count: 1, records_with_nominal_service: 0,
          distinct_nominal_service_count: 0, qod_min: null, qod_max: null,
          cvss_min: null, cvss_max: null,
        },
        evidence_sensitivity_counts: {
          credentials: 0, command_output: 0, long_banner_or_raw_response: 0,
          internal_url: 0, internal_path: 0, redaction_applied: 0,
        },
        assets: [{
          resolved_asset_id: "00000000-0000-7000-8000-000000000030",
          display_name: "Activo A", preferred_display_name: "192.0.2.10",
          source_asset_ids: ["asset-a"], observed_ips: ["192.0.2.10"],
          observed_hostnames: [], service_contexts: [],
          severity_counts: { critical: 0, high: 1, medium: 0, low: 0, unknown: 0 },
          published_findings_count: 1, new_count: 1, reobserved_count: 1,
          informational_count: 0,
        }],
        issues: [],
        messages: [],
      });
    }
    if (url.includes(`/imports/${importId}/records?`)) {
      return jsonResponse({
        items: [{
          id: "00000000-0000-7000-8000-000000000040", record_sequence: 1,
          validation_state: "VALID", resolution_state: "MATCHED",
          publication_state: "PUBLISHED", final_disposition: "PUBLISHED",
          resolved_asset_id: "00000000-0000-7000-8000-000000000030",
          source_record_id: "safe-record-1", source_occurrence_id: "safe-result-1",
          comparison_result: "REOBSERVED", is_informational: false,
          safe_issue_severity: null, safe_issue_code: null, safe_issue_message: null,
          preview: {
            reported_title: { state: "PRESENT", value: "Plugin X" },
            plugin_id: { state: "PRESENT", value: "plugin-x" },
            normalized_technical_severity_candidate: "HIGH", cves: [],
            observed_asset_identifiers: [{ identifier_type: "IP_ADDRESS", value: { state: "PRESENT", value: "192.0.2.10" } }],
          },
          created_at: "2026-08-23T20:00:00Z",
        }],
        next_cursor: null,
      });
    }
    if (url.includes(`/imports/${importId}/issues?`)) {
      return jsonResponse({ items: [], next_cursor: null });
    }
    if (url.endsWith(`/imports/${importId}/original`)) {
      return new Response(new Blob(["original"]), { status: 200 });
    }
    if (url.endsWith(`/imports/${importId}/act/download`)) {
      return new Response(new Blob(["%PDF-1.4"]), { status: 200 });
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  Object.defineProperty(URL, "createObjectURL", {
    configurable: true,
    value: vi.fn(() => "blob:test"),
  });
  Object.defineProperty(URL, "revokeObjectURL", {
    configurable: true,
    value: vi.fn(),
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
  const user = userEvent.setup();
  renderApp(`/tenants/${tenant.id}/imports/${importId}`);

  expect(await screen.findByRole("heading", { name: "scanner-final.csv" })).toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Resumen ejecutivo" })).toBeInTheDocument();
  expect(
    screen.getAllByText("Severidad técnica normalizada desde scanner").length,
  ).toBeGreaterThan(0);
  expect(await screen.findByText("safe-record-1")).toBeInTheDocument();
  expect(screen.getAllByText("REOBSERVED").length).toBeGreaterThan(0);
  expect(screen.getByRole("columnheader", { name: "Informativos" })).toBeInTheDocument();

  await user.click(screen.getByRole("button", { name: "Descargar original" }));
  await user.click(screen.getByRole("button", { name: "Descargar Acta PDF" }));
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining(`/imports/${importId}/original`),
    expect.anything(),
  );
  expect(fetchMock).toHaveBeenCalledWith(
    expect.stringContaining(`/imports/${importId}/act/download`),
    expect.anything(),
  );
});
