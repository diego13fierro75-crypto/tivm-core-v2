import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, expect, it, vi } from "vitest";

import { jsonResponse, principal, renderApp, requestUrl, tenant, withRouter } from "../test/test-utils";
import { reportNextStepLabel, reportStateLabel } from "./importState";
import { OpenvasResultView } from "./OpenvasCsvPanel";

const sourceId = "00000000-0000-7000-8000-000000000011";
const importId = "00000000-0000-7000-8000-000000000012";
const assetId = "00000000-0000-7000-8000-000000000013";
const findingId = "00000000-0000-7000-8000-000000000014";
const observationId = "00000000-0000-7000-8000-000000000015";

afterEach(() => vi.restoreAllMocks());

function stubOpenvas(publishable: boolean) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = requestUrl(input);
    if (url.endsWith("/auth/me")) return jsonResponse(principal);
    if (url.endsWith("/access")) return jsonResponse({ tenant, capabilities: ["imports.read", "imports.upload", "imports.publish", "assets.read", "vulnerabilities.read", "vulnerabilities.evidence.read"] });
    if (url.endsWith("/imports/intake-policy")) return jsonResponse({ maximum_bytes: 10_485_760, backend_detection_authoritative: true, formats: [] });
    if (url.includes("/scanner-reports?")) return jsonResponse({ items: [], next_cursor: null });
    if (url.endsWith("/imports/openvas/sources")) return jsonResponse({ items: [{ id: sourceId, namespace: "openvas-synthetic", display_name: "OpenVAS sintético" }] });
    if (url.endsWith("/imports/openvas/dry-run")) {
      expect(init?.body).toBeInstanceOf(FormData);
      return jsonResponse({ recognition_status: publishable ? "MATCHED" : "UNKNOWN", contract_key: publishable ? "OPENVAS_CSV_V1" : null, contract_version: publishable ? 1 : null, adapter_status: publishable ? "ACCEPTED" : "REJECTED", logical_records: 2, canonical_records: 2, processable_records: 1, not_processable_records: 1, issue_count: 1, issue_code_counts: { SYNTHETIC_WARNING: 1 }, publishable });
    }
    if (url.endsWith("/imports/openvas/publish")) {
      expect(new Headers(init?.headers).get("X-CSRF-Token")).toBe("csrf-openvas");
      expect((init?.body as FormData).get("confirmed")).toBe("true");
      return jsonResponse({ contract_key: "OPENVAS_CSV_V1", contract_version: 1, batch_id: importId, snapshot_id: "00000000-0000-7000-8000-000000000016", snapshot_state: "FINALIZED", state: "PUBLISHED", actionable_count: 1, informational_count: 0, not_published_count: 1, assets_created: 1, assets_reused: 0, findings_created: 1, findings_reused: 0, observations_created: 1, observations_reused: 0, duplicate_count: 0, rows: [{ staging_record_id: "00000000-0000-7000-8000-000000000017", asset_id: assetId, finding_id: findingId, observation_id: observationId, classification: "ACTIONABLE", finding_type: "ACTIONABLE", replay_state: "NEW" }] }, 201);
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

it("previews, requests confirmation, publishes and links the OpenVAS entities", async () => {
  document.cookie = "__Host-vulnplatform_csrf=csrf-openvas; Path=/; Secure";
  const fetchMock = stubOpenvas(true);
  const user = userEvent.setup();
  renderApp(`/tenants/${tenant.id}/imports/new`);
  const panel = await screen.findByRole("heading", { name: "Publicar resultados OpenVAS" });
  const section = panel.closest("section")!;
  expect(screen.queryByText("Nueva importación")).not.toBeInTheDocument();
  expect(screen.queryByText(/Tenable|Qualys|JSON|XML|XLSX/)).not.toBeInTheDocument();
  await within(section).findByRole("option", { name: /OpenVAS sintético/ });
  await user.selectOptions(within(section).getByLabelText("Instancia de origen"), sourceId);
  await user.upload(within(section).getByLabelText("CSV OpenVAS"), new File(["synthetic"], "synthetic.csv", { type: "text/csv" }));
  await user.click(within(section).getByRole("button", { name: "Ejecutar dry-run" }));
  expect(await within(section).findByText(/Reconocimiento: MATCHED/)).toBeInTheDocument();
  expect(within(section).getByText("SYNTHETIC_WARNING: 1")).toBeInTheDocument();
  const publish = within(section).getByRole("button", { name: "Confirmar y publicar" });
  expect(publish).toBeDisabled();
  const checkbox = within(section).getByRole("checkbox", { name: "Confirmo la importación y publicación de las filas procesables" });
  const label = within(section).getByText("Confirmo la importación y publicación de las filas procesables").closest("label")!;
  expect(label).toHaveAttribute("for", checkbox.id);
  await user.click(label);
  expect(checkbox).toBeChecked();
  await user.keyboard("{Tab}");
  await user.click(label);
  expect(publish).toBeDisabled();
  checkbox.focus();
  await user.keyboard(" ");
  expect(checkbox).toBeChecked();
  await user.click(publish);
  expect(await within(section).findByText("Publicación PUBLISHED")).toBeInTheDocument();
  expect(within(section).getByRole("link", { name: "Asset" })).toHaveAttribute("href", `/tenants/${tenant.id}/assets/${assetId}`);
  expect(within(section).getByRole("link", { name: "Finding" })).toHaveAttribute("href", `/tenants/${tenant.id}/findings/${findingId}`);
  expect(within(section).getByRole("link", { name: "Observation" })).toHaveAttribute("href", `/tenants/${tenant.id}/observations/published/${observationId}?lineage=00000000-0000-7000-8000-000000000017`);
  expect(fetchMock.mock.calls.filter(([input]) => requestUrl(input).endsWith("/imports/openvas/publish"))).toHaveLength(1);
});

it("blocks publication when recognition is not OpenVAS CSV", async () => {
  document.cookie = "__Host-vulnplatform_csrf=csrf-openvas; Path=/; Secure";
  const fetchMock = stubOpenvas(false);
  const user = userEvent.setup();
  renderApp(`/tenants/${tenant.id}/imports/new`);
  const panel = await screen.findByRole("heading", { name: "Publicar resultados OpenVAS" });
  const section = panel.closest("section")!;
  await within(section).findByRole("option", { name: /OpenVAS sintético/ });
  await user.selectOptions(within(section).getByLabelText("Instancia de origen"), sourceId);
  await user.upload(within(section).getByLabelText("CSV OpenVAS"), new File(["synthetic"], "synthetic.csv"));
  await user.click(within(section).getByRole("button", { name: "Ejecutar dry-run" }));
  expect(await within(section).findByRole("alert")).toHaveTextContent("no permite publicar");
  expect(within(section).queryByRole("button", { name: "Confirmar y publicar" })).not.toBeInTheDocument();
  expect(fetchMock.mock.calls.some(([input]) => requestUrl(input).endsWith("/imports/openvas/publish"))).toBe(false);
});

it("links a historically informational row to its promoted actionable Finding", () => {
  withRouter(<OpenvasResultView tenantId={tenant.id} result={{
    contract_key: "OPENVAS_CSV_V1", contract_version: 1, batch_id: importId,
    snapshot_id: "00000000-0000-7000-8000-000000000016", snapshot_state: "FINALIZED",
    logical_records: 1, staging_records: 1, canonical_records: 1,
    processable_records: 1, not_processable_records: 0, issue_count: 0,
    issue_code_counts: {}, actionable_count: 0, informational_count: 1,
    assets_created: 0, assets_reused: 1, definitions_created: 0, definitions_reused: 1,
    findings_created: 0, findings_reused: 1, observations_created: 0,
    observations_reused: 1, duplicate_count: 1, not_published_count: 0, state: "PUBLISHED",
    rows: [{
      staging_record_id: "00000000-0000-7000-8000-000000000017",
      asset_id: assetId, finding_id: findingId, observation_id: observationId,
      classification: "INFORMATIONAL", finding_type: "ACTIONABLE", replay_state: "DUPLICATE",
    }],
  }} />, "/");
  expect(screen.getByRole("link", { name: "Finding" })).toHaveAttribute(
    "href", `/tenants/${tenant.id}/findings/${findingId}`,
  );
});

const lineageA = "00000000-0000-7000-8000-000000000021";
const lineageB = "00000000-0000-7000-8000-000000000022";

function observationLineage(staging: string, decision: string) {
  return {
    staging_record_id: staging, snapshot_id: "00000000-0000-7000-8000-000000000016",
    batch_id: importId, published_classification: "INFORMATIONAL", replay_state: "NEW",
    decision, port_state: "PRESENT", port_value: 443, protocol_state: "PRESENT",
    protocol_value: "tcp", timestamp: {}, issue_codes: [],
  };
}

function stubObservation() {
  const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
    const url = requestUrl(input);
    if (url.endsWith("/auth/me")) return jsonResponse(principal);
    if (url.endsWith("/access")) return jsonResponse({ tenant, capabilities: ["vulnerabilities.read", "vulnerabilities.evidence.read"] });
    if (url.includes(`/observations/published/${observationId}`)) {
      const selected = new URL(url, "https://testserver").searchParams.get("lineage");
      return jsonResponse({
        finding_type: "INFORMATIONAL",
        observation: { id: observationId, asset_id: assetId, finding_id: findingId, source_namespace: "openvas-synthetic", source_occurrence_id: "result", plugin_id: "1.3.6.1.4.1.25623.1.0.1", reported_title: "Synthetic", normalized_finding_type: "INFORMATIONAL", reported_severity: null, observed_at: null, received_at: "2026-09-01T00:00:00Z" },
        lineages: [observationLineage(lineageA, "NEW"), observationLineage(lineageB, "REOBSERVED")],
        decision: selected === lineageA ? "NEW" : "REOBSERVED",
        decision_basis: selected ? "IMPORT_LINEAGE" : "LATEST_LINEAGE",
        decision_staging_record_id: selected ?? lineageB,
        decision_batch_id: importId,
      });
    }
    throw new Error(`Unexpected request: ${url}`);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

it("shows the server decision of the import lineage used for navigation", async () => {
  const fetchMock = stubObservation();
  renderApp(`/tenants/${tenant.id}/observations/published/${observationId}?lineage=${lineageA}`);
  const card = (await screen.findByText("Decisión en esta importación")).closest("article")!;
  expect(within(card).getByText("NEW")).toBeInTheDocument();
  expect(fetchMock.mock.calls.some(([input]) => requestUrl(input).endsWith(`/observations/published/${observationId}?lineage=${lineageA}`))).toBe(true);
  expect(screen.getByText("Decisión: REOBSERVED")).toBeInTheDocument();
});

it("labels the latest lineage decision when there is no import context", async () => {
  stubObservation();
  renderApp(`/tenants/${tenant.id}/observations/published/${observationId}`);
  const card = (await screen.findByText("Decisión más reciente (sin contexto de importación)")).closest("article")!;
  expect(within(card).getByText("REOBSERVED")).toBeInTheDocument();
});

it("labels an import whose report projection is inconsistent without hiding it", () => {
  expect(reportStateLabel("INTEGRITY_ERROR", "GREENBONE_OPENVAS")).toBe("Error de integridad");
  expect(reportNextStepLabel("INTEGRITY_ERROR", "GREENBONE_OPENVAS")).toBe("Revisión técnica requerida");
  expect(reportStateLabel("COMPLETED", "GREENBONE_OPENVAS")).toBe("Publicada");
});
