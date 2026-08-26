import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { jsonResponse, principal, renderApp, requestUrl, tenant } from "../test/test-utils";

const access = { tenant, capabilities: ["vulnerabilities.evidence.read", "imports.read", "assets.read"] };
const record = {
  id: "00000000-0000-7000-8000-000000000101", record_sequence: 7,
  raw_locator: { row: 8 }, source_record_id: "source-row-7", source_occurrence_id: null,
  title: "Unidad incompleta", description: null, validation_state: "VALID",
  resolution_state: "UNRESOLVED", publication_state: "NOT_PUBLISHABLE",
  final_disposition: "UNRESOLVED_ASSET", resolved_asset_id: null,
  resolved_asset_name: null, resolved_asset_type: null, issue_severity: "WARNING",
  issue_code: "ASSET_UNRESOLVED", issue_message: "No existe vínculo fuerte confirmado.",
  issue_field: "asset.hostname", issue_details: { missing: ["hostname"] },
  created_at: "2026-08-25T10:00:00Z", updated_at: "2026-08-25T10:01:00Z",
  source: { display_name: "Greenbone principal", code: "GREENBONE_GVM_XML", namespace: "greenbone-main", source_instance_id: "00000000-0000-7000-8000-000000000102" },
  origin: { import_id: "00000000-0000-7000-8000-000000000103", artifact_id: "00000000-0000-7000-8000-000000000104", original_filename: "scan.xml" },
  received_asset_identifiers: ["192.0.2.10"], parser: "greenbone", mapping: "v2",
};
const observation = {
  id: "00000000-0000-7000-8000-000000000111", publication_status: "QUARANTINED",
  resolution_reason: "ASSET_ARCHIVED", reported_title: "Servicio observado",
  source_occurrence_id: "occ-11", source_record_id: "result-11", service_protocol: null,
  service_port: null, affected_service: null, observed_at: null,
  received_at: "2026-08-25T11:00:00Z", updated_at: null,
  normalized_finding_type: null, reported_classification: "REVIEW_REQUIRED",
  plugin_namespace: null, plugin_id: null, evidence_reference: "evidence/11",
  evidence_sha256: "a".repeat(64),
  source: { display_name: "Greenbone principal", code: "GREENBONE_GVM_XML", namespace: "greenbone-main", source_instance_id: "00000000-0000-7000-8000-000000000102" },
  origin: { import_id: record.origin.import_id, artifact_id: record.origin.artifact_id, original_filename: "scan.xml" },
  asset: null, received_asset_identifiers: ["host.invalid"], parser: null, mapping: null, rules_version: null,
};

function baseFetch(input: RequestInfo | URL) {
  const url = requestUrl(input);
  if (url.endsWith("/auth/me")) return jsonResponse(principal);
  if (url.endsWith("/access")) return jsonResponse(access);
  if (url.includes("/quarantine-observations/summary")) return jsonResponse({ total: 1, unresolved: 0, quarantined: 1 });
  if (url.includes("/quarantine-import-records")) return jsonResponse({ items: [record], next_cursor: null, total: 1 });
  if (url.includes("/quarantine-observations")) return jsonResponse({ items: [observation], next_cursor: null, total: 1 });
  throw new Error(`Unexpected request: ${url}`);
}

describe("Cuarentena", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("separa conjuntos, resume los filtros y usa tablas de seis columnas sin mutaciones", async () => {
    const fetchMock = vi.fn(baseFetch);
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/observations`);
    expect(await screen.findByRole("heading", { name: "Observaciones no publicadas" })).toBeInTheDocument();
    expect(await screen.findByText("Unidad incompleta")).toBeInTheDocument();
    expect(screen.getByText("Registros conservados que TIVM no publicó como hallazgos operativos.")).toBeInTheDocument();
    expect(screen.getByText("Total conservado").parentElement).toHaveTextContent("2");
    const tables = screen.getAllByRole("table");
    expect(tables).toHaveLength(2);
    expect(within(tables[0]!).getAllByRole("columnheader")).toHaveLength(6);
    expect(within(tables[1]!).getAllByRole("columnheader")).toHaveLength(6);
    expect(screen.getAllByText("No resuelto").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("No reportado").length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByRole("button", { name: /publicar|eliminar|reclasificar|aprobar/i })).not.toBeInTheDocument();

    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Buscar"), "scan.xml");
    await user.selectOptions(screen.getByLabelText("Orden"), "reason_asc");
    await user.click(screen.getByRole("button", { name: "Aplicar" }));
    await waitFor(() => expect(fetchMock.mock.calls.map(([value]) => requestUrl(value)).some(
      (url) => url.includes("search=scan.xml") && url.includes("sort=reason_asc"),
    )).toBe(true));
  });

  it("carga detalle y evidencia solo cuando se solicita", async () => {
    const fetchMock = vi.fn((input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.endsWith(`/quarantine-observations/${observation.id}/evidence`)) return jsonResponse({ evidence_payload: { safe: "value" }, evidence_reference: "evidence/11", evidence_sha256: "a".repeat(64) });
      if (url.endsWith(`/quarantine-observations/${observation.id}`)) return jsonResponse(observation);
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/observations/observation/${observation.id}`);
    expect(await screen.findByRole("heading", { name: "Servicio observado" })).toBeInTheDocument();
    expect(fetchMock.mock.calls.map(([value]) => requestUrl(value)).some((url) => url.endsWith("/evidence"))).toBe(false);
    await userEvent.click(screen.getByRole("button", { name: "Ver evidencia autorizada" }));
    expect(await screen.findByText(/"safe": "value"/)).toBeInTheDocument();
    expect(fetchMock.mock.calls.map(([value]) => requestUrl(value)).some((url) => url.endsWith("/evidence"))).toBe(true);
  });
});
