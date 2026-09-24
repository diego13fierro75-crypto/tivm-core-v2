import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { listFindings } from "./api";
import { contextCountLabel, sourceCountLabel } from "./format";
import { finding, jsonResponse, principal, renderApp, requestUrl, tenant } from "../test/test-utils";

const access = {
  tenant,
  capabilities: ["vulnerabilities.read", "vulnerabilities.evidence.read"],
};

const summary = { total: 1, unknown: 1, low: 0, medium: 0, high: 0, critical: 0 };

function observation() {
  return {
    id: "00000000-0000-7000-8000-000000000040",
    asset_id: finding.asset_id,
    finding_id: finding.id,
    correlation_id: "00000000-0000-7000-8000-000000000050",
    observation_sequence: 1,
    publication_status: "PUBLISHED",
    resolution_reason: null,
    source_system: "TENABLE_NESSUS_CSV",
    source_namespace: "tenable-final",
    source_record_id: "r-1",
    source_occurrence_id: "o-1",
    plugin_namespace: "scanner.plugin",
    plugin_id: "100",
    reported_title: "Raw title",
    reported_classification: "vulnerability",
    normalized_finding_type: "ACTIONABLE",
    reported_severity: "High",
    normalized_technical_severity: "HIGH",
    reported_cvss_version: null,
    reported_cvss_vector: null,
    reported_cvss_base_score: null,
    reported_cvss_source: null,
    source_first_seen_at: null,
    source_last_seen_at: null,
    observed_at: null,
    received_at: "2026-08-10T10:00:00Z",
    evidence_payload: { html: "<img src=x onerror=alert(1)>" },
    evidence_reference: "javascript:alert(1)",
    evidence_sha256: "a".repeat(64),
  };
}

describe("finding separation and evidence", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("uses distinct real endpoints for actionable and informational collections", async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL) =>
      jsonResponse({ items: [], next_cursor: null }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await listFindings(tenant.id, "actionable", {});
    await listFindings(tenant.id, "informational", {});
    const urls = fetchMock.mock.calls.map(([input]) => requestUrl(input));
    expect(urls[0]).toContain(`/tenants/${tenant.id}/findings?`);
    expect(urls[1]).toContain(`/tenants/${tenant.id}/informational-findings?`);
  });

  it.each([
    ["actionable", "findings", "findings/summary"],
    ["informational", "informational-findings", "informational-findings/summary"],
  ])("keeps the %s list fail-closed on a real service error", async (_kind, route, summaryRoute) => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.includes(`/${summaryRoute}`)) return jsonResponse(summary);
      if (url.includes(`/${route}?`)) return jsonResponse({ detail: "Unavailable" }, 503);
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/${route}`);
    expect(await screen.findByText("No pudimos cargar este contenido")).toBeInTheDocument();
    expect(screen.queryByRole("table")).not.toBeInTheDocument();
  });

  it("loads actionable summary only from the actionable summary endpoint", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.includes("/findings/summary")) return jsonResponse(summary);
      if (url.includes(`/findings?`)) return jsonResponse({ items: [finding], next_cursor: null });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/findings`);
    expect(await screen.findByText("TLS vulnerable")).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Hallazgos accionables" })).toBeInTheDocument();
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("columnheader").map((header) => header.textContent)).toEqual([
      "Hallazgo",
      "Referencia",
      "Activo",
      "Exposición",
      "Actividad",
      "Severidad",
      "Estado",
    ]);
    expect(within(table).queryByRole("columnheader", { name: "Fuente" })).not.toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: "Referencia" })).toBeInTheDocument();
    expect(within(table).getByText("1 observación")).toBeInTheDocument();
    expect(within(table).getByText("Última observación: No reportada")).toBeInTheDocument();
    expect(within(table).getByText("Identificador fuente")).toBeInTheDocument();
    expect(within(table).getByText("Confirmada")).toBeInTheDocument();
    expect(within(table).getAllByText("Activo").length).toBeGreaterThan(1);
    expect(screen.getByRole("link", { name: "TLS vulnerable" })).toHaveAttribute(
      "href",
      `/tenants/${tenant.id}/findings/${finding.id}`,
    );
    expect(screen.getByRole("link", { name: "web-01.example.test" })).toHaveAttribute(
      "href",
      `/tenants/${tenant.id}/assets/${finding.asset.id}`,
    );
    expect(screen.getAllByText("Sin clasificar").length).toBeGreaterThan(0);
    expect(screen.queryByText("UNKNOWN")).not.toBeInTheDocument();
    expect(screen.getByLabelText("Fuente")).toBeInTheDocument();
    expect(screen.queryByText("UUID del activo")).not.toBeInTheDocument();
    expect(screen.queryByPlaceholderText("UUID del activo")).not.toBeInTheDocument();
    expect(fetchMock.mock.calls.map(([input]) => requestUrl(input)).some((url) => url.includes("informational-findings"))).toBe(false);
  });

  it("pluralizes activity for multiple observations", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.includes("/findings/summary")) return jsonResponse(summary);
      if (url.includes(`/findings?`)) {
        return jsonResponse({
          items: [{ ...finding, observation_count: 2 }],
          next_cursor: null,
        });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    renderApp(`/tenants/${tenant.id}/findings`);

    expect(await screen.findByText("2 observaciones")).toBeInTheDocument();
    expect(sourceCountLabel(1)).toBe("1 fuente");
    expect(sourceCountLabel(2)).toBe("2 fuentes");
    expect(contextCountLabel(1)).toBe("1 contexto");
    expect(contextCountLabel(2)).toBe("2 contextos");
  });

  it("applies actionable filters and order to both list and summary", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.includes("/findings/summary")) return jsonResponse(summary);
      if (url.includes("/findings?")) return jsonResponse({ items: [], next_cursor: null });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/findings`);
    const user = userEvent.setup();
    await screen.findByRole("heading", { name: "Hallazgos accionables" });
    await user.selectOptions(screen.getByLabelText("Severidad"), "HIGH");
    await user.selectOptions(screen.getByLabelText("Identidad"), "PROVISIONAL");
    await user.selectOptions(screen.getByLabelText("Orden"), "observation_count_desc");
    await user.type(screen.getByLabelText("Fuente"), "scanner");
    await user.click(screen.getByRole("button", { name: "Aplicar" }));
    await waitFor(() => {
      const urls = fetchMock.mock.calls.map(([input]) => requestUrl(input));
      expect(urls.some((url) => url.includes("technical_severity=HIGH") && url.includes("identity_status=PROVISIONAL") && url.includes("source_system=scanner") && url.includes("sort=observation_count_desc"))).toBe(true);
      expect(urls.some((url) => url.includes("findings/summary") && url.includes("technical_severity=HIGH") && url.includes("identity_status=PROVISIONAL"))).toBe(true);
    });
  });

  it("sends an opaque cursor unchanged and recovers when it is rejected", async () => {
    const opaqueCursor = "opaque.cursor-token_123";
    let rejected = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.includes("/findings/summary")) return jsonResponse(summary);
      if (url.includes(`cursor=${encodeURIComponent(opaqueCursor)}`)) {
        rejected = true;
        return jsonResponse({ detail: "Invalid request" }, 422);
      }
      if (url.includes("/findings?")) {
        return jsonResponse({ items: [finding], next_cursor: rejected ? null : opaqueCursor });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/findings`);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Siguiente" }));
    await waitFor(() => expect(rejected).toBe(true));
    await waitFor(() => expect(screen.getByText("TLS vulnerable")).toBeInTheDocument());
    expect(fetchMock.mock.calls.map(([input]) => requestUrl(input)).some((url) => url.includes(`cursor=${encodeURIComponent(opaqueCursor)}`))).toBe(true);
  });

  it("renders the tenant-wide informational summary without severity metrics", async () => {
    const informationalFinding = Object.fromEntries(
      Object.entries(finding).filter(([key]) => key !== "technical_severity"),
    );
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.includes("/informational-findings/summary")) {
        return jsonResponse({ total: 291, assets: 3, observations: 294, sources: 1 });
      }
      if (url.includes("/informational-findings?")) {
        return jsonResponse({
          items: [{ ...informationalFinding, finding_type: "INFORMATIONAL" }],
          next_cursor: null,
        });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    renderApp(`/tenants/${tenant.id}/informational-findings`);

    expect(await screen.findByLabelText("Resumen informativos")).toHaveTextContent(
      "Total informativos291Activos canónicos3Observaciones publicadas294Fuentes observadoras1",
    );
    expect(screen.getByText("Evidencia técnica y contexto conservados que no requieren una acción de remediación.")).toBeInTheDocument();
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("columnheader").map((header) => header.textContent)).toEqual([
      "Hallazgo",
      "Referencia",
      "Activo",
      "Exposición",
      "Actividad",
      "Estado",
    ]);
    expect(within(table).getByText("100")).toBeInTheDocument();
    expect(within(table).getByText("Identificador fuente")).toBeInTheDocument();
    expect(within(table).getByRole("link", { name: "web-01.example.test" })).toHaveAttribute(
      "href",
      `/tenants/${tenant.id}/assets/${finding.asset.id}`,
    );
    expect(screen.getByLabelText("Estado de identidad")).toBeInTheDocument();
    expect(screen.getByLabelText("Estado del registro")).toBeInTheDocument();
    expect(screen.getByLabelText("Orden")).toHaveValue("last_observed_desc");
    expect(screen.getByText("Filtros secundarios")).toBeInTheDocument();
    expect(screen.queryByLabelText("Severidad")).not.toBeInTheDocument();
    expect(screen.queryByText("Crítica")).not.toBeInTheDocument();
    expect(screen.queryByText("Alta")).not.toBeInTheDocument();
    expect(screen.queryByText("Media")).not.toBeInTheDocument();
    expect(screen.queryByText("Baja")).not.toBeInTheDocument();
    expect(screen.queryByText(/CVSS/i)).not.toBeInTheDocument();
  });

  it("applies the same informational filters to list and summary", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.includes("/informational-findings/summary")) {
        return jsonResponse({ total: 0, assets: 0, observations: 0, sources: 0 });
      }
      if (url.includes("/informational-findings?")) {
        return jsonResponse({ items: [], next_cursor: null });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/informational-findings`);
    const user = userEvent.setup();
    await screen.findByRole("heading", { name: "Hallazgos informativos" });
    await user.type(screen.getByLabelText("Buscar"), "banner");
    await user.type(screen.getByLabelText("Fuente"), "TEST_SCANNER");
    await user.selectOptions(screen.getByLabelText("Estado de identidad"), "PROVISIONAL");
    await user.selectOptions(screen.getByLabelText("Estado del registro"), "ARCHIVED");
    await user.selectOptions(screen.getByLabelText("Orden"), "observation_count_desc");
    await user.click(screen.getByText("Filtros secundarios"));
    await user.type(screen.getByLabelText("Ambiente"), "production");
    await user.type(screen.getByLabelText("Ubicación"), "quito");
    await user.click(screen.getByLabelText("Incluir activos archivados"));
    await user.click(screen.getByRole("button", { name: "Aplicar" }));
    await waitFor(() => {
      const filtered = fetchMock.mock.calls
        .map(([input]) => requestUrl(input))
        .filter((url) => url.includes("informational-findings"));
      expect(filtered.some((url) => url.includes("search=banner") && url.includes("source_system=TEST_SCANNER") && url.includes("identity_status=PROVISIONAL") && url.includes("record_status=ARCHIVED") && url.includes("sort=observation_count_desc") && url.includes("environment=production") && url.includes("location=quito") && url.includes("include_archived_assets=true"))).toBe(true);
      expect(filtered.some((url) => url.includes("/summary?") && url.includes("search=banner") && url.includes("record_status=ARCHIVED"))).toBe(true);
    });
  });

  it("keeps informational detail free of actionable severity presentation", async () => {
    const baseFinding = Object.fromEntries(
      Object.entries(finding).filter(([key]) => key !== "technical_severity"),
    );
    const informationalFinding = {
      ...baseFinding,
      finding_type: "INFORMATIONAL" as const,
      asset: { ...finding.asset, criticality: null },
      sources: [{ ...finding.sources[0], source_system: "TENABLE_NESSUS_CSV", source_namespace: "tenable-final" }],
      exposures: [{ ...finding.exposures[0], sources: ["TENABLE_NESSUS_CSV:tenable-final"] }],
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.endsWith(`/informational-findings/${finding.id}`)) {
        return jsonResponse(informationalFinding);
      }
      if (url.endsWith(`/informational-findings/${finding.id}/observations?limit=50`)) {
        return jsonResponse({ items: [observation()], next_cursor: null });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/informational-findings/${finding.id}`);
    const user = userEvent.setup();

    expect((await screen.findAllByText("Informativo")).length).toBeGreaterThan(0);
    expect(screen.getByRole("heading", { name: "Activo relacionado" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Resumen temporal" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Contexto técnico observado" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Fuente y trazabilidad" })).toBeInTheDocument();
    expect(screen.getByText("Sin clasificar")).toBeInTheDocument();
    expect(screen.getAllByText("Tenable / Nessus CSV").length).toBeGreaterThan(0);
    expect(screen.queryByText(/Asset UUID/)).not.toBeInTheDocument();
    expect(screen.queryByText(/CVSS/i)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Cargar evidencia" }));
    expect(await screen.findByText("TENABLE_NESSUS_CSV")).toBeInTheDocument();
  });

  it("does not request or expose evidence without the evidence capability", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse({ tenant, capabilities: ["vulnerabilities.read"] });
      if (url.endsWith(`/findings/${finding.id}`)) return jsonResponse(finding);
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/findings/${finding.id}`);
    expect(await screen.findByText("TLS vulnerable")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Cargar evidencia" })).not.toBeInTheDocument();
    expect(fetchMock.mock.calls.map(([input]) => requestUrl(input)).some((url) => url.endsWith("/observations"))).toBe(false);
  });

  it("renders evidence as escaped text and keeps references inactive", async () => {
    const actionableDetail = {
      ...finding,
      asset: { ...finding.asset, criticality: null },
      sources: [
        {
          ...finding.sources[0],
          source_system: "TENABLE_NESSUS_CSV",
          source_namespace: "tenable-final",
        },
      ],
      exposures: [
        {
          ...finding.exposures[0],
          sources: ["TENABLE_NESSUS_CSV:tenable-final"],
        },
      ],
      references: [
        {
          identifier_type: "CVE",
          namespace: "CVE",
          raw_value: "CVE-2026-0001",
          normalized_value: "CVE-2026-0001",
          match_status: "MATCHED",
          vulnerability_id: "00000000-0000-7000-8000-000000000060",
        },
      ],
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.endsWith(`/findings/${finding.id}`)) return jsonResponse(actionableDetail);
      if (url.endsWith(`/findings/${finding.id}/observations?limit=50`)) {
        return jsonResponse({ items: [observation()], next_cursor: null });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/findings/${finding.id}`);
    const user = userEvent.setup();
    expect(await screen.findByText("HALLAZGO ACCIONABLE")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Ver activo" })).toHaveAttribute(
      "href",
      `/tenants/${tenant.id}/assets/${finding.asset.id}`,
    );
    expect(screen.getByText("1 observación · 1 fuente")).toBeInTheDocument();
    expect(screen.getByText("1 contexto")).toBeInTheDocument();
    const assetSection = screen.getByRole("heading", { name: "Activo afectado" }).closest("section");
    expect(assetSection).not.toBeNull();
    expect(within(assetSection as HTMLElement).getByText("Sin clasificar")).toBeInTheDocument();
    expect(screen.getByText(/scanner\.plugin · Sin coincidencia/)).toBeInTheDocument();
    expect(screen.getByText(/CVE · Con coincidencia/)).toBeInTheDocument();
    expect(screen.queryByText(/UNMATCHED/)).not.toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Fuente y trazabilidad" })).toBeInTheDocument();
    expect(screen.getAllByText("Tenable / Nessus CSV").length).toBeGreaterThan(0);
    expect(screen.getAllByRole("columnheader", { name: "Observaciones" }).length).toBeGreaterThan(0);
    expect(screen.queryByRole("columnheader", { name: "Observations" })).not.toBeInTheDocument();
    await user.click(await screen.findByRole("button", { name: "Cargar evidencia" }));
    expect((await screen.findAllByText("Tenable / Nessus CSV")).length).toBeGreaterThan(1);
    expect(await screen.findByText(/<img src=x onerror=alert\(1\)>/)).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
    expect(screen.queryByRole("link", { name: "javascript:alert(1)" })).not.toBeInTheDocument();
    expect(screen.getByText(/javascript:alert\(1\)/)).toBeInTheDocument();
  });

  it("has no functional imports route", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ detail: "Authentication required" }, 401)));
    renderApp("/imports");
    expect(await screen.findByRole("heading", { name: "No encontrado o no disponible" })).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText(/subir archivo/i)).not.toBeInTheDocument());
  });
});
