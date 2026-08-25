import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { jsonResponse, principal, renderApp, requestUrl, tenant } from "../test/test-utils";

const asset = {
  id: "00000000-0000-7000-8000-000000000030",
  asset_type: "HOST",
  display_name: "web-01",
  environment: "production",
  location: null,
  status: "ACTIVE",
  confidentiality: null,
  integrity: null,
  availability: null,
  criticality_level: null,
  created_at: "2026-08-10T10:00:00Z",
  updated_at: "2026-08-10T10:00:00Z",
  archived_at: null,
  archive_reason: null,
  version_no: 1,
  identifiers: [],
  actionable_count: 7,
  informational_count: 0,
  observation_count: 8,
  first_observed_at: "2026-08-10T10:00:00Z",
  last_observed_at: "2026-08-11T10:00:00Z",
  exposure_count: 6,
  port_exposure_count: 5,
  portless_exposure_count: 1,
  portless_exposure_observation_count: 2,
  missing_network_context_count: 0,
  exposures: [
    { protocol: "tcp", port: 22, service: null, source_system: "TEST", source_namespace: "test", first_observed_at: "2026-08-10T10:00:00Z", last_observed_at: "2026-08-11T10:00:00Z", observation_count: 1, finding_count: 1 },
    { protocol: "tcp", port: 80, service: null, source_system: "TEST", source_namespace: "test", first_observed_at: "2026-08-10T10:00:00Z", last_observed_at: "2026-08-11T10:00:00Z", observation_count: 2, finding_count: 1 },
    { protocol: "tcp", port: 443, service: null, source_system: "TEST", source_namespace: "test", first_observed_at: "2026-08-10T10:00:00Z", last_observed_at: "2026-08-11T10:00:00Z", observation_count: 1, finding_count: 1 },
    { protocol: "tcp", port: 8080, service: null, source_system: "TEST", source_namespace: "test", first_observed_at: "2026-08-10T10:00:00Z", last_observed_at: "2026-08-11T10:00:00Z", observation_count: 1, finding_count: 1 },
    { protocol: "tcp", port: 8081, service: null, source_system: "TEST", source_namespace: "test", first_observed_at: "2026-08-10T10:00:00Z", last_observed_at: "2026-08-11T10:00:00Z", observation_count: 1, finding_count: 1 },
    { protocol: "tcp", port: null, service: null, source_system: "TEST", source_namespace: "test", first_observed_at: "2026-08-10T10:00:00Z", last_observed_at: "2026-08-11T10:00:00Z", observation_count: 2, finding_count: 2 },
  ],
  sources: [{ source_system: "TEST", source_namespace: "test", first_observed_at: "2026-08-10T10:00:00Z", last_observed_at: "2026-08-11T10:00:00Z", import_count: 1 }],
  recent_observations: [
    {
      id: "00000000-0000-7000-8000-000000000041",
      observed_at: "2026-08-12T10:41:00Z",
      source_system: "GREENBONE_GVM_XML",
      source_namespace: "greenbone-production",
      finding_id: "00000000-0000-7000-8000-000000000051",
      finding_title: "phpMyAdmin error.php Cross Site Scripting Vulnerability",
      finding_type: "ACTIONABLE",
      finding_severity: "MEDIUM",
      service_port: 443,
      service_protocol: "tcp",
      source_occurrence_id: "8893e28e-068b-4d52-9270-938f9c3952e6",
      evidence_reference: "greenbone-report:a-very-long-artifact-reference:result:8893e28e-068b-4d52-9270-938f9c3952e6",
    },
    {
      id: "00000000-0000-7000-8000-000000000042",
      observed_at: "2026-08-12T10:40:00Z",
      source_system: "GREENBONE_GVM_XML",
      source_namespace: "greenbone-production",
      finding_id: null,
      finding_title: null,
      finding_type: null,
      finding_severity: null,
      service_port: null,
      service_protocol: null,
      source_occurrence_id: "unresolved-occurrence-without-finding",
      evidence_reference: "greenbone-report:unresolved:result:long-reference-without-finding",
    },
  ],
  imports: [],
};

function baseFetch(assetHandler: (url: string) => Response | Promise<Response>) {
  return vi.fn(async (input: RequestInfo | URL) => {
    const url = requestUrl(input);
    if (url.endsWith("/auth/me")) return jsonResponse(principal);
    if (url.endsWith("/access")) return jsonResponse({ tenant, capabilities: ["assets.read"] });
    if (url.includes(`/tenants/${tenant.id}/assets`)) return assetHandler(url);
    throw new Error(`Unexpected request: ${url}`);
  });
}

describe("assets", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("renders null criticality as Sin clasificar", async () => {
    vi.stubGlobal("fetch", baseFetch(() => jsonResponse({ items: [asset], next_cursor: null })));
    renderApp(`/tenants/${tenant.id}/assets`);
    expect(await screen.findByText("Sin clasificar")).toBeInTheDocument();
  });

  it("renders understandable counts, exposure and active status", async () => {
    vi.stubGlobal("fetch", baseFetch(() => jsonResponse({ items: [asset], next_cursor: null })));
    renderApp(`/tenants/${tenant.id}/assets`);
    expect(await screen.findByText("5 puertos")).toBeInTheDocument();
    expect(screen.getByText("1 exposición sin puerto · 2 observaciones")).toBeInTheDocument();
    expect(screen.queryByText(/0 observaciones sin puerto ni protocolo/)).not.toBeInTheDocument();
    expect(screen.queryByText("6 exposiciones")).not.toBeInTheDocument();
    expect(screen.getByText("Accionables: 7")).toBeInTheDocument();
    expect(screen.getByText("Informativos: 0")).toBeInTheDocument();
    expect(screen.getAllByText("Activo").length).toBeGreaterThan(0);
  });

  it("renders protocol and port when the optional service is absent", async () => {
    vi.stubGlobal("fetch", baseFetch(() => jsonResponse(asset)));
    renderApp(`/tenants/${tenant.id}/assets/${asset.id}`);
    expect(await screen.findByText("Servicios y exposición observada")).toBeInTheDocument();
    expect(screen.getByText("tcp · 80")).toBeInTheDocument();
    expect(screen.getAllByText("tcp · 443").length).toBeGreaterThan(0);
    expect(screen.getByText("tcp · Puerto no reportado")).toBeInTheDocument();
    expect(screen.getByText("TEST / test · 2 observaciones · 2 findings")).toBeInTheDocument();
    expect(screen.queryByText(/0 observaciones sin puerto ni protocolo/)).not.toBeInTheDocument();
    expect(screen.getByText(/1 importación/)).toBeInTheDocument();
    expect(screen.queryByText("No existen puertos o protocolos reportados.")).not.toBeInTheDocument();
  });

  it("shows observations with neither port nor protocol only when present", async () => {
    const withoutNetworkContext = {
      ...asset,
      exposure_count: 0,
      port_exposure_count: 0,
      portless_exposure_count: 0,
      portless_exposure_observation_count: 0,
      missing_network_context_count: 2,
      exposures: [],
    };
    vi.stubGlobal("fetch", baseFetch(() => jsonResponse({ items: [withoutNetworkContext], next_cursor: null })));
    renderApp(`/tenants/${tenant.id}/assets`);
    expect(await screen.findByText("0 puertos")).toBeInTheDocument();
    expect(screen.getByText("2 observaciones sin puerto ni protocolo")).toBeInTheDocument();
    expect(screen.queryByText(/exposiciones sin puerto/)).not.toBeInTheDocument();
  });

  it("renders CIA unknown values without exposing UNKNOWN", async () => {
    vi.stubGlobal("fetch", baseFetch(() => jsonResponse(asset)));
    renderApp(`/tenants/${tenant.id}/assets/${asset.id}`);
    expect((await screen.findAllByText("Sin clasificar")).length).toBeGreaterThanOrEqual(4);
    expect(screen.queryByText("UNKNOWN")).not.toBeInTheDocument();
  });

  it("identifies and links each recent observation to its own finding", async () => {
    vi.stubGlobal("fetch", baseFetch(() => jsonResponse(asset)));
    renderApp(`/tenants/${tenant.id}/assets/${asset.id}`);
    expect(await screen.findByText("phpMyAdmin error.php Cross Site Scripting Vulnerability")).toBeInTheDocument();
    expect(screen.getByText("Accionable · Severidad Media")).toBeInTheDocument();
    const links = screen.getAllByRole("link", { name: "Abrir finding" });
    expect(links).toHaveLength(1);
    expect(links[0]).toHaveAttribute(
      "href",
      `/tenants/${tenant.id}/findings/00000000-0000-7000-8000-000000000051`,
    );
    expect(screen.getByText("Finding no asociado")).toBeInTheDocument();
    expect(screen.getByText(/Ocurrencia: 8893e28e-068b-4d52-9270-938f9c3952e6/)).toBeInTheDocument();
    expect(screen.getByText(/Referencia: greenbone-report:a-very-long-artifact-reference/)).toBeInTheDocument();
    expect(screen.getByText("Puerto/protocolo no reportado")).toBeInTheDocument();
  });

  it("passes an opaque cursor unchanged as a query value", async () => {
    const opaque = "eyJpZCI6ICJhL2IrPSJ9";
    let assetCalls = 0;
    const fetchMock = baseFetch(() => {
      assetCalls += 1;
      return jsonResponse({ items: [asset], next_cursor: assetCalls === 1 ? opaque : null });
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/assets`);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Siguiente" }));
    await waitFor(() => expect(assetCalls).toBe(2));
    const secondAssetUrl = fetchMock.mock.calls
      .map(([input]) => requestUrl(input))
      .filter((url) => url.includes(`/tenants/${tenant.id}/assets`))[1];
    expect(new URL(secondAssetUrl ?? "", "https://localhost").searchParams.get("cursor")).toBe(opaque);
  });

  it("shows a controlled reset action for an invalid cursor", async () => {
    let assetCalls = 0;
    const fetchMock = baseFetch(() => {
      assetCalls += 1;
      return assetCalls === 1
        ? jsonResponse({ items: [asset], next_cursor: "opaque" })
        : jsonResponse({ detail: "Invalid request" }, 422);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/assets`);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Siguiente" }));
    expect(await screen.findByRole("button", { name: "Limpiar filtros y volver a intentar" })).toBeInTheDocument();
  });
});
