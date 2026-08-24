import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { listFindings } from "./api";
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
    source_system: "scanner",
    source_namespace: "scanner.local",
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

  it("loads actionable summary only from the actionable summary endpoint", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.endsWith("/findings/summary")) return jsonResponse(summary);
      if (url.includes(`/findings?`)) return jsonResponse({ items: [finding], next_cursor: null });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/findings`);
    expect(await screen.findByText("TLS vulnerable")).toBeInTheDocument();
    expect(screen.getAllByText("UNKNOWN").length).toBeGreaterThan(0);
    expect(fetchMock.mock.calls.map(([input]) => requestUrl(input)).some((url) => url.includes("informational-findings"))).toBe(false);
  });

  it("renders the tenant-wide informational summary without severity metrics", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.includes("/informational-findings/summary")) {
        return jsonResponse({ total: 291, assets: 3, sources: 1 });
      }
      if (url.includes("/informational-findings?")) {
        return jsonResponse({ items: [], next_cursor: null });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    renderApp(`/tenants/${tenant.id}/informational-findings`);

    expect(await screen.findByLabelText("Resumen informativos")).toHaveTextContent(
      "Total informativos291Activos3Fuentes1",
    );
    expect(screen.queryByText("Crítica")).not.toBeInTheDocument();
    expect(screen.queryByText("Alta")).not.toBeInTheDocument();
    expect(screen.queryByText("Media")).not.toBeInTheDocument();
    expect(screen.queryByText("Baja")).not.toBeInTheDocument();
    expect(screen.queryByText(/CVSS/i)).not.toBeInTheDocument();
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
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse(access);
      if (url.endsWith(`/findings/${finding.id}`)) return jsonResponse(finding);
      if (url.endsWith(`/findings/${finding.id}/observations?limit=50`)) {
        return jsonResponse({ items: [observation()], next_cursor: null });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/findings/${finding.id}`);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Cargar evidencia" }));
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
