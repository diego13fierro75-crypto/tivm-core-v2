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
