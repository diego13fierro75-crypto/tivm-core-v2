import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { jsonResponse, principal, renderApp, requestUrl } from "../test/test-utils";

describe("initial portal", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("welcomes the principal and enters assigned clients without tenant-scoped calls", async () => {
    const demoTenant = {
      id: "00000000-0000-7000-8000-000000000012",
      slug: "demo",
      display_name: "Cliente Demo",
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) {
        return jsonResponse({ ...principal, display_name: "Diego Fierro" });
      }
      if (url.endsWith("/tenants")) return jsonResponse({ items: [demoTenant] });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp("/portal");

    expect(await screen.findByRole("heading", { name: "Bienvenido, Diego Fierro" })).toBeInTheDocument();
    const clients = screen.getByRole("link", { name: /Clientes asignados/ });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(requestUrl(fetchMock.mock.calls[0]?.[0] as RequestInfo)).toBe("/api/v1/auth/me");

    await userEvent.setup().click(clients);
    expect(await screen.findByText("Cliente Demo")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([input]) => requestUrl(input).includes("/tenants/") && requestUrl(input).endsWith("/access"))).toBe(false);
  });

  it("redirects an unauthenticated portal request to login", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ detail: "Authentication required" }, 401)));
    renderApp("/portal");
    expect(await screen.findByRole("heading", { name: "Inicia sesión" })).toBeInTheDocument();
  });
});
