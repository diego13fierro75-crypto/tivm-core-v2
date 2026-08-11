import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter, Outlet, Route, Routes, useNavigate } from "react-router-dom";
import { render } from "@testing-library/react";

import { TenantProvider } from "./TenantProvider";
import { useTenantAccess } from "./useTenantAccess";
import {
  jsonResponse,
  principal,
  renderApp,
  renderStrictApp,
  requestUrl,
  tenant,
} from "../test/test-utils";

describe("tenant access", () => {
  beforeEach(() => vi.restoreAllMocks());

  it("renders the legitimate empty tenant state", async () => {
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => requestUrl(input).endsWith("/auth/me") ? jsonResponse(principal) : jsonResponse({ items: [] })));
    renderStrictApp("/tenants");
    expect(await screen.findByText("Sin clientes accesibles")).toBeInTheDocument();
  });

  it("renders Cliente Demo from the real { items: [...] } response shape", async () => {
    const demoTenant = {
      id: "00000000-0000-7000-8000-000000000012",
      slug: "demo",
      display_name: "Cliente Demo",
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/tenants")) return jsonResponse({ items: [demoTenant] });
      if (url.endsWith(`/tenants/${demoTenant.id}/access`)) {
        return jsonResponse({ tenant: demoTenant, capabilities: [] });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderStrictApp("/tenants");
    expect(await screen.findByText("Cliente Demo")).toBeInTheDocument();
    expect(screen.getByText("demo")).toBeInTheDocument();
    expect(screen.queryByText("Ocurrió un error inesperado.")).not.toBeInTheDocument();

    await userEvent.setup().click(screen.getByRole("link", { name: /Cliente Demo/ }));
    expect(await screen.findByRole("heading", { name: "Cliente Demo" })).toBeInTheDocument();
  });

  it("shows ErrorState for a real tenants 500 response", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL) =>
        requestUrl(input).endsWith("/auth/me")
          ? jsonResponse(principal)
          : jsonResponse({ detail: "Service failed" }, 500),
      ),
    );
    renderStrictApp("/tenants");
    expect(await screen.findByRole("heading", { name: "No pudimos cargar este contenido" })).toBeInTheDocument();
    expect(screen.getByText("Ocurrió un error inesperado.")).toBeInTheDocument();
  });

  it("returns to the selector when tenant access is uniformly 404", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse({ detail: "Not found" }, 404);
      if (url.endsWith("/tenants")) return jsonResponse({ items: [] });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/dashboard`);
    expect(await screen.findByRole("heading", { name: "Selecciona un cliente" })).toBeInTheDocument();
  });

  it("hides navigation for capabilities that are not effective", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) return jsonResponse({ tenant, capabilities: ["assets.read"] });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/dashboard`);
    expect(await screen.findByRole("link", { name: "Activos" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Accionables" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Cuarentena" })).not.toBeInTheDocument();
  });

  it("discards the old tenant response after a rapid tenant change", async () => {
    let resolveFirst: ((response: Response) => void) | undefined;
    const first = new Promise<Response>((resolve) => { resolveFirst = resolve; });
    const secondTenant = { ...tenant, id: "00000000-0000-7000-8000-000000000011", display_name: "Beta" };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.includes(tenant.id)) return first;
      if (url.includes(secondTenant.id)) return jsonResponse({ tenant: secondTenant, capabilities: [] });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);

    function Probe() {
      const access = useTenantAccess();
      const navigate = useNavigate();
      return <><button onClick={() => navigate(`/tenants/${secondTenant.id}`)}>Cambiar</button><output>{access.access?.tenant.display_name ?? "pendiente"}</output><Outlet /></>;
    }

    render(
      <MemoryRouter initialEntries={[`/tenants/${tenant.id}`]}>
        <Routes><Route path="/tenants/:tenantId" element={<TenantProvider />}><Route index element={<Probe />} /></Route></Routes>
      </MemoryRouter>,
    );
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Cambiar" }));
    expect(await screen.findByText("Beta")).toBeInTheDocument();
    resolveFirst?.(jsonResponse({ tenant, capabilities: [] }));
    await waitFor(() => expect(screen.queryByText("ACME")).not.toBeInTheDocument());
  });
});
