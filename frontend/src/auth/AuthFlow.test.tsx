import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { emptyResponse, jsonResponse, principal, renderApp, requestUrl } from "../test/test-utils";

describe("authentication flows", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("login 204 refreshes /me and navigates to the portal", async () => {
    let meCalls = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) {
        meCalls += 1;
        return meCalls === 1 ? jsonResponse({ detail: "Authentication required" }, 401) : jsonResponse(principal);
      }
      if (url.endsWith("/auth/login")) return emptyResponse();
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp("/login");

    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Correo electrónico"), "owner@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "secret");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));

    expect(await screen.findByRole("heading", { name: "Bienvenido, Diego" })).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.some(([input]) => requestUrl(input).endsWith("/tenants")),
    ).toBe(false);
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/v1/auth/login",
      expect.objectContaining({ method: "POST", credentials: "include" }),
    );
  });

  it("login 200 sends the restricted session to password remediation", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse({ detail: "Authentication required" }, 401);
      if (url.endsWith("/auth/login")) return jsonResponse({ state: "CREDENTIAL_REMEDIATION_REQUIRED" });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp("/login");
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Correo electrónico"), "owner@example.com");
    await user.type(screen.getByLabelText("Contraseña"), "secret");
    await user.click(screen.getByRole("button", { name: "Ingresar" }));
    expect(await screen.findByRole("heading", { name: "Actualiza tu contraseña" })).toBeInTheDocument();
  });

  it("a /me 401 sends a protected route to login", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ detail: "Authentication required" }, 401)));
    renderApp("/tenants");
    expect(await screen.findByRole("heading", { name: "Inicia sesión" })).toBeInTheDocument();
  });

  it("redirects an authenticated user from login to the portal", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse(principal)));
    renderApp("/login");
    expect(await screen.findByRole("heading", { name: "Bienvenido, Diego" })).toBeInTheDocument();
  });

  it("password remediation sends CSRF and a generated correlation ID", async () => {
    document.cookie = "__Host-vulnplatform_csrf=csrf-remediation; Path=/; Secure";
    const correlationId = "00000000-0000-4000-8000-000000000099";
    vi.spyOn(crypto, "randomUUID").mockReturnValue(correlationId);
    let meCalls = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) {
        meCalls += 1;
        return meCalls === 1
          ? jsonResponse({ detail: "Credential remediation required", code: "CREDENTIAL_REMEDIATION_REQUIRED" }, 403)
          : jsonResponse(principal);
      }
      if (url.endsWith("/auth/password/remediate")) return emptyResponse();
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp("/password-remediation");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Contraseña actual"), "old-secret");
    await user.type(screen.getByLabelText("Nueva contraseña"), "new-secret");
    await user.click(screen.getByRole("button", { name: "Actualizar credencial" }));
    expect(await screen.findByRole("heading", { name: "Bienvenido, Diego" })).toBeInTheDocument();

    const call = fetchMock.mock.calls.find(([input]) => requestUrl(input).endsWith("/auth/password/remediate"));
    expect(call).toBeDefined();
    const headers = new Headers(call?.[1]?.headers);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-remediation");
    expect(headers.get("X-Correlation-ID")).toBe(correlationId);
  });

  it("logout sends only the readable CSRF token", async () => {
    document.cookie = "__Host-vulnplatform_csrf=csrf-test; Path=/; Secure";
    const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/tenants")) return jsonResponse({ items: [] });
      if (url.endsWith("/auth/logout")) return emptyResponse();
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp("/tenants");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Cerrar sesión" }));
    await screen.findByRole("heading", { name: "Inicia sesión" });

    const logoutCall = fetchMock.mock.calls.find(([input]) => requestUrl(input).endsWith("/auth/logout"));
    expect(logoutCall).toBeDefined();
    const headers = new Headers(logoutCall?.[1]?.headers);
    expect(headers.get("X-CSRF-Token")).toBe("csrf-test");
    expect(headers.get("X-Correlation-ID")).toBeNull();
    await waitFor(() => expect(screen.queryByText("Sin clientes accesibles")).not.toBeInTheDocument());
  });

  it("uses TIVM branding on the login surface", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => jsonResponse({ detail: "Authentication required" }, 401)));
    renderApp("/login");
    expect(await screen.findByText("TIVM CORE V2")).toBeInTheDocument();
    expect(screen.queryByText(/VULNPLATFORM/i)).not.toBeInTheDocument();
  });
});
