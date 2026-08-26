import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { MemoryRouter } from "react-router-dom";

import { tenant } from "../test/test-utils";
import { TenantContext, type TenantContextValue } from "../tenants/tenant-context";
import { Sidebar } from "./Sidebar";

const allCapabilities = [
  "assets.read",
  "imports.upload",
  "imports.read",
  "vulnerabilities.read",
  "vulnerabilities.evidence.read",
];

function contextValue(tenantId: string, capabilities: string[]): TenantContextValue {
  const values = new Set(capabilities);
  return {
    tenantId,
    access: null,
    capabilities: values,
    loading: false,
    error: null,
    hasCapability: (code) => values.has(code),
  };
}

function renderSidebar(path: string, capabilities = allCapabilities, tenantId = tenant.id) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <TenantContext.Provider value={contextValue(tenantId, capabilities)}>
        <Sidebar />
      </TenantContext.Provider>
    </MemoryRouter>,
  );
}

describe("Sidebar Resultados técnicos", () => {
  it("muestra el grupo con al menos un hijo autorizado y lo oculta sin hijos", () => {
    const first = renderSidebar(`/tenants/${tenant.id}/dashboard`, ["vulnerabilities.evidence.read"]);
    expect(screen.getByRole("button", { name: "Resultados técnicos" })).toBeInTheDocument();
    first.unmount();
    renderSidebar(`/tenants/${tenant.id}/dashboard`, ["assets.read"]);
    expect(screen.queryByRole("button", { name: "Resultados técnicos" })).not.toBeInTheDocument();
  });

  it("conserva la visibilidad individual de cada hijo", async () => {
    renderSidebar(`/tenants/${tenant.id}/dashboard`, ["vulnerabilities.evidence.read"]);
    await userEvent.click(screen.getByRole("button", { name: "Resultados técnicos" }));
    expect(screen.getByRole("link", { name: "Cuarentena" })).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Accionables" })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Informativos" })).not.toBeInTheDocument();
  });

  it("expande y contrae con botón, teclado y aria-expanded sin cambiar la URL", async () => {
    const path = `/tenants/${tenant.id}/dashboard`;
    renderSidebar(path);
    const user = userEvent.setup();
    const toggle = screen.getByRole("button", { name: "Resultados técnicos" });
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("link", { name: "Accionables" })).not.toBeInTheDocument();
    await user.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(screen.getByRole("link", { name: "Accionables" })).toBeInTheDocument();
    toggle.focus();
    await user.keyboard("{Enter}");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
  });

  it.each([
    ["Accionables", `/tenants/${tenant.id}/findings`],
    ["Accionables", `/tenants/${tenant.id}/findings/finding-1`],
    ["Informativos", `/tenants/${tenant.id}/informational-findings`],
    ["Informativos", `/tenants/${tenant.id}/informational-findings/finding-2`],
    ["Cuarentena", `/tenants/${tenant.id}/observations`],
    ["Cuarentena", `/tenants/${tenant.id}/observations/observation/record-3`],
  ])("abre automáticamente y activa %s en %s", (label, path) => {
    renderSidebar(path);
    const toggle = screen.getByRole("button", { name: "Resultados técnicos" });
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(toggle).toHaveClass("active");
    expect(screen.getByRole("link", { name: label })).toHaveClass("active");
  });

  it("no confunde Accionables con Informativos", () => {
    renderSidebar(`/tenants/${tenant.id}/informational-findings/finding-2`);
    expect(screen.getByRole("link", { name: "Informativos" })).toHaveClass("active");
    expect(screen.getByRole("link", { name: "Accionables" })).not.toHaveClass("active");
  });

  it("mantiene activo el padre si se contrae dentro de una ruta hija", async () => {
    renderSidebar(`/tenants/${tenant.id}/findings/finding-1`);
    const toggle = screen.getByRole("button", { name: "Resultados técnicos" });
    await userEvent.click(toggle);
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(toggle).toHaveClass("active");
    expect(screen.queryByRole("link", { name: "Accionables" })).not.toBeInTheDocument();
  });

  it("mantiene rutas tenant-aware, capacidades por hijo y ausencia de duplicados", async () => {
    renderSidebar(`/tenants/${tenant.id}/dashboard`);
    await userEvent.click(screen.getByRole("button", { name: "Resultados técnicos" }));
    const group = screen.getByRole("group", { name: "Resultados técnicos" });
    expect(within(group).getByRole("link", { name: "Accionables" })).toHaveAttribute("href", `/tenants/${tenant.id}/findings`);
    expect(within(group).getByRole("link", { name: "Informativos" })).toHaveAttribute("href", `/tenants/${tenant.id}/informational-findings`);
    expect(within(group).getByRole("link", { name: "Cuarentena" })).toHaveAttribute("href", `/tenants/${tenant.id}/observations`);
    expect(screen.getAllByRole("link", { name: "Accionables" })).toHaveLength(1);
    expect(screen.getAllByRole("link", { name: "Informativos" })).toHaveLength(1);
    expect(screen.getAllByRole("link", { name: "Cuarentena" })).toHaveLength(1);
  });

  it("actualiza los enlaces cuando cambia el tenant", async () => {
    const secondTenant = "00000000-0000-7000-8000-000000000099";
    const view = renderSidebar(`/tenants/${tenant.id}/dashboard`);
    view.rerender(
      <MemoryRouter initialEntries={[`/tenants/${tenant.id}/dashboard`]}>
        <TenantContext.Provider value={contextValue(secondTenant, allCapabilities)}>
          <Sidebar />
        </TenantContext.Provider>
      </MemoryRouter>,
    );
    await userEvent.click(screen.getByRole("button", { name: "Resultados técnicos" }));
    expect(screen.getByRole("link", { name: "Accionables" })).toHaveAttribute("href", `/tenants/${secondTenant}/findings`);
    expect(screen.getByRole("link", { name: "Informativos" })).toHaveAttribute("href", `/tenants/${secondTenant}/informational-findings`);
    expect(screen.getByRole("link", { name: "Cuarentena" })).toHaveAttribute("href", `/tenants/${secondTenant}/observations`);
  });

  it("conserva el orden y las rutas del resto de la navegación", () => {
    renderSidebar(`/tenants/${tenant.id}/dashboard`);
    const nav = screen.getByRole("navigation", { name: "Navegación principal" });
    expect(within(nav).getByRole("link", { name: "Portal" })).toHaveAttribute("href", "/portal");
    expect(within(nav).getByRole("link", { name: "Resumen" })).toHaveAttribute("href", `/tenants/${tenant.id}/dashboard`);
    expect(within(nav).getByRole("link", { name: "Activos" })).toHaveAttribute("href", `/tenants/${tenant.id}/assets`);
    expect(within(nav).getByRole("link", { name: "Importar archivo" })).toHaveAttribute("href", `/tenants/${tenant.id}/imports/new`);
    expect(within(nav).getByRole("link", { name: "Reportes importados" })).toHaveAttribute("href", `/tenants/${tenant.id}/imports`);
    expect(nav.textContent).toMatch(/Portal.*Resumen.*Activos.*Importar archivo.*Reportes importados.*Resultados técnicos/);
    expect(screen.getByText("Core v2 conectado")).toBeInTheDocument();
  });
});
