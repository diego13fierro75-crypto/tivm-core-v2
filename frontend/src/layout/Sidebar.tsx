import { NavLink } from "react-router-dom";

import { useTenantAccess } from "../tenants/useTenantAccess";

export function Sidebar() {
  const { tenantId, hasCapability } = useTenantAccess();
  const base = `/tenants/${tenantId}`;
  const links = [
    { to: "/portal", label: "Portal", show: true, icon: "⌂" },
    { to: `${base}/dashboard`, label: "Resumen", show: true, icon: "▦" },
    { to: `${base}/assets`, label: "Activos", show: hasCapability("assets.read"), icon: "◇" },
    {
      to: `${base}/imports/new`,
      label: "Importar archivo",
      show: hasCapability("imports.upload"),
      icon: "+",
    },
    {
      to: `${base}/imports`,
      label: "Reportes importados",
      show: hasCapability("imports.read"),
      icon: "⇩",
    },
    {
      to: `${base}/sources`,
      label: "Fuentes",
      show: hasCapability("imports.read"),
      icon: "◎",
    },
    {
      to: `${base}/findings`,
      label: "Accionables",
      show: hasCapability("vulnerabilities.read"),
      icon: "!",
    },
    {
      to: `${base}/informational-findings`,
      label: "Informativos",
      show: hasCapability("vulnerabilities.read"),
      icon: "i",
    },
    {
      to: `${base}/observations`,
      label: "Cuarentena",
      show: hasCapability("vulnerabilities.evidence.read"),
      icon: "◌",
    },
  ];

  return (
    <aside className="sidebar">
      <div className="brand"><span className="brand-mark small">T</span><span>TIVM CORE V2</span></div>
      <nav aria-label="Navegación principal">
        {links.filter((item) => item.show).map((item) => (
          <NavLink key={item.to} to={item.to} end={item.to === `${base}/imports`} className={({ isActive }) => isActive ? "nav-link active" : "nav-link"}>
            <span className="nav-icon" aria-hidden="true">{item.icon}</span>{item.label}
          </NavLink>
        ))}
      </nav>
      <div className="sidebar-foot"><span className="status-dot" />Core v2 conectado</div>
    </aside>
  );
}
