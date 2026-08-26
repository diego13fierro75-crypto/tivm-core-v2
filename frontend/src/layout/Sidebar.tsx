import { useEffect, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";

import { useTenantAccess } from "../tenants/useTenantAccess";

export function Sidebar() {
  const { tenantId, hasCapability } = useTenantAccess();
  const { pathname } = useLocation();
  const base = `/tenants/${tenantId}`;
  const technicalLinks = [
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
  const visibleTechnicalLinks = technicalLinks.filter((item) => item.show);
  const activeTechnicalPath = technicalLinks.find((item) => isPathActive(pathname, item.to))?.to;
  const technicalActive = activeTechnicalPath !== undefined;
  const [technicalExpanded, setTechnicalExpanded] = useState(technicalActive);

  useEffect(() => {
    if (technicalActive) setTechnicalExpanded(true);
  }, [pathname, technicalActive]);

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
        {visibleTechnicalLinks.length > 0 ? (
          <div className={`nav-group${technicalActive ? " active" : ""}`}>
            <button
              type="button"
              className={`nav-group-toggle${technicalActive ? " active" : ""}`}
              aria-expanded={technicalExpanded}
              aria-controls="technical-results-links"
              onClick={() => setTechnicalExpanded((expanded) => !expanded)}
            >
              <span className="nav-icon" aria-hidden="true">⌁</span>
              <span className="nav-group-label">Resultados técnicos</span>
              <span className="nav-group-indicator" aria-hidden="true">
                {technicalExpanded ? "▾" : "▸"}
              </span>
            </button>
            {technicalExpanded ? (
              <div id="technical-results-links" className="nav-group-children" role="group" aria-label="Resultados técnicos">
                {visibleTechnicalLinks.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    className={isPathActive(pathname, item.to) ? "nav-link nav-child active" : "nav-link nav-child"}
                  >
                    <span className="nav-icon" aria-hidden="true">{item.icon}</span>{item.label}
                  </NavLink>
                ))}
              </div>
            ) : null}
          </div>
        ) : null}
      </nav>
      <div className="sidebar-foot"><span className="status-dot" />Core v2 conectado</div>
    </aside>
  );
}

function isPathActive(pathname: string, target: string) {
  return pathname === target || pathname.startsWith(`${target}/`);
}
