import { useState } from "react";
import { Link, Outlet, useNavigate } from "react-router-dom";

import { useAuth } from "../auth/useAuth";
import { ErrorState } from "../components/ErrorState";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { Sidebar } from "./Sidebar";

export function AppLayout() {
  const auth = useAuth();
  const { access } = useTenantAccess();
  const navigate = useNavigate();
  const [error, setError] = useState<unknown>(null);

  async function logout() {
    setError(null);
    try {
      await auth.logout();
      navigate("/login", { replace: true });
    } catch (nextError) {
      setError(nextError);
    }
  }

  return (
    <div className="app-shell">
      <Sidebar />
      <div className="app-main">
        <header className="topbar">
          <div>
            <span className="topbar-label">Cliente actual</span>
            <strong>{access?.tenant.display_name}</strong>
          </div>
          <div className="topbar-actions">
            <Link className="button ghost" to="/tenants">Cambiar cliente</Link>
            <span className="principal-name">{auth.principal?.display_name ?? auth.principal?.email}</span>
            <button type="button" className="button ghost" onClick={() => void logout()}>Salir</button>
          </div>
        </header>
        {error ? <div className="layout-alert"><ErrorState error={error} compact /></div> : null}
        <div className="page"><Outlet /></div>
      </div>
    </div>
  );
}
