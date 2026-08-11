import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { apiGet } from "../api/client";
import type { TenantListResponse } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { ErrorState } from "../components/ErrorState";
import { useAuth } from "../auth/useAuth";

export function TenantListPage() {
  const auth = useAuth();
  const navigate = useNavigate();
  const [logoutError, setLogoutError] = useState<unknown>(null);
  const state = useApiResource(
    (signal) => apiGet<TenantListResponse>("/tenants", signal),
    [],
  );
  const tenants = state.data?.items ?? [];

  async function logout() {
    setLogoutError(null);
    try {
      await auth.logout();
      navigate("/login", { replace: true });
    } catch (nextError) {
      setLogoutError(nextError);
    }
  }

  return (
    <main className="tenant-picker">
      <header className="picker-header">
        <div>
          <p className="eyebrow">TIVM CORE V2</p>
          <h1>Selecciona un cliente</h1>
          <p className="muted">Hola, {auth.principal?.display_name ?? auth.principal?.email}.</p>
        </div>
        <div className="topbar-actions">
          <Link className="button ghost" to="/portal">Portal</Link>
          <button type="button" className="button ghost" onClick={() => void logout()}>Cerrar sesión</button>
        </div>
      </header>
      {logoutError ? <ErrorState error={logoutError} compact /> : null}
      <AsyncState
        loading={state.loading}
        error={state.error}
        empty={tenants.length === 0}
        emptyTitle="Sin clientes accesibles"
        emptyDetail="Tu sesión es válida, pero no tienes clientes activos disponibles."
      >
        <div className="tenant-grid">
          {tenants.map((tenant) => (
            <Link key={tenant.id} className="tenant-card" to={`/tenants/${tenant.id}/dashboard`}>
              <span className="tenant-avatar" aria-hidden="true">{tenant.display_name.slice(0, 1).toUpperCase()}</span>
              <span><strong>{tenant.display_name}</strong><small>{tenant.slug}</small></span>
              <span aria-hidden="true">→</span>
            </Link>
          ))}
        </div>
      </AsyncState>
    </main>
  );
}
