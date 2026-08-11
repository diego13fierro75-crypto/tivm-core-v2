import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { apiGet } from "../api/client";
import type { TenantListResponse } from "../api/contracts";
import { AsyncState } from "../components/AsyncState";
import { ErrorState } from "../components/ErrorState";
import { useAuth } from "../auth/useAuth";

export function TenantListPage() {
  const auth = useAuth();
  const navigate = useNavigate();
  const [data, setData] = useState<TenantListResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [logoutError, setLogoutError] = useState<unknown>(null);

  useEffect(() => {
    const controller = new AbortController();
    apiGet<TenantListResponse>("/tenants", controller.signal).then(setData, setError).finally(() => setLoading(false));
    return () => controller.abort();
  }, []);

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
          <p className="eyebrow">VulnPlatform</p>
          <h1>Selecciona un cliente</h1>
          <p className="muted">Hola, {auth.principal?.display_name ?? auth.principal?.email}.</p>
        </div>
        <button type="button" className="button ghost" onClick={() => void logout()}>Cerrar sesión</button>
      </header>
      {logoutError ? <ErrorState error={logoutError} compact /> : null}
      <AsyncState
        loading={loading}
        error={error}
        empty={data?.items.length === 0}
        emptyTitle="Sin clientes accesibles"
        emptyDetail="Tu sesión es válida, pero no tienes clientes activos disponibles."
      >
        <div className="tenant-grid">
          {data?.items.map((tenant) => (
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
