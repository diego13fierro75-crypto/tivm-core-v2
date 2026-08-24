import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { useAuth } from "../auth/useAuth";
import { ErrorState } from "../components/ErrorState";

export function PortalPage() {
  const auth = useAuth();
  const navigate = useNavigate();
  const [error, setError] = useState<unknown>(null);
  const displayName = auth.principal?.display_name ?? auth.principal?.email ?? "usuario";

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
    <main className="portal-shell">
      <header className="portal-header">
        <div className="brand portal-brand">
          <span className="brand-mark small" aria-hidden="true">T</span>
          <span>TIVM CORE V2</span>
        </div>
        <button type="button" className="button ghost" onClick={() => void logout()}>
          Cerrar sesión
        </button>
      </header>
      <section className="portal-content" aria-labelledby="portal-title">
        <p className="eyebrow">Portal inicial</p>
        <h1 id="portal-title">Bienvenido, {displayName}</h1>
        <p className="page-intro">
          Selecciona el espacio de trabajo al que deseas ingresar.
        </p>
        {error ? <ErrorState error={error} compact /> : null}
        <div className="portal-grid">
          <Link className="portal-card" to="/tenants">
            <span className="portal-card-icon" aria-hidden="true">◇</span>
            <div>
              <h2>{auth.principal?.platform_admin ? "Clientes" : "Clientes asignados"}</h2>
              <p>{auth.principal?.platform_admin ? "Administra clientes y entra con contexto tenant explícito." : "Consulta los clientes a los que tu sesión tiene acceso."}</p>
            </div>
            <span aria-hidden="true">→</span>
          </Link>
        </div>
      </section>
    </main>
  );
}
