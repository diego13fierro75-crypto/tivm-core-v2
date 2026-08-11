import { type FormEvent, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";

import { ErrorState } from "../components/ErrorState";
import { useAuth } from "./useAuth";

export function PasswordRemediationPage() {
  const auth = useAuth();
  const navigate = useNavigate();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  if (auth.status === "loading") return <main className="center-state" role="status">Verificando sesión…</main>;
  if (auth.status === "authenticated") return <Navigate to="/tenants" replace />;
  if (auth.status === "anonymous") return <Navigate to="/login" replace />;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await auth.remediate(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      navigate("/tenants", { replace: true });
    } catch (nextError) {
      setError(nextError);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-card" aria-labelledby="remediation-title">
        <p className="eyebrow">Credencial requerida</p>
        <h1 id="remediation-title">Actualiza tu contraseña</h1>
        <p className="muted">Debes completar este paso antes de acceder a clientes.</p>
        {error ? <ErrorState error={error} compact /> : null}
        <form onSubmit={submit} className="form-stack">
          <label>
            Contraseña actual
            <input
              type="password"
              autoComplete="current-password"
              required
              value={currentPassword}
              onChange={(event) => setCurrentPassword(event.target.value)}
            />
          </label>
          <label>
            Nueva contraseña
            <input
              type="password"
              autoComplete="new-password"
              required
              value={newPassword}
              onChange={(event) => setNewPassword(event.target.value)}
            />
          </label>
          <button type="submit" className="button primary" disabled={submitting}>
            {submitting ? "Actualizando…" : "Actualizar credencial"}
          </button>
        </form>
      </section>
    </main>
  );
}
