import { type FormEvent, useEffect, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";

import { ErrorState } from "../components/ErrorState";
import { useAuth } from "./useAuth";

export function LoginPage() {
  const auth = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (auth.status === "restricted") navigate("/password-remediation", { replace: true });
  }, [auth.status, navigate]);

  if (auth.status === "authenticated") return <Navigate to="/tenants" replace />;

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const result = await auth.login(email, password);
      navigate(result === "remediation-required" ? "/password-remediation" : "/tenants", {
        replace: true,
      });
    } catch (nextError) {
      setError(nextError);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-card" aria-labelledby="login-title">
        <div className="brand-mark" aria-hidden="true">V</div>
        <p className="eyebrow">VulnPlatform</p>
        <h1 id="login-title">Inicia sesión</h1>
        <p className="muted">Visibilidad técnica, aislada por cliente.</p>
        {error || auth.error ? <ErrorState error={error ?? auth.error} compact /> : null}
        <form onSubmit={submit} className="form-stack">
          <label>
            Correo electrónico
            <input
              type="email"
              autoComplete="username"
              maxLength={320}
              required
              value={email}
              onChange={(event) => setEmail(event.target.value)}
            />
          </label>
          <label>
            Contraseña
            <input
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          </label>
          <button type="submit" className="button primary" disabled={submitting}>
            {submitting ? "Ingresando…" : "Ingresar"}
          </button>
        </form>
      </section>
    </main>
  );
}
