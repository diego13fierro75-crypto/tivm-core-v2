import { type FormEvent, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { apiGet, apiRaw, jsonHeaders, readCsrfToken } from "../api/client";
import type {
  PlatformTenant,
  PlatformTenantListResponse,
  TenantDeletionPreview,
  TenantListResponse,
} from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { ErrorState } from "../components/ErrorState";
import { useAuth } from "../auth/useAuth";

export function TenantListPage() {
  const auth = useAuth();
  const navigate = useNavigate();
  const [logoutError, setLogoutError] = useState<unknown>(null);
  const [generation, setGeneration] = useState(0);
  const [showCreate, setShowCreate] = useState(false);
  const [slug, setSlug] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [busy, setBusy] = useState(false);
  const [deletionTarget, setDeletionTarget] = useState<PlatformTenant | null>(null);
  const [deletionPreview, setDeletionPreview] = useState<TenantDeletionPreview | null>(null);
  const [deletionConfirmation, setDeletionConfirmation] = useState("");
  const [deletionReason, setDeletionReason] = useState("");
  const [deletionCorrelation, setDeletionCorrelation] = useState("");
  const isPlatformAdmin = Boolean(auth.principal?.platform_admin);
  const state = useApiResource(
    (signal) => isPlatformAdmin
      ? apiGet<PlatformTenantListResponse>("/platform/tenants", signal)
      : apiGet<TenantListResponse>("/tenants", signal),
    [isPlatformAdmin, generation],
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

  async function createTenant(event: FormEvent) {
    event.preventDefault();
    const csrf = readCsrfToken();
    if (!csrf) return;
    setBusy(true); setLogoutError(null);
    try {
      await apiRaw("/platform/tenants", { method: "POST", headers: jsonHeaders({ "X-CSRF-Token": csrf, "X-Correlation-ID": crypto.randomUUID() }), body: JSON.stringify({ slug, display_name: displayName, legal_name: null }) });
      setSlug(""); setDisplayName(""); setShowCreate(false); setGeneration((value) => value + 1);
    } catch (caught) { setLogoutError(caught); } finally { setBusy(false); }
  }

  async function toggleTenant(tenant: PlatformTenant) {
    const csrf = readCsrfToken();
    if (!csrf) return;
    setBusy(true); setLogoutError(null);
    try {
      await apiRaw(`/platform/tenants/${tenant.id}/status`, { method: "PATCH", headers: jsonHeaders({ "X-CSRF-Token": csrf, "X-Correlation-ID": crypto.randomUUID() }), body: JSON.stringify({ status: tenant.status === "ACTIVE" ? "SUSPENDED" : "ACTIVE", expected_version: tenant.version_no }) });
      setGeneration((value) => value + 1);
    } catch (caught) { setLogoutError(caught); } finally { setBusy(false); }
  }

  async function openDeletion(tenant: PlatformTenant) {
    setDeletionTarget(tenant);
    setDeletionPreview(null);
    setDeletionConfirmation("");
    setDeletionReason("");
    setDeletionCorrelation(crypto.randomUUID());
    setBusy(true);
    setLogoutError(null);
    try {
      const preview = await apiGet<TenantDeletionPreview>(
        `/platform/tenants/${tenant.id}/deletion-preview`,
      );
      if (preview.tenant_id !== tenant.id || preview.tenant_slug !== tenant.slug) {
        throw new Error("El resumen de eliminación no corresponde al cliente seleccionado.");
      }
      setDeletionPreview(preview);
    } catch (caught) {
      setLogoutError(caught);
      setDeletionTarget(null);
    } finally {
      setBusy(false);
    }
  }

  async function deleteTenant(event: FormEvent) {
    event.preventDefault();
    if (!deletionTarget || !deletionPreview || !deletionCorrelation) return;
    const csrf = readCsrfToken();
    if (!csrf) return;
    setBusy(true);
    setLogoutError(null);
    try {
      await apiRaw(`/platform/tenants/${deletionTarget.id}`, {
        method: "DELETE",
        headers: jsonHeaders({
          "X-CSRF-Token": csrf,
          "X-Correlation-ID": deletionCorrelation,
        }),
        body: JSON.stringify({
          confirmation_text: deletionConfirmation,
          reason: deletionReason,
        }),
      });
      setDeletionTarget(null);
      setDeletionPreview(null);
      setGeneration((value) => value + 1);
    } catch (caught) {
      setLogoutError(caught);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="tenant-picker">
      <header className="picker-header">
        <div>
          <p className="eyebrow">TIVM CORE V2</p>
          <h1>{isPlatformAdmin ? "Clientes" : "Selecciona un cliente"}</h1>
          <p className="muted">Hola, {auth.principal?.display_name ?? auth.principal?.email}.</p>
        </div>
        <div className="topbar-actions">
          {isPlatformAdmin ? <button className="button primary" type="button" onClick={() => setShowCreate((value) => !value)}>Crear cliente</button> : null}
          <Link className="button ghost" to="/portal">Portal</Link>
          <button type="button" className="button ghost" onClick={() => void logout()}>Cerrar sesión</button>
        </div>
      </header>
      {logoutError ? <ErrorState error={logoutError} compact /> : null}
      {isPlatformAdmin && showCreate ? <form className="data-card form-stack" onSubmit={createTenant}><h2>Crear cliente</h2><label>Slug<input required minLength={3} maxLength={63} pattern="[a-z0-9][a-z0-9-]*[a-z0-9]" value={slug} onChange={(event) => setSlug(event.target.value)} /></label><label>Nombre<input required maxLength={200} value={displayName} onChange={(event) => setDisplayName(event.target.value)} /></label><button className="button primary" disabled={busy}>Crear cliente</button></form> : null}
      <AsyncState
        loading={state.loading}
        error={state.error}
        empty={tenants.length === 0}
        emptyTitle="Sin clientes accesibles"
        emptyDetail="Tu sesión es válida, pero no tienes clientes activos disponibles."
      >
        <div className="tenant-grid">
          {tenants.map((tenant) => (
            <article key={tenant.id} className="tenant-card">
              <div className="tenant-card-identity">
                <span className="tenant-avatar" aria-hidden="true">{tenant.display_name.slice(0, 1).toUpperCase()}</span>
                <span className="tenant-card-copy"><strong>{tenant.display_name}</strong><small>{tenant.slug}{isPlatformTenant(tenant) ? ` · ${tenant.status}` : ""}</small></span>
              </div>
              <div className="tenant-card-actions">
                {!isPlatformTenant(tenant) || tenant.status === "ACTIVE" ? <Link className="button ghost" to={`/tenants/${tenant.id}/dashboard`}>Entrar</Link> : <span aria-hidden="true" />}
                {isPlatformAdmin && isPlatformTenant(tenant) ? <button className="button ghost" disabled={busy} onClick={() => void toggleTenant(tenant)}>{tenant.status === "ACTIVE" ? "Desactivar" : "Activar"}</button> : null}
                {isPlatformAdmin && isPlatformTenant(tenant) ? <button className="button danger" disabled={busy} onClick={() => void openDeletion(tenant)}>Eliminar</button> : null}
              </div>
            </article>
          ))}
        </div>
      </AsyncState>
      {deletionTarget ? (
        <div className="modal-backdrop" role="presentation">
          <section className="deletion-dialog" role="dialog" aria-modal="true" aria-labelledby="delete-tenant-title">
            <h2 id="delete-tenant-title">Eliminar permanentemente: {deletionTarget.display_name}</h2>
            <p>Slug: <code>{deletionTarget.slug}</code></p>
            {!deletionPreview ? <p className="muted">Calculando impacto…</p> : (
              <form className="form-stack" onSubmit={deleteTenant}>
                <p>Estado: <strong>{deletionPreview.tenant_status}</strong></p>
                <p>Esta acción elimina permanentemente los datos exclusivos del cliente.</p>
                <dl className="deletion-impact">
                  {deletionImpact(deletionPreview).map(([label, count]) => (
                    <div key={label}><dt>{label}</dt><dd>{count}</dd></div>
                  ))}
                </dl>
                {deletionOtherImpact(deletionPreview).length > 0 ? (
                  <details>
                    <summary>Ver demás conteos</summary>
                    <dl className="deletion-impact deletion-impact-details">
                      {deletionOtherImpact(deletionPreview).map(([label, count]) => (
                        <div key={label}><dt>{label}</dt><dd>{count}</dd></div>
                      ))}
                    </dl>
                  </details>
                ) : null}
                {deletionPreview.active_imports > 0 ? (
                  <p className="security-note">No se puede eliminar: existen {deletionPreview.active_imports} importaciones activas.</p>
                ) : null}
                <label>
                  Escriba <code>{deletionPreview.confirmation_text}</code>
                  <input
                    required
                    autoComplete="off"
                    value={deletionConfirmation}
                    onChange={(event) => setDeletionConfirmation(event.target.value)}
                  />
                </label>
                <label>
                  Motivo
                  <textarea
                    required
                    minLength={3}
                    maxLength={1000}
                    value={deletionReason}
                    onChange={(event) => setDeletionReason(event.target.value)}
                  />
                </label>
                <div className="topbar-actions">
                  <button type="button" className="button ghost" disabled={busy} onClick={() => setDeletionTarget(null)}>Cancelar</button>
                  <button
                    type="submit"
                    className="button danger"
                    disabled={busy || deletionPreview.active_imports > 0 || deletionConfirmation !== deletionPreview.confirmation_text || deletionReason.trim().length < 3}
                  >
                    Eliminar permanentemente
                  </button>
                </div>
              </form>
            )}
          </section>
        </div>
      ) : null}
    </main>
  );
}

function isPlatformTenant(tenant: { id: string; slug: string; display_name: string }): tenant is PlatformTenant {
  return "status" in tenant && "version_no" in tenant;
}

function deletionImpact(preview: TenantDeletionPreview): [string, number][] {
  const counts = preview.counts;
  return [
    ["Activos", counts["asset.assets"] ?? 0],
    ["Findings", counts["finding.findings"] ?? 0],
    ["Observaciones", counts["detection.observations"] ?? 0],
    ["Importaciones", counts["ingestion.import_batches"] ?? 0],
    ["Archivos originales", counts["ingestion.ingestion_artifacts"] ?? 0],
    ["Actas", counts["ingestion.import_acts"] ?? 0],
    ["Fuentes", counts["source.source_instances"] ?? 0],
    ["Mappings tenant", counts["source.tenant_mapping_versions"] ?? 0],
    ["Membresías", counts["iam.memberships"] ?? 0],
    ["Total de filas tenant", Object.values(counts).reduce((total, value) => total + value, 0)],
  ];
}

const primaryDeletionCounts = new Set([
  "asset.assets",
  "finding.findings",
  "detection.observations",
  "ingestion.import_batches",
  "ingestion.ingestion_artifacts",
  "ingestion.import_acts",
  "source.source_instances",
  "source.tenant_mapping_versions",
  "iam.memberships",
]);

function deletionOtherImpact(preview: TenantDeletionPreview): [string, number][] {
  return Object.entries(preview.counts)
    .filter(([key]) => !primaryDeletionCounts.has(key))
    .sort(([left], [right]) => left.localeCompare(right));
}
