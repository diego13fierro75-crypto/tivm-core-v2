import { apiGet } from "../api/client";
import type { FindingSummary } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { useTenantAccess } from "../tenants/useTenantAccess";

export function DashboardPage() {
  const { tenantId, access, hasCapability } = useTenantAccess();
  const canReadFindings = hasCapability("vulnerabilities.read");
  const summary = useApiResource(
    (signal) => apiGet<FindingSummary>(`/tenants/${encodeURIComponent(tenantId)}/findings/summary`, signal),
    [tenantId, canReadFindings],
    canReadFindings,
  );

  return (
    <>
      <header className="page-header">
        <div><p className="eyebrow">Visibilidad tenant-aware</p><h1>{access?.tenant.display_name}</h1></div>
        <p className="page-intro">Una vista directa del estado técnico disponible en Core v2.</p>
      </header>
      {canReadFindings ? (
        <section aria-labelledby="summary-title">
          <div className="section-heading"><h2 id="summary-title">Hallazgos accionables</h2><span>Activos operativos</span></div>
          <AsyncState loading={summary.loading} error={summary.error}>
            <div className="metric-grid">
              {summary.data ? Object.entries(summary.data).map(([key, value]) => (
                <article className={`metric-card severity-${key}`} key={key}>
                  <span>{summaryLabel(key)}</span><strong>{value}</strong>
                </article>
              )) : null}
            </div>
          </AsyncState>
        </section>
      ) : (
        <section className="state-panel"><h2>Bienvenido</h2><p>Tu acceso no incluye la lectura de vulnerabilidades para este cliente.</p></section>
      )}
      <section className="principles-grid" aria-label="Principios de la vista">
        <article><span className="feature-icon">◇</span><h3>Identidad canónica</h3><p>Los activos se muestran por su UUID tenant-aware, no por IP o hostname.</p></article>
        <article><span className="feature-icon">!</span><h3>Separación operativa</h3><p>Los accionables y los informativos permanecen en vistas distintas.</p></article>
        <article><span className="feature-icon">◎</span><h3>Evidencia protegida</h3><p>Las observaciones solo se consultan cuando la capability lo permite.</p></article>
      </section>
    </>
  );
}

function summaryLabel(key: string): string {
  return ({ total: "Total", unknown: "Unknown", low: "Baja", medium: "Media", high: "Alta", critical: "Crítica" } as Record<string, string>)[key] ?? key;
}
