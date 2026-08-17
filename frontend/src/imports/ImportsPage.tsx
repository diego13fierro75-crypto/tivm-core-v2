import { useState } from "react";
import { Link } from "react-router-dom";

import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { listScannerReports } from "./api";

export function ImportsPage() {
  const { tenantId, hasCapability } = useTenantAccess();
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const state = useApiResource(
    (signal) => listScannerReports(tenantId, cursor, signal),
    [tenantId, cursor],
  );

  return (
    <>
      <header className="page-header scanner-report-header">
        <div><p className="eyebrow">Importaciones</p><h1>Reportes de scanners</h1></div>
        <div>
          <p className="page-intro">Resultados normalizados, resueltos y publicados por cada carga de scanner.</p>
          {hasCapability("imports.upload") ? <Link className="button primary" to={`/tenants/${tenantId}/imports/new`}>Importar archivo</Link> : null}
        </div>
      </header>
      <AsyncState
        loading={state.loading}
        error={state.error}
        empty={state.data?.items.length === 0}
        emptyTitle="Sin reportes de scanners"
        emptyDetail="Este cliente todavía no tiene importaciones disponibles."
      >
        <div className="data-card scanner-report-list">
          <table>
            <thead><tr><th>Fecha</th><th>Fuente</th><th>Estado</th><th>Registros</th><th>Válidos</th><th>Rechazados</th><th>Publicados</th><th>Cuarentena</th><th>Activos</th><th>Crítica</th><th>Alta</th><th>Media</th><th>Baja</th></tr></thead>
            <tbody>{state.data?.items.map((report) => (
              <tr key={report.import_id}>
                <td><Link to={`/tenants/${tenantId}/imports/${report.import_id}`}><strong>{formatDate(report.created_at)}</strong></Link><small className="mono">{report.import_id}</small></td>
                <td><strong>{report.source_display_name}</strong><small>{report.source_code}</small></td>
                <td><span className="status-pill">{report.status}</span></td>
                <td>{report.total_records}</td>
                <td>{report.valid_records}</td>
                <td>{report.rejected_records}</td>
                <td>{report.published_records}</td>
                <td>{report.quarantined_records}</td>
                <td>{report.resolved_assets_count}</td>
                <td className="count-critical">{report.severity_counts.critical}</td>
                <td className="count-high">{report.severity_counts.high}</td>
                <td className="count-medium">{report.severity_counts.medium}</td>
                <td className="count-low">{report.severity_counts.low}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
        <CursorControls
          canGoBack={history.length > 0}
          nextCursor={state.data?.next_cursor ?? null}
          loading={state.loading}
          onBack={() => {
            const previous = history.at(-1);
            setHistory((items) => items.slice(0, -1));
            setCursor(previous);
          }}
          onNext={(next) => {
            setHistory((items) => [...items, cursor]);
            setCursor(next);
          }}
        />
      </AsyncState>
    </>
  );
}

function formatDate(value: string) {
  return new Intl.DateTimeFormat("es", { dateStyle: "medium", timeStyle: "short" }).format(
    new Date(value),
  );
}
