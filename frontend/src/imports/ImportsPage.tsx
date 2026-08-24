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
        <div><p className="eyebrow">Importaciones</p><h1>Reportes importados</h1></div>
        <div>
          <p className="page-intro">Resultados normalizados, resueltos y publicados por cada carga de scanner.</p>
          {hasCapability("imports.upload") ? <Link className="button primary" to={`/tenants/${tenantId}/imports/new`}>Importar archivo</Link> : null}
        </div>
      </header>
      <AsyncState
        loading={state.loading}
        error={state.error}
        empty={state.data?.items.length === 0}
        emptyTitle="Sin reportes importados"
        emptyDetail="Este cliente todavía no tiene importaciones disponibles."
      >
        <div className="data-card scanner-report-list">
          <table>
            <thead><tr><th>Fecha / archivo</th><th>Fuente</th><th>Estado</th><th>Registros</th><th>NEW</th><th>REOBSERVED</th><th>Rechazados / no procesables</th><th>Usuario</th><th>Acta</th></tr></thead>
            <tbody>{state.data?.items.map((report) => (
              <tr key={report.import_id}>
                <td><Link to={`/tenants/${tenantId}/imports/${report.import_id}`}><strong>{formatDate(report.created_at)}</strong></Link><small>{report.original_filename}</small></td>
                <td><strong>{report.source_display_name}</strong><small>{report.source_code}</small></td>
                <td><span className="status-pill">{report.status}</span></td>
                <td>{report.total_records}</td>
                <td>{report.new_records}</td>
                <td>{report.reobserved_records}</td>
                <td>{report.rejected_records + report.not_processable_records}</td>
                <td>{report.requested_by_display_name}</td>
                <td>{report.act_available ? <span className="badge">Disponible</span> : "—"}</td>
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
