import { useState } from "react";
import { Link } from "react-router-dom";

import type { ScannerReportSummary } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { listScannerReports } from "./api";
import { ImportCancellationDialog } from "./ImportCancellationDialog";
import {
  cancellableImportStates,
  importNextStepLabel,
  importStateLabel,
  terminalImportStates,
} from "./importState";

type StatusGroup = "ALL" | "IN_PROGRESS" | "COMPLETED" | "CANCELLED";

export function ImportsPage() {
  const { tenantId, hasCapability } = useTenantAccess();
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const [statusGroup, setStatusGroup] = useState<StatusGroup>("ALL");
  const [generation, setGeneration] = useState(0);
  const [cancelTarget, setCancelTarget] = useState<ScannerReportSummary | null>(null);
  const state = useApiResource(
    (signal) => listScannerReports(tenantId, statusGroup, cursor, signal),
    [tenantId, statusGroup, cursor, generation],
  );

  function changeStatusGroup(next: StatusGroup) {
    setStatusGroup(next);
    setCursor(undefined);
    setHistory([]);
  }

  function openCancellation(report: ScannerReportSummary) {
    setCancelTarget(report);
  }

  return (
    <>
      <header className="page-header scanner-report-header">
        <div><p className="eyebrow">Importaciones</p><h1>Reportes importados</h1></div>
        <div>
          <p className="page-intro">Importaciones pendientes y resultados finales conservados para trazabilidad.</p>
          {hasCapability("imports.upload") ? <Link className="button primary" to={`/tenants/${tenantId}/imports/new`}>Importar archivo</Link> : null}
        </div>
      </header>

      <nav className="import-status-filters" aria-label="Filtrar importaciones">
        {([
          ["ALL", "Todos"],
          ["IN_PROGRESS", "En proceso"],
          ["COMPLETED", "Completados"],
          ["CANCELLED", "Cancelados"],
        ] as const).map(([value, label]) => (
          <button
            key={value}
            type="button"
            className={`button ${statusGroup === value ? "primary" : "ghost"}`}
            aria-pressed={statusGroup === value}
            onClick={() => changeStatusGroup(value)}
          >
            {label}
          </button>
        ))}
      </nav>

      <AsyncState
        loading={state.loading}
        error={state.error}
        empty={state.data?.items.length === 0}
        emptyTitle="Sin importaciones en esta categoría"
        emptyDetail="No existen importaciones disponibles para el filtro seleccionado."
      >
        <div className="data-card scanner-report-list">
          <table>
            <thead><tr><th>Fecha / archivo</th><th>Fuente</th><th>Estado</th><th>Próximo paso</th><th>Registros</th><th>NEW</th><th>REOBSERVED</th><th>Variantes de evidencia</th><th>Rechazados / no procesables</th><th>Usuario</th><th>Acta</th><th>Acciones</th></tr></thead>
            <tbody>{state.data?.items.map((report) => (
              <tr key={report.import_id}>
                <td><Link to={`/tenants/${tenantId}/imports/${report.import_id}`}><strong>{formatDate(report.created_at)}</strong></Link><small>{report.original_filename}</small></td>
                <td><strong>{report.source_display_name}</strong><small>{report.source_code}</small></td>
                <td><span className="status-pill" title={report.status}>{importStateLabel(report.status)}</span></td>
                <td>{importNextStepLabel(report.status)}</td>
                <td>{report.total_records}</td>
                <td>{report.new_records}</td>
                <td>{report.reobserved_records}</td>
                <td>{report.evidence_variant_records}</td>
                <td>{report.rejected_records + report.not_processable_records}</td>
                <td>{report.requested_by_display_name}</td>
                <td>{report.act_available ? <span className="badge">Disponible</span> : "—"}</td>
                <td>
                  <div className="row-actions">
                    {!terminalImportStates.has(report.status) ? (
                      <Link className="button ghost" to={`/tenants/${tenantId}/imports/new?resume=${encodeURIComponent(report.import_id)}`}>Continuar</Link>
                    ) : null}
                    {hasCapability("imports.upload") && cancellableImportStates.has(report.status) ? (
                      <button className="button danger" type="button" onClick={() => openCancellation(report)}>Cancelar</button>
                    ) : null}
                  </div>
                </td>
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

      {cancelTarget ? (
        <ImportCancellationDialog
          target={cancelTarget}
          onClose={() => setCancelTarget(null)}
          onCancelled={() => {
            setCancelTarget(null);
            setGeneration((value) => value + 1);
          }}
        />
      ) : null}
    </>
  );
}

function formatDate(value: string) {
  return new Intl.DateTimeFormat("es", { dateStyle: "medium", timeStyle: "short" }).format(
    new Date(value),
  );
}
