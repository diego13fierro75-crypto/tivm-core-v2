import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import type { ScannerReportDetail } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { downloadImportAct, downloadOriginal, generateImportAct, getScannerReport, listImportIssues } from "./api";
import { ImportAssetSummary } from "./ImportAssetSummary";
import { ImportRecordTable } from "./ImportRecordTable";
import { reportStateLabel } from "./importState";

export function ImportDetailPage() {
  const { importId = "" } = useParams();
  const { tenantId, hasCapability } = useTenantAccess();
  const state = useApiResource(
    (signal) => getScannerReport(tenantId, importId, signal),
    [tenantId, importId],
  );

  return (
    <>
      <Link className="back-link" to={`/tenants/${tenantId}/imports`}>← Volver a reportes</Link>
      <AsyncState loading={state.loading} error={state.error}>
        {state.data ? <ReportDetail report={state.data} tenantId={tenantId} importId={importId} canDownload={hasCapability("imports.original.download")} canGenerateAct={hasCapability("imports.publish")} /> : null}
      </AsyncState>
    </>
  );
}

function ReportDetail({
  report,
  tenantId,
  importId,
  canDownload,
  canGenerateAct,
}: {
  report: ScannerReportDetail;
  tenantId: string;
  importId: string;
  canDownload: boolean;
  canGenerateAct: boolean;
}) {
  const summary = report.summary;
  const [actAvailable, setActAvailable] = useState(summary.act_available);
  const [actBusy, setActBusy] = useState(false);
  return (
    <>
      <header className="page-header scanner-report-header">
        <div>
          <p className="eyebrow">{summary.source_code}</p>
          <h1>{summary.original_filename}</h1>
          <p>{summary.source_display_name}</p>
          <p className="mono report-id">{summary.import_id}</p>
        </div>
        <div className="intake-actions">
          {canDownload ? <button className="button secondary" type="button" onClick={() => downloadOriginal(tenantId, importId, summary.original_filename)}>Descargar original</button> : null}
          {canDownload && actAvailable ? <button className="button secondary" type="button" onClick={() => downloadImportAct(tenantId, importId)}>Descargar Acta PDF</button> : null}
          {!actAvailable && canGenerateAct && summary.status === "COMPLETED" ? <button className="button secondary" type="button" disabled={actBusy} onClick={async () => { setActBusy(true); try { await generateImportAct(tenantId, importId); setActAvailable(true); } finally { setActBusy(false); } }}>Generar Acta</button> : null}
          <span className="status-pill">{reportStateLabel(summary.status, summary.source_code)}</span>
        </div>
      </header>

      <section aria-labelledby="processing-title">
        <div className="section-heading"><h2 id="processing-title">Resumen ejecutivo</h2><span>{formatDate(summary.created_at)}</span></div>
        <div className="report-count-grid">
          <Fact label="Estado" value={reportStateLabel(summary.status, summary.source_code)} />
          <Fact label="Fuente / scanner" value={summary.source_display_name} detail={summary.source_code} />
          <Fact label="Archivo" value={summary.original_filename} />
          <Fact label="Fecha" value={formatDate(summary.completed_at ?? summary.created_at)} />
          <Count label="Registros leídos" value={summary.total_records} />
          <Count label="NEW" value={summary.new_records} />
          <Count label="REOBSERVED" value={summary.reobserved_records} />
          <Count label="Variantes de evidencia" value={summary.evidence_variant_records} />
          <Count label="DUPLICATE" value={summary.duplicate_records} />
          <Count label="REJECTED" value={summary.rejected_records} />
          <Count label="NOT_PROCESSABLE" value={summary.not_processable_records} />
          <Count label="Informativos" value={summary.informational_records} />
          <Count label="Findings publicados" value={summary.findings_published_count} />
          <Count label="Activos afectados" value={summary.resolved_assets_count} />
          <Count label="Warnings / errors" value={report.issues.filter((item) => item.severity === "WARNING" || item.severity === "ERROR").reduce((total, item) => total + item.count, 0)} />
        </div>
      </section>

      <section aria-labelledby="severity-title">
        <div className="section-heading"><h2 id="severity-title">Severidad técnica normalizada desde scanner</h2><span>No es riesgo ni prioridad TIVM</span></div>
        <div className="metric-grid scanner-severity-grid">
          <Severity label="Crítica" kind="critical" value={summary.severity_counts.critical} />
          <Severity label="Alta" kind="high" value={summary.severity_counts.high} />
          <Severity label="Media" kind="medium" value={summary.severity_counts.medium} />
          <Severity label="Baja" kind="low" value={summary.severity_counts.low} />
          <Severity label="Unknown" kind="unknown" value={summary.severity_counts.unknown} />
        </div>
      </section>

      <section aria-labelledby="assets-title">
        <div className="section-heading"><h2 id="assets-title">Activos afectados</h2><span>{report.assets.length}</span></div>
        <ImportAssetSummary assets={report.assets} />
      </section>

      <section aria-labelledby="records-title">
        <div className="section-heading"><h2 id="records-title">Registros importados</h2><span>Preview seguro y paginado</span></div>
        <ImportRecordTable tenantId={tenantId} importId={importId} />
      </section>

      <section aria-labelledby="issues-title">
        <div className="section-heading"><h2 id="issues-title">Warnings / issues</h2><span>Detalle técnico bajo demanda</span></div>
        <div className="issue-summary-grid">
          {(["OK", "WARNING", "ERROR"] as const).map((severity) => <article key={severity}><span className="badge">{severity}</span><strong>{severity === "OK" ? (report.issues.length ? 0 : 1) : report.issues.filter((item) => item.severity === severity).reduce((total, item) => total + item.count, 0)}</strong></article>)}
        </div>
        <details><summary>Ver detalle técnico de warnings y errores</summary><ImportIssues tenantId={tenantId} importId={importId} /></details>
      </section>
    </>
  );
}

function ImportIssues({ tenantId, importId }: { tenantId: string; importId: string }) {
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const state = useApiResource(
    (signal) => listImportIssues(tenantId, importId, cursor, signal),
    [tenantId, importId, cursor],
  );
  return (
    <AsyncState
      loading={state.loading}
      error={state.error}
      empty={state.data?.items.length === 0}
      emptyTitle="Sin issues"
      emptyDetail="El import no registró warnings o errores."
    >
      <div className="data-card import-issue-list">
        <table><thead><tr><th>Severidad</th><th>Código</th><th>Fase</th><th>Mensaje seguro</th><th>Efecto</th></tr></thead>
          <tbody>{state.data?.items.map((issue) => <tr key={issue.id}><td><span className="badge">{issue.severity}</span></td><td className="mono">{issue.issue_code}</td><td>{issue.phase}</td><td>{issue.safe_message}</td><td>{issue.disposition_effect ?? "Sin efecto"}</td></tr>)}</tbody>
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
  );
}

function Fact({ label, value, detail }: { label: string; value: string; detail?: string }) {
  return <article><span>{label}</span><strong>{value}</strong>{detail ? <small>{detail}</small> : null}</article>;
}

function Count({ label, value }: { label: string; value: number }) {
  return <article><span>{label}</span><strong>{value}</strong></article>;
}

function Severity({ label, value, kind }: { label: string; value: number; kind: string }) {
  return <article className={`metric-card severity-${kind}`}><span>{label}</span><strong>{value}</strong></article>;
}

function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat("es", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value)) : "No reportado";
}
