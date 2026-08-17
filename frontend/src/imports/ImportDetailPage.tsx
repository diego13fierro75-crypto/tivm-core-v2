import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import type { ScannerReportDetail } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { downloadOriginal, getScannerReport, listImportIssues } from "./api";
import { ImportAssetSummary } from "./ImportAssetSummary";
import { ImportRecordTable } from "./ImportRecordTable";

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
        {state.data ? <ReportDetail report={state.data} tenantId={tenantId} importId={importId} canDownload={hasCapability("imports.original.download")} /> : null}
      </AsyncState>
    </>
  );
}

function ReportDetail({
  report,
  tenantId,
  importId,
  canDownload,
}: {
  report: ScannerReportDetail;
  tenantId: string;
  importId: string;
  canDownload: boolean;
}) {
  const summary = report.summary;
  const context = report.technical_context;
  return (
    <>
      <header className="page-header scanner-report-header">
        <div>
          <p className="eyebrow">{summary.source_code}</p>
          <h1>{summary.source_display_name}</h1>
          <p className="mono report-id">{summary.import_id}</p>
        </div>
        <div className="intake-actions">
          {canDownload ? <button className="button secondary" type="button" onClick={() => downloadOriginal(tenantId, importId, `original-import-${importId}`)}>Descargar original</button> : null}
          <span className="status-pill">{summary.status}</span>
        </div>
      </header>

      <section className="report-facts" aria-label="Resumen del import">
        <Fact label="Carga" value={formatDate(summary.created_at)} />
        <Fact label="Finalización" value={formatDate(summary.completed_at)} />
        <Fact label="Ventana observada" value={formatWindow(context.observed_from, context.observed_to)} />
        <Fact label="Activos detectados" value={String(summary.resolved_assets_count)} />
        <Fact label="CVE detectadas" value={`${summary.distinct_cve_count} distintas`} detail={`${summary.records_with_cve} registros con CVE · ${summary.records_without_cve} sin CVE`} />
        <Fact label="Evidencia sensible" value={`${summary.sensitive_evidence_records} saneados`} detail="Solo se muestran indicadores agregados." />
      </section>

      <section aria-labelledby="processing-title">
        <div className="section-heading"><h2 id="processing-title">Estado de procesamiento</h2><span>{summary.total_records} registros leídos</span></div>
        <div className="report-count-grid">
          <Count label="Leídos" value={summary.total_records} />
          <Count label="Válidos" value={summary.valid_records} />
          <Count label="Rechazados" value={summary.rejected_records} />
          <Count label="Publicados" value={summary.published_records} />
          <Count label="Cuarentena" value={summary.quarantined_records} />
          <Count label="No resueltos" value={summary.unresolved_records} />
        </div>
      </section>

      <section aria-labelledby="severity-title">
        <div className="section-heading"><h2 id="severity-title">Resumen por severidad</h2><span>Hallazgos del reporte</span></div>
        <div className="metric-grid scanner-severity-grid">
          <Severity label="Crítica" kind="critical" value={summary.severity_counts.critical} />
          <Severity label="Alta" kind="high" value={summary.severity_counts.high} />
          <Severity label="Media" kind="medium" value={summary.severity_counts.medium} />
          <Severity label="Baja" kind="low" value={summary.severity_counts.low} />
          <Severity label="Unknown" kind="unknown" value={summary.severity_counts.unknown} />
        </div>
      </section>

      <section aria-labelledby="technical-title">
        <div className="section-heading"><h2 id="technical-title">Contexto técnico observado</h2><span>Sin evidencia raw</span></div>
        <div className="technical-context-grid">
          <Fact label="IP" value={`${context.records_with_ip} registros`} detail={`${context.distinct_ip_count} IP distintas`} />
          <Fact label="Hostname" value={`${context.records_with_hostname} registros`} detail={`${context.distinct_hostname_count} distintos`} />
          <Fact label="Puerto" value={`${context.records_with_port} registros`} detail={`${context.distinct_port_count} puertos distintos`} />
          <Fact label="Protocolo" value={`${context.records_with_protocol} registros`} detail={`${context.distinct_protocol_count} distintos`} />
          <Fact label="Servicio nominal" value={`${context.records_with_nominal_service} registros`} detail={`${context.distinct_nominal_service_count} distintos`} />
          <Fact label="QoD" value={formatRange(context.qod_min, context.qod_max)} />
          <Fact label="CVSS" value={formatRange(context.cvss_min, context.cvss_max)} />
        </div>
      </section>

      <section aria-labelledby="assets-title">
        <div className="section-heading"><h2 id="assets-title">Activos detectados</h2><span>{report.assets.length}</span></div>
        <ImportAssetSummary assets={report.assets} />
      </section>

      <section aria-labelledby="records-title">
        <div className="section-heading"><h2 id="records-title">Registros importados</h2><span>Preview seguro y paginado</span></div>
        <ImportRecordTable tenantId={tenantId} importId={importId} />
      </section>

      <section aria-labelledby="issues-title">
        <div className="section-heading"><h2 id="issues-title">Warnings e issues</h2><span>{report.issues.reduce((total, item) => total + item.count, 0)}</span></div>
        <div className="issue-summary-grid">
          {report.issues.map((item) => <article key={`${item.severity}-${item.issue_code}`}><span className="badge">{item.severity}</span><strong>{item.count}</strong><small>{item.issue_code}</small></article>)}
        </div>
        <ImportIssues tenantId={tenantId} importId={importId} />
      </section>

      <section aria-labelledby="safety-title">
        <div className="section-heading"><h2 id="safety-title">Evidencia sensible saneada</h2><span>{summary.sensitive_evidence_records} registros</span></div>
        <div className="safe-flags-grid">
          <Count label="Credenciales" value={report.evidence_sensitivity_counts.credentials} />
          <Count label="Command output" value={report.evidence_sensitivity_counts.command_output} />
          <Count label="Banner / respuesta extensa" value={report.evidence_sensitivity_counts.long_banner_or_raw_response} />
          <Count label="URL interna" value={report.evidence_sensitivity_counts.internal_url} />
          <Count label="Ruta interna" value={report.evidence_sensitivity_counts.internal_path} />
          <Count label="Redacción aplicada" value={report.evidence_sensitivity_counts.redaction_applied} />
        </div>
        <p className="security-note">La evidencia, XML, referencias internas, hashes y contenido sensible no se incluyen en esta vista.</p>
      </section>

      <section aria-labelledby="disposition-title">
        <div className="section-heading"><h2 id="disposition-title">Resolución, informativos y cuarentena</h2><span>Estado del import</span></div>
        <div className="context-message-grid">
          {report.messages.map((message) => <article className="state-panel compact" key={message}><span className="state-icon" aria-hidden="true">✓</span><p>{message}</p></article>)}
        </div>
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

function formatWindow(from: string | null, to: string | null) {
  if (!from && !to) return "No reportada";
  return `${formatDate(from)} — ${formatDate(to)}`;
}

function formatRange(minimum: string | number | null, maximum: string | number | null) {
  if (minimum === null && maximum === null) return "No reportado";
  return minimum === maximum ? String(minimum) : `${minimum ?? "?"}–${maximum ?? "?"}`;
}
