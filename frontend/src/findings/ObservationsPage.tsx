import { type FormEvent, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import type { QuarantineImportRecord, QuarantineObservation } from "../api/contracts";
import { isApiError } from "../api/errors";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { formatDate } from "./format";
import {
  getQuarantineObservationSummary,
  listQuarantineImportRecords,
  listQuarantineObservations,
  type QuarantineFilters,
} from "./quarantineApi";

const DEFAULT_FILTERS: QuarantineFilters = { record_type: "ALL", sort: "received_desc" };

export function ObservationsPage() {
  const { tenantId } = useTenantAccess();
  const [draft, setDraft] = useState<QuarantineFilters>(DEFAULT_FILTERS);
  const [filters, setFilters] = useState<QuarantineFilters>(DEFAULT_FILTERS);
  const [recordCursor, setRecordCursor] = useState<string>();
  const [observationCursor, setObservationCursor] = useState<string>();
  const [recordHistory, setRecordHistory] = useState<(string | undefined)[]>([]);
  const [observationHistory, setObservationHistory] = useState<(string | undefined)[]>([]);
  const key = useMemo(() => JSON.stringify(filters), [filters]);
  const showRecords = filters.record_type !== "OBSERVATION";
  const showObservations = filters.record_type !== "IMPORT_RECORD";
  const records = useApiResource(
    (signal) => listQuarantineImportRecords(tenantId, filters, recordCursor, signal),
    [tenantId, key, recordCursor], showRecords,
  );
  const observations = useApiResource(
    (signal) => listQuarantineObservations(tenantId, filters, observationCursor, signal),
    [tenantId, key, observationCursor], showObservations,
  );
  const observationSummary = useApiResource(
    (signal) => getQuarantineObservationSummary(tenantId, filters, signal),
    [tenantId, key], showObservations,
  );

  function resetPages() {
    setRecordCursor(undefined);
    setObservationCursor(undefined);
    setRecordHistory([]);
    setObservationHistory([]);
  }
  function apply(event: FormEvent) {
    event.preventDefault();
    setFilters(draft);
    resetPages();
  }
  function reset() {
    setDraft(DEFAULT_FILTERS);
    setFilters(DEFAULT_FILTERS);
    resetPages();
  }

  const recordTotal = showRecords ? records.data?.total ?? 0 : 0;
  const canonical = showObservations ? observationSummary.data : null;
  const importOptions = uniqueImports(records.data?.items ?? [], observations.data?.items ?? []);
  return (
    <>
      <header className="page-header">
        <div><p className="eyebrow">EVIDENCIA NO PUBLICADA</p><h1>Observaciones no publicadas</h1></div>
        <p className="page-intro">Registros conservados que TIVM no publicó como hallazgos operativos.</p>
      </header>

      <section className="summary-grid quarantine-summary" aria-label="Resumen de evidencia no publicada">
        <Summary label="Total conservado" value={recordTotal + (canonical?.total ?? 0)} />
        <Summary label="Registros de importación no procesables" value={recordTotal} />
        <Summary label="Observaciones canónicas no resueltas" value={canonical?.unresolved ?? 0} />
        <Summary label="Observaciones en cuarentena" value={canonical?.quarantined ?? 0} />
      </section>

      <section className="content-section">
        <form className="filter-panel quarantine-filters" onSubmit={apply}>
          <div className="filter-bar">
            <label>Buscar<input value={draft.search ?? ""} maxLength={200} placeholder="Título, referencia, activo, archivo o localizador" onChange={(event) => setDraft({ ...draft, search: event.target.value || undefined })} /></label>
            <label>Fuente<input value={draft.source ?? ""} maxLength={200} onChange={(event) => setDraft({ ...draft, source: event.target.value || undefined })} /></label>
            <label>Estado<select value={draft.status ?? ""} onChange={(event) => setDraft({ ...draft, status: event.target.value || undefined })}><option value="">Todos</option><option value="UNRESOLVED">No resuelta</option><option value="QUARANTINED">En cuarentena</option><option value="NOT_PUBLISHABLE">No publicable</option><option value="INVALID">Inválido</option><option value="AMBIGUOUS">Ambiguo</option><option value="CONFLICT">En conflicto</option></select></label>
            <label>Tipo de registro<select value={draft.record_type ?? "ALL"} onChange={(event) => setDraft({ ...draft, record_type: event.target.value as QuarantineFilters["record_type"] })}><option value="ALL">Todos</option><option value="IMPORT_RECORD">Registros no procesables</option><option value="OBSERVATION">Observaciones no publicadas</option></select></label>
            <label>Orden<select value={draft.sort ?? "received_desc"} onChange={(event) => setDraft({ ...draft, sort: event.target.value as QuarantineFilters["sort"] })}><option value="received_desc">Recepción más reciente</option><option value="received_asc">Recepción más antigua</option><option value="source_asc">Fuente</option><option value="status_asc">Estado</option><option value="reason_asc">Motivo</option></select></label>
          </div>
          <details className="secondary-filters"><summary>Filtros adicionales</summary><div className="filter-bar">
            <label>Recibido desde<input type="date" value={draft.received_from ?? ""} onChange={(event) => setDraft({ ...draft, received_from: event.target.value || undefined })} /></label>
            <label>Recibido hasta<input type="date" value={draft.received_to ?? ""} onChange={(event) => setDraft({ ...draft, received_to: event.target.value || undefined })} /></label>
            <label>Activo<select value={draft.asset_resolved ?? ""} onChange={(event) => setDraft({ ...draft, asset_resolved: (event.target.value || undefined) as QuarantineFilters["asset_resolved"] })}><option value="">Todos</option><option value="true">Resuelto</option><option value="false">No resuelto</option></select></label>
            <label>Importación<select value={draft.import_id ?? ""} onChange={(event) => setDraft({ ...draft, import_id: event.target.value || undefined })}><option value="">Todas</option>{importOptions.map((item) => <option value={item.id} key={item.id}>{item.label}</option>)}</select></label>
            <label>Motivo o categoría<input value={draft.reason ?? ""} maxLength={500} onChange={(event) => setDraft({ ...draft, reason: event.target.value || undefined })} /></label>
          </div></details>
          <div className="form-actions"><button type="submit" className="button primary">Aplicar</button><button type="button" className="button secondary" onClick={reset}>Limpiar</button></div>
        </form>
      </section>

      <section className="content-section" aria-labelledby="import-records-title">
        <div className="section-heading"><div><p className="eyebrow">Registros de importación</p><h2 id="import-records-title">No procesables</h2></div></div>
        {!showRecords ? <p className="empty-inline">Sección excluida por el filtro de tipo.</p> : <AsyncState loading={records.loading} error={records.error} empty={records.data?.items.length === 0} emptyTitle="Sin registros no procesables" emptyDetail="No hay unidades de importación no procesables con estos filtros." onReset={isApiError(records.error, 422) ? () => { setRecordCursor(undefined); setRecordHistory([]); } : undefined}>
          <ImportRecordsTable tenantId={tenantId} items={records.data?.items ?? []} />
          <CursorControls canGoBack={recordHistory.length > 0} nextCursor={records.data?.next_cursor ?? null} loading={records.loading} onBack={() => { const previous = recordHistory.at(-1); setRecordHistory((items) => items.slice(0, -1)); setRecordCursor(previous); }} onNext={(next) => { setRecordHistory((items) => [...items, recordCursor]); setRecordCursor(next); }} />
        </AsyncState>}
      </section>

      <section className="content-section" aria-labelledby="canonical-observations-title">
        <div className="section-heading"><div><p className="eyebrow">Observaciones canónicas</p><h2 id="canonical-observations-title">No publicadas</h2></div></div>
        {!showObservations ? <p className="empty-inline">Sección excluida por el filtro de tipo.</p> : <AsyncState loading={observations.loading} error={observations.error} empty={observations.data?.items.length === 0} emptyTitle="Sin observaciones canónicas no publicadas" emptyDetail="No hay observaciones no resueltas o en cuarentena con estos filtros." onReset={isApiError(observations.error, 422) ? () => { setObservationCursor(undefined); setObservationHistory([]); } : undefined}>
          <ObservationsTable tenantId={tenantId} items={observations.data?.items ?? []} />
          <CursorControls canGoBack={observationHistory.length > 0} nextCursor={observations.data?.next_cursor ?? null} loading={observations.loading} onBack={() => { const previous = observationHistory.at(-1); setObservationHistory((items) => items.slice(0, -1)); setObservationCursor(previous); }} onNext={(next) => { setObservationHistory((items) => [...items, observationCursor]); setObservationCursor(next); }} />
        </AsyncState>}
      </section>
    </>
  );
}

function Summary({ label, value }: { label: string; value: number }) {
  return <article className="summary-card"><span>{label}</span><strong>{value}</strong></article>;
}

function ImportRecordsTable({ tenantId, items }: { tenantId: string; items: QuarantineImportRecord[] }) {
  return <div className="data-card quarantine-table"><table><thead><tr><th>Registro</th><th>Motivo</th><th>Fuente</th><th>Origen</th><th>Recepción</th><th>Estado</th></tr></thead><tbody>{items.map((item) => <tr key={item.id}>
    <td><Link to={`/tenants/${tenantId}/observations/import-record/${item.id}`}>{locator(item.raw_locator, item.record_sequence)}</Link><small>{item.title ?? item.description ?? "Sin descripción"}</small><small className="mono wrap-anywhere">{item.source_record_id ?? item.id}</small></td>
    <td>{item.issue_message ?? "No reportado"}<small>{item.issue_code ? translate(item.issue_code) : "Sin categoría registrada"}{item.issue_field ? ` · Campo: ${item.issue_field}` : ""}</small></td>
    <td><strong>{item.source.display_name}</strong><small>{item.source.code} · {item.source.namespace}</small></td>
    <td><Link to={`/tenants/${tenantId}/imports/${item.origin.import_id}`}>Ver importación</Link><small className="wrap-anywhere">{item.origin.original_filename}</small><small className="mono wrap-anywhere">Artifact: {item.origin.artifact_id}</small></td>
    <td>{formatDate(item.created_at, "No reportada")}</td>
    <td><span className="badge">{translate(item.publication_state)}</span><small>{item.final_disposition ? translate(item.final_disposition) : translate(item.resolution_state)}</small></td>
  </tr>)}</tbody></table></div>;
}

function ObservationsTable({ tenantId, items }: { tenantId: string; items: QuarantineObservation[] }) {
  return <div className="data-card quarantine-table"><table><thead><tr><th>Observación</th><th>Activo</th><th>Contexto</th><th>Motivo</th><th>Origen</th><th>Estado</th></tr></thead><tbody>{items.map((item) => <tr key={item.id}>
    <td><Link to={`/tenants/${tenantId}/observations/observation/${item.id}`}>{item.reported_title ?? "Observación sin título"}</Link><small className="mono wrap-anywhere">Ocurrencia: {item.source_occurrence_id ?? "No reportada"}</small>{item.source_record_id ? <small className="mono wrap-anywhere">Referencia: {item.source_record_id}</small> : null}</td>
    <td>{item.asset ? <><Link to={`/tenants/${tenantId}/assets/${item.asset.id}`}>{item.asset.display_name}</Link><small>{item.asset.identifier ?? "Identificador no reportado"} · {translate(item.asset.asset_type)}</small></> : <strong>No resuelto</strong>}</td>
    <td>{item.service_protocol ?? "No reportado"}<small>Puerto: {item.service_port ?? "No reportado"} · Servicio: {item.affected_service ?? "No reportado"}</small></td>
    <td>{item.resolution_reason}<small>{item.reported_classification ? `Clasificación: ${translate(item.reported_classification)}` : "Clasificación no reportada"}</small></td>
    <td><strong>{item.source.display_name}</strong><small>{item.origin.import_id ? <Link to={`/tenants/${tenantId}/imports/${item.origin.import_id}`}>Ver importación</Link> : "Importación no relacionada"}</small><small className="mono wrap-anywhere">{item.origin.original_filename ?? "Archivo no reportado"}{item.origin.artifact_id ? ` · Artifact: ${item.origin.artifact_id}` : ""}</small></td>
    <td><span className="badge">{translate(item.publication_status)}</span><small>Última recepción: {formatDate(item.received_at, "No reportada")}</small></td>
  </tr>)}</tbody></table></div>;
}

function locator(value: Record<string, unknown>, sequence: number) {
  const entries = Object.entries(value).filter(([, item]) => typeof item === "string" || typeof item === "number");
  return entries.length ? entries.map(([key, item]) => `${key}: ${String(item)}`).join(" · ") : `Unidad ${sequence}`;
}

function uniqueImports(records: QuarantineImportRecord[], observations: QuarantineObservation[]) {
  const values = new Map<string, string>();
  for (const item of records) values.set(item.origin.import_id, item.origin.original_filename);
  for (const item of observations) if (item.origin.import_id) values.set(item.origin.import_id, item.origin.original_filename ?? "Importación relacionada");
  return [...values].map(([id, label]) => ({ id, label })).sort((a, b) => a.label.localeCompare(b.label));
}

const labels: Record<string, string> = {
  UNRESOLVED: "No resuelta", QUARANTINED: "En cuarentena", NOT_PUBLISHABLE: "No publicable",
  INVALID: "Inválido", AMBIGUOUS: "Ambiguo", CONFLICT: "En conflicto", MATCHED: "Resuelto",
  UNRESOLVED_ASSET: "Activo no resuelto", HOST: "Host", REVIEW_REQUIRED: "Revisión requerida",
};
function translate(value: string) { return labels[value] ?? value.replaceAll("_", " ").toLocaleLowerCase("es"); }
