import { type FormEvent, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import type { Finding } from "../api/contracts";
import { isApiError } from "../api/errors";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import {
  getFindingSummary,
  getInformationalFindingSummary,
  listFindings,
  type FindingFilters,
  type FindingKind,
} from "./api";
import {
  assetTypeLabel,
  formatDate,
  identityLabel,
  observationCountLabel,
  recordStatusLabel,
  referenceTypeLabel,
  severityLabel,
} from "./format";

const ACTIONABLE_DEFAULTS: FindingFilters = {
  record_status: "ACTIVE",
  sort: "last_observed_desc",
};

const INFORMATIONAL_DEFAULTS: FindingFilters = {
  record_status: "ACTIVE",
  sort: "last_observed_desc",
};

export function FindingListView({ kind }: { kind: FindingKind }) {
  const { tenantId } = useTenantAccess();
  const informational = kind === "informational";
  const initial = informational ? INFORMATIONAL_DEFAULTS : ACTIONABLE_DEFAULTS;
  const [draft, setDraft] = useState<FindingFilters>(initial);
  const [filters, setFilters] = useState<FindingFilters>(initial);
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const queryKey = useMemo(() => JSON.stringify(filters), [filters]);
  const state = useApiResource(
    (signal) => listFindings(tenantId, kind, { ...filters, cursor }, signal),
    [tenantId, kind, queryKey, cursor],
  );
  const actionableSummary = useApiResource(
    (signal) => getFindingSummary(tenantId, filters, signal),
    [tenantId, queryKey],
    !informational,
  );
  const informationalSummary = useApiResource(
    (signal) => getInformationalFindingSummary(tenantId, filters, signal),
    [tenantId, queryKey],
    informational,
  );

  useEffect(() => {
    if (cursor && isApiError(state.error, 422)) {
      setCursor(undefined);
      setHistory([]);
    }
  }, [cursor, state.error]);

  function apply(event: FormEvent) {
    event.preventDefault();
    setFilters(draft);
    setCursor(undefined);
    setHistory([]);
  }

  function reset() {
    const defaults = informational ? INFORMATIONAL_DEFAULTS : ACTIONABLE_DEFAULTS;
    setDraft(defaults);
    setFilters(defaults);
    setCursor(undefined);
    setHistory([]);
  }

  return (
    <>
      <header className="page-header">
        <div>
          <p className="eyebrow">{informational ? "Evidencia conservada" : "Exposición técnica"}</p>
          <h1>{informational ? "Hallazgos informativos" : "Hallazgos accionables"}</h1>
        </div>
        <p className="page-intro">
          {informational
            ? "Evidencia técnica y contexto conservados que no requieren una acción de remediación."
            : "Condiciones técnicas que requieren análisis, mitigación o remediación."}
        </p>
      </header>
      {informational ? (
        <AsyncState loading={informationalSummary.loading} error={informationalSummary.error}>
          {informationalSummary.data ? (
            <div className="summary-strip" aria-label="Resumen informativos">
              <div><span>Total informativos</span><strong>{informationalSummary.data.total}</strong></div>
              <div><span>Activos canónicos</span><strong>{informationalSummary.data.assets}</strong></div>
              <div><span>Observaciones publicadas</span><strong>{informationalSummary.data.observations}</strong></div>
              <div><span>Fuentes observadoras</span><strong>{informationalSummary.data.sources}</strong></div>
            </div>
          ) : null}
        </AsyncState>
      ) : (
        <AsyncState loading={actionableSummary.loading} error={actionableSummary.error}>
          {actionableSummary.data ? (
            <div className="summary-strip" aria-label="Resumen accionables">
              {Object.entries(actionableSummary.data).map(([key, value]) => (
                <div key={key}><span>{summaryLabel(key)}</span><strong>{value}</strong></div>
              ))}
            </div>
          ) : null}
        </AsyncState>
      )}
      <form className="filter-bar" onSubmit={apply}>
        <label>Buscar<input value={draft.search ?? ""} maxLength={512} placeholder="Título, referencia, plugin o activo" onChange={(event) => setDraft({ ...draft, search: event.target.value || undefined })} /></label>
        <label>Fuente<input value={draft.source_system ?? ""} maxLength={64} onChange={(event) => setDraft({ ...draft, source_system: event.target.value || undefined })} /></label>
        <label>{informational ? "Estado de identidad" : "Identidad"}<select value={draft.identity_status ?? ""} onChange={(event) => setDraft({ ...draft, identity_status: event.target.value || undefined })}><option value="">Todos</option><option value="CONFIRMED">Confirmada</option><option value="PROVISIONAL">Provisional</option></select></label>
        {!informational ? (
          <>
            <label>Severidad<select value={draft.unclassified ? "UNCLASSIFIED" : draft.technical_severity ?? ""} onChange={(event) => setDraft({ ...draft, technical_severity: event.target.value && event.target.value !== "UNCLASSIFIED" ? event.target.value : undefined, unclassified: event.target.value === "UNCLASSIFIED" || undefined })}><option value="">Todas</option><option value="UNCLASSIFIED">Sin clasificar</option><option value="LOW">Baja</option><option value="MEDIUM">Media</option><option value="HIGH">Alta</option><option value="CRITICAL">Crítica</option></select></label>
            <label>Estado del registro<select value={draft.record_status ?? "ACTIVE"} onChange={(event) => setDraft({ ...draft, record_status: event.target.value })}><option value="ACTIVE">Activo</option><option value="ARCHIVED">Archivado</option></select></label>
            <label>Orden<select value={draft.sort ?? "last_observed_desc"} onChange={(event) => setDraft({ ...draft, sort: event.target.value })}><option value="last_observed_desc">Última observación</option><option value="severity_desc">Severidad</option><option value="title_asc">Título</option><option value="asset_asc">Activo</option><option value="observation_count_desc">Observaciones</option><option value="first_observed_desc">Primera observación</option></select></label>
          </>
        ) : (
          <>
            <label>Estado del registro<select value={draft.record_status ?? "ACTIVE"} onChange={(event) => setDraft({ ...draft, record_status: event.target.value })}><option value="ACTIVE">Activo</option><option value="ARCHIVED">Archivado</option><option value="ALL">Todos</option></select></label>
            <label>Orden<select value={draft.sort ?? "last_observed_desc"} onChange={(event) => setDraft({ ...draft, sort: event.target.value })}><option value="last_observed_desc">Última observación</option><option value="first_observed_desc">Primera observación</option><option value="title_asc">Título</option><option value="asset_asc">Activo</option><option value="observation_count_desc">Cantidad de observaciones</option></select></label>
          </>
        )}
        {informational ? (
          <details className="secondary-filters">
            <summary>Filtros secundarios</summary>
            <div>
              <label>Ambiente<input value={draft.environment ?? ""} maxLength={100} onChange={(event) => setDraft({ ...draft, environment: event.target.value || undefined })} /></label>
              <label>Ubicación<input value={draft.location ?? ""} maxLength={200} onChange={(event) => setDraft({ ...draft, location: event.target.value || undefined })} /></label>
              <label>Recibido desde<input type="datetime-local" value={draft.received_from ?? ""} onChange={(event) => setDraft({ ...draft, received_from: event.target.value || undefined })} /></label>
              <label>Recibido hasta<input type="datetime-local" value={draft.received_to ?? ""} onChange={(event) => setDraft({ ...draft, received_to: event.target.value || undefined })} /></label>
              <label className="check"><input type="checkbox" checked={draft.include_archived_assets ?? false} onChange={(event) => setDraft({ ...draft, include_archived_assets: event.target.checked || undefined })} /> Incluir activos archivados</label>
            </div>
          </details>
        ) : (
          <details className="secondary-filters">
            <summary>Filtros secundarios</summary>
            <div>
              <label>Ambiente<input value={draft.environment ?? ""} maxLength={100} onChange={(event) => setDraft({ ...draft, environment: event.target.value || undefined })} /></label>
              <label>Ubicación<input value={draft.location ?? ""} maxLength={200} onChange={(event) => setDraft({ ...draft, location: event.target.value || undefined })} /></label>
              <label>Recibida desde<input type="datetime-local" value={draft.received_from ?? ""} onChange={(event) => setDraft({ ...draft, received_from: event.target.value || undefined })} /></label>
              <label>Recibida hasta<input type="datetime-local" value={draft.received_to ?? ""} onChange={(event) => setDraft({ ...draft, received_to: event.target.value || undefined })} /></label>
              <label>Referencia CVE<select value={draft.has_cve === undefined ? "" : String(draft.has_cve)} onChange={(event) => setDraft({ ...draft, has_cve: event.target.value === "" ? undefined : event.target.value === "true" })}><option value="">Con o sin CVE</option><option value="true">Con CVE</option><option value="false">Sin CVE</option></select></label>
              <label className="check"><input type="checkbox" checked={draft.include_archived_assets ?? false} onChange={(event) => setDraft({ ...draft, include_archived_assets: event.target.checked || undefined })} /> Incluir activos archivados</label>
            </div>
          </details>
        )}
        <button className="button primary" type="submit">Aplicar</button>
        <button className="button ghost" type="button" onClick={reset}>Restablecer</button>
      </form>
      <AsyncState loading={state.loading} error={state.error} empty={state.data?.items.length === 0} emptyTitle={informational ? "Sin informativos" : "Sin hallazgos accionables"} emptyDetail="No hay resultados que coincidan con estos filtros." onReset={!cursor && isApiError(state.error, 422) ? reset : undefined}>
        {informational ? (
          <div className="data-card finding-table informational-finding-table">
            <table>
              <thead><tr><th>Hallazgo</th><th>Referencia</th><th>Activo</th><th>Exposición</th><th>Actividad</th><th>Estado</th></tr></thead>
              <tbody>{state.data?.items.map((item) => <InformationalRow key={item.id} finding={item} tenantId={tenantId} />)}</tbody>
            </table>
          </div>
        ) : (
          <div className="data-card finding-table">
            <table>
              <thead><tr><th>Hallazgo</th><th>Referencia</th><th>Activo</th><th>Exposición</th><th>Actividad</th><th>Severidad</th><th>Estado</th></tr></thead>
              <tbody>{state.data?.items.map((item) => <ActionableRow key={item.id} finding={item} tenantId={tenantId} />)}</tbody>
            </table>
          </div>
        )}
        <CursorControls canGoBack={history.length > 0} nextCursor={state.data?.next_cursor ?? null} loading={state.loading} onBack={() => { const previous = history.at(-1); setHistory((items) => items.slice(0, -1)); setCursor(previous); }} onNext={(next) => { setHistory((items) => [...items, cursor]); setCursor(next); }} />
      </AsyncState>
    </>
  );
}

function InformationalRow({ finding, tenantId }: { finding: Finding; tenantId: string }) {
  const reference = finding.primary_reference ?? finding.plugin_references[0];
  const exposure = finding.exposures[0];
  return (
    <tr>
      <td><Link to={`/tenants/${tenantId}/informational-findings/${finding.id}`}><strong>{finding.title ?? "Sin título reportado"}</strong></Link><small>{identityLabel(finding.identity_status)}</small></td>
      <td>{reference ? <><strong>{reference.raw_value}</strong><small>{referenceTypeLabel(reference.identifier_type)}</small></> : "Sin referencia reportada"}</td>
      <td><Link to={`/tenants/${tenantId}/assets/${finding.asset.id}`}><strong>{finding.asset.display_name}</strong></Link><small>{assetTypeLabel(finding.asset.asset_type)}</small></td>
      <td>{exposure && (exposure.protocol || exposure.port !== null || exposure.service) ? <><strong>{exposureLabel(exposure.protocol, exposure.port)}</strong><small>{exposure.service ?? "Servicio no reportado"}{finding.exposures.length > 1 ? ` · +${finding.exposures.length - 1}` : ""}</small></> : "No reportado"}</td>
      <td><strong>{observationCountLabel(finding.observation_count)}</strong><small>Última observación: {formatDate(finding.last_observed_at, "No reportada")}</small></td>
      <td>{recordStatusLabel(finding.record_status)}</td>
    </tr>
  );
}

function ActionableRow({ finding, tenantId }: { finding: Finding; tenantId: string }) {
  const reference = finding.primary_reference ?? finding.plugin_references[0];
  const exposure = finding.exposures[0];
  return (
    <tr>
      <td><Link to={`/tenants/${tenantId}/findings/${finding.id}`}><strong>{finding.title ?? "Sin título reportado"}</strong></Link><small>{identityLabel(finding.identity_status)}</small></td>
      <td>{reference ? <><strong>{reference.raw_value}</strong><small>{referenceTypeLabel(reference.identifier_type)}</small></> : "Sin referencia confirmada"}</td>
      <td><Link to={`/tenants/${tenantId}/assets/${finding.asset.id}`}><strong>{finding.asset.display_name}</strong></Link><small>{assetTypeLabel(finding.asset.asset_type)}</small></td>
      <td>{exposure && (exposure.protocol || exposure.port !== null || exposure.service) ? <><strong>{exposureLabel(exposure.protocol, exposure.port)}</strong><small>{exposure.service ?? "Servicio no reportado"}{finding.exposures.length > 1 ? ` · +${finding.exposures.length - 1}` : ""}</small></> : "No reportado"}</td>
      <td><strong>{observationCountLabel(finding.observation_count)}</strong><small>Última observación: {formatDate(finding.last_observed_at, "No reportada")}</small></td>
      <td><span className={`severity severity-${(finding.technical_severity ?? "unknown").toLowerCase()}`}>{severityLabel(finding.technical_severity)}</span></td>
      <td>{recordStatusLabel(finding.record_status)}</td>
    </tr>
  );
}

function exposureLabel(protocol: string | null, port: number | null) {
  if (protocol && port !== null) return `${protocol.toUpperCase()}/${port}`;
  if (protocol) return protocol.toUpperCase();
  if (port !== null) return `Puerto ${port}`;
  return "No reportado";
}

function summaryLabel(key: string) {
  return ({ total: "Total", unknown: "Sin clasificar", low: "Baja", medium: "Media", high: "Alta", critical: "Crítica" } as Record<string, string>)[key] ?? key;
}
