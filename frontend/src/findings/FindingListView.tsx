import { type FormEvent, useMemo, useState } from "react";
import { Link } from "react-router-dom";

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
import { formatDate } from "./format";

export function FindingListView({ kind }: { kind: FindingKind }) {
  const { tenantId } = useTenantAccess();
  const informational = kind === "informational";
  const [draft, setDraft] = useState<FindingFilters>({});
  const [filters, setFilters] = useState<FindingFilters>({});
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const queryKey = useMemo(() => JSON.stringify(filters), [filters]);
  const state = useApiResource(
    (signal) => listFindings(tenantId, kind, { ...filters, cursor }, signal),
    [tenantId, kind, queryKey, cursor],
  );
  const actionableSummary = useApiResource(
    (signal) => getFindingSummary(tenantId, signal),
    [tenantId],
    !informational,
  );
  const informationalSummary = useApiResource(
    (signal) => getInformationalFindingSummary(tenantId, filters, signal),
    [tenantId, queryKey],
    informational,
  );

  function apply(event: FormEvent) {
    event.preventDefault();
    setFilters(draft);
    setCursor(undefined);
    setHistory([]);
  }

  function reset() {
    setDraft({});
    setFilters({});
    setCursor(undefined);
    setHistory([]);
  }

  const base = informational ? "informational-findings" : "findings";
  return (
    <>
      <header className="page-header"><div><p className="eyebrow">{informational ? "Evidencia conservada" : "Exposición técnica"}</p><h1>{informational ? "Hallazgos informativos" : "Vulnerabilidades accionables"}</h1></div><p className="page-intro">{informational ? "Separados de severidad, riesgo y métricas accionables." : "Ocurrencias técnicas activas vinculadas a activos canónicos."}</p></header>
      {informational ? <AsyncState loading={informationalSummary.loading} error={informationalSummary.error}>{informationalSummary.data ? <div className="summary-strip" aria-label="Resumen informativos"><div><span>Total informativos</span><strong>{informationalSummary.data.total}</strong></div><div><span>Activos</span><strong>{informationalSummary.data.assets}</strong></div><div><span>Fuentes</span><strong>{informationalSummary.data.sources}</strong></div></div> : null}</AsyncState> : <AsyncState loading={actionableSummary.loading} error={actionableSummary.error}>{actionableSummary.data ? <div className="summary-strip" aria-label="Resumen actionable">{Object.entries(actionableSummary.data).map(([key, value]) => <div key={key}><span>{summaryLabel(key)}</span><strong>{value}</strong></div>)}</div> : null}</AsyncState>}
      <form className="filter-bar" onSubmit={apply}>
        <label>Buscar<input value={draft.search ?? ""} maxLength={512} placeholder="Título o referencia" onChange={(e) => setDraft({ ...draft, search: e.target.value })} /></label>
        <label>Fuente<input value={draft.source_system ?? ""} maxLength={64} onChange={(e) => setDraft({ ...draft, source_system: e.target.value })} /></label>
        <label>Identidad<select value={draft.identity_status ?? ""} onChange={(e) => setDraft({ ...draft, identity_status: e.target.value || undefined })}><option value="">Todas</option><option value="CONFIRMED">Confirmada</option><option value="PROVISIONAL">Provisional</option></select></label>
        {!informational ? <label>Severidad<select value={draft.technical_severity ?? ""} onChange={(e) => setDraft({ ...draft, technical_severity: e.target.value || undefined })}><option value="">Todas</option><option value="UNKNOWN">Unknown</option><option value="LOW">Baja</option><option value="MEDIUM">Media</option><option value="HIGH">Alta</option><option value="CRITICAL">Crítica</option></select></label> : null}
        <button className="button primary" type="submit">Aplicar</button>
      </form>
      <AsyncState
        loading={state.loading}
        error={state.error}
        empty={state.data?.items.length === 0}
        emptyTitle={informational ? "Sin informativos" : "Sin hallazgos accionables"}
        emptyDetail="No hay resultados que coincidan con estos filtros."
        onReset={isApiError(state.error, 422) ? reset : undefined}
      >
        <div className="finding-list">
          {state.data?.items.map((finding) => (
            <Link className="finding-card" key={finding.id} to={`/tenants/${tenantId}/${base}/${finding.id}`}>
              <div className="finding-main"><span className="badge">{finding.identity_status}</span><h2>{finding.title ?? "Sin título reportado"}</h2><p>{finding.identity_basis}</p></div>
              <div className="finding-meta"><span className={`severity severity-${(finding.technical_severity ?? "unknown").toLowerCase()}`}>{informational ? "INFORMATIVO" : finding.technical_severity ?? "UNKNOWN"}</span><small>Última observación</small><strong>{formatDate(finding.last_observed_at)}</strong></div>
            </Link>
          ))}
        </div>
        <CursorControls canGoBack={history.length > 0} nextCursor={state.data?.next_cursor ?? null} loading={state.loading} onBack={() => { const previous = history.at(-1); setHistory((items) => items.slice(0, -1)); setCursor(previous); }} onNext={(next) => { setHistory((items) => [...items, cursor]); setCursor(next); }} />
      </AsyncState>
    </>
  );
}

function summaryLabel(key: string) {
  return ({ total: "Total", unknown: "Unknown", low: "Baja", medium: "Media", high: "Alta", critical: "Crítica" } as Record<string, string>)[key] ?? key;
}
