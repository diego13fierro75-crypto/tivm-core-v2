import { type FormEvent, useMemo, useState } from "react";

import { isApiError } from "../api/errors";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { listUnresolvedObservations } from "./api";
import { ObservationList } from "./ObservationList";
import { ImportRecordTable } from "../imports/ImportRecordTable";

type Filters = { publication_status?: string; source_system?: string };

export function ObservationsPage() {
  const { tenantId } = useTenantAccess();
  const [draft, setDraft] = useState<Filters>({});
  const [filters, setFilters] = useState<Filters>({});
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const key = useMemo(() => JSON.stringify(filters), [filters]);
  const state = useApiResource((signal) => listUnresolvedObservations(tenantId, { ...filters, cursor }, signal), [tenantId, key, cursor]);
  function apply(event: FormEvent) { event.preventDefault(); setFilters(draft); setCursor(undefined); setHistory([]); }
  function reset() { setDraft({}); setFilters({}); setCursor(undefined); setHistory([]); }
  return <><header className="page-header"><div><p className="eyebrow">Evidencia no publicada</p><h1>No resueltas y en cuarentena</h1></div><p className="page-intro">Registros conservados que no se publicaron como findings operativos.</p></header><section className="content-section"><div className="section-heading"><div><p className="eyebrow">Importaciones</p><h2>Unidades no procesables</h2></div></div><ImportRecordTable tenantId={tenantId} nonPublished /></section><section className="content-section"><div className="section-heading"><div><p className="eyebrow">Observaciones canónicas</p><h2>No resueltas y en cuarentena</h2></div></div><form className="filter-bar" onSubmit={apply}><label>Fuente<input value={draft.source_system ?? ""} maxLength={64} onChange={(e) => setDraft({ ...draft, source_system: e.target.value })} /></label><label>Estado<select value={draft.publication_status ?? ""} onChange={(e) => setDraft({ ...draft, publication_status: e.target.value || undefined })}><option value="">Ambos</option><option value="UNRESOLVED">No resuelta</option><option value="QUARANTINED">Cuarentena</option></select></label><button type="submit" className="button primary">Aplicar</button></form><AsyncState loading={state.loading} error={state.error} empty={state.data?.items.length === 0} emptyTitle="Sin observaciones pendientes" emptyDetail="No existen observaciones canónicas no resueltas o en cuarentena con estos filtros." onReset={isApiError(state.error, 422) ? reset : undefined}><ObservationList observations={state.data?.items ?? []} /><CursorControls canGoBack={history.length > 0} nextCursor={state.data?.next_cursor ?? null} onBack={() => { const previous = history.at(-1); setHistory((items) => items.slice(0, -1)); setCursor(previous); }} onNext={(next) => { setHistory((items) => [...items, cursor]); setCursor(next); }} /></AsyncState></section></>;
}
