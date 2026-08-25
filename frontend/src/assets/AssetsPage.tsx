import { type FormEvent, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import type { Asset } from "../api/contracts";
import { isApiError } from "../api/errors";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { listAssets, type AssetFilters } from "./api";

const emptyFilters: AssetFilters = { status: "ACTIVE" };

export function AssetsPage() {
  const { tenantId } = useTenantAccess();
  const [draft, setDraft] = useState<AssetFilters>(emptyFilters);
  const [filters, setFilters] = useState<AssetFilters>(emptyFilters);
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const queryKey = useMemo(() => JSON.stringify(filters), [filters]);
  const state = useApiResource(
    (signal) => listAssets(tenantId, { ...filters, cursor }, signal),
    [tenantId, queryKey, cursor],
  );

  function apply(event: FormEvent) {
    event.preventDefault();
    setFilters(draft);
    setCursor(undefined);
    setHistory([]);
  }

  function reset() {
    setDraft(emptyFilters);
    setFilters(emptyFilters);
    setCursor(undefined);
    setHistory([]);
  }

  return (
    <>
      <header className="page-header"><div><p className="eyebrow">Inventario</p><h1>Activos</h1></div><p className="page-intro">Hosts canónicos visibles para este cliente.</p></header>
      <form className="filter-bar" onSubmit={apply}>
        <label>Buscar<input value={draft.search ?? ""} maxLength={200} placeholder="Nombre, IP o ID" onChange={(e) => setDraft({ ...draft, search: e.target.value })} /></label>
        <label>Ambiente<input value={draft.environment ?? ""} maxLength={100} onChange={(e) => setDraft({ ...draft, environment: e.target.value })} /></label>
        <label>Tipo<select value={draft.asset_type ?? ""} onChange={(e) => setDraft({ ...draft, asset_type: e.target.value || undefined })}><option value="">Todos</option><option value="HOST">HOST</option></select></label>
        <label>Estado<select value={draft.status ?? ""} onChange={(e) => setDraft({ ...draft, status: e.target.value || undefined })}><option value="ACTIVE">Activos</option><option value="ARCHIVED">Archivados</option><option value="">Todos</option></select></label>
        <label>Criticidad<select value={draft.criticality_level ?? ""} onChange={(e) => setDraft({ ...draft, criticality_level: e.target.value ? Number(e.target.value) : undefined })}><option value="">Todas</option><option value="1">Nivel 1</option><option value="2">Nivel 2</option><option value="3">Nivel 3</option><option value="4">Nivel 4</option></select></label>
        <label>Fuente<input value={draft.source_system ?? ""} maxLength={64} placeholder="Sistema fuente" onChange={(e) => setDraft({ ...draft, source_system: e.target.value || undefined })} /></label>
        <label className="check"><input type="checkbox" checked={draft.unclassified ?? false} onChange={(e) => setDraft({ ...draft, unclassified: e.target.checked || undefined })} />Sin clasificar</label>
        <label className="check"><input type="checkbox" checked={draft.with_actionables ?? false} onChange={(e) => setDraft({ ...draft, with_actionables: e.target.checked || undefined })} />Con accionables</label>
        <label className="check"><input type="checkbox" checked={draft.with_informativos ?? false} onChange={(e) => setDraft({ ...draft, with_informativos: e.target.checked || undefined })} />Con informativos</label>
        <label className="check"><input type="checkbox" checked={draft.without_findings ?? false} onChange={(e) => setDraft({ ...draft, without_findings: e.target.checked || undefined })} />Sin hallazgos</label>
        <label>Orden<select value={draft.sort ?? "last_observed"} onChange={(e) => setDraft({ ...draft, sort: e.target.value })}><option value="last_observed">Última observación</option><option value="asset">Activo</option><option value="actionable">Accionables</option><option value="criticality">Criticidad</option></select></label>
        <button className="button primary" type="submit">Aplicar</button>
      </form>
      <AsyncState
        loading={state.loading}
        error={state.error}
        empty={state.data?.items.length === 0}
        emptyTitle="Sin activos"
        emptyDetail="No hay activos que coincidan con estos filtros."
        onReset={isApiError(state.error, 422) ? reset : undefined}
      >
        <div className="data-card">
          <table><thead><tr><th>Activo</th><th>Ambiente</th><th>Ubicación</th><th>Exposición</th><th>Hallazgos</th><th>Última observación</th><th>Criticidad</th><th>Estado</th></tr></thead>
            <tbody>{state.data?.items.map((asset) => <tr key={asset.id}><td><Link to={`/tenants/${tenantId}/assets/${asset.id}`}><strong>{asset.display_name}</strong></Link><small>{asset.asset_type}</small></td><td>{asset.environment ?? "No reportado"}</td><td>{asset.location ?? "No reportado"}</td><td><ExposureSummary asset={asset} /></td><td><Link to={`/tenants/${tenantId}/findings?asset_id=${asset.id}`}>Accionables: {asset.actionable_count}</Link><small> · </small><Link to={`/tenants/${tenantId}/informational-findings?asset_id=${asset.id}`}>Informativos: {asset.informational_count}</Link></td><td>{formatDate(asset.last_observed_at)}</td><td><span className="badge">{asset.criticality_level === null ? "Sin clasificar" : `Nivel ${asset.criticality_level}`}</span></td><td>{formatStatus(asset.status)}</td></tr>)}</tbody>
          </table>
        </div>
        <CursorControls
          canGoBack={history.length > 0}
          nextCursor={state.data?.next_cursor ?? null}
          loading={state.loading}
          onBack={() => { const previous = history.at(-1); setHistory((items) => items.slice(0, -1)); setCursor(previous); }}
          onNext={(next) => { setHistory((items) => [...items, cursor]); setCursor(next); }}
        />
      </AsyncState>
    </>
  );
}

function ExposureSummary({ asset }: { asset: Asset }) {
  return <><span>{asset.port_exposure_count} {asset.port_exposure_count === 1 ? "puerto" : "puertos"}</span>{asset.portless_exposure_count > 0 ? <small>{asset.portless_exposure_count} {asset.portless_exposure_count === 1 ? "exposición" : "exposiciones"} sin puerto · {asset.portless_exposure_observation_count} {asset.portless_exposure_observation_count === 1 ? "observación" : "observaciones"}</small> : null}{asset.missing_network_context_count > 0 ? <small>{asset.missing_network_context_count} {asset.missing_network_context_count === 1 ? "observación" : "observaciones"} sin puerto ni protocolo</small> : null}</>;
}

function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat("es", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value)) : "No reportado";
}

function formatStatus(value: string) {
  return value === "ACTIVE" ? "Activo" : value;
}
