import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { AssetFindingPanels } from "../findings/AssetFindingPanels";
import { getAsset } from "./api";

export function AssetDetailPage() {
  const { assetId = "" } = useParams();
  const { tenantId, hasCapability } = useTenantAccess();
  const [showFindings, setShowFindings] = useState(false);
  const state = useApiResource((signal) => getAsset(tenantId, assetId, signal), [tenantId, assetId]);

  return (
    <>
      <Link className="back-link" to={`/tenants/${tenantId}/assets`}>← Volver a activos</Link>
      <AsyncState loading={state.loading} error={state.error}>
        {state.data ? <>
          <header className="page-header"><div><p className="eyebrow">{state.data.asset_type}</p><h1>{state.data.display_name}</h1></div><span className="status-pill">{state.data.status}</span></header>
          <div className="detail-grid">
            <section className="data-card detail-card"><h2>Contexto</h2><dl><dt>Ambiente</dt><dd>{state.data.environment ?? "No reportado"}</dd><dt>Ubicación</dt><dd>{state.data.location ?? "No reportado"}</dd><dt>Versión</dt><dd>{state.data.version_no}</dd><dt>Actualizado</dt><dd>{formatDate(state.data.updated_at)}</dd></dl></section>
            <section className="data-card detail-card"><h2>Criticidad CIA</h2><div className="cia-grid"><Metric label="Confidencialidad" value={state.data.confidentiality} /><Metric label="Integridad" value={state.data.integrity} /><Metric label="Disponibilidad" value={state.data.availability} /></div><p className="criticality-result">Nivel: <strong>{state.data.criticality_level ?? "UNKNOWN / Sin clasificar"}</strong></p></section>
          </div>
          <section className="data-card"><div className="section-heading"><h2>Identificadores observados</h2><span>{state.data.identifiers.length}</span></div>{state.data.identifiers.length ? <ul className="identifier-list">{state.data.identifiers.map((identifier) => <li key={identifier.id}><span className="badge">{identifier.identifier_type}</span><div><strong>{identifier.raw_value}</strong><small>{identifier.normalized_value} · {identifier.source_system}</small></div></li>)}</ul> : <p className="muted">No hay identificadores observados.</p>}</section>
          {hasCapability("vulnerabilities.read") ? <section className="related-section"><div className="section-heading"><h2>Hallazgos del activo</h2>{!showFindings ? <button type="button" className="button secondary" onClick={() => setShowFindings(true)}>Cargar hallazgos relacionados</button> : null}</div>{showFindings ? <AssetFindingPanels tenantId={tenantId} assetId={assetId} /> : <p className="muted">La carga es bajo demanda y mantiene accionables e informativos separados.</p>}</section> : null}
        </> : null}
      </AsyncState>
    </>
  );
}

function Metric({ label, value }: { label: string; value: number | null }) {
  return <div><span>{label}</span><strong>{value ?? "UNKNOWN"}</strong></div>;
}

function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat("es", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value)) : "No reportado";
}
