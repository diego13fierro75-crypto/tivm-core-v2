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
          <header className="page-header"><div><p className="eyebrow">{state.data.asset_type}</p><h1>{state.data.display_name}</h1><p className="page-intro">Accionables: {state.data.actionable_count} · Informativos: {state.data.informational_count} · Observaciones: {state.data.observation_count}</p></div><span className="status-pill">{formatStatus(state.data.status)}</span></header>
          <div className="detail-grid">
            <section className="data-card detail-card"><h2>Contexto</h2><dl><dt>Ambiente</dt><dd>{state.data.environment ?? "No se reportó ambiente."}</dd><dt>Ubicación</dt><dd>{state.data.location ?? "No se reportó ubicación."}</dd><dt>Estado</dt><dd>{formatStatus(state.data.status)}</dd><dt>Tipo</dt><dd>{state.data.asset_type}</dd><dt>Creado en TIVM</dt><dd>{formatDate(state.data.created_at)}</dd><dt>Actualizado en TIVM</dt><dd>{formatDate(state.data.updated_at)}</dd></dl></section>
            <section className="data-card detail-card"><h2>Criticidad CIA</h2><div className="cia-grid"><Metric label="Confidencialidad" value={state.data.confidentiality} /><Metric label="Integridad" value={state.data.integrity} /><Metric label="Disponibilidad" value={state.data.availability} /></div><p className="criticality-result">Nivel: <strong>{state.data.criticality_level ?? "Sin clasificar"}</strong></p></section>
          </div>
          <section className="data-card"><h2>Resumen de observación</h2><dl className="inline-details"><div><dt>Primera observación</dt><dd>{formatDate(state.data.first_observed_at)}</dd></div><div><dt>Última observación</dt><dd>{formatDate(state.data.last_observed_at)}</dd></div><div><dt>Total</dt><dd>{state.data.observation_count}</dd></div><div><dt>Fuentes</dt><dd>{state.data.sources.length || "No reportadas"}</dd></div></dl></section>
          <section className="data-card"><div className="section-heading"><h2>Identificadores observados</h2><span>{state.data.identifiers.length}</span></div>{state.data.identifiers.length ? <ul className="identifier-list">{state.data.identifiers.map((identifier) => <li key={identifier.id}><span className="badge">{identifier.identifier_type}</span><div><strong>{identifier.normalized_value}</strong>{identifier.raw_value !== identifier.normalized_value ? <small>Raw: {identifier.raw_value}</small> : null}<small>{identifier.source_system} · {formatDate(identifier.first_observed_at)} → {formatDate(identifier.last_observed_at)} · {identifier.status}</small></div></li>)}</ul> : <p className="muted">No hay identificadores observados.</p>}</section>
          <section className="data-card"><div className="section-heading"><h2>Servicios y exposición observada</h2><span>{state.data.exposure_count}</span></div>{state.data.missing_network_context_count > 0 ? <p className="muted">{state.data.missing_network_context_count} {state.data.missing_network_context_count === 1 ? "observación" : "observaciones"} sin puerto ni protocolo.</p> : null}{state.data.exposures.length ? <div className="observation-list">{state.data.exposures.map((exposure, index) => <article className="observation-card" key={`${exposure.source_system}-${exposure.source_namespace}-${exposure.protocol}-${exposure.port}-${index}`}><strong>{networkContext(exposure.protocol, exposure.port)}</strong><p>{exposure.service ?? "No reportado"}</p><small>{exposure.source_system} / {exposure.source_namespace} · {exposure.observation_count} observaciones · {exposure.finding_count} findings</small></article>)}</div> : <p className="muted">No existen puertos o protocolos reportados.</p>}</section>
          <section className="data-card"><h2>Origen y trazabilidad</h2>{state.data.sources.length ? <ul className="compact-list">{state.data.sources.map((source) => <li key={`${source.source_system}-${source.source_namespace}`}><strong>{source.source_system} / {source.source_namespace}</strong><span>{source.import_count} {source.import_count === 1 ? "importación" : "importaciones"} · {formatDate(source.first_observed_at)} → {formatDate(source.last_observed_at)}</span></li>)}</ul> : <p className="muted">No hay fuentes observadoras reportadas.</p>}</section>
          <section className="data-card"><h2>Observaciones recientes</h2>{state.data.recent_observations.length ? <div className="observation-list">{state.data.recent_observations.map((observation) => <article className="observation-card" key={observation.id}><strong>{formatDate(observation.observed_at)}</strong><p>{observation.source_system} / {observation.source_namespace}</p><p>{networkContext(observation.service_protocol, observation.service_port)}</p><div className="asset-finding-reference"><small>Finding asociado</small>{observation.finding_id ? <><strong>{observation.finding_title ?? "Finding sin título"}</strong><span>{findingType(observation.finding_type)}{observation.finding_severity ? ` · Severidad ${severityLabel(observation.finding_severity)}` : ""}</span><Link to={`/tenants/${tenantId}/${observation.finding_type === "INFORMATIONAL" ? "informational-findings" : "findings"}/${observation.finding_id}`}>Abrir finding</Link></> : <strong>Finding no asociado</strong>}</div><details><summary>Trazabilidad</summary><div className="mono asset-trace-value"><span>Ocurrencia: {observation.source_occurrence_id ?? "No reportada"}</span><span>Referencia: {observation.evidence_reference ?? "Sin referencia de evidencia"}</span></div></details></article>)}</div> : <p className="muted">No existen observations publicadas asociadas.</p>}</section>
          {hasCapability("vulnerabilities.read") ? <section className="related-section"><div className="section-heading"><h2>Hallazgos del activo</h2>{!showFindings ? <button type="button" className="button secondary" onClick={() => setShowFindings(true)}>Cargar hallazgos relacionados</button> : null}</div>{showFindings ? <AssetFindingPanels tenantId={tenantId} assetId={assetId} /> : <p className="muted">La carga es bajo demanda y mantiene accionables e informativos separados.</p>}</section> : null}
        </> : null}
      </AsyncState>
    </>
  );
}

function Metric({ label, value }: { label: string; value: number | null }) {
  return <div><span>{label}</span><strong>{value ?? "Sin clasificar"}</strong></div>;
}

function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat("es", { dateStyle: "medium", timeStyle: "short" }).format(new Date(value)) : "No reportado";
}

function formatStatus(value: string) {
  return value === "ACTIVE" ? "Activo" : value;
}

function networkContext(protocol: string | null, port: number | null) {
  if (!protocol && port === null) return "Puerto/protocolo no reportado";
  return `${protocol ?? "Protocolo no reportado"} · ${port ?? "Puerto no reportado"}`;
}

function findingType(value: "ACTIONABLE" | "INFORMATIONAL" | null) {
  if (value === "ACTIONABLE") return "Accionable";
  if (value === "INFORMATIONAL") return "Informativo";
  return "Clasificación no reportada";
}

function severityLabel(value: string) {
  return ({ LOW: "Baja", MEDIUM: "Media", HIGH: "Alta", CRITICAL: "Crítica" } as Record<string, string>)[value] ?? value;
}
