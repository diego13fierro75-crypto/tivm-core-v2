import { Link, useParams } from "react-router-dom";

import type { Finding } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { getFinding, type FindingKind } from "./api";
import {
  assetTypeLabel,
  contextCountLabel,
  formatDate,
  identityBasisLabel,
  identityLabel,
  observationCountLabel,
  recordStatusLabel,
  referenceMatchLabel,
  referenceTypeLabel,
  severityLabel,
  sourceCountLabel,
  sourceSystemLabel,
  sourceTraceLabel,
} from "./format";
import { ObservationsPanel } from "./ObservationsPanel";

export function FindingDetailPage({ kind }: { kind: FindingKind }) {
  const { findingId = "" } = useParams();
  const { tenantId } = useTenantAccess();
  const informational = kind === "informational";
  const base = informational ? "informational-findings" : "findings";
  const state = useApiResource(
    (signal) => getFinding(tenantId, kind, findingId, signal),
    [tenantId, kind, findingId],
  );
  return (
    <>
      <Link className="back-link" to={`/tenants/${tenantId}/${base}`}>← Volver a {informational ? "informativos" : "accionables"}</Link>
      <AsyncState loading={state.loading} error={state.error}>
        {state.data ? informational ? (
          <InformationalDetail finding={state.data} findingId={findingId} tenantId={tenantId} />
        ) : (
          <ActionableDetail finding={state.data} findingId={findingId} tenantId={tenantId} />
        ) : null}
      </AsyncState>
    </>
  );
}

function ActionableDetail({ finding, findingId, tenantId }: { finding: Finding; findingId: string; tenantId: string }) {
  const { hasCapability } = useTenantAccess();
  const canReadImports = hasCapability("imports.read");
  const primary = finding.primary_reference ?? finding.plugin_references[0];
  const references = [...finding.references, ...finding.plugin_references];
  return (
    <>
      <header className="page-header">
        <div><p className="eyebrow">HALLAZGO ACCIONABLE</p><h1>{finding.title ?? "Sin título reportado"}</h1>{primary ? <p className="page-intro">Referencia principal: {primary.raw_value}</p> : null}</div>
        <div className="finding-header-status"><span className={`severity severity-${(finding.technical_severity ?? "unknown").toLowerCase()}`}>{severityLabel(finding.technical_severity)}</span><span className="status-pill">{recordStatusLabel(finding.record_status)}</span></div>
      </header>
      <div className="detail-grid">
        <section className="data-card detail-card"><h2>Identidad</h2><dl><dt>Estado</dt><dd>{identityLabel(finding.identity_status)}</dd><dt>Base</dt><dd>{identityBasisLabel(finding.identity_basis)}</dd><dt>Tipo</dt><dd>Accionable</dd><dt>Versión de deduplicación</dt><dd>{finding.deduplication_version}</dd><dt>Versión del registro</dt><dd>{finding.version_no}</dd></dl><details><summary>Dato técnico de auditoría</summary><p className="mono audit-value">{finding.technical_key ?? "No disponible"}</p></details></section>
        <section className="data-card detail-card"><h2>Activo afectado</h2><dl><dt>Nombre canónico</dt><dd>{finding.asset.display_name}</dd><dt>Tipo</dt><dd>{assetTypeLabel(finding.asset.asset_type)}</dd><dt>Ambiente</dt><dd>{finding.asset.environment ?? "No reportado"}</dd><dt>Ubicación</dt><dd>{finding.asset.location ?? "No reportada"}</dd><dt>Criticidad</dt><dd>{finding.asset.criticality ?? "Sin clasificar"}</dd></dl>{finding.asset.identifiers.length ? <ul className="identifier-list">{finding.asset.identifiers.slice(0, 4).map((identifier) => <li key={`${identifier.identifier_type}-${identifier.value}`}><span className="badge">{identifier.identifier_type}</span><span>{identifier.value}</span></li>)}</ul> : null}<Link className="button secondary detail-action" to={`/tenants/${tenantId}/assets/${finding.asset.id}`}>Ver activo</Link></section>
      </div>
      <section className="data-card"><div className="section-heading"><h2>Resumen temporal</h2><span>{observationCountLabel(finding.observation_count)} · {sourceCountLabel(finding.source_count)}</span></div><dl className="temporal-grid"><div><dt>Primera observación</dt><dd>{formatDate(finding.first_observed_at, "No reportada")}</dd></div><div><dt>Última observación</dt><dd>{formatDate(finding.last_observed_at, "No reportada")}</dd></div><div><dt>Primera recepción</dt><dd>{formatDate(finding.first_received_at, "No reportada")}</dd></div><div><dt>Última recepción</dt><dd>{formatDate(finding.last_received_at, "No reportada")}</dd></div><div><dt>Total de observaciones</dt><dd>{finding.observation_count}</dd></div><div><dt>Fuentes</dt><dd>{finding.source_count}</dd></div></dl></section>
      <section className="data-card detail-section"><div className="section-heading"><h2>Contexto técnico observado</h2><span>{contextCountLabel(finding.exposures.length)}</span></div><table><thead><tr><th>Protocolo</th><th>Puerto</th><th>Servicio</th><th>Observaciones</th><th>Fuentes observadoras</th></tr></thead><tbody>{finding.exposures.map((context, index) => <tr key={`${context.protocol}-${context.port}-${context.service}-${index}`}><td>{context.protocol ?? "No reportado"}</td><td>{context.port ?? "No reportado"}</td><td>{context.service ?? "No reportado"}</td><td>{context.observation_count}</td><td>{context.sources.map(sourceTraceLabel).join(", ") || "No reportado"}</td></tr>)}</tbody></table></section>
      <section className="data-card detail-section"><div className="section-heading"><h2>Referencias</h2><span>{references.length}</span></div>{references.length ? <div className="reference-grid">{references.map((reference, index) => <article key={`${reference.namespace}-${reference.normalized_value}-${index}`}><span className="badge">{referenceTypeLabel(reference.identifier_type)}</span><h3>{reference.raw_value}</h3><p>{reference.namespace} · {referenceMatchLabel(reference.match_status)}</p>{reference.vulnerability_id ? <small className="mono">{reference.vulnerability_id}</small> : <small>Sin vínculo global confirmado</small>}</article>)}</div> : <p className="muted">Sin referencia confirmada.</p>}</section>
      <section className="data-card detail-section"><div className="section-heading"><h2>Fuente y trazabilidad</h2><span>{finding.sources.length}</span></div><table><thead><tr><th>Fuente</th><th>Primera observación</th><th>Última observación</th><th>Observaciones</th><th>Importaciones</th><th>Artefactos</th></tr></thead><tbody>{finding.sources.map((source) => <tr key={`${source.source_system}-${source.source_namespace}`}><td><strong>{sourceSystemLabel(source.source_system)}</strong><small>{source.source_system} · {source.source_namespace}</small></td><td>{formatDate(source.first_observed_at, "No reportada")}</td><td>{formatDate(source.last_observed_at, "No reportada")}</td><td>{source.observation_count}</td><td>{source.import_ids.length ? source.import_ids.map((id) => canReadImports ? <Link key={id} className="trace-link" to={`/tenants/${tenantId}/imports/${id}`}>{id}</Link> : <span key={id} className="mono trace-value">{id}</span>) : "No reportado"}</td><td>{source.artifact_ids.length ? source.artifact_ids.map((id) => <span key={id} className="mono trace-value">{id}</span>) : "No reportado"}</td></tr>)}</tbody></table><p className="security-note">El ciclo de vida informado por la fuente se conserva separado del estado del hallazgo en TIVM.</p></section>
      <ObservationsPanel findingId={findingId} kind="actionable" />
    </>
  );
}

function InformationalDetail({ finding, findingId, tenantId }: { finding: Finding; findingId: string; tenantId: string }) {
  const { hasCapability } = useTenantAccess();
  const canReadImports = hasCapability("imports.read");
  const primary = finding.primary_reference ?? finding.plugin_references[0];
  const references = [...finding.references, ...finding.plugin_references];
  return (
    <>
      <header className="page-header">
        <div><p className="eyebrow">Hallazgo informativo</p><h1>{finding.title ?? "Sin título reportado"}</h1>{primary ? <p className="page-intro">Referencia principal: {primary.raw_value}</p> : null}</div>
        <div className="finding-header-status"><span className="badge">Informativo</span><span className="status-pill">{recordStatusLabel(finding.record_status)}</span></div>
      </header>
      <div className="detail-grid">
        <section className="data-card detail-card"><h2>Identidad</h2><dl><dt>Estado de identidad</dt><dd>{identityLabel(finding.identity_status)}</dd><dt>Base técnica</dt><dd>{identityBasisLabel(finding.identity_basis)}</dd><dt>Tipo</dt><dd>Informativo</dd><dt>Versión de deduplicación</dt><dd>{finding.deduplication_version}</dd><dt>Versión del registro</dt><dd>{finding.version_no}</dd></dl><details><summary>Dato técnico de auditoría</summary><p className="mono audit-value">{finding.technical_key ?? "No disponible"}</p></details></section>
        <section className="data-card detail-card"><h2>Activo relacionado</h2><dl><dt>Nombre canónico</dt><dd><Link to={`/tenants/${tenantId}/assets/${finding.asset.id}`}>{finding.asset.display_name}</Link></dd><dt>Tipo</dt><dd>{assetTypeLabel(finding.asset.asset_type)}</dd><dt>Ambiente</dt><dd>{finding.asset.environment ?? "No reportado"}</dd><dt>Ubicación</dt><dd>{finding.asset.location ?? "No reportada"}</dd><dt>Criticidad del activo</dt><dd>{finding.asset.criticality ?? "Sin clasificar"}</dd></dl>{finding.asset.identifiers.length ? <ul className="identifier-list">{finding.asset.identifiers.slice(0, 4).map((identifier) => <li key={`${identifier.identifier_type}-${identifier.value}`}><span className="badge">{identifier.identifier_type}</span><span>{identifier.value}</span></li>)}</ul> : null}</section>
      </div>
      <section className="data-card"><div className="section-heading"><h2>Resumen temporal</h2><span>{observationCountLabel(finding.observation_count)} · {sourceCountLabel(finding.source_count)}</span></div><dl className="temporal-grid"><div><dt>Primera observación</dt><dd>{formatDate(finding.first_observed_at, "No reportada")}</dd></div><div><dt>Última observación</dt><dd>{formatDate(finding.last_observed_at, "No reportada")}</dd></div><div><dt>Primera recepción</dt><dd>{formatDate(finding.first_received_at, "No reportada")}</dd></div><div><dt>Última recepción</dt><dd>{formatDate(finding.last_received_at, "No reportada")}</dd></div><div><dt>Total de observaciones</dt><dd>{observationCountLabel(finding.observation_count)}</dd></div><div><dt>Total de fuentes</dt><dd>{sourceCountLabel(finding.source_count)}</dd></div></dl></section>
      <section className="data-card detail-section"><div className="section-heading"><h2>Contexto técnico observado</h2><span>{contextCountLabel(finding.exposures.length)}</span></div>{finding.exposures.length ? <table><thead><tr><th>Protocolo</th><th>Puerto</th><th>Servicio</th><th>Observaciones</th><th>Fuentes observadoras</th></tr></thead><tbody>{finding.exposures.map((context, index) => <tr key={`${context.protocol}-${context.port}-${context.service}-${index}`}><td>{context.protocol ?? "No reportado"}</td><td>{context.port ?? "No reportado"}</td><td>{context.service ?? "No reportado"}</td><td>{observationCountLabel(context.observation_count)}</td><td>{context.sources.map(sourceTraceLabel).join(", ") || "No reportadas"}</td></tr>)}</tbody></table> : <p className="muted">No se reportó contexto técnico.</p>}</section>
      <section className="data-card detail-section"><div className="section-heading"><h2>Referencias</h2><span>{references.length}</span></div>{references.length ? <div className="reference-grid">{references.map((reference, index) => <article key={`${reference.namespace}-${reference.normalized_value}-${index}`}><span className="badge">{referenceTypeLabel(reference.identifier_type)}</span><h3>{reference.raw_value}</h3><p>{reference.namespace} · {referenceMatchLabel(reference.match_status)}</p>{reference.vulnerability_id && reference.match_status === "MATCHED" ? <small>Coincidencia global confirmada</small> : <small>Sin vínculo global confirmado</small>}</article>)}</div> : <p className="muted">Sin referencias reportadas.</p>}</section>
      <section className="data-card detail-section"><div className="section-heading"><h2>Fuente y trazabilidad</h2><span>{sourceCountLabel(finding.sources.length)}</span></div>{finding.sources.length ? <table><thead><tr><th>Fuente</th><th>Primera observación</th><th>Última observación</th><th>Observaciones</th><th>Importaciones</th><th>Artifacts</th></tr></thead><tbody>{finding.sources.map((source) => <tr key={`${source.source_system}-${source.source_namespace}`}><td><strong>{sourceSystemLabel(source.source_system)}</strong><small>{source.source_system} · {source.source_namespace}</small></td><td>{formatDate(source.first_observed_at, "No reportada")}</td><td>{formatDate(source.last_observed_at, "No reportada")}</td><td>{observationCountLabel(source.observation_count)}</td><td>{source.import_ids.length ? source.import_ids.map((id) => canReadImports ? <Link key={id} className="trace-link" to={`/tenants/${tenantId}/imports/${id}`}>{id}</Link> : <span key={id} className="mono trace-value">{id}</span>) : "No reportadas"}</td><td>{source.artifact_ids.length ? source.artifact_ids.map((id) => <span key={id} className="mono trace-value">{id}</span>) : "No reportados"}</td></tr>)}</tbody></table> : <p className="muted">No se reportó trazabilidad de fuentes.</p>}</section>
      <ObservationsPanel findingId={findingId} kind="informational" />
    </>
  );
}
