import { Link, useParams } from "react-router-dom";

import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { getFinding, type FindingKind } from "./api";
import { formatDate } from "./format";
import { ObservationsPanel } from "./ObservationsPanel";

export function FindingDetailPage({ kind }: { kind: FindingKind }) {
  const { findingId = "" } = useParams();
  const { tenantId } = useTenantAccess();
  const informational = kind === "informational";
  const base = informational ? "informational-findings" : "findings";
  const state = useApiResource((signal) => getFinding(tenantId, kind, findingId, signal), [tenantId, kind, findingId]);
  return <><Link className="back-link" to={`/tenants/${tenantId}/${base}`}>← Volver a {informational ? "informativos" : "accionables"}</Link><AsyncState loading={state.loading} error={state.error}>{state.data ? <><header className="page-header"><div><p className="eyebrow">{informational ? "Hallazgo informativo" : "Vulnerabilidad accionable"}</p><h1>{state.data.title ?? "Sin título reportado"}</h1></div><span className={`severity severity-${(state.data.technical_severity ?? "unknown").toLowerCase()}`}>{informational ? "INFORMATIVO" : state.data.technical_severity ?? "UNKNOWN"}</span></header><div className="detail-grid"><section className="data-card detail-card"><h2>Identidad</h2><dl><dt>Estado</dt><dd>{state.data.identity_status}</dd><dt>Base</dt><dd>{state.data.identity_basis}</dd><dt>Registro</dt><dd>{state.data.record_status}</dd><dt>Asset UUID</dt><dd className="mono">{state.data.asset_id}</dd></dl></section><section className="data-card detail-card"><h2>Observación</h2><dl><dt>Primera recibida</dt><dd>{formatDate(state.data.first_received_at)}</dd><dt>Última recibida</dt><dd>{formatDate(state.data.last_received_at)}</dd><dt>Primera observada</dt><dd>{formatDate(state.data.first_observed_at)}</dd><dt>Última observada</dt><dd>{formatDate(state.data.last_observed_at)}</dd></dl></section></div><section className="data-card"><div className="section-heading"><h2>Referencias</h2><span>{state.data.references.length}</span></div>{state.data.references.length ? <div className="reference-grid">{state.data.references.map((reference, index) => <article key={`${reference.namespace}-${reference.normalized_value}-${index}`}><span className="badge">{reference.identifier_type}</span><h3>{reference.raw_value}</h3><p>{reference.namespace} · {reference.match_status}</p>{reference.vulnerability_id ? <small className="mono">{reference.vulnerability_id}</small> : <small>Sin vínculo global confirmado</small>}</article>)}</div> : <p className="muted">Sin referencias externas confirmadas.</p>}</section><ObservationsPanel findingId={findingId} kind={kind} /></> : null}</AsyncState></>;
}
