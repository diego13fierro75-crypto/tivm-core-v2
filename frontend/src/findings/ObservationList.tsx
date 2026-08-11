import type { Observation } from "../api/contracts";
import { formatDate } from "./format";

export function ObservationList({ observations }: { observations: Observation[] }) {
  return <div className="observation-list">{observations.map((item) => (
    <article className="observation-card" key={item.id}>
      <header><div><span className="badge">{item.publication_status}</span><h3>{item.reported_title ?? "Observación sin título"}</h3></div><span>{formatDate(item.observed_at)}</span></header>
      <dl className="inline-details"><div><dt>Fuente</dt><dd>{item.source_system} / {item.source_namespace}</dd></div><div><dt>Plugin</dt><dd>{item.plugin_namespace && item.plugin_id ? `${item.plugin_namespace}:${item.plugin_id}` : "No reportado"}</dd></div><div><dt>Severidad reportada</dt><dd>{item.reported_severity ?? "No reportada"}</dd></div><div><dt>Razón</dt><dd>{item.resolution_reason ?? "No aplica"}</dd></div></dl>
      <details><summary>Ver evidencia</summary>{item.evidence_payload ? <pre className="evidence-json">{JSON.stringify(item.evidence_payload, null, 2)}</pre> : <p>Payload no incluido.</p>}{item.evidence_reference ? <p className="evidence-reference"><strong>Referencia:</strong> {item.evidence_reference}</p> : null}<small>SHA-256: {item.evidence_sha256}</small></details>
    </article>
  ))}</div>;
}
