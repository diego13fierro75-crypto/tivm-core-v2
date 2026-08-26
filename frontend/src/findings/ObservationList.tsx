import type { Observation } from "../api/contracts";
import { formatDate, sourceSystemLabel } from "./format";

export function ObservationList({
  observations,
  friendlySources = false,
}: {
  observations: Observation[];
  friendlySources?: boolean;
}) {
  return (
    <div className="data-card observation-table">
      <table>
        <thead><tr><th>Observada</th><th>Recibida</th><th>Fuente</th><th>Contexto técnico</th><th>Severidad reportada</th><th>Ocurrencia fuente</th><th>Evidencia</th></tr></thead>
        <tbody>{observations.map((item) => (
          <tr key={item.id}>
            <td>{formatDate(item.observed_at, friendlySources ? "No reportada" : "No reportado")}</td>
            <td>{formatDate(item.received_at)}</td>
            <td><strong>{friendlySources ? sourceSystemLabel(item.source_system) : item.source_system}</strong><small>{friendlySources ? `${item.source_system} · ${item.source_namespace}` : item.source_namespace}</small></td>
            <td><strong>{networkContext(item.service_protocol, item.service_port)}</strong><small>{item.affected_service ?? "Servicio no reportado"}</small></td>
            <td>{item.reported_severity ?? "No reportada"}</td>
            <td className="mono">{item.source_occurrence_id ?? "No reportado"}</td>
            <td><details><summary>Ver evidencia</summary>{item.evidence_payload ? <pre className="evidence-json">{JSON.stringify(item.evidence_payload, null, 2)}</pre> : <p>Payload no incluido.</p>}{item.evidence_reference ? <p className="evidence-reference"><strong>Referencia:</strong> {item.evidence_reference}</p> : <p>Sin referencia de evidencia.</p>}<small>SHA-256: {item.evidence_sha256}</small>{item.source_record_id ? <p className="mono evidence-reference">Source record ID: {item.source_record_id}</p> : null}{item.import_batch_id ? <p className="mono evidence-reference">Importación: {item.import_batch_id}</p> : null}{item.artifact_id ? <p className="mono evidence-reference">Artifact: {item.artifact_id}</p> : null}</details></td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}

function networkContext(protocol: string | null, port: number | null) {
  if (protocol && port !== null) return `${protocol.toUpperCase()} / ${port}`;
  if (protocol) return protocol.toUpperCase();
  if (port !== null) return `Puerto ${port}`;
  return "No reportado";
}
