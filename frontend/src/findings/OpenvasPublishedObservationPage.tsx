import { Link, useParams, useSearchParams } from "react-router-dom";

import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { getOpenvasPublishedObservation } from "./api";
import { formatDate } from "./format";

export function OpenvasPublishedObservationPage() {
  const { observationId = "" } = useParams();
  const [searchParams] = useSearchParams();
  const lineage = searchParams.get("lineage");
  const { tenantId } = useTenantAccess();
  const state = useApiResource(
    (signal) => getOpenvasPublishedObservation(tenantId, observationId, lineage, signal),
    [tenantId, observationId, lineage],
  );
  const item = state.data?.observation;
  const decisionLabel = state.data?.decision_basis === "IMPORT_LINEAGE"
    ? "Decisión en esta importación"
    : "Decisión más reciente (sin contexto de importación)";
  return <>
    <Link className="back-link" to={`/tenants/${tenantId}/imports`}>← Volver a importaciones</Link>
    <header className="page-header"><div><p className="eyebrow">OPENVAS CSV · OBSERVATION PUBLICADA</p><h1>{item?.reported_title ?? "Observation"}</h1></div></header>
    <AsyncState loading={state.loading} error={state.error}>
      {item && state.data ? <>
        <section className="summary-grid" aria-label="Resumen de Observation">
          <article className="summary-card"><span>{decisionLabel}</span><strong>{state.data.decision}</strong></article>
          <article className="summary-card"><span>Clasificación</span><strong>{item.normalized_finding_type}</strong></article>
          <article className="summary-card"><span>Severidad reportada por OpenVAS</span><strong>{item.reported_severity ?? "No reportada"}</strong></article>
          <article className="summary-card"><span>Timestamp fuente</span><strong>{formatDate(item.observed_at, "Sin UTC inferido")}</strong></article>
          <article className="summary-card"><span>Recepción</span><strong>{formatDate(item.received_at, "No reportada")}</strong></article>
        </section>
        <section className="content-section"><h2>Identidad y navegación</h2>
          <p>Source namespace: {item.source_namespace} · Result ID: {item.source_occurrence_id} · NVT OID: {item.plugin_id}</p>
          <p className="row-actions"><Link to={`/tenants/${tenantId}/assets/${item.asset_id}`}>Ver Asset</Link><Link to={`/tenants/${tenantId}/${state.data.finding_type === "INFORMATIONAL" ? "informational-findings" : "findings"}/${item.finding_id}`}>Ver Finding</Link></p>
        </section>
        <section className="content-section"><h2>Lineage de importación</h2>
          <div className="data-card"><table><thead><tr><th>Importación y Snapshot</th><th>Exposición</th><th>Timestamp OpenVAS</th><th>Issues</th></tr></thead><tbody>
            {state.data.lineages.map((lineage) => <tr key={lineage.staging_record_id} aria-current={lineage.staging_record_id === state.data?.decision_staging_record_id ? "true" : undefined}>
              <td><Link to={`/tenants/${tenantId}/imports/openvas-result/${lineage.batch_id}`}>Ver importación</Link><small>Clasificación de la fila: {lineage.published_classification}</small><small>Decisión: {lineage.decision}</small><small className="mono wrap-anywhere">Snapshot: {lineage.snapshot_id}</small></td>
              <td>Puerto: {lineage.port_state}{lineage.port_state === "PRESENT" ? ` (${lineage.port_value})` : ""}<small>Protocolo: {lineage.protocol_state}{lineage.protocol_state === "PRESENT" ? ` (${lineage.protocol_value})` : ""}</small></td>
              <td>{String(lineage.timestamp.local_datetime ?? "No reportado")}<small>Zona: {String(lineage.timestamp.zone_basis ?? "No reportada")}</small></td>
              <td>{lineage.issue_codes.length ? lineage.issue_codes.join(", ") : "Sin issues"}</td>
            </tr>)}
          </tbody></table></div>
        </section>
      </> : null}
    </AsyncState>
  </>;
}
