import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { listAssetFindings } from "./api";
import { Link } from "react-router-dom";

export function AssetFindingPanels({ tenantId, assetId }: { tenantId: string; assetId: string }) {
  const actionable = useApiResource((signal) => listAssetFindings(tenantId, assetId, "actionable", signal), [tenantId, assetId]);
  const informational = useApiResource((signal) => listAssetFindings(tenantId, assetId, "informational", signal), [tenantId, assetId]);
  return <div className="detail-grid"><section className="data-card"><h3>Accionables</h3><AsyncState loading={actionable.loading} error={actionable.error} empty={actionable.data?.items.length === 0} emptyTitle="Sin accionables" emptyDetail="No existen findings accionables asociados."><ul className="compact-list">{actionable.data?.items.map((item) => <li key={item.id}><Link to={`/tenants/${tenantId}/findings/${item.id}`}>{item.title ?? "Sin título"}</Link><strong>{item.technical_severity ?? "Sin severidad"} · {formatDate(item.first_observed_at)} → {formatDate(item.last_observed_at)}</strong></li>)}</ul></AsyncState></section><section className="data-card"><h3>Informativos</h3><AsyncState loading={informational.loading} error={informational.error} empty={informational.data?.items.length === 0} emptyTitle="Sin informativos" emptyDetail="No existen findings informativos asociados."><ul className="compact-list">{informational.data?.items.map((item) => <li key={item.id}><Link to={`/tenants/${tenantId}/informational-findings/${item.id}`}>{item.title ?? "Sin título"}</Link><strong>INFORMATIVO · {formatDate(item.first_observed_at)} → {formatDate(item.last_observed_at)}</strong></li>)}</ul></AsyncState></section></div>;
}

function formatDate(value: string | null) {
  return value ? new Intl.DateTimeFormat("es", { dateStyle: "medium" }).format(new Date(value)) : "No reportado";
}
