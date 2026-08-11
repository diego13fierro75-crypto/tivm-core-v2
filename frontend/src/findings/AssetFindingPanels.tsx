import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { listAssetFindings } from "./api";

export function AssetFindingPanels({ tenantId, assetId }: { tenantId: string; assetId: string }) {
  const actionable = useApiResource((signal) => listAssetFindings(tenantId, assetId, "actionable", signal), [tenantId, assetId]);
  const informational = useApiResource((signal) => listAssetFindings(tenantId, assetId, "informational", signal), [tenantId, assetId]);
  return <div className="detail-grid"><section className="data-card"><h3>Accionables</h3><AsyncState loading={actionable.loading} error={actionable.error} empty={actionable.data?.items.length === 0} emptyTitle="Sin accionables" emptyDetail="No hay findings accionables activos."><ul className="compact-list">{actionable.data?.items.map((item) => <li key={item.id}>{item.title ?? "Sin título"}<strong>{item.technical_severity ?? "UNKNOWN"}</strong></li>)}</ul></AsyncState></section><section className="data-card"><h3>Informativos</h3><AsyncState loading={informational.loading} error={informational.error} empty={informational.data?.items.length === 0} emptyTitle="Sin informativos" emptyDetail="No hay hallazgos informativos activos."><ul className="compact-list">{informational.data?.items.map((item) => <li key={item.id}>{item.title ?? "Sin título"}<strong>INFORMATIVO</strong></li>)}</ul></AsyncState></section></div>;
}
