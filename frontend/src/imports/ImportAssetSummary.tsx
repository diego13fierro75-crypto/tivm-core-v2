import type { ScannerReportAsset } from "../api/contracts";

export function ImportAssetSummary({ assets }: { assets: ScannerReportAsset[] }) {
  if (!assets.length) return <p className="muted">No se resolvieron activos canónicos.</p>;
  return (
    <div className="data-card scanner-asset-table">
      <table>
        <thead><tr><th>Activo</th><th>IP / Hostname</th><th>Findings</th><th>New</th><th>Reobserved</th><th>Informativos</th></tr></thead>
        <tbody>{assets.map((asset) => (
          <tr key={asset.resolved_asset_id}>
            <td><strong>{asset.preferred_display_name}</strong><small className="mono">{asset.resolved_asset_id}</small></td>
            <td>{[...asset.observed_ips, ...asset.observed_hostnames].length ? [...asset.observed_ips, ...asset.observed_hostnames].join(", ") : "No reportado"}</td>
            <td>{asset.published_findings_count}</td>
            <td>{asset.new_count}</td>
            <td>{asset.reobserved_count}</td>
            <td>{asset.informational_count}</td>
          </tr>
        ))}</tbody>
      </table>
    </div>
  );
}
