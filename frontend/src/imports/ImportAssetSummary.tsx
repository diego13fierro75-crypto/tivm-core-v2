import type { ScannerReportAsset } from "../api/contracts";

export function ImportAssetSummary({ assets }: { assets: ScannerReportAsset[] }) {
  if (!assets.length) return <p className="muted">No se resolvieron activos canónicos.</p>;
  return (
    <div className="scanner-asset-grid">
      {assets.map((asset) => (
        <article className="data-card scanner-asset-card" key={asset.resolved_asset_id}>
          <header><div><p className="eyebrow">Activo detectado</p><h3>{asset.preferred_display_name}</h3></div><span className="badge">{asset.published_findings_count} findings</span></header>
          {asset.display_name !== asset.preferred_display_name ? <p className="muted">Nombre canónico: {asset.display_name}</p> : null}
          <dl>
            <dt>Resolved asset</dt><dd className="mono">{asset.resolved_asset_id}</dd>
            <dt>SOURCE_ASSET_ID</dt><dd>{asset.source_asset_ids.length ? asset.source_asset_ids.map((item) => <span className="mono value-line" key={item}>{item}</span>) : "No reportado"}</dd>
            <dt>IP observada</dt><dd>{asset.observed_ips.length ? asset.observed_ips.map((item) => <span className="mono value-line" key={item}>{item}</span>) : "No reportada"}</dd>
            <dt>Hostname</dt><dd>{asset.observed_hostnames.length ? asset.observed_hostnames.join(", ") : "No reportado"}</dd>
          </dl>
          <div className="asset-severity-row" aria-label="Findings por severidad">
            <span>Crítica <strong>{asset.severity_counts.critical}</strong></span>
            <span>Alta <strong>{asset.severity_counts.high}</strong></span>
            <span>Media <strong>{asset.severity_counts.medium}</strong></span>
            <span>Baja <strong>{asset.severity_counts.low}</strong></span>
          </div>
          <div className="service-tags">
            {asset.service_contexts.length ? asset.service_contexts.map((context, index) => (
              <span className="badge" key={`${context.port}-${context.protocol}-${context.service}-${index}`}>
                {context.port ?? "general"}{context.protocol ? `/${context.protocol}` : ""}{context.service ? ` · ${context.service}` : ""}
              </span>
            )) : <span className="muted">Sin puertos o protocolos reportados.</span>}
          </div>
        </article>
      ))}
    </div>
  );
}
