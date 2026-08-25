import { apiGet, buildQuery } from "../api/client";
import type { Asset, AssetListResponse } from "../api/contracts";

export type AssetFilters = {
  cursor?: string;
  status?: string;
  search?: string;
  environment?: string;
  location?: string;
  unclassified?: boolean;
  asset_type?: string;
  criticality_level?: number;
  source_system?: string;
  with_actionables?: boolean;
  with_informativos?: boolean;
  without_findings?: boolean;
  sort?: string;
};

export function listAssets(tenantId: string, filters: AssetFilters, signal?: AbortSignal) {
  const query = buildQuery({ limit: 50, ...filters });
  return apiGet<AssetListResponse>(`/tenants/${encodeURIComponent(tenantId)}/assets${query}`, signal);
}

export function getAsset(tenantId: string, assetId: string, signal?: AbortSignal) {
  return apiGet<Asset>(
    `/tenants/${encodeURIComponent(tenantId)}/assets/${encodeURIComponent(assetId)}`,
    signal,
  );
}
