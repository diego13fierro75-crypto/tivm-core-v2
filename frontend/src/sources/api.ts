import type { SourceCatalogItem, SourceInstance } from "../api/contracts";
import { apiGet, apiRaw, jsonHeaders, readCsrfToken } from "../api/client";
import { ApiError } from "../api/errors";

export function listSourceCatalog(tenantId: string, signal?: AbortSignal) {
  return apiGet<{ items: SourceCatalogItem[] }>(`/tenants/${tenantId}/sources/catalog`, signal);
}

export function listSourceInstances(tenantId: string, signal?: AbortSignal) {
  return apiGet<{ items: SourceInstance[] }>(`/tenants/${tenantId}/source-instances`, signal);
}

export async function createSourceInstance(
  tenantId: string,
  item: { source_system_id: string; source_contract_id: string; namespace: string; display_name: string },
) {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(`/tenants/${tenantId}/source-instances`, {
    method: "POST",
    headers: jsonHeaders({ "X-CSRF-Token": csrf, "X-Correlation-ID": crypto.randomUUID() }),
    body: JSON.stringify(item),
  });
  return (await response.json()) as SourceInstance;
}

export async function setSourceInstanceStatus(
  tenantId: string,
  item: SourceInstance,
  status: "ACTIVE" | "DISABLED",
) {
  const csrf = readCsrfToken();
  if (!csrf) throw new ApiError(403);
  const response = await apiRaw(`/tenants/${tenantId}/source-instances/${item.id}`, {
    method: "PATCH",
    headers: jsonHeaders({ "X-CSRF-Token": csrf, "X-Correlation-ID": crypto.randomUUID() }),
    body: JSON.stringify({ status, expected_version: item.version_no }),
  });
  return (await response.json()) as SourceInstance;
}
