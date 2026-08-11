import { useEffect, useMemo, useState } from "react";
import { Outlet, useParams } from "react-router-dom";

import { apiGet } from "../api/client";
import type { TenantAccessResponse } from "../api/contracts";
import { TenantContext } from "./tenant-context";

export function TenantProvider() {
  const { tenantId = "" } = useParams();
  const [access, setAccess] = useState<TenantAccessResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    const controller = new AbortController();
    let current = true;
    setAccess(null);
    setError(null);
    setLoading(true);
    apiGet<TenantAccessResponse>(`/tenants/${encodeURIComponent(tenantId)}/access`, controller.signal)
      .then((value) => {
        if (current) setAccess(value);
      })
      .catch((nextError: unknown) => {
        if (current && !(nextError instanceof DOMException && nextError.name === "AbortError")) {
          setError(nextError);
        }
      })
      .finally(() => {
        if (current) setLoading(false);
      });
    return () => {
      current = false;
      controller.abort();
    };
  }, [tenantId]);

  const capabilities = useMemo(() => new Set(access?.capabilities ?? []), [access]);
  const value = useMemo(
    () => ({
      tenantId,
      access,
      capabilities,
      loading,
      error,
      hasCapability: (code: string) => capabilities.has(code),
    }),
    [tenantId, access, capabilities, loading, error],
  );

  return (
    <TenantContext.Provider value={value}>
      <Outlet />
    </TenantContext.Provider>
  );
}
