import { useContext } from "react";

import { TenantContext } from "./tenant-context";

export function useTenantAccess() {
  const value = useContext(TenantContext);
  if (!value) throw new Error("useTenantAccess must be used inside TenantProvider");
  return value;
}
