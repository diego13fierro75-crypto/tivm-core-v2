import type { PropsWithChildren, ReactNode } from "react";

import { useTenantAccess } from "../tenants/useTenantAccess";

export function CapabilityGate({
  capability,
  fallback = null,
  children,
}: PropsWithChildren<{ capability: string; fallback?: ReactNode }>) {
  const { hasCapability } = useTenantAccess();
  return hasCapability(capability) ? children : fallback;
}
