import { createContext } from "react";

import type { TenantAccessResponse } from "../api/contracts";

export type TenantContextValue = {
  tenantId: string;
  access: TenantAccessResponse | null;
  capabilities: ReadonlySet<string>;
  loading: boolean;
  error: unknown;
  hasCapability: (code: string) => boolean;
};

export const TenantContext = createContext<TenantContextValue | null>(null);
