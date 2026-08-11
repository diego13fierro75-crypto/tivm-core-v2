import { createContext } from "react";

import type { Principal } from "../api/contracts";

export type AuthStatus = "loading" | "authenticated" | "anonymous" | "restricted";
export type LoginResult = "authenticated" | "remediation-required";

export type AuthContextValue = {
  principal: Principal | null;
  status: AuthStatus;
  error: unknown;
  refresh: () => Promise<boolean>;
  login: (email: string, password: string) => Promise<LoginResult>;
  logout: () => Promise<void>;
  remediate: (currentPassword: string, newPassword: string) => Promise<void>;
};

export const AuthContext = createContext<AuthContextValue | null>(null);
