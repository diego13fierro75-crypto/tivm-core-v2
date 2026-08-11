import { type PropsWithChildren, useCallback, useEffect, useMemo, useState } from "react";

import type { Principal, RemediationLoginResponse } from "../api/contracts";
import {
  apiGet,
  apiRaw,
  AUTH_REMEDIATION_EVENT,
  AUTH_UNAUTHORIZED_EVENT,
  jsonHeaders,
  readCsrfToken,
} from "../api/client";
import { ApiError, isApiError } from "../api/errors";
import { AuthContext, type AuthStatus, type LoginResult } from "./auth-context";

export function AuthProvider({ children }: PropsWithChildren) {
  const [principal, setPrincipal] = useState<Principal | null>(null);
  const [status, setStatus] = useState<AuthStatus>("loading");
  const [error, setError] = useState<unknown>(null);

  const refresh = useCallback(async (): Promise<boolean> => {
    setStatus("loading");
    setError(null);
    try {
      const nextPrincipal = await apiGet<Principal>("/auth/me");
      setPrincipal(nextPrincipal);
      setStatus("authenticated");
      return true;
    } catch (nextError) {
      setPrincipal(null);
      if (isApiError(nextError, 401)) {
        setStatus("anonymous");
        return false;
      }
      if (
        isApiError(nextError, 403) &&
        nextError.code === "CREDENTIAL_REMEDIATION_REQUIRED"
      ) {
        setStatus("restricted");
        return false;
      }
      setStatus("anonymous");
      setError(nextError);
      return false;
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const unauthorized = () => {
      setPrincipal(null);
      setStatus("anonymous");
    };
    const remediation = () => {
      setPrincipal(null);
      setStatus("restricted");
    };
    window.addEventListener(AUTH_UNAUTHORIZED_EVENT, unauthorized);
    window.addEventListener(AUTH_REMEDIATION_EVENT, remediation);
    return () => {
      window.removeEventListener(AUTH_UNAUTHORIZED_EVENT, unauthorized);
      window.removeEventListener(AUTH_REMEDIATION_EVENT, remediation);
    };
  }, []);

  const login = useCallback(
    async (email: string, password: string): Promise<LoginResult> => {
      setError(null);
      const response = await apiRaw("/auth/login", {
        method: "POST",
        headers: jsonHeaders(),
        body: JSON.stringify({ email, password }),
      });
      if (response.status === 200) {
        const body = (await response.json()) as RemediationLoginResponse;
        if (body.state === "CREDENTIAL_REMEDIATION_REQUIRED") {
          setPrincipal(null);
          setStatus("restricted");
          return "remediation-required";
        }
      }
      await refresh();
      return "authenticated";
    },
    [refresh],
  );

  const logout = useCallback(async (): Promise<void> => {
    const csrf = readCsrfToken();
    if (!csrf) throw new ApiError(403);
    await apiRaw("/auth/logout", {
      method: "POST",
      headers: { "X-CSRF-Token": csrf },
    });
    setPrincipal(null);
    setStatus("anonymous");
    setError(null);
  }, []);

  const remediate = useCallback(
    async (currentPassword: string, newPassword: string): Promise<void> => {
      const csrf = readCsrfToken();
      if (!csrf) throw new ApiError(403);
      const correlationId = crypto.randomUUID();
      await apiRaw("/auth/password/remediate", {
        method: "POST",
        headers: jsonHeaders({
          "X-CSRF-Token": csrf,
          "X-Correlation-ID": correlationId,
        }),
        body: JSON.stringify({
          current_password: currentPassword,
          new_password: newPassword,
        }),
      });
      await refresh();
    },
    [refresh],
  );

  const value = useMemo(
    () => ({ principal, status, error, refresh, login, logout, remediate }),
    [principal, status, error, refresh, login, logout, remediate],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
