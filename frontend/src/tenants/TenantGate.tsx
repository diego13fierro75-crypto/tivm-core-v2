import { Navigate, Outlet } from "react-router-dom";

import { isApiError } from "../api/errors";
import { ErrorState } from "../components/ErrorState";
import { useTenantAccess } from "./useTenantAccess";

export function TenantGate() {
  const { access, loading, error } = useTenantAccess();
  if (loading) return <main className="center-state" role="status">Validando acceso al cliente…</main>;
  if (isApiError(error, 404)) return <Navigate to="/tenants" replace />;
  if (error) return <main className="center-state"><ErrorState error={error} /></main>;
  if (!access) return <Navigate to="/tenants" replace />;
  return <Outlet />;
}
