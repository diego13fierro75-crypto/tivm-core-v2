import { Navigate, Outlet, Route, Routes, useSearchParams } from "react-router-dom";

import { AssetDetailPage } from "../assets/AssetDetailPage";
import { AssetsPage } from "../assets/AssetsPage";
import { useAuth } from "../auth/useAuth";
import { DashboardPage } from "../dashboard/DashboardPage";
import { FindingDetailPage } from "../findings/FindingDetailPage";
import { FindingsPage } from "../findings/FindingsPage";
import { InformationalFindingsPage } from "../findings/InformationalFindingsPage";
import { ObservationsPage } from "../findings/ObservationsPage";
import { OpenvasPublishedObservationPage } from "../findings/OpenvasPublishedObservationPage";
import { QuarantineDetailPage } from "../findings/QuarantineDetailPage";
import { ImportDetailPage } from "../imports/ImportDetailPage";
import { ImportUploadPage } from "../imports/ImportUploadPage";
import { OpenvasImportPage } from "../imports/OpenvasCsvPanel";
import { ImportsPage } from "../imports/ImportsPage";
import { OpenvasResultPage } from "../imports/OpenvasResultPage";
import { AppLayout } from "../layout/AppLayout";
import { TenantGate } from "../tenants/TenantGate";
import { TenantListPage } from "../tenants/TenantListPage";
import { TenantProvider } from "../tenants/TenantProvider";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { LoginPage } from "../auth/LoginPage";
import { PasswordRemediationPage } from "../auth/PasswordRemediationPage";
import { PortalPage } from "../portal/PortalPage";
import { SourcesPage } from "../sources/SourcesPage";

function RequireSession() {
  const { status } = useAuth();
  if (status === "loading") return <main className="center-state" role="status">Verificando sesión…</main>;
  if (status === "restricted") return <Navigate to="/password-remediation" replace />;
  if (status !== "authenticated") return <Navigate to="/login" replace />;
  return <Outlet />;
}

function RequireCapability({ code }: { code: string }) {
  const { hasCapability } = useTenantAccess();
  if (!hasCapability(code)) {
    return <section className="state-panel error" role="alert"><h1>Acceso insuficiente</h1><p>No tienes acceso suficiente para ver este contenido.</p></section>;
  }
  return <Outlet />;
}

function RootRedirect() {
  const { status } = useAuth();
  if (status === "loading") return <main className="center-state" role="status">Verificando sesión…</main>;
  if (status === "restricted") return <Navigate to="/password-remediation" replace />;
  return <Navigate to={status === "authenticated" ? "/portal" : "/login"} replace />;
}

function NotFoundPage() {
  return <main className="center-state"><section className="state-panel"><p className="eyebrow">404</p><h1>No encontrado o no disponible</h1><p>La ruta solicitada no forma parte de esta aplicación.</p></section></main>;
}

function ImportRoute() {
  const [params] = useSearchParams();
  return params.get("resume") ? <ImportUploadPage /> : <OpenvasImportPage />;
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/" element={<RootRedirect />} />
      <Route path="/login" element={<LoginPage />} />
      <Route path="/password-remediation" element={<PasswordRemediationPage />} />
      <Route element={<RequireSession />}>
        <Route path="/portal" element={<PortalPage />} />
        <Route path="/tenants" element={<TenantListPage />} />
        <Route path="/tenants/:tenantId" element={<TenantProvider />}>
          <Route element={<TenantGate />}>
            <Route element={<AppLayout />}>
              <Route path="dashboard" element={<DashboardPage />} />
              <Route element={<RequireCapability code="assets.read" />}>
                <Route path="assets" element={<AssetsPage />} />
                <Route path="assets/:assetId" element={<AssetDetailPage />} />
              </Route>
              <Route element={<RequireCapability code="vulnerabilities.read" />}>
                <Route path="findings" element={<FindingsPage />} />
                <Route path="findings/:findingId" element={<FindingDetailPage kind="actionable" />} />
                <Route path="informational-findings" element={<InformationalFindingsPage />} />
                <Route path="informational-findings/:findingId" element={<FindingDetailPage kind="informational" />} />
              </Route>
              <Route element={<RequireCapability code="vulnerabilities.evidence.read" />}>
                <Route path="observations" element={<ObservationsPage />} />
                <Route path="observations/published/:observationId" element={<OpenvasPublishedObservationPage />} />
                <Route path="observations/import-record/:recordId" element={<QuarantineDetailPage kind="import-record" />} />
                <Route path="observations/observation/:recordId" element={<QuarantineDetailPage kind="observation" />} />
              </Route>
              <Route element={<RequireCapability code="imports.read" />}>
                <Route path="imports" element={<ImportsPage />} />
                <Route path="imports/openvas-result/:importId" element={<OpenvasResultPage />} />
                <Route path="imports/:importId" element={<ImportDetailPage />} />
                <Route path="sources" element={<SourcesPage />} />
              </Route>
              <Route element={<RequireCapability code="imports.upload" />}>
                <Route path="imports/new" element={<ImportRoute />} />
                <Route path="imports/legacy/new" element={<ImportUploadPage />} />
              </Route>
              <Route path="*" element={<NotFoundPage />} />
            </Route>
          </Route>
        </Route>
      </Route>
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}
