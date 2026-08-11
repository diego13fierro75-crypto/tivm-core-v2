import { StrictMode, type ReactNode } from "react";
import { render } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import { AuthProvider } from "../auth/AuthProvider";
import { AppRoutes } from "../routes/router";

export function renderApp(path: string) {
  return render(
    <AuthProvider>
      <MemoryRouter initialEntries={[path]}>
        <AppRoutes />
      </MemoryRouter>
    </AuthProvider>,
  );
}

export function renderStrictApp(path: string) {
  return render(
    <StrictMode>
      <AuthProvider>
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </StrictMode>,
  );
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export function emptyResponse(status = 204): Response {
  return new Response(null, { status });
}

export function withRouter(node: ReactNode, path: string) {
  return render(<MemoryRouter initialEntries={[path]}>{node}</MemoryRouter>);
}

export function requestUrl(input: RequestInfo | URL): string {
  return typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
}

export const principal = {
  id: "00000000-0000-7000-8000-000000000001",
  email: "owner@example.com",
  display_name: "Diego",
  status: "ACTIVE",
};

export const tenant = {
  id: "00000000-0000-7000-8000-000000000010",
  slug: "acme",
  display_name: "ACME",
};

export const finding = {
  id: "00000000-0000-7000-8000-000000000020",
  asset_id: "00000000-0000-7000-8000-000000000030",
  finding_type: "ACTIONABLE" as const,
  identity_status: "CONFIRMED",
  identity_basis: "SOURCE_OCCURRENCE",
  title: "TLS vulnerable",
  technical_severity: null,
  record_status: "ACTIVE",
  first_observed_at: null,
  last_observed_at: null,
  first_received_at: "2026-08-10T10:00:00Z",
  last_received_at: "2026-08-10T10:00:00Z",
  version_no: 1,
  references: [],
};
