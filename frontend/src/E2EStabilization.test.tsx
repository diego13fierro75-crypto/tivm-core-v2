import { screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { jsonResponse, renderApp, requestUrl, tenant } from "./test/test-utils";

const platformPrincipal = {
  id: "00000000-0000-7000-8000-000000000001",
  email: "platform@example.test",
  display_name: "Platform Admin",
  status: "ACTIVE",
  platform_admin: true,
};

describe("E2E stabilization UI", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    document.cookie = "__Host-vulnplatform_csrf=csrf-e2e; Path=/; Secure";
    vi.spyOn(crypto, "randomUUID").mockReturnValue(
      "00000000-0000-4000-8000-000000000099",
    );
  });

  it("lets PLATFORM_ADMIN create a client without a tenant membership form", async () => {
    let created = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(platformPrincipal);
      if (url.endsWith("/platform/tenants") && init?.method === "POST") {
        created = true;
        return jsonResponse({ ...tenant, status: "ACTIVE", version_no: 1 }, 201);
      }
      if (url.endsWith("/platform/tenants")) {
        return jsonResponse({
          items: created ? [{ ...tenant, display_name: "Cliente E2E", status: "ACTIVE", version_no: 1 }] : [],
        });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp("/tenants");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Crear cliente" }));
    await user.type(screen.getByLabelText("Slug"), "cliente-e2e");
    await user.type(screen.getByLabelText("Nombre"), "Cliente E2E");
    await user.click(screen.getAllByRole("button", { name: "Crear cliente" })[1]!);
    expect(await screen.findByText("Cliente E2E")).toBeInTheDocument();
    const call = fetchMock.mock.calls.find(
      ([input, init]) => requestUrl(input).endsWith("/platform/tenants") && init?.method === "POST",
    );
    expect(new Headers(call?.[1]?.headers).get("X-CSRF-Token")).toBe("csrf-e2e");
  });

  it("creates a Greenbone source instance from the tenant UI", async () => {
    let instances: object[] = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(platformPrincipal);
      if (url.endsWith("/access")) {
        return jsonResponse({ tenant, capabilities: ["imports.read", "imports.mapping.manage"] });
      }
      if (url.endsWith("/sources/catalog")) {
        return jsonResponse({ items: [{ source_system_id: "00000000-0000-7000-8000-000000000021", source_code: "GREENBONE_GVM_XML", source_display_name: "Greenbone", source_contract_id: "00000000-0000-7000-8000-000000000022", contract_code: "GREENBONE_GVM_XML", contract_version: 1, format_kind: "XML" }] });
      }
      if (url.endsWith("/source-instances") && init?.method === "POST") {
        instances = [{ id: "00000000-0000-7000-8000-000000000023", source_system_id: "00000000-0000-7000-8000-000000000021", source_contract_id: "00000000-0000-7000-8000-000000000022", source_code: "GREENBONE_GVM_XML", contract_code: "GREENBONE_GVM_XML", namespace: "greenbone-e2e", display_name: "Greenbone E2E", status: "ACTIVE", version_no: 1 }];
        return jsonResponse(instances[0], 201);
      }
      if (url.endsWith("/source-instances")) return jsonResponse({ items: instances });
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/sources`);
    const user = userEvent.setup();
    const contract = await screen.findByRole("option", { name: /Greenbone · GREENBONE_GVM_XML/ });
    await user.selectOptions(screen.getByLabelText("Contrato"), contract);
    await user.type(screen.getByLabelText("Namespace"), "greenbone-e2e");
    await user.type(screen.getByLabelText("Nombre visible"), "Greenbone E2E");
    await user.click(screen.getByRole("button", { name: "Crear fuente" }));
    await waitFor(() => expect(screen.getByText("greenbone-e2e")).toBeInTheDocument());
  });

  it("shows every persisted NOT_PROCESSABLE unit in Cuarentena", async () => {
    const item = (sequence: number) => ({
      id: `00000000-0000-7000-8000-00000000003${sequence}`,
      record_sequence: sequence,
      raw_locator: { row: sequence },
      validation_state: "VALID",
      resolution_state: "UNRESOLVED",
      publication_state: "NOT_PUBLISHABLE",
      final_disposition: "UNRESOLVED_ASSET",
      resolved_asset_id: null,
      resolved_asset_name: null,
      resolved_asset_type: null,
      source_record_id: `result-${sequence}`,
      source_occurrence_id: null,
      title: `Finding ${sequence}`,
      description: null,
      issue_severity: "WARNING",
      issue_code: "ASSET_UNRESOLVED",
      issue_message: "No confirmed strong asset link exists.",
      issue_field: null,
      issue_details: {},
      created_at: "2026-08-23T20:00:00Z",
      updated_at: "2026-08-23T20:00:00Z",
      source: { display_name: "Scanner E2E", code: "SCANNER", namespace: "scanner-e2e", source_instance_id: null },
      origin: { import_id: "00000000-0000-7000-8000-000000000031", artifact_id: "00000000-0000-7000-8000-000000000032", original_filename: "scan.xml" },
      received_asset_identifiers: [],
      parser: null,
      mapping: null,
    });
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(platformPrincipal);
      if (url.endsWith("/access")) return jsonResponse({ tenant, capabilities: ["vulnerabilities.evidence.read", "imports.read"] });
      if (url.includes("/quarantine-import-records")) return jsonResponse({ items: [item(1), item(2)], next_cursor: null, total: 2 });
      if (url.includes("/quarantine-observations/summary")) return jsonResponse({ total: 0, unresolved: 0, quarantined: 0 });
      if (url.includes("/quarantine-observations")) return jsonResponse({ items: [], next_cursor: null, total: 0 });
      throw new Error(`Unexpected request: ${url}`);
    }));
    renderApp(`/tenants/${tenant.id}/observations`);
    expect(await screen.findByText("Finding 1")).toBeInTheDocument();
    expect(screen.getByText("result-1")).toBeInTheDocument();
    expect(screen.getByText("result-2")).toBeInTheDocument();
  });
});
