import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { jsonResponse, principal, renderApp, requestUrl, tenant } from "../test/test-utils";

const importId = "00000000-0000-7000-8000-000000000091";
const sourceInstanceId = "00000000-0000-7000-8000-000000000092";

const pendingSummary = {
  import_id: importId,
  original_filename: "pending-synthetic.json",
  source_code: "TIVM_JSON",
  source_display_name: "TIVM JSON",
  requested_by_display_name: "Synthetic User",
  status: "AWAITING_SOURCE_SELECTION",
  created_at: "2026-08-24T12:00:00Z",
  completed_at: null,
  total_records: 0,
  valid_records: 0,
  rejected_records: 0,
  published_records: 0,
  quarantined_records: 0,
  unresolved_records: 0,
  ambiguous_records: 0,
  conflict_records: 0,
  cancelled_records: 0,
  resolved_assets_count: 0,
  severity_counts: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
  records_with_cve: 0,
  records_without_cve: 0,
  distinct_cve_count: 0,
  sensitive_evidence_records: 0,
  unsafe_url_not_promoted_count: 0,
  informational_records: 0,
  new_records: 0,
  reobserved_records: 0,
  evidence_variant_records: 0,
  duplicate_records: 0,
  not_processable_records: 0,
  findings_published_count: 0,
  act_available: false,
};

function intake(state = "AWAITING_SOURCE_SELECTION") {
  return {
    id: importId,
    state,
    version_no: state === "AWAITING_SOURCE_SELECTION" ? 2 : 3,
    artifact: {
      id: "00000000-0000-7000-8000-000000000093",
      original_filename: "pending-synthetic.json",
      byte_size: 24,
      sha256: "a".repeat(64),
      declared_media_type: "application/json",
      detected_media_type: "application/json",
      detected_format_kind: "JSON",
      detection_outcome: "KNOWN_CONTRACT",
      detected_profile_key: "synthetic",
      detected_profile_version: "1",
      status: "STORED",
      quarantine_reason: null,
      received_at: "2026-08-24T12:00:00Z",
    },
    source_contract_id: "00000000-0000-7000-8000-000000000094",
    source_instance_id: state === "STORED" ? sourceInstanceId : null,
    source_selection_method: state === "STORED" ? "HUMAN" : null,
    processing_path: state === "STORED" ? "KNOWN_CONTRACT" : "SOURCE_SELECTION_REQUIRED",
    next_action: state === "STORED" ? "PROFILE" : "SELECT_SOURCE",
    original_download_available: true,
    replay: false,
  };
}

describe("pending import recovery", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    document.cookie = "__Host-vulnplatform_csrf=csrf-import-recovery; Path=/; Secure";
    vi.spyOn(crypto, "randomUUID").mockReturnValue(
      "00000000-0000-4000-8000-000000000099",
    );
  });

  it("lists the pending import and opens cancellation for the correct file and state", async () => {
    let cancelled = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) {
        return jsonResponse({ tenant, capabilities: ["imports.read", "imports.upload"] });
      }
      if (url.includes("/scanner-reports?")) {
        return jsonResponse({
          items: [{ ...pendingSummary, status: cancelled ? "CANCELLED_BEFORE_PUBLISH" : pendingSummary.status }],
          next_cursor: null,
        });
      }
      if (url.endsWith(`/imports/${importId}/cancel`) && init?.method === "POST") {
        expect(JSON.parse(String(init.body))).toEqual({ reason: "No longer required" });
        expect(new Headers(init.headers).get("X-Correlation-ID")).toBe(
          "00000000-0000-4000-8000-000000000099",
        );
        cancelled = true;
        return jsonResponse({ id: importId, state: "CANCELLED_BEFORE_PUBLISH", version_no: 3, replay: false });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();
    renderApp(`/tenants/${tenant.id}/imports`);

    expect(await screen.findByText("Pendiente de seleccionar fuente")).toBeInTheDocument();
    expect(screen.getByText("Seleccionar fuente")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Continuar" })).toHaveAttribute(
      "href",
      `/tenants/${tenant.id}/imports/new?resume=${importId}`,
    );
    await user.click(screen.getByRole("button", { name: "Cancelar" }));
    const dialog = screen.getByRole("dialog", { name: "Cancelar importación" });
    expect(dialog).toHaveTextContent("pending-synthetic.json");
    expect(dialog).toHaveTextContent("Pendiente de seleccionar fuente");
    const confirm = screen.getByRole("button", { name: "Confirmar cancelación" });
    expect(confirm).toBeDisabled();
    await user.type(screen.getByLabelText("Motivo"), "No longer required");
    expect(confirm).toBeEnabled();
    await user.click(confirm);
    expect(await screen.findByText("Cancelada")).toBeInTheDocument();
  });

  it("resumes source selection with the same import id without uploading again", async () => {
    let selected = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) {
        return jsonResponse({ tenant, capabilities: ["imports.read", "imports.upload"] });
      }
      if (url.endsWith("/imports/intake-policy")) {
        return jsonResponse({ maximum_bytes: 4096, formats: [], backend_detection_authoritative: true });
      }
      if (url.endsWith(`/imports/${importId}/intake`)) {
        return jsonResponse(intake(selected ? "STORED" : "AWAITING_SOURCE_SELECTION"));
      }
      if (url.endsWith(`/imports/${importId}/source-candidates`)) {
        return jsonResponse({
          detected_source_code: "TIVM_JSON",
          detected_source_display_name: "TIVM JSON v1",
          can_create_default: true,
          items: [{
            source_instance_id: sourceInstanceId,
            source_code: "TIVM_JSON",
            display_name: "Synthetic source",
            namespace: "synthetic-source",
          }],
        });
      }
      if (url.endsWith(`/imports/${importId}/source-selection`) && init?.method === "POST") {
        expect(JSON.parse(String(init.body))).toEqual({
          source_instance_id: sourceInstanceId,
          expected_version: 2,
          automatic_unique: true,
        });
        selected = true;
        return jsonResponse({ id: importId, state: "STORED" });
      }
      if (url.endsWith("/imports") && init?.method === "POST") {
        throw new Error("Recovery must not upload the artifact again");
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/imports/new?resume=${importId}`);

    expect(await screen.findByRole("heading", { name: "Continuar importación" })).toBeInTheDocument();
    expect(screen.getByText("No es necesario volver a subir el archivo. Continuarás con el mismo Import ID.")).toBeInTheDocument();
    expect(await screen.findByRole("heading", { name: "pending-synthetic.json" })).toBeInTheDocument();
    expect(await screen.findByText("Synthetic source")).toBeInTheDocument();
    expect(await screen.findByText("Pendiente de análisis")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([, init]) => init?.method === "POST" && init.body instanceof FormData)).toBe(false);
  });

  it("shows pending imports above a new upload and keeps Continue tied to its import id", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) {
        return jsonResponse({ tenant, capabilities: ["imports.read", "imports.upload"] });
      }
      if (url.endsWith("/imports/intake-policy")) {
        return jsonResponse({ maximum_bytes: 4096, formats: [], backend_detection_authoritative: true });
      }
      if (url.includes("/scanner-reports?")) {
        expect(url).toContain("status_group=IN_PROGRESS");
        return jsonResponse({ items: [pendingSummary], next_cursor: null });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp(`/tenants/${tenant.id}/imports/legacy/new`);

    expect(await screen.findByRole("heading", { name: "Continúa sin volver a subir el archivo" })).toBeInTheDocument();
    expect(screen.getByText("pending-synthetic.json")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Continuar" })).toHaveAttribute(
      "href",
      `/tenants/${tenant.id}/imports/new?resume=${importId}`,
    );
    expect(screen.getByText("Nueva importación")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Fuentes" })).not.toBeInTheDocument();
  });

  it("creates a detected source inline when none exists and continues the same import", async () => {
    let created = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) {
        return jsonResponse({ tenant, capabilities: ["imports.read", "imports.upload"] });
      }
      if (url.endsWith("/imports/intake-policy")) {
        return jsonResponse({ maximum_bytes: 4096, formats: [], backend_detection_authoritative: true });
      }
      if (url.includes("/scanner-reports?")) {
        return jsonResponse({ items: [], next_cursor: null });
      }
      if (url.endsWith(`/imports/${importId}/intake`)) {
        return jsonResponse(intake(created ? "STORED" : "AWAITING_SOURCE_SELECTION"));
      }
      if (url.endsWith(`/imports/${importId}/source-candidates`)) {
        return jsonResponse({
          detected_source_code: "GREENBONE_GVM_XML",
          detected_source_display_name: "Greenbone GVM XML",
          can_create_default: true,
          items: [],
        });
      }
      if (url.endsWith(`/imports/${importId}/source-instance`) && init?.method === "POST") {
        expect(JSON.parse(String(init.body))).toEqual({ expected_version: 2 });
        created = true;
        return jsonResponse({ id: importId, state: "STORED", version_no: 3, replay: false });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();
    renderApp(`/tenants/${tenant.id}/imports/new?resume=${importId}`);

    expect(await screen.findByRole("heading", { name: "Greenbone GVM" })).toBeInTheDocument();
    expect(screen.getByText("No existe una fuente Greenbone GVM configurada para este cliente.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Crear fuente y continuar" }));
    expect(await screen.findByText("Pendiente de análisis")).toBeInTheDocument();
    expect(fetchMock.mock.calls.some(([input]) => requestUrl(input).endsWith(`/imports/${importId}/source-instance`))).toBe(true);
  });

  it("requires an inline choice when multiple compatible sources exist", async () => {
    let selected = false;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (url.endsWith("/auth/me")) return jsonResponse(principal);
      if (url.endsWith("/access")) {
        return jsonResponse({ tenant, capabilities: ["imports.read", "imports.upload"] });
      }
      if (url.endsWith("/imports/intake-policy")) {
        return jsonResponse({ maximum_bytes: 4096, formats: [], backend_detection_authoritative: true });
      }
      if (url.includes("/scanner-reports?")) return jsonResponse({ items: [], next_cursor: null });
      if (url.endsWith(`/imports/${importId}/intake`)) {
        return jsonResponse(intake(selected ? "STORED" : "AWAITING_SOURCE_SELECTION"));
      }
      if (url.endsWith(`/imports/${importId}/source-candidates`)) {
        return jsonResponse({
          detected_source_code: "GREENBONE_GVM_XML",
          detected_source_display_name: "Greenbone GVM XML",
          can_create_default: true,
          items: [
            { source_instance_id: sourceInstanceId, source_code: "GREENBONE_GVM_XML", display_name: "Greenbone Producción", namespace: "greenbone-prod" },
            { source_instance_id: "00000000-0000-7000-8000-000000000095", source_code: "GREENBONE_GVM_XML", display_name: "Greenbone QA", namespace: "greenbone-qa" },
          ],
        });
      }
      if (url.endsWith(`/imports/${importId}/source-selection`) && init?.method === "POST") {
        expect(JSON.parse(String(init.body))).toEqual({
          source_instance_id: sourceInstanceId,
          expected_version: 2,
          automatic_unique: false,
        });
        selected = true;
        return jsonResponse({ id: importId, state: "STORED" });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    const user = userEvent.setup();
    renderApp(`/tenants/${tenant.id}/imports/new?resume=${importId}`);

    await user.selectOptions(await screen.findByLabelText("Instancia"), sourceInstanceId);
    await user.click(screen.getByRole("button", { name: "Continuar" }));
    expect(await screen.findByText("Pendiente de análisis")).toBeInTheDocument();
  });
});
