import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { jsonResponse, renderApp, requestUrl, tenant } from "../test/test-utils";

const platformPrincipal = {
  id: "00000000-0000-7000-8000-000000000001",
  email: "platform@example.test",
  display_name: "Platform Admin",
  status: "ACTIVE",
  platform_admin: true,
};

describe("permanent tenant deletion preview", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    document.cookie = "__Host-vulnplatform_csrf=csrf-delete; Path=/; Secure";
    vi.spyOn(crypto, "randomUUID").mockReturnValue(
      "00000000-0000-4000-8000-000000000099",
    );
  });

  it("keeps each delete action in its card and previews the selected tenant without deleting", async () => {
    const firstTenant = {
      ...tenant,
      slug: "synthetic-client-a",
      display_name: "Synthetic Client A",
      status: "ACTIVE",
      version_no: 1,
    };
    const secondTenant = {
      ...tenant,
      id: "00000000-0000-7000-8000-000000000022",
      slug: "synthetic-client-b",
      display_name: "Synthetic Client B",
      status: "ACTIVE",
      version_no: 1,
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = requestUrl(input);
      if (init?.method === "DELETE") throw new Error("DELETE must not run in this test");
      if (url.endsWith("/auth/me")) return jsonResponse(platformPrincipal);
      if (url.endsWith(`/platform/tenants/${secondTenant.id}/deletion-preview`)) {
        return jsonResponse({
          tenant_id: secondTenant.id,
          tenant_slug: secondTenant.slug,
          tenant_display_name: secondTenant.display_name,
          tenant_status: "ACTIVE",
          confirmation_text: secondTenant.slug,
          active_imports: 0,
          counts: {
            "asset.assets": 2,
            "finding.findings": 4,
            "detection.observations": 5,
            "ingestion.import_batches": 1,
            "ingestion.import_events": 3,
            "ingestion.ingestion_artifacts": 1,
            "ingestion.import_acts": 1,
            "source.source_instances": 1,
            "source.tenant_mapping_versions": 1,
            "iam.memberships": 2,
          },
        });
      }
      if (url.endsWith("/platform/tenants")) {
        return jsonResponse({ items: [firstTenant, secondTenant] });
      }
      throw new Error(`Unexpected request: ${url}`);
    });
    vi.stubGlobal("fetch", fetchMock);
    renderApp("/tenants");
    const user = userEvent.setup();

    const secondCard = (await screen.findByText("Synthetic Client B")).closest("article");
    expect(secondCard).not.toBeNull();
    const deleteButton = within(secondCard!).getByRole("button", { name: "Eliminar" });
    expect(secondCard).toContainElement(deleteButton.closest(".tenant-card-actions"));
    await user.click(deleteButton);

    const dialog = await screen.findByRole("dialog");
    expect(
      within(dialog).getByRole("heading", {
        name: "Eliminar permanentemente: Synthetic Client B",
      }),
    ).toBeInTheDocument();
    expect(within(dialog).getAllByText("synthetic-client-b")).toHaveLength(2);
    expect(within(dialog).getByText("ACTIVE")).toBeInTheDocument();
    expect(within(dialog).getByText("Activos").nextElementSibling).toHaveTextContent("2");
    expect(within(dialog).getByText("Actas").nextElementSibling).toHaveTextContent("1");

    await user.click(within(dialog).getByText("Ver demás conteos"));
    expect(within(dialog).getByText("ingestion.import_events").nextElementSibling).toHaveTextContent("3");

    const submit = within(dialog).getByRole("button", { name: "Eliminar permanentemente" });
    expect(submit).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Escriba/), "wrong-client");
    await user.type(within(dialog).getByLabelText("Motivo"), "Authorized reason");
    expect(submit).toBeDisabled();
    await user.clear(within(dialog).getByLabelText(/Escriba/));
    await user.type(within(dialog).getByLabelText(/Escriba/), "synthetic-client-b");
    expect(submit).toBeEnabled();

    expect(fetchMock.mock.calls.some(([, init]) => init?.method === "DELETE")).toBe(false);
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining(`/platform/tenants/${secondTenant.id}/deletion-preview`),
      expect.anything(),
    );
  });
});
