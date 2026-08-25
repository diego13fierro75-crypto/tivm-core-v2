import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, it, vi } from "vitest";

import type { ImportIntake } from "../api/contracts";
import { ImportProfilePanel } from "./ImportProfilePanel";

const api = vi.hoisted(() => ({
  getClassificationReviews: vi.fn(),
  getImportProfileSummary: vi.fn(),
  listImportProfileFields: vi.fn(),
  resolveClassificationReview: vi.fn(),
}));

vi.mock("../tenants/useTenantAccess", () => ({
  useTenantAccess: () => ({ tenantId: "tenant-a" }),
}));
vi.mock("./api", () => ({
  approveImport: vi.fn(),
  downloadImportAct: vi.fn(),
  generateImportAct: vi.fn(),
  getClassificationReviews: api.getClassificationReviews,
  getHistoricalComparison: vi.fn(),
  getImportProfileSummary: api.getImportProfileSummary,
  getTechnicalPreview: vi.fn(),
  listImportProfileFields: api.listImportProfileFields,
  prepareHistoricalComparison: vi.fn(),
  processImport: vi.fn(),
  publishImport: vi.fn(),
  resolveClassificationReview: api.resolveClassificationReview,
  resolveImportAssets: vi.fn(),
  startImportProfile: vi.fn(),
}));

const intake = {
  id: "import-a",
  state: "AWAITING_CLASSIFICATION_REVIEW",
  version_no: 11,
  source_contract_id: "contract-a",
  source_instance_id: "instance-a",
  artifact: {
    detected_format_kind: "CSV",
    detection_outcome: "KNOWN_CONTRACT",
  },
} as unknown as ImportIntake;

const reviews = {
  import_id: "import-a",
  batch_state: "AWAITING_CLASSIFICATION_REVIEW",
  batch_version_no: 11,
  pending_count: 2,
  items: [
    {
      id: "review-co",
      import_id: "import-a",
      source_instance_id: "instance-a",
      source_definition_key: "CO-0023",
      source_definition_name: "Fichero sensible con contenido sospechoso",
      proposed_classification: "REVIEW_REQUIRED" as const,
      final_classification: null,
      source_record_count: 12,
      decided_by_principal_id: null,
      decided_at: null,
      decision_reason: null,
      correlation_id: null,
      version_no: 1,
    },
    {
      id: "review-re",
      import_id: "import-a",
      source_instance_id: "instance-a",
      source_definition_key: "RE-0034",
      source_definition_name: "Registro abierto habilitado en Wordpress",
      proposed_classification: "REVIEW_REQUIRED" as const,
      final_classification: null,
      source_record_count: 4,
      decided_by_principal_id: null,
      decided_at: null,
      decision_reason: null,
      correlation_id: null,
      version_no: 1,
    },
  ],
};

beforeEach(() => {
  vi.clearAllMocks();
  api.getClassificationReviews.mockResolvedValue(reviews);
  api.getImportProfileSummary.mockResolvedValue({
    profile: {
      state: "SUCCEEDED",
      batch_state: "AWAITING_CLASSIFICATION_REVIEW",
      record_count: 3065,
      field_count: 52,
    },
    absence_count: 0,
    invalid_count: 0,
    issue_warning_count: 16,
    issue_error_count: 0,
  });
  api.listImportProfileFields.mockResolvedValue({ items: [], next_cursor: null });
  api.resolveClassificationReview.mockResolvedValue({
    import_id: "import-a",
    batch_state: "AWAITING_CLASSIFICATION_REVIEW",
    batch_version_no: 12,
    pending_count: 1,
    review: { ...reviews.items[0], final_classification: "INFORMATIONAL" },
    snapshot_id: null,
    replay: false,
  });
});

it("groups review-required definitions and requires an auditable reason", async () => {
  const user = userEvent.setup();
  const onRefresh = vi.fn().mockResolvedValue(undefined);
  render(<ImportProfilePanel intake={intake} onRefresh={onRefresh} />);

  expect(await screen.findByText(/CO-0023 · Fichero sensible/)).toBeInTheDocument();
  expect(screen.getByText(/12 registros fuente/)).toBeInTheDocument();
  expect(screen.getByText(/RE-0034 · Registro abierto/)).toBeInTheDocument();
  const saveButtons = screen.getAllByRole("button", { name: "Guardar decisión" });
  expect(saveButtons[0]!).toBeDisabled();

  await user.selectOptions(screen.getAllByLabelText("Decisión")[0]!, "INFORMATIONAL");
  await user.type(screen.getAllByLabelText("Motivo obligatorio")[0]!, "Revisión humana");
  await user.click(saveButtons[0]!);

  await waitFor(() =>
    expect(api.resolveClassificationReview).toHaveBeenCalledWith(
      "tenant-a",
      "import-a",
      "review-co",
      "INFORMATIONAL",
      "Revisión humana",
      11,
      1,
    ),
  );
});
