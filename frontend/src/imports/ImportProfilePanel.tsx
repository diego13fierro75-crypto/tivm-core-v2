import { useEffect, useState } from "react";

import type {
  ImportIntake,
  ImportProfileFieldList,
  ImportProfileRun,
  ImportProfileSummary,
} from "../api/contracts";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import {
  getImportProfileSummary,
  listImportProfileFields,
  startImportProfile,
} from "./api";

type Props = {
  intake: ImportIntake;
  onRefresh: () => Promise<void>;
};

const PROFILED_STATES = new Set(["PROFILED", "AWAITING_MAPPING"]);

export function ImportProfilePanel({ intake, onRefresh }: Props) {
  const { tenantId } = useTenantAccess();
  const [run, setRun] = useState<ImportProfileRun | null>(null);
  const [summary, setSummary] = useState<ImportProfileSummary | null>(null);
  const [fields, setFields] = useState<ImportProfileFieldList | null>(null);
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const xlsxDisabled = intake.artifact.detected_format_kind === "XLSX";
  const canStart = intake.state === "STORED" && !xlsxDisabled;

  useEffect(() => {
    if (!PROFILED_STATES.has(intake.state)) return;
    const controller = new AbortController();
    Promise.all([
      getImportProfileSummary(tenantId, intake.id, controller.signal),
      listImportProfileFields(tenantId, intake.id, undefined, controller.signal),
    ]).then(
      ([nextSummary, nextFields]) => {
        setRun(nextSummary.profile);
        setSummary(nextSummary);
        setFields(nextFields);
      },
      (caught: unknown) => {
        if (!(caught instanceof DOMException && caught.name === "AbortError")) {
          setError("No fue posible consultar el profiling técnico.");
        }
      },
    );
    return () => controller.abort();
  }, [tenantId, intake.id, intake.state]);

  async function analyze() {
    if (!canStart) return;
    setBusy(true);
    setError(null);
    try {
      const nextRun = await startImportProfile(tenantId, intake.id, intake.version_no);
      setRun(nextRun);
      if (nextRun.state === "SUCCEEDED") {
        const [nextSummary, nextFields] = await Promise.all([
          getImportProfileSummary(tenantId, intake.id),
          listImportProfileFields(tenantId, intake.id),
        ]);
        setSummary(nextSummary);
        setFields(nextFields);
      }
      await onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible analizar el archivo.");
    } finally {
      setBusy(false);
    }
  }

  async function loadPage(nextCursor?: string) {
    setBusy(true);
    setError(null);
    try {
      setFields(await listImportProfileFields(tenantId, intake.id, nextCursor));
      setCursor(nextCursor);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible cargar los campos.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="profile-panel" aria-live="polite">
      <header>
        <div>
          <p className="eyebrow">Análisis técnico</p>
          <h3>Profiling del original custodiado</h3>
        </div>
        <span className="status-pill">{run?.state ?? intake.state}</span>
      </header>

      {xlsxDisabled ? (
        <div className="alert warning">
          <p><strong>XLSX_PROFILING_NOT_ENABLED.</strong> El original permanece custodiado; esta fase no incorpora openpyxl ni analiza el workbook.</p>
        </div>
      ) : null}

      {canStart ? (
        <div className="profile-start">
          <p>Genera únicamente estructura, conteos e issues seguros. No normaliza, no aprueba y no publica datos.</p>
          <button className="button primary" type="button" disabled={busy} onClick={analyze}>
            {busy ? "Analizando…" : "Analizar archivo"}
          </button>
        </div>
      ) : null}

      {error ? <div className="alert error" role="alert"><p>{error}</p></div> : null}
      {run?.state === "FAILED" ? (
        <div className="alert error"><p>El profiling no pudo completarse: {run.safe_error_code ?? "PROFILE_FAILED"}.</p></div>
      ) : null}

      {summary ? (
        <>
          <div className="profile-summary-grid">
            <article><span>Registros</span><strong>{summary.profile.record_count}</strong></article>
            <article><span>Columnas / paths</span><strong>{summary.profile.field_count}</strong></article>
            <article><span>Ausencias</span><strong>{summary.absence_count}</strong></article>
            <article><span>Inválidos</span><strong>{summary.invalid_count}</strong></article>
            <article><span>Warnings</span><strong>{summary.issue_warning_count}</strong></article>
            <article><span>Errors</span><strong>{summary.issue_error_count}</strong></article>
          </div>
          {summary.profile.batch_state === "AWAITING_MAPPING" ? (
            <p className="security-note">AWAITING_MAPPING: el formato genérico no puede avanzar por similitud de columnas. Necesita un mapping explícito, compatible, versionado y aprobado en una subfase posterior.</p>
          ) : null}
        </>
      ) : null}

      {fields ? (
        <div className="profile-fields table-wrap">
          <table>
            <thead><tr><th>Campo / path exacto</th><th>Tipo inferido</th><th>Con valor</th><th>Ausencias</th><th>Inválidos</th><th>Distintos</th><th>Ejemplos seguros</th></tr></thead>
            <tbody>
              {fields.items.map((field) => (
                <tr key={field.id}>
                  <td><strong>{field.source_name ?? field.field_path}</strong><small>{field.source_name ? field.field_path : field.field_kind}</small></td>
                  <td>{field.inferred_type}</td>
                  <td>{field.present_count}</td>
                  <td>{absenceCount(field)}</td>
                  <td>{field.invalid_count}</td>
                  <td>{field.distinct_count}</td>
                  <td>{field.safe_examples.length ? field.safe_examples.join(", ") : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <CursorControls
            canGoBack={history.length > 0}
            nextCursor={fields.next_cursor}
            loading={busy}
            onBack={() => {
              const previous = history.at(-1);
              setHistory((items) => items.slice(0, -1));
              void loadPage(previous || undefined);
            }}
            onNext={(next) => {
              setHistory((items) => [...items, cursor ?? ""]);
              void loadPage(next);
            }}
          />
        </div>
      ) : null}
    </section>
  );
}

function absenceCount(field: ImportProfileFieldList["items"][number]) {
  return field.null_count + field.empty_count + field.whitespace_count
    + field.not_applicable_count + field.na_count + field.none_count
    + field.textual_null_count + field.missing_count + field.unknown_count;
}
