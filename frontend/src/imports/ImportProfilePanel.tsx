import { useEffect, useState } from "react";

import type {
  ImportIntake,
  ImportAct,
  ClassificationReviewList,
  HistoricalComparison,
  ImportPublication,
  ImportProfileFieldList,
  ImportProfileRun,
  ImportProfileSummary,
  TechnicalPreview,
} from "../api/contracts";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import {
  approveImport,
  downloadImportAct,
  generateImportAct,
  getHistoricalComparison,
  getClassificationReviews,
  getTechnicalPreview,
  getImportProfileSummary,
  listImportProfileFields,
  prepareHistoricalComparison,
  processImport,
  publishImport,
  resolveImportAssets,
  resolveClassificationReview,
  startImportProfile,
} from "./api";
import { ImportRecordTable } from "./ImportRecordTable";
import { ImportMappingPanel } from "./ImportMappingPanel";

type Props = {
  intake: ImportIntake;
  onRefresh: () => Promise<void>;
};

const PROFILED_STATES = new Set([
  "PROFILED",
  "AWAITING_MAPPING",
  "AWAITING_CLASSIFICATION_REVIEW",
  "TECHNICAL_PREVIEW_READY",
  "ASSET_RESOLUTION_COMPLETED",
  "HISTORICAL_COMPARISON_READY",
  "READY_TO_PUBLISH",
  "COMPLETED",
  "COMPLETED_WITH_QUARANTINE",
]);
const PREVIEW_STATES = new Set([
  "TECHNICAL_PREVIEW_READY",
  "ASSET_RESOLUTION_COMPLETED",
  "HISTORICAL_COMPARISON_READY",
  "READY_TO_PUBLISH",
  "COMPLETED",
  "COMPLETED_WITH_QUARANTINE",
]);
const COMPARISON_STATES = new Set([
  "HISTORICAL_COMPARISON_READY",
  "READY_TO_PUBLISH",
  "COMPLETED",
  "COMPLETED_WITH_QUARANTINE",
]);

export function ImportProfilePanel({ intake, onRefresh }: Props) {
  const { tenantId } = useTenantAccess();
  const [run, setRun] = useState<ImportProfileRun | null>(null);
  const [summary, setSummary] = useState<ImportProfileSummary | null>(null);
  const [fields, setFields] = useState<ImportProfileFieldList | null>(null);
  const [technicalPreview, setTechnicalPreview] = useState<TechnicalPreview | null>(null);
  const [classificationReviews, setClassificationReviews] = useState<ClassificationReviewList | null>(null);
  const [reviewDecisions, setReviewDecisions] = useState<Record<string, "ACTIONABLE" | "INFORMATIONAL">>({});
  const [reviewReasons, setReviewReasons] = useState<Record<string, string>>({});
  const [comparison, setComparison] = useState<HistoricalComparison | null>(null);
  const [publication, setPublication] = useState<ImportPublication | null>(null);
  const [importAct, setImportAct] = useState<ImportAct | null>(null);
  const [warningsAccepted, setWarningsAccepted] = useState(false);
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const xlsxDisabled = intake.artifact.detected_format_kind === "XLSX";
  const canStart = intake.state === "STORED" && !xlsxDisabled;
  const canProcess = intake.state === "PROFILED"
    && intake.source_contract_id !== null
    && intake.source_instance_id !== null;
  const currentStep = importStep(intake.state);

  useEffect(() => {
    if (intake.state !== "AWAITING_CLASSIFICATION_REVIEW") return;
    const controller = new AbortController();
    getClassificationReviews(tenantId, intake.id, controller.signal).then(
      setClassificationReviews,
      (caught: unknown) => {
        if (!(caught instanceof DOMException && caught.name === "AbortError")) {
          setError("No fue posible consultar las decisiones de clasificación.");
        }
      },
    );
    return () => controller.abort();
  }, [tenantId, intake.id, intake.state]);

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

  useEffect(() => {
    if (!PREVIEW_STATES.has(intake.state)) return;
    const controller = new AbortController();
    getTechnicalPreview(tenantId, intake.id, controller.signal).then(
      setTechnicalPreview,
      (caught: unknown) => {
        if (!(caught instanceof DOMException && caught.name === "AbortError")) {
          setError("No fue posible consultar el preview técnico.");
        }
      },
    );
    return () => controller.abort();
  }, [tenantId, intake.id, intake.state]);

  useEffect(() => {
    if (!COMPARISON_STATES.has(intake.state)) return;
    const controller = new AbortController();
    getHistoricalComparison(tenantId, intake.id, controller.signal).then(
      setComparison,
      (caught: unknown) => {
        if (!(caught instanceof DOMException && caught.name === "AbortError")) {
          setError("No fue posible consultar la comparación histórica.");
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

  async function processKnownContract() {
    if (!canProcess) return;
    setBusy(true);
    setError(null);
    try {
      await processImport(tenantId, intake.id, intake.version_no);
      await onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible procesar el archivo.");
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  async function runBlockBAction(action: "resolve" | "compare" | "approve" | "publish") {
    setBusy(true);
    setError(null);
    try {
      if (action === "resolve") {
        await resolveImportAssets(tenantId, intake.id, intake.version_no);
      } else if (action === "compare") {
        setComparison(await prepareHistoricalComparison(tenantId, intake.id, intake.version_no));
      } else if (action === "approve" && comparison) {
        await approveImport(
          tenantId,
          intake.id,
          comparison.id,
          intake.version_no,
          warningsAccepted,
        );
      } else if (action === "publish") {
        const published = await publishImport(tenantId, intake.id, intake.version_no);
        setPublication(published);
        if (published.current_state === "COMPLETED") {
          setImportAct(await generateImportAct(tenantId, intake.id));
        }
      }
      await onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible avanzar el import.");
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  async function resolveReview(reviewId: string, reviewVersion: number) {
    if (!classificationReviews) return;
    const reason = reviewReasons[reviewId]?.trim() ?? "";
    if (!reason) {
      setError("El motivo de la decisión es obligatorio.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await resolveClassificationReview(
        tenantId,
        intake.id,
        reviewId,
        reviewDecisions[reviewId] ?? "ACTIONABLE",
        reason,
        classificationReviews.batch_version_no,
        reviewVersion,
      );
      setClassificationReviews(await getClassificationReviews(tenantId, intake.id));
      await onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible resolver la clasificación.");
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="profile-panel" aria-live="polite">
      <ol className="import-stepper" aria-label="Progreso de importación">
        {["Archivo", "Análisis", "Activos", "Comparación", "Aprobar/Publicar", "Resultado"].map((label, index) => {
          const step = index + 1;
          const state = step < currentStep ? "done" : step === currentStep ? "current" : "pending";
          return <li key={label} className={state} aria-current={state === "current" ? "step" : undefined}><span>{step}</span><strong>{label}</strong></li>;
        })}
      </ol>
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
            <p className="security-note">AWAITING_MAPPING: el formato genérico no puede avanzar por similitud de columnas. Necesita un mapping explícito, compatible y versionado.</p>
          ) : null}
          {intake.artifact.detection_outcome === "PROFILING_ONLY" && fields ? (
            <ImportMappingPanel intake={intake} fields={fields} onRefresh={onRefresh} />
          ) : null}
          {canProcess ? (
            <div className="profile-start">
              <p>Mapping compatible identificado. El proceso generará staging, validación y snapshot técnico; no resolverá histórico ni publicará datos.</p>
              <button className="button primary" type="button" disabled={busy} onClick={processKnownContract}>
                {busy ? "Procesando…" : "Procesar archivo"}
              </button>
            </div>
          ) : null}
        </>
      ) : null}

      {fields ? (
        <details className="audit-disclosure">
          <summary>Ver campos analizados ({summary?.profile.field_count ?? fields.items.length})</summary>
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
        </details>
      ) : null}

      {classificationReviews && intake.state === "AWAITING_CLASSIFICATION_REVIEW" ? (
        <section className="technical-preview" aria-labelledby="classification-review-title">
          <div className="section-heading">
            <div><p className="eyebrow">Decisión dentro del import</p><h3 id="classification-review-title">Clasificación que requiere revisión</h3></div>
            <span className="status-pill">{classificationReviews.pending_count} pendientes</span>
          </div>
          <p className="security-note">La aprobación y la publicación permanecen bloqueadas. Cada decisión se aplica a todos los registros de la misma definición fuente en este import.</p>
          {classificationReviews.items.map((review) => (
            <article className="profile-start" key={review.id}>
              <div>
                <strong>{review.source_definition_key} · {review.source_definition_name}</strong>
                <p>{review.source_record_count} registros fuente · propuesta {review.proposed_classification}</p>
              </div>
              {review.final_classification ? (
                <p className="security-note">Resuelta como {review.final_classification}: {review.decision_reason}</p>
              ) : (
                <>
                  <label>Decisión
                    <select value={reviewDecisions[review.id] ?? "ACTIONABLE"} onChange={(event) => setReviewDecisions((current) => ({ ...current, [review.id]: event.target.value as "ACTIONABLE" | "INFORMATIONAL" }))}>
                      <option value="ACTIONABLE">ACTIONABLE</option>
                      <option value="INFORMATIONAL">INFORMATIONAL</option>
                    </select>
                  </label>
                  <label>Motivo obligatorio
                    <textarea maxLength={1000} value={reviewReasons[review.id] ?? ""} onChange={(event) => setReviewReasons((current) => ({ ...current, [review.id]: event.target.value }))} />
                  </label>
                  <button className="button primary" type="button" disabled={busy || !(reviewReasons[review.id]?.trim())} onClick={() => void resolveReview(review.id, review.version_no)}>Guardar decisión</button>
                </>
              )}
            </article>
          ))}
        </section>
      ) : null}

      {technicalPreview ? (
        <section className="technical-preview" aria-labelledby="technical-preview-title">
          <div className="section-heading">
            <div><p className="eyebrow">Preview técnico</p><h3 id="technical-preview-title">Resultado previo a comparación histórica</h3></div>
            <span className="status-pill">{technicalPreview.state}</span>
          </div>
          <div className="profile-summary-grid">
            <article><span>Leídos</span><strong>{technicalPreview.records_read}</strong></article>
            <article><span>Válidos</span><strong>{technicalPreview.valid_records}</strong></article>
            <article><span>Rechazados</span><strong>{technicalPreview.rejected_records}</strong></article>
            <article><span>No procesables</span><strong>{technicalPreview.not_processable_records}</strong></article>
            <article><span>Informativos</span><strong>{technicalPreview.informational_records}</strong></article>
            <article><span>Warnings / errors</span><strong>{technicalPreview.warning_count} / {technicalPreview.error_count}</strong></article>
          </div>
          {!comparison ? <p className="security-note"><strong>Comparación histórica pendiente.</strong> El preview técnico todavía no modifica findings operacionales.</p> : null}
          {technicalPreview.snapshot_id ? <p className="security-note">Snapshot técnico <span className="mono">{technicalPreview.snapshot_id}</span> · {technicalPreview.snapshot_state} · normalización {technicalPreview.normalization_key}/{technicalPreview.normalization_version}.</p> : null}
          <p className="security-note">Contabilidad técnica: perfil {technicalPreview.accounting.profile_records} = batch {technicalPreview.accounting.batch_records} = parser {technicalPreview.accounting.parser_records} = staging {technicalPreview.accounting.staging_records}. {technicalPreview.accounting.reconciled ? "Reconciliada." : "No reconciliada."}</p>
          <details className="audit-disclosure">
            <summary>Ver registros ({technicalPreview.records_read})</summary>
            <ImportRecordTable tenantId={tenantId} importId={intake.id} technicalOnly />
          </details>
          {intake.state === "TECHNICAL_PREVIEW_READY" ? (
            <button className="button primary" type="button" disabled={busy} onClick={() => void runBlockBAction("resolve")}>Correlacionar activos</button>
          ) : null}
          {intake.state === "ASSET_RESOLUTION_COMPLETED" ? (
            <button className="button primary" type="button" disabled={busy} onClick={() => void runBlockBAction("compare")}>Preparar comparación histórica</button>
          ) : null}
          {comparison ? (
            <section className="historical-comparison" aria-labelledby="historical-comparison-title">
              <div className="section-heading"><div><p className="eyebrow">Comparación histórica</p><h3 id="historical-comparison-title">Resultado ligado al snapshot aprobado</h3></div></div>
              <div className="profile-summary-grid">
                <article><span>NEW</span><strong>{comparison.counts.new}</strong></article>
                <article><span>REOBSERVED</span><strong>{comparison.counts.reobserved}</strong></article>
                <article><span>Variantes de evidencia</span><strong>{comparison.counts.evidence_variant}</strong></article>
                <article><span>DUPLICATE</span><strong>{comparison.counts.duplicate}</strong></article>
                <article><span>Rechazados</span><strong>{comparison.counts.rejected}</strong></article>
                <article><span>No procesables</span><strong>{comparison.counts.not_processable}</strong></article>
                <article><span>Informativos</span><strong>{comparison.counts.informational}</strong></article>
                <article><span>Assets afectados</span><strong>{comparison.counts.matched_assets}</strong></article>
                <article><span>Contabilizados</span><strong>{comparison.counts.total}</strong></article>
                <article><span>Warnings</span><strong>{comparison.counts.warnings}</strong></article>
              </div>
              <p className="security-note">Snapshot <span className="mono">{comparison.technical_snapshot_id}</span> · comparación <span className="mono">{comparison.id}</span>.</p>
              {intake.state === "HISTORICAL_COMPARISON_READY" ? (
                <div className="profile-start">
                  {comparison.counts.warnings > 0 ? (
                    <label><input type="checkbox" checked={warningsAccepted} onChange={(event) => setWarningsAccepted(event.target.checked)} /> Acepto explícitamente los warnings incluidos en esta comparación.</label>
                  ) : null}
                  <button className="button primary" type="button" disabled={busy || (comparison.counts.warnings > 0 && !warningsAccepted)} onClick={() => void runBlockBAction("approve")}>Aprobar importación</button>
                </div>
              ) : null}
              {intake.state === "READY_TO_PUBLISH" ? (
                <button className="button primary" type="button" disabled={busy} onClick={() => void runBlockBAction("publish")}>Publicar</button>
              ) : null}
              {publication ? <p className="security-note">Reconciliación {publication.reconciliation.reconciled ? "completa" : "fallida"}: {publication.reconciliation.expected_records} unidades fuente, {publication.reconciliation.observations_created} observaciones y {publication.reconciliation.findings_created} findings nuevos.</p> : null}
              {importAct ? <button className="button secondary" type="button" onClick={() => downloadImportAct(tenantId, intake.id)}>Descargar Acta PDF v{importAct.document_version}</button> : null}
            </section>
          ) : null}
        </section>
      ) : null}
    </section>
  );
}

function absenceCount(field: ImportProfileFieldList["items"][number]) {
  return field.null_count + field.empty_count + field.whitespace_count
    + field.not_applicable_count + field.na_count + field.none_count
    + field.textual_null_count + field.missing_count + field.unknown_count;
}

function importStep(state: string) {
  if (state === "COMPLETED" || state === "COMPLETED_WITH_QUARANTINE") return 6;
  if (state === "HISTORICAL_COMPARISON_READY" || state === "READY_TO_PUBLISH") return 5;
  if (state === "ASSET_RESOLUTION_COMPLETED") return 4;
  if (state === "TECHNICAL_PREVIEW_READY") return 3;
  if (state === "AWAITING_CLASSIFICATION_REVIEW") return 2;
  if (PROFILED_STATES.has(state) || state === "STORED") return 2;
  return 1;
}
