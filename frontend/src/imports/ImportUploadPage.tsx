import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import type { ImportIntake, ScannerReportSummary } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { useTenantAccess } from "../tenants/useTenantAccess";
import {
  createDefaultImportSource,
  downloadOriginal,
  getImportIntake,
  getIntakePolicy,
  listScannerReports,
  listSourceCandidates,
  selectImportSource,
  uploadImport,
} from "./api";
import { ImportProfilePanel } from "./ImportProfilePanel";
import { ImportCancellationDialog } from "./ImportCancellationDialog";
import { OpenvasCsvPanel } from "./OpenvasCsvPanel";
import {
  cancellableImportStates,
  importNextStepLabel,
  importStateLabel,
  terminalImportStates,
} from "./importState";

export function ImportUploadPage() {
  const { tenantId, hasCapability } = useTenantAccess();
  const [searchParams] = useSearchParams();
  const resumeId = searchParams.get("resume");
  const policy = useApiResource(
    (signal) => getIntakePolicy(tenantId, signal),
    [tenantId],
  );
  const [file, setFile] = useState<File | null>(null);
  const [preliminary, setPreliminary] = useState("Sin determinar");
  const [result, setResult] = useState<ImportIntake | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [pendingGeneration, setPendingGeneration] = useState(0);
  const [cancelTarget, setCancelTarget] = useState<ScannerReportSummary | null>(null);
  const pending = useApiResource(
    (signal) => listScannerReports(tenantId, "IN_PROGRESS", undefined, signal),
    [tenantId, pendingGeneration],
  );

  useEffect(() => {
    if (!resumeId) return;
    let active = true;
    setBusy(true);
    setError(null);
    getImportIntake(tenantId, resumeId).then(
      (intake) => {
        if (active) {
          setFile(null);
          setResult(intake);
          setBusy(false);
        }
      },
      (caught: unknown) => {
        if (active) {
          setError(
            caught instanceof Error
              ? caught.message
              : "No fue posible recuperar la importación.",
          );
          setBusy(false);
        }
      },
    );
    return () => {
      active = false;
    };
  }, [tenantId, resumeId]);

  useEffect(() => {
    if (!file) {
      setPreliminary("Sin determinar");
      return;
    }
    let active = true;
    preliminaryFormat(file).then((value) => {
      if (active) setPreliminary(value);
    });
    return () => {
      active = false;
    };
  }, [file]);

  const tooLarge = Boolean(
    file && policy.data && file.size > policy.data.maximum_bytes,
  );

  async function submit() {
    if (!file || tooLarge) return;
    setBusy(true);
    setError(null);
    try {
      const intake = await uploadImport(tenantId, file);
      setResult(intake);
      setPendingGeneration((value) => value + 1);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible custodiar el archivo.");
    } finally {
      setBusy(false);
    }
  }

  const refreshResult = useCallback(async () => {
    if (!result) return;
    setResult(await getImportIntake(tenantId, result.id));
    setPendingGeneration((value) => value + 1);
  }, [result, tenantId]);

  return (
    <>
      <header className="page-header import-upload-header">
        <div>
          <p className="eyebrow">Importaciones</p>
          <h1>{resumeId ? "Continuar importación" : "Importar archivo"}</h1>
        </div>
        <Link className="button secondary" to={`/tenants/${tenantId}/imports`}>
          Reportes importados
        </Link>
      </header>

      {!resumeId ? <OpenvasCsvPanel /> : null}

      {pending.data?.items.length ? (
        <section className="pending-imports" aria-labelledby="pending-imports-title">
          <div className="section-heading">
            <div>
              <p className="eyebrow">Importaciones pendientes</p>
              <h2 id="pending-imports-title">Continúa sin volver a subir el archivo</h2>
            </div>
          </div>
          <div className="pending-import-list">
            {pending.data.items.map((item) => (
              <article className="pending-import-row" key={item.import_id}>
                <div>
                  <strong>{item.original_filename}</strong>
                  <small>{formatDate(item.created_at)}</small>
                </div>
                <div>
                  <span className="status-pill" title={item.status}>{importStateLabel(item.status)}</span>
                  <small>{importNextStepLabel(item.status)}</small>
                </div>
                <div className="row-actions">
                  <Link className="button secondary" to={`/tenants/${tenantId}/imports/new?resume=${encodeURIComponent(item.import_id)}`}>Continuar</Link>
                  {hasCapability("imports.upload") && cancellableImportStates.has(item.status) ? (
                    <button className="button danger" type="button" onClick={() => setCancelTarget(item)}>Cancelar</button>
                  ) : null}
                </div>
              </article>
            ))}
          </div>
        </section>
      ) : null}
      {pending.error ? (
        <div className="alert error" role="alert">
          <p>No fue posible consultar las importaciones pendientes.</p>
        </div>
      ) : null}

      {resumeId ? (
        <section className="intake-card recovery-card">
          <p className="eyebrow">Importación custodiada</p>
          <h2>Recuperando el estado persistido</h2>
          <p>No es necesario volver a subir el archivo. Continuarás con el mismo Import ID.</p>
          <p className="mono">{resumeId}</p>
          {busy ? <p className="muted">Consultando importación…</p> : null}
          {error ? <div className="alert error" role="alert"><p>{error}</p></div> : null}
        </section>
      ) : <section className="intake-card">
        <p className="eyebrow">Nueva importación</p>
        <div className="intake-step"><span>1</span><div><strong>Selecciona el original</strong><small>El backend confirmará el formato y conservará el archivo aceptado.</small></div></div>
        <label className="file-drop">
          <span>Archivo de scanner o tabular</span>
          <input
            type="file"
            onChange={(event) => {
              setFile(event.target.files?.[0] ?? null);
              setResult(null);
              setError(null);
            }}
          />
          <small>JSON, XML, CSV y XLSX. XLS todavía no está habilitado.</small>
        </label>

        {file ? (
          <div className="selected-file" aria-live="polite">
            <div><span className="file-mark" aria-hidden="true">⇩</span><div><strong>{file.name}</strong><small>{formatBytes(file.size)} · {file.type || "MIME no declarado"}</small></div></div>
            <dl>
              <div><dt>Detección preliminar</dt><dd>{preliminary}</dd></div>
              <div><dt>Autoridad final</dt><dd>Backend TIVM</dd></div>
            </dl>
          </div>
        ) : null}

        {tooLarge ? <div className="alert error"><p>El archivo supera el límite de {formatBytes(policy.data?.maximum_bytes ?? 0)}.</p></div> : null}
        {policy.error ? <div className="alert error"><p>No fue posible obtener la política de recepción.</p></div> : null}
        {error ? <div className="alert error" role="alert"><p>{error}</p></div> : null}

        <div className="intake-actions">
          <button className="button ghost" type="button" disabled={!file || busy} onClick={() => { setFile(null); setResult(null); setError(null); }}>
            Quitar archivo
          </button>
          <button className="button primary" type="button" disabled={!file || busy || tooLarge || policy.loading} onClick={submit}>
            {busy ? "Custodiando…" : "Cargar y custodiar"}
          </button>
        </div>
      </section>}

      {result ? (
        <IntakeResult
          intake={result}
          canDownload={hasCapability("imports.original.download")}
          onRefresh={refreshResult}
        />
      ) : null}

      {cancelTarget ? (
        <ImportCancellationDialog
          target={cancelTarget}
          onClose={() => setCancelTarget(null)}
          onCancelled={() => {
            if (result?.id === cancelTarget.import_id) setResult(null);
            setCancelTarget(null);
            setPendingGeneration((value) => value + 1);
          }}
        />
      ) : null}
    </>
  );
}

function IntakeResult({
  intake,
  canDownload,
  onRefresh,
}: {
  intake: ImportIntake;
  canDownload: boolean;
  onRefresh: () => Promise<void>;
}) {
  const { tenantId } = useTenantAccess();
  const candidates = useApiResource(
    (signal) => listSourceCandidates(tenantId, intake.id, signal),
    [tenantId, intake.id, intake.state],
  );
  const [selected, setSelected] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const automaticSelection = useRef<string | null>(null);
  const needsSourceSelection = intake.state === "AWAITING_SOURCE_SELECTION"
    || (intake.state === "AWAITING_MAPPING"
      && intake.source_contract_id !== null
      && intake.source_instance_id === null);

  async function confirmSource(sourceInstanceId = selected, automaticUnique = false) {
    if (!sourceInstanceId) return;
    setBusy(true);
    setError(null);
    try {
      await selectImportSource(
        tenantId,
        intake.id,
        sourceInstanceId,
        intake.version_no,
        automaticUnique,
      );
      await onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible asociar la fuente.");
    } finally {
      setBusy(false);
    }
  }

  async function createSource() {
    setBusy(true);
    setError(null);
    try {
      await createDefaultImportSource(tenantId, intake.id, intake.version_no);
      await onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible crear la fuente.");
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    const candidate = candidates.data?.items.length === 1
      ? candidates.data.items[0]
      : null;
    if (!needsSourceSelection || !candidate || busy) return;
    const key = `${intake.id}:${intake.version_no}:${candidate.source_instance_id}`;
    if (automaticSelection.current === key) return;
    automaticSelection.current = key;
    void confirmSource(candidate.source_instance_id, true);
  // confirmSource closes over the current immutable intake version and candidate response.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [busy, candidates.data, intake.id, intake.version_no, needsSourceSelection]);

  return (
    <section className="intake-result" aria-live="polite">
      <header><div><p className="eyebrow">Recepción completada</p><h2>{intake.artifact.original_filename}</h2></div><span className="status-pill" title={intake.state}>{importStateLabel(intake.state)}</span></header>
      <div className="intake-result-grid">
        <article><span>Formato detectado</span><strong>{intake.artifact.detected_format_kind}</strong><small>{intake.artifact.detected_profile_key ?? "Formato genérico"}</small></article>
        <article><span>Custodia</span><strong>{intake.artifact.status}</strong><small>{formatBytes(intake.artifact.byte_size)}</small></article>
        <article><span>Siguiente acción</span><strong>{nextActionLabel(intake.next_action)}</strong><small>{intake.processing_path}</small></article>
      </div>
      <dl className="intake-evidence">
        <div><dt>SHA-256 original</dt><dd className="mono">{intake.artifact.sha256}</dd></div>
        <div><dt>MIME detectado</dt><dd>{intake.artifact.detected_media_type}</dd></div>
        <div><dt>Import ID</dt><dd className="mono">{intake.id}</dd></div>
      </dl>

      {intake.replay ? (
        <div className="alert info">
          <p>{terminalImportStates.has(intake.state)
            ? "Este artifact ya había sido recibido para la misma fuente. Se reutilizó la importación existente y no se creó un Import ID nuevo."
            : "Este archivo ya tiene una importación pendiente. Continuando operación existente."}</p>
        </div>
      ) : null}

      {intake.artifact.quarantine_reason ? <div className="alert error"><p>El original fue conservado en cuarentena: {intake.artifact.quarantine_reason}.</p></div> : null}

      {needsSourceSelection ? (
        <div className="source-selection">
          <p className="eyebrow">Fuente detectada</p>
          <h3>{sourceDisplayName(candidates.data?.detected_source_code, candidates.data?.detected_source_display_name)}</h3>
          {candidates.loading ? <p>Buscando instancias configuradas…</p> : null}
          {candidates.data?.items.length === 0 ? (
            <>
              <p>No existe una fuente {sourceDisplayName(candidates.data.detected_source_code, candidates.data.detected_source_display_name)} configurada para este cliente.</p>
              <p className="security-note">La instancia se creará desde el contrato detectado por TIVM; el archivo no define su identidad.</p>
              <button className="button primary" type="button" disabled={busy || !candidates.data.can_create_default} onClick={() => void createSource()}>{busy ? "Creando fuente…" : "Crear fuente y continuar"}</button>
            </>
          ) : null}
          {candidates.data?.items.length === 1 ? (
            <div className="detected-source-instance">
              <span>Instancia</span>
              <strong>{candidates.data.items.at(0)?.display_name}</strong>
              <small>{busy ? "Seleccionando automáticamente…" : "Instancia única compatible"}</small>
            </div>
          ) : null}
          {(candidates.data?.items.length ?? 0) > 1 ? (
            <>
              <label>Instancia
                <select value={selected} onChange={(event) => setSelected(event.target.value)} disabled={busy}>
                  <option value="">Selecciona una fuente</option>
                  {candidates.data?.items.map((candidate) => <option key={candidate.source_instance_id} value={candidate.source_instance_id}>{candidate.display_name}</option>)}
                </select>
              </label>
              <button className="button primary" type="button" disabled={!selected || busy} onClick={() => void confirmSource()}>{busy ? "Asociando…" : "Continuar"}</button>
            </>
          ) : null}
          {error ? <div className="alert error"><p>{error}</p></div> : null}
        </div>
      ) : null}

      {intake.state !== "AWAITING_SOURCE_SELECTION" ? (
        <ImportProfilePanel intake={intake} onRefresh={onRefresh} />
      ) : null}

      <div className="intake-actions">
        {canDownload ? <button className="button secondary" type="button" onClick={() => downloadOriginal(tenantId, intake.id, intake.artifact.original_filename)}>Descargar original</button> : null}
        <Link className="button ghost" to={`/tenants/${tenantId}/imports`}>Ir a reportes importados</Link>
      </div>
    </section>
  );
}

async function preliminaryFormat(file: File): Promise<string> {
  const bytes = new Uint8Array(await readBlob(file.slice(0, 4096)));
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) return "Posible XLSX";
  if (bytes.length >= 8 && [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1].every((value, index) => bytes[index] === value)) return "Posible XLS (no habilitado)";
  const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes).trimStart();
  if (text.startsWith("{") || text.startsWith("[")) return "Posible JSON";
  if (text.startsWith("<")) return "Posible XML";
  if (/\.(csv|tsv)$/i.test(file.name)) return "Posible archivo delimitado";
  return "Sin determinar";
}

function readBlob(blob: Blob): Promise<ArrayBuffer> {
  if (typeof blob.arrayBuffer === "function") return blob.arrayBuffer();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(new Error("No fue posible inspeccionar el archivo."));
    reader.onload = () => resolve(reader.result as ArrayBuffer);
    reader.readAsArrayBuffer(blob);
  });
}

function formatBytes(value: number) {
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`;
}

function formatDate(value: string) {
  return new Intl.DateTimeFormat("es", { dateStyle: "medium", timeStyle: "short" }).format(
    new Date(value),
  );
}

function sourceDisplayName(code?: string | null, fallback?: string | null) {
  if (code === "GREENBONE_GVM_XML") return "Greenbone GVM";
  if (code === "TIVM_JSON") return "TIVM JSON";
  return fallback ?? "Fuente compatible";
}

function nextActionLabel(action: string) {
  if (action === "SELECT_SOURCE") return "Seleccionar fuente";
  if (action === "PROFILE") return "Analizar archivo";
  if (action === "PROCESS") return "Procesar contrato conocido";
  if (action === "RESOLVE_ASSETS") return "Correlacionar activos";
  if (action === "PREPARE_COMPARISON") return "Preparar comparación histórica";
  if (action === "APPROVE") return "Aprobar importación";
  if (action === "PUBLISH") return "Publicar";
  if (action === "WAIT") return "Esperar operación activa";
  if (action === "AWAIT_MAPPING") return "Mapping explícito pendiente";
  return "Sin procesamiento";
}
