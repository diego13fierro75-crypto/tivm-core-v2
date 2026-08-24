import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import type { ImportIntake } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { useTenantAccess } from "../tenants/useTenantAccess";
import {
  downloadOriginal,
  getImportIntake,
  getIntakePolicy,
  listSourceCandidates,
  selectImportSource,
  uploadImport,
} from "./api";
import { ImportProfilePanel } from "./ImportProfilePanel";

export function ImportUploadPage() {
  const { tenantId, hasCapability } = useTenantAccess();
  const policy = useApiResource(
    (signal) => getIntakePolicy(tenantId, signal),
    [tenantId],
  );
  const [file, setFile] = useState<File | null>(null);
  const [preliminary, setPreliminary] = useState("Sin determinar");
  const [result, setResult] = useState<ImportIntake | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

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
      setResult(await uploadImport(tenantId, file));
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible custodiar el archivo.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <header className="page-header import-upload-header">
        <div>
          <p className="eyebrow">Importaciones</p>
          <h1>Importar archivo</h1>
        </div>
        <Link className="button secondary" to={`/tenants/${tenantId}/imports`}>
          Reportes importados
        </Link>
      </header>

      <section className="intake-card">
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
      </section>

      {result ? (
        <IntakeResult
          intake={result}
          canDownload={hasCapability("imports.original.download")}
          onRefresh={async () => setResult(await getImportIntake(tenantId, result.id))}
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
  const needsSourceSelection = intake.state === "AWAITING_SOURCE_SELECTION"
    || (intake.state === "AWAITING_MAPPING"
      && intake.source_contract_id !== null
      && intake.source_instance_id === null);

  async function confirmSource() {
    if (!selected) return;
    setBusy(true);
    setError(null);
    try {
      await selectImportSource(tenantId, intake.id, selected, intake.version_no);
      await onRefresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible asociar la fuente.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="intake-result" aria-live="polite">
      <header><div><p className="eyebrow">Recepción completada</p><h2>{intake.artifact.original_filename}</h2></div><span className="status-pill">{intake.state}</span></header>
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
          <p>Este artifact ya había sido recibido para la misma fuente. Se reutilizó la importación existente y no se creó un Import ID nuevo.</p>
        </div>
      ) : null}

      {intake.artifact.quarantine_reason ? <div className="alert error"><p>El original fue conservado en cuarentena: {intake.artifact.quarantine_reason}.</p></div> : null}

      {needsSourceSelection ? (
        <div className="source-selection">
          <h3>Seleccionar instancia de fuente</h3>
          <p>El formato fue identificado, pero TIVM no inventará el scanner o namespace de procedencia.</p>
          <label>Instancia compatible
            <select value={selected} onChange={(event) => setSelected(event.target.value)} disabled={busy || candidates.loading}>
              <option value="">Selecciona una instancia</option>
              {candidates.data?.items.map((candidate) => <option key={candidate.source_instance_id} value={candidate.source_instance_id}>{candidate.display_name} · {candidate.namespace}</option>)}
            </select>
          </label>
          {candidates.data?.items.length === 0 ? <p className="security-note">No existe una source_instance activa compatible. El original permanece custodiado.</p> : null}
          {error ? <div className="alert error"><p>{error}</p></div> : null}
          <button className="button primary" type="button" disabled={!selected || busy} onClick={confirmSource}>{busy ? "Asociando…" : "Confirmar fuente"}</button>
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

function nextActionLabel(action: string) {
  if (action === "SELECT_SOURCE") return "Seleccionar fuente";
  if (action === "PROFILE") return "Analizar archivo";
  if (action === "PROCESS") return "Procesar contrato conocido";
  if (action === "REVIEW_TECHNICAL_PREVIEW") return "Revisar preview técnico";
  if (action === "AWAIT_MAPPING") return "Mapping explícito pendiente";
  return "Sin procesamiento";
}
