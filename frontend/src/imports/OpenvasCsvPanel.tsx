import { useState } from "react";
import { Link } from "react-router-dom";

import { useApiResource } from "../api/useApiResource";
import { useTenantAccess } from "../tenants/useTenantAccess";
import {
  dryRunOpenvas,
  listOpenvasSources,
  publishOpenvas,
  type OpenvasDryRun,
  type OpenvasPublication,
} from "./api";

export function OpenvasCsvPanel() {
  const { tenantId, hasCapability } = useTenantAccess();
  const sources = useApiResource(
    (signal) => listOpenvasSources(tenantId, signal), [tenantId],
  );
  const [sourceId, setSourceId] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<OpenvasDryRun | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [result, setResult] = useState<OpenvasPublication | null>(null);
  const [busy, setBusy] = useState<"preview" | "publish" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function dryRun() {
    if (!file || !sourceId) return;
    setBusy("preview");
    setError(null);
    setPreview(null);
    setResult(null);
    setConfirmed(false);
    try {
      setPreview(await dryRunOpenvas(tenantId, sourceId, file));
    } catch {
      setError("No fue posible analizar el CSV. Comprueba el archivo y la fuente seleccionada.");
    } finally {
      setBusy(null);
    }
  }

  async function publish() {
    if (!file || !sourceId || !preview?.publishable || !confirmed) return;
    setBusy("publish");
    setError(null);
    try {
      setResult(await publishOpenvas(tenantId, sourceId, file));
    } catch {
      setError("No fue posible publicar el CSV. No se confirmó una publicación parcial.");
    } finally {
      setBusy(null);
    }
  }

  return (
    <section className="intake-card" aria-labelledby="openvas-csv-heading">
      <p className="eyebrow">OpenVAS CSV</p>
      <h2 id="openvas-csv-heading">Publicar resultados OpenVAS</h2>
      <p>Soporte disponible para el contrato OPENVAS_CSV_V1. Revisa el análisis antes de confirmar.</p>
      {sources.error ? <div className="alert error" role="alert">No se pudieron consultar las fuentes OpenVAS.</div> : null}
      {sources.loading ? <p aria-live="polite">Cargando fuentes…</p> : null}
      {sources.data?.items.length === 0 ? (
        <p>No hay una instancia OpenVAS activa. <Link to={`/tenants/${tenantId}/sources`}>Configurar fuente</Link></p>
      ) : null}
      <div className="filter-bar">
        <label>Instancia de origen
          <select value={sourceId} disabled={Boolean(busy)} onChange={(event) => {
            setSourceId(event.target.value); setPreview(null); setResult(null); setConfirmed(false);
          }}>
            <option value="">Selecciona una fuente</option>
            {sources.data?.items.map((item) => (
              <option key={item.id} value={item.id}>{item.display_name} · {item.namespace}</option>
            ))}
          </select>
        </label>
        <label>CSV OpenVAS
          <input type="file" accept=".csv,text/csv" disabled={Boolean(busy)} onChange={(event) => {
            setFile(event.target.files?.[0] ?? null);
            setPreview(null); setResult(null); setConfirmed(false); setError(null);
          }} />
        </label>
      </div>
      <button className="button secondary" type="button" disabled={!file || !sourceId || Boolean(busy)} onClick={dryRun}>
        {busy === "preview" ? "Analizando…" : "Ejecutar dry-run"}
      </button>
      {preview ? (
        <div aria-live="polite">
          <h3>Vista previa</h3>
          <p>Reconocimiento: {preview.recognition_status} · Contrato: {preview.contract_key ?? "No reconocido"} · Adapter: {preview.adapter_status}</p>
          <div className="summary-grid">
            <Metric label="Filas" value={preview.logical_records} />
            <Metric label="Procesables" value={preview.processable_records} />
            <Metric label="No procesables" value={preview.not_processable_records} />
            <Metric label="Issues" value={preview.issue_count} />
          </div>
          {Object.entries(preview.issue_code_counts).length > 0 ? (
            <details><summary>Issues por código</summary><ul>
              {Object.entries(preview.issue_code_counts).map(([code, count]) => <li key={code}>{code}: {count}</li>)}
            </ul></details>
          ) : null}
          {!preview.publishable ? <div className="alert error" role="alert">El contrato o adapter no permite publicar este archivo.</div> : (
            <>
              {preview.not_processable_records > 0 || preview.issue_count > 0 ? (
                <div className="alert warning" role="status">Las filas no procesables no se publicarán; los issues se conservarán.</div>
              ) : null}
              <label className="openvas-confirmation" htmlFor="openvas-publish-confirmation">
                <input id="openvas-publish-confirmation" type="checkbox" checked={confirmed} onChange={(event) => setConfirmed(event.target.checked)} />
                <span>Confirmo la importación y publicación de las filas procesables</span>
              </label>
              <button className="button primary" type="button" disabled={!confirmed || Boolean(busy) || !hasCapability("imports.publish")} onClick={publish}>
                {busy === "publish" ? "Publicando…" : "Confirmar y publicar"}
              </button>
            </>
          )}
        </div>
      ) : null}
      {error ? <div className="alert error" role="alert">{error}</div> : null}
      {result ? <OpenvasResultView result={result} tenantId={tenantId} /> : null}
    </section>
  );
}

export function OpenvasImportPage() {
  const { tenantId } = useTenantAccess();
  return (
    <>
      <header className="page-header import-upload-header">
        <div><p className="eyebrow">Importaciones</p><h1>Importar archivo OpenVAS CSV</h1></div>
        <Link className="button secondary" to={`/tenants/${tenantId}/imports`}>Reportes importados</Link>
      </header>
      <OpenvasCsvPanel />
    </>
  );
}

function Metric({ label, value }: { label: string; value: number | string }) {
  return <article className="summary-card"><span>{label}</span><strong>{value}</strong></article>;
}

export function OpenvasResultView({ result, tenantId }: { result: OpenvasPublication; tenantId: string }) {
  return (
    <section aria-labelledby="openvas-result-heading">
      <h3 id="openvas-result-heading">Publicación {result.state}</h3>
      <p>Contrato {result.contract_key} v{result.contract_version} · Snapshot {result.snapshot_state}</p>
      <div className="summary-grid">
        <Metric label="Assets creados / reutilizados" value={`${result.assets_created} / ${result.assets_reused}`} />
        <Metric label="Findings creados / reutilizados" value={`${result.findings_created} / ${result.findings_reused}`} />
        <Metric label="Observations creadas / reutilizadas" value={`${result.observations_created} / ${result.observations_reused}`} />
        <Metric label="Duplicados" value={result.duplicate_count} />
      </div>
      <p>{result.actionable_count} accionables · {result.informational_count} informativos · {result.not_published_count} sin publicar.</p>
      <p>Importación: <Link to={`/tenants/${tenantId}/imports/openvas-result/${result.batch_id}`}>{result.batch_id}</Link></p>
      <div className="data-card"><table>
        <thead><tr><th>Fila</th><th>Clasificación</th><th>Replay</th><th>Entidades</th></tr></thead>
        <tbody>{result.rows.map((row) => <tr key={row.staging_record_id}>
          <td className="mono">{row.staging_record_id}</td>
          <td>{row.classification}</td><td>{row.replay_state}</td>
          <td className="row-actions">
            <Link to={`/tenants/${tenantId}/assets/${row.asset_id}`}>Asset</Link>
            <Link to={`/tenants/${tenantId}/${row.finding_type === "INFORMATIONAL" ? "informational-findings" : "findings"}/${row.finding_id}`}>Finding</Link>
            <Link to={`/tenants/${tenantId}/observations/published/${row.observation_id}?lineage=${encodeURIComponent(row.staging_record_id)}`}>Observation</Link>
          </td>
        </tr>)}</tbody>
      </table></div>
    </section>
  );
}
