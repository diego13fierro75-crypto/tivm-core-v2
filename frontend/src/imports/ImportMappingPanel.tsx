import { useEffect, useMemo, useState } from "react";

import type {
  ImportIntake,
  ImportProfileFieldList,
  MappingContext,
  MappingDescriptor,
  MappingDryRun,
  MappingTransform,
} from "../api/contracts";
import { useTenantAccess } from "../tenants/useTenantAccess";
import {
  activateImportMapping,
  getImportMapping,
  saveImportMapping,
  validateImportMapping,
} from "./api";

type Props = {
  intake: ImportIntake;
  fields: ImportProfileFieldList;
  onRefresh: () => Promise<void>;
};

const TARGETS = [
  "scanner_finding_id", "plugin_id", "scanner_asset_id", "asset_ip", "hostname",
  "fqdn", "mac_address", "port", "protocol", "service", "path", "url",
  "finding_name", "finding_description", "cve", "scanner_severity",
  "scanner_cvss_score", "scanner_cvss_vector", "scanner_qod_value", "scanner_qod_type",
  "evidence", "observed_at", "source_first_seen_at", "source_last_seen_at",
  "source_observed_at", "source_creation_time", "source_modification_time",
] as const;

const TRANSFORM_PRESETS: Array<{ value: string; label: string; transforms: MappingTransform[] }> = [
  { value: "none", label: "Sin transformación", transforms: [] },
  { value: "trim-null", label: "Trim + ausencia→NULL", transforms: [{ op: "trim" }, { op: "absence_to_null" }] },
  { value: "lower", label: "Trim + minúsculas", transforms: [{ op: "trim" }, { op: "lowercase" }] },
  { value: "upper", label: "Trim + mayúsculas", transforms: [{ op: "trim" }, { op: "uppercase" }] },
  { value: "integer", label: "Entero", transforms: [{ op: "trim" }, { op: "absence_to_null" }, { op: "integer" }] },
  { value: "decimal", label: "Decimal", transforms: [{ op: "trim" }, { op: "absence_to_null" }, { op: "decimal" }] },
  { value: "ip", label: "IP canónica", transforms: [{ op: "trim" }, { op: "absence_to_null" }, { op: "ip" }] },
  { value: "hostname", label: "Hostname canónico", transforms: [{ op: "trim" }, { op: "absence_to_null" }, { op: "hostname" }] },
  { value: "cve", label: "CVE", transforms: [{ op: "trim" }, { op: "absence_to_null" }, { op: "uppercase" }, { op: "cve" }] },
  { value: "cve-list", label: "Lista CVE (coma)", transforms: [{ op: "split", delimiter: "," }, { op: "trim" }, { op: "uppercase" }, { op: "cve" }] },
  { value: "datetime", label: "Fecha ISO con timezone", transforms: [{ op: "trim" }, { op: "datetime", format: "%Y-%m-%dT%H:%M:%S%z" }] },
];

type RowState = { target: string; preset: string; required: boolean };

export function ImportMappingPanel({ intake, fields, onRefresh }: Props) {
  const { tenantId, hasCapability } = useTenantAccess();
  const [context, setContext] = useState<MappingContext | null>(null);
  const [rows, setRows] = useState<Record<string, RowState>>({});
  const [mappingKey, setMappingKey] = useState("VULNERABILITY_IMPORT");
  const [schemaVersion, setSchemaVersion] = useState(1);
  const [recordPath, setRecordPath] = useState("");
  const [dryRun, setDryRun] = useState<MappingDryRun | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const canManage = hasCapability("imports.mapping.manage");

  useEffect(() => {
    const controller = new AbortController();
    getImportMapping(tenantId, intake.id, controller.signal).then(setContext, () => undefined);
    return () => controller.abort();
  }, [tenantId, intake.id, intake.state]);

  useEffect(() => {
    const mapping = context?.mapping;
    if (!mapping) return;
    setMappingKey(mapping.mapping_key);
    setSchemaVersion(mapping.normalized_schema_version);
    setRecordPath(mapping.descriptor.record_path ?? "");
    const next: Record<string, RowState> = {};
    for (const rule of mapping.descriptor.rules) {
      const preset = TRANSFORM_PRESETS.find(
        (item) => JSON.stringify(item.transforms) === JSON.stringify(rule.transforms),
      );
      next[rule.source] = { target: rule.target, required: rule.required, preset: preset?.value ?? "none" };
    }
    setRows(next);
  }, [context?.mapping]);

  const structuralPaths = useMemo(
    () => fields.items.filter((field) => field.field_kind === "PATH" || field.inferred_type === "ARRAY"),
    [fields.items],
  );

  function descriptor(): MappingDescriptor {
    return {
      dsl_version: 1,
      ...(intake.artifact.detected_format_kind === "CSV" ? {} : { record_path: recordPath }),
      rules: Object.entries(rows)
        .filter(([, state]) => state.target)
        .map(([source, state]) => ({
          source,
          target: state.target,
          required: state.required,
          transforms: TRANSFORM_PRESETS.find((item) => item.value === state.preset)?.transforms ?? [],
        })),
    };
  }

  async function save() {
    setBusy(true); setError(null);
    try {
      const mapping = await saveImportMapping(tenantId, intake.id, {
        expectedBatchVersion: context?.batch_version ?? intake.version_no,
        mappingId: context?.mapping?.status === "DRAFT" ? context.mapping.id : undefined,
        expectedMappingVersion: context?.mapping?.status === "DRAFT" ? context.mapping.version_no : undefined,
        mappingKey,
        normalizedSchemaVersion: schemaVersion,
        descriptor: descriptor(),
      });
      setContext(await getImportMapping(tenantId, intake.id));
      setDryRun(null);
      return mapping;
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "No fue posible guardar el mapping.");
      return null;
    } finally { setBusy(false); }
  }

  async function validate() {
    const mapping = context?.mapping?.status === "DRAFT" ? context.mapping : await save();
    if (!mapping) return;
    setBusy(true); setError(null);
    try { setDryRun(await validateImportMapping(tenantId, intake.id, mapping.id)); }
    catch (caught) { setError(caught instanceof Error ? caught.message : "No fue posible validar el mapping."); }
    finally { setBusy(false); }
  }

  async function activate() {
    const mapping = context?.mapping;
    if (!mapping || mapping.status !== "DRAFT") return;
    setBusy(true); setError(null);
    try {
      const result = await activateImportMapping(
        tenantId, intake.id, mapping.id, context.batch_version, mapping.version_no,
      );
      setDryRun(result.dry_run);
      await onRefresh();
      setContext(await getImportMapping(tenantId, intake.id));
    } catch (caught) { setError(caught instanceof Error ? caught.message : "No fue posible activar el mapping."); }
    finally { setBusy(false); }
  }

  if (!canManage && !context?.mapping) {
    return <p className="security-note">AWAITING_MAPPING. Se requiere imports.mapping.manage para definir un mapping explícito.</p>;
  }

  return (
    <section className="mapping-panel" aria-labelledby="mapping-title">
      <div className="section-heading"><div><p className="eyebrow">Mapping tenant-aware</p><h3 id="mapping-title">Asignación explícita de campos</h3></div><span className="status-pill">{context?.mapping?.status ?? "DRAFT"}</span></div>
      {context?.mapping?.status === "ACTIVE" ? <p className="security-note"><strong>Mapping activo — listo para procesar.</strong> Coincide exactamente con la firma estructural del perfil.</p> : null}
      {context && !context.source_instance_id ? <p className="security-note">Debe seleccionarse una source_instance activa compatible. TIVM no crea namespaces desde el archivo.</p> : null}
      {canManage && context?.mapping?.status !== "ACTIVE" ? (
        <>
          <div className="mapping-settings">
            <label>Mapping key<input value={mappingKey} maxLength={100} onChange={(event) => setMappingKey(event.target.value.toUpperCase())} /></label>
            <label>Schema normalizado<select value={schemaVersion} onChange={(event) => setSchemaVersion(Number(event.target.value))}><option value={1}>V1 — IDs opacos</option><option value={2}>V2 — UUID fuente requerido</option></select></label>
            {intake.artifact.detected_format_kind !== "CSV" ? <label>Record path<select value={recordPath} onChange={(event) => setRecordPath(event.target.value)}><option value="">Seleccionar path exacto</option>{structuralPaths.map((field) => <option key={field.id} value={field.field_path}>{field.field_path}</option>)}</select></label> : null}
          </div>
          <div className="profile-fields table-wrap"><table><thead><tr><th>Campo origen</th><th>Tipo / calidad</th><th>Campo TIVM</th><th>Transformación</th><th>Requerido</th><th>Estado</th></tr></thead><tbody>
            {fields.items.map((field) => { const row = rows[field.field_path] ?? { target: "", preset: "none", required: false }; return <tr key={field.id}><td><strong>{field.source_name ?? field.field_path}</strong><small>{field.field_path}</small></td><td>{field.inferred_type}<small>{field.present_count}/{field.total_count} con valor</small></td><td><select aria-label={`Campo TIVM para ${field.field_path}`} value={row.target} onChange={(event) => setRows((current) => ({ ...current, [field.field_path]: { ...row, target: event.target.value } }))}><option value="">No mapear</option>{TARGETS.map((target) => <option key={target} value={target}>{target}</option>)}</select></td><td><select value={row.preset} disabled={!row.target} onChange={(event) => setRows((current) => ({ ...current, [field.field_path]: { ...row, preset: event.target.value } }))}>{TRANSFORM_PRESETS.map((preset) => <option key={preset.value} value={preset.value}>{preset.label}</option>)}</select></td><td><input type="checkbox" checked={row.required} disabled={!row.target} onChange={(event) => setRows((current) => ({ ...current, [field.field_path]: { ...row, required: event.target.checked } }))} /></td><td>{row.target ? "Mapped" : "Unmapped"}</td></tr>; })}
          </tbody></table></div>
          <div className="mapping-actions"><button className="button" type="button" disabled={busy} onClick={() => void save()}>Guardar borrador</button><button className="button" type="button" disabled={busy} onClick={() => void validate()}>Validar mapping</button><button className="button primary" type="button" disabled={busy || !dryRun || dryRun.valid === 0} onClick={() => void activate()}>Activar mapping</button></div>
        </>
      ) : null}
      {dryRun ? <div className="profile-summary-grid"><article><span>Muestra</span><strong>{dryRun.sampled}</strong></article><article><span>Válidos</span><strong>{dryRun.valid}</strong></article><article><span>Inválidos</span><strong>{dryRun.invalid}</strong></article><article><span>Warnings</span><strong>{dryRun.warning_count}</strong></article><article><span>Errors</span><strong>{dryRun.error_count}</strong></article></div> : null}
      {error ? <div className="alert error" role="alert"><p>{error}</p></div> : null}
    </section>
  );
}
