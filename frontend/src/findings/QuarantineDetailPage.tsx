import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import type {
  QuarantineImportRecord,
  QuarantineImportRecordEvidence,
  QuarantineObservation,
  QuarantineObservationEvidence,
} from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { formatDate } from "./format";
import {
  getQuarantineImportEvidence,
  getQuarantineImportRecord,
  getQuarantineObservation,
  getQuarantineObservationEvidence,
} from "./quarantineApi";

export function QuarantineDetailPage({ kind }: { kind: "import-record" | "observation" }) {
  const { tenantId } = useTenantAccess();
  const { recordId } = useParams();
  const id = recordId ?? "";
  const state = useApiResource<QuarantineImportRecord | QuarantineObservation>(
    (signal) => kind === "import-record"
      ? getQuarantineImportRecord(tenantId, id, signal)
      : getQuarantineObservation(tenantId, id, signal),
    [tenantId, id, kind], Boolean(id),
  );
  return <AsyncState loading={state.loading} error={state.error} empty={!state.data} emptyTitle="Registro no disponible" emptyDetail="No se encontró este registro no publicado.">
    {state.data ? kind === "import-record"
      ? <ImportRecordDetail tenantId={tenantId} item={state.data as QuarantineImportRecord} />
      : <ObservationDetail tenantId={tenantId} item={state.data as QuarantineObservation} /> : null}
  </AsyncState>;
}

function ImportRecordDetail({ tenantId, item }: { tenantId: string; item: QuarantineImportRecord }) {
  return <DetailLayout title={item.title ?? item.description ?? `Unidad ${item.record_sequence}`}>
    <Section title="Estado"><Field label="Estado persistido" value={translate(item.publication_state)} /><Field label="Motivo" value={item.issue_message} /><Field label="Fecha de ingreso" value={formatDate(item.created_at, "No reportada")} /><Field label="Última actualización" value={formatDate(item.updated_at, "No reportada")} /></Section>
    <Section title="Dato recibido"><Field label="Localizador" value={locator(item.raw_locator)} /><Field label="Occurrence ID" value={item.source_occurrence_id} mono /><Field label="Referencia de origen" value={item.source_record_id} mono /><Field label="Descripción" value={item.description ?? item.title} /><Field label="Campo afectado" value={item.issue_field} /><Field label="Campos o detalles registrados" value={Object.keys(item.issue_details).length ? JSON.stringify(item.issue_details) : null} /></Section>
    <Section title="Resolución del activo"><Field label="Identificadores recibidos" value={item.received_asset_identifiers.join(", ") || null} />{item.resolved_asset_id && item.resolved_asset_name ? <p><strong>Activo relacionado</strong><Link to={`/tenants/${tenantId}/assets/${item.resolved_asset_id}`}>{item.resolved_asset_name}</Link></p> : <Field label="Activo relacionado" value="No resuelto" />}<Field label="Estado de resolución" value={translate(item.resolution_state)} /></Section>
    <Section title="Clasificación"><Field label="Resultado" value={item.final_disposition ? translate(item.final_disposition) : null} /><Field label="Explicación persistida" value={item.issue_message} /></Section>
    <Section title="Origen y trazabilidad"><Field label="Fuente" value={`${item.source.display_name} · ${item.source.code} · ${item.source.namespace}`} /><p><strong>Importación</strong><Link to={`/tenants/${tenantId}/imports/${item.origin.import_id}`}>Ver importación</Link></p><Trace label="Artifact" value={item.origin.artifact_id} /><Field label="Archivo original" value={item.origin.original_filename} /><Field label="Parser" value={item.parser} /><Field label="Mapping" value={item.mapping} /></Section>
    <Evidence tenantId={tenantId} id={item.id} kind="import-record" />
  </DetailLayout>;
}

function ObservationDetail({ tenantId, item }: { tenantId: string; item: QuarantineObservation }) {
  return <DetailLayout title={item.reported_title ?? "Observación sin título"}>
    <Section title="Estado"><Field label="Estado persistido" value={translate(item.publication_status)} /><Field label="Motivo" value={item.resolution_reason} /><Field label="Fecha de ingreso" value={formatDate(item.received_at, "No reportada")} /><Field label="Última actualización" value={item.updated_at ? formatDate(item.updated_at) : "No reportada"} /></Section>
    <Section title="Dato recibido"><Field label="Occurrence ID" value={item.source_occurrence_id} mono /><Field label="Referencia de origen" value={item.source_record_id} mono /><Field label="Descripción" value={item.reported_title} /></Section>
    <Section title="Resolución del activo"><Field label="Identificadores recibidos" value={item.received_asset_identifiers.join(", ") || null} />{item.asset ? <p><strong>Activo relacionado</strong><Link to={`/tenants/${tenantId}/assets/${item.asset.id}`}>{item.asset.display_name}</Link><small>{item.asset.identifier ?? "Identificador no reportado"} · {translate(item.asset.asset_type)}</small></p> : <Field label="Activo relacionado" value="No resuelto" />}<Field label="Estado de resolución" value={item.asset ? "Resuelto" : "No resuelto"} /></Section>
    <Section title="Clasificación"><Field label="Resultado de clasificación" value={item.normalized_finding_type ? translate(item.normalized_finding_type) : item.reported_classification} /><Field label="Regla o explicación persistida" value={item.resolution_reason} /><Field label="Versión de reglas" value={item.rules_version} /></Section>
    <Section title="Contexto técnico"><Field label="Protocolo" value={item.service_protocol} /><Field label="Puerto" value={item.service_port === null ? null : String(item.service_port)} /><Field label="Servicio" value={item.affected_service} /><Field label="Observada" value={item.observed_at ? formatDate(item.observed_at) : null} /><Field label="Primera recepción" value={formatDate(item.received_at)} /></Section>
    <Section title="Origen y trazabilidad"><Field label="Fuente" value={`${item.source.display_name} · ${item.source.code} · ${item.source.namespace}`} />{item.origin.import_id ? <p><strong>Importación</strong><Link to={`/tenants/${tenantId}/imports/${item.origin.import_id}`}>Ver importación</Link></p> : <Field label="Importación" value={null} />}<Trace label="Artifact" value={item.origin.artifact_id} /><Field label="Archivo original" value={item.origin.original_filename} /><Field label="Parser" value={item.parser} /><Field label="Mapping" value={item.mapping} /></Section>
    <Evidence tenantId={tenantId} id={item.id} kind="observation" />
  </DetailLayout>;
}

function DetailLayout({ title, children }: { title: string; children: React.ReactNode }) {
  return <><header className="page-header"><div><p className="eyebrow">EVIDENCIA NO PUBLICADA</p><h1>{title}</h1></div><p className="page-intro">Detalle de solo lectura.</p></header><div className="detail-grid quarantine-detail">{children}</div></>;
}
function Section({ title, children }: { title: string; children: React.ReactNode }) { return <section className="content-section"><h2>{title}</h2><div className="detail-list">{children}</div></section>; }
function Field({ label, value, mono = false }: { label: string; value: string | null | undefined; mono?: boolean }) { return <p><strong>{label}</strong><span className={mono ? "mono wrap-anywhere" : undefined}>{value || "No reportado"}</span></p>; }
function Trace({ label, value }: { label: string; value: string | null }) { return <p><strong>{label}</strong><span className="mono wrap-anywhere">{value ?? "No reportado"}</span>{value ? <button type="button" className="button-link" onClick={() => void navigator.clipboard.writeText(value)}>Copiar</button> : null}</p>; }

function Evidence({ tenantId, id, kind }: { tenantId: string; id: string; kind: "import-record" | "observation" }) {
  const [load, setLoad] = useState(false);
  const state = useApiResource<QuarantineImportRecordEvidence | QuarantineObservationEvidence>(
    (signal) => kind === "import-record" ? getQuarantineImportEvidence(tenantId, id, signal) : getQuarantineObservationEvidence(tenantId, id, signal),
    [tenantId, id, kind, load], load,
  );
  return <section className="content-section"><h2>Evidencia</h2>{!load ? <button type="button" className="button secondary" onClick={() => setLoad(true)}>Ver evidencia autorizada</button> : <AsyncState loading={state.loading} error={state.error} empty={!state.data} emptyTitle="Evidencia no disponible" emptyDetail="No hay evidencia segura disponible.">{state.data ? <pre className="evidence-json">{JSON.stringify(state.data, null, 2)}</pre> : null}</AsyncState>}</section>;
}
function locator(value: Record<string, unknown>) { const entries = Object.entries(value); return entries.length ? entries.map(([key, item]) => `${key}: ${String(item)}`).join(" · ") : "No reportado"; }
const labels: Record<string, string> = { UNRESOLVED: "No resuelta", QUARANTINED: "En cuarentena", NOT_PUBLISHABLE: "No publicable", MATCHED: "Resuelto", ACTIONABLE: "Accionable", INFORMATIONAL: "Informativa" };
function translate(value: string) { return labels[value] ?? value.replaceAll("_", " ").toLocaleLowerCase("es"); }
