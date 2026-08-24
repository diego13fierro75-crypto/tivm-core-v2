import { useState } from "react";
import { Link } from "react-router-dom";

import type { FieldPresence, ScannerStagingRecord } from "../api/contracts";
import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { listImportRecords, listNonPublishedImportRecords } from "./api";

export function ImportRecordTable({
  tenantId,
  importId,
  technicalOnly = false,
  nonPublished = false,
}: {
  tenantId: string;
  importId?: string;
  technicalOnly?: boolean;
  nonPublished?: boolean;
}) {
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const state = useApiResource(
    (signal) => nonPublished
      ? listNonPublishedImportRecords(tenantId, cursor, signal)
      : listImportRecords(tenantId, importId ?? "", cursor, signal),
    [tenantId, importId, cursor, nonPublished],
  );

  return (
    <AsyncState
      loading={state.loading}
      error={state.error}
      empty={state.data?.items.length === 0}
      emptyTitle="Sin registros importados"
      emptyDetail="El import no contiene registros disponibles para previsualización."
    >
      {nonPublished ? <p className="security-note"><strong>{state.data?.total ?? 0}</strong> unidades fuente contabilizadas como NOT_PROCESSABLE y conservadas sin publicación.</p> : null}
      <div className={`data-card scanner-record-table${technicalOnly ? " technical-only" : ""}`}>
        <table>
          {technicalOnly ? (
            <thead><tr><th>Outcome técnico</th><th>Severidad técnica normalizada desde scanner</th><th>Título / plugin</th><th>CVE</th><th>CVSS</th><th>QoD</th><th>IP / hostname observado</th><th>Puerto / protocolo</th><th>Evidencia saneada</th></tr></thead>
          ) : (
            <thead><tr><th>Referencia fuente</th><th>Activo</th><th>Plugin / finding</th><th>CVE</th><th>Severidad técnica normalizada desde scanner</th><th>Resultado</th><th>Warning / error seguro</th></tr></thead>
          )}
          <tbody>{state.data?.items.map((record) => <RecordRow key={record.id} record={record} technicalOnly={technicalOnly} nonPublished={nonPublished} tenantId={tenantId} />)}</tbody>
        </table>
      </div>
      <CursorControls
        canGoBack={history.length > 0}
        nextCursor={state.data?.next_cursor ?? null}
        loading={state.loading}
        onBack={() => {
          const previous = history.at(-1);
          setHistory((items) => items.slice(0, -1));
          setCursor(previous);
        }}
        onNext={(next) => {
          setHistory((items) => [...items, cursor]);
          setCursor(next);
        }}
      />
    </AsyncState>
  );
}

function present<T>(field: FieldPresence<T> | undefined): T | null {
  return field?.state === "PRESENT" && field.value !== undefined ? field.value : null;
}

function RecordRow({ record, technicalOnly, nonPublished, tenantId }: { record: ScannerStagingRecord; technicalOnly: boolean; nonPublished: boolean; tenantId: string }) {
  const preview = record.preview;
  const title = present(preview.reported_title) ?? present(preview.plugin_name) ?? "Sin título";
  const plugin = present(preview.plugin_id);
  const cvss = present(preview.cvss_base_score);
  const qod = present(preview.qod_value);
  const qodType = present(preview.qod_type);
  const port = present(preview.service_context?.port);
  const protocol = present(preview.service_context?.protocol);
  const identifiers = preview.observed_asset_identifiers ?? [];
  const hostnames = identifiers
    .filter((item) => item.identifier_type === "HOSTNAME" || item.identifier_type === "FQDN")
    .map((item) => present(item.value))
    .filter((item): item is string => item !== null);
  const ips = identifiers
    .filter((item) => item.identifier_type === "IP_ADDRESS")
    .map((item) => present(item.value))
    .filter((item): item is string => item !== null);
  const preferredAssets = hostnames.length ? hostnames : ips;
  const severity = preview.normalized_technical_severity_candidate ?? "INFORMATIVO";
  const outcome = preview.parser_error
    ? "NOT_PROCESSABLE"
    : record.validation_state === "INVALID"
      ? "REJECTED"
      : preview.finding_type_candidate === "INFORMATIONAL"
        ? "INFORMATIONAL"
        : "VALID";
  if (!technicalOnly) {
    const result = record.is_informational ? "INFORMATIONAL" : record.comparison_result ?? record.final_disposition ?? "PENDING";
    const sourceReference = record.source_record_id ?? record.source_occurrence_id ?? `#${record.record_sequence}`;
    return (
      <tr>
        <td className="mono">{nonPublished ? <Link to={`/tenants/${tenantId}/imports/${record.import_id}`}>{sourceReference}</Link> : sourceReference}</td>
        <td>{preferredAssets.length ? preferredAssets.map((item) => <span className="mono value-line" key={item}>{item}</span>) : "No reportado"}</td>
        <td><strong>{title}</strong>{plugin ? <small className="mono">{plugin}</small> : null}</td>
        <td>{preview.cves?.length ? <div className="tag-list">{preview.cves.map((cve) => <span className="badge" key={cve}>{cve}</span>)}</div> : "Sin CVE"}</td>
        <td><span className={`severity severity-${severity.toLowerCase()}`}>{severity}</span>{cvss !== null ? <small>CVSS {cvss}</small> : null}</td>
        <td><span className="badge">{result}</span></td>
        <td>{record.safe_issue_message ?? "—"}{record.safe_issue_code ? <small className="mono">{record.safe_issue_severity} · {record.safe_issue_code}</small> : null}</td>
      </tr>
    );
  }
  return (
    <tr>
      <td><span className="badge">{outcome}</span></td>
      <td><span className={`severity severity-${severity.toLowerCase()}`}>{severity}</span></td>
      <td><strong>{title}</strong>{plugin ? <small className="mono">{plugin}</small> : null}</td>
      <td>{preview.cves?.length ? <div className="tag-list">{preview.cves.map((cve) => <span className="badge" key={cve}>{cve}</span>)}</div> : "Sin CVE"}</td>
      <td>{cvss ?? "No reportado"}</td>
      <td>{qod ?? "No reportado"}{qodType ? <small>{qodType}</small> : null}</td>
      <td>{preferredAssets.length ? preferredAssets.map((item) => <span className="mono value-line" key={item}>{item}</span>) : "No reportado"}{record.resolved_asset_id ? <small className="mono">Asset {record.resolved_asset_id}</small> : null}</td>
      <td>{port !== null || protocol ? `${port ?? "general"}${protocol ? `/${protocol}` : ""}` : "No reportado"}</td>
      <td>{preview.evidence_sanitized ? "Sí" : "No"}</td>
    </tr>
  );
}
