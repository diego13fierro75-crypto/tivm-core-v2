import { type FormEvent, useMemo, useState } from "react";

import { ErrorState } from "../components/ErrorState";
import { useApiResource } from "../api/useApiResource";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { createSourceInstance, listSourceCatalog, listSourceInstances, setSourceInstanceStatus } from "./api";

export function SourcesPage() {
  const { tenantId, hasCapability } = useTenantAccess();
  const [generation, setGeneration] = useState(0);
  const [contractId, setContractId] = useState("");
  const [namespace, setNamespace] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const catalog = useApiResource((signal) => listSourceCatalog(tenantId, signal), [tenantId]);
  const instances = useApiResource((signal) => listSourceInstances(tenantId, signal), [tenantId, generation]);
  const selected = useMemo(() => catalog.data?.items.find((item) => item.source_contract_id === contractId), [catalog.data, contractId]);
  const canManage = hasCapability("imports.mapping.manage");

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!selected) return;
    setBusy(true); setError(null);
    try {
      await createSourceInstance(tenantId, { source_system_id: selected.source_system_id, source_contract_id: selected.source_contract_id, namespace, display_name: displayName });
      setNamespace(""); setDisplayName(""); setGeneration((value) => value + 1);
    } catch (caught) { setError(caught); } finally { setBusy(false); }
  }

  async function toggle(item: NonNullable<typeof instances.data>["items"][number]) {
    setBusy(true); setError(null);
    try {
      await setSourceInstanceStatus(tenantId, item, item.status === "ACTIVE" ? "DISABLED" : "ACTIVE");
      setGeneration((value) => value + 1);
    } catch (caught) { setError(caught); } finally { setBusy(false); }
  }

  return <><header className="page-header"><div><p className="eyebrow">Configuración tenant</p><h1>Fuentes</h1></div><p className="page-intro">Instancias explícitas contra contratos activos. Los archivos nunca crean fuentes automáticamente.</p></header>{error ? <ErrorState error={error} compact /> : null}{canManage ? <form className="data-card form-stack" onSubmit={submit}><h2>Crear source instance</h2><label>Contrato<select required value={contractId} onChange={(event) => setContractId(event.target.value)}><option value="">Seleccionar…</option>{catalog.data?.items.map((item) => <option key={item.source_contract_id} value={item.source_contract_id}>{item.source_display_name} · {item.contract_code} v{item.contract_version} · {item.format_kind}</option>)}</select></label><label>Namespace<input required maxLength={64} value={namespace} placeholder="greenbone-produccion" onChange={(event) => setNamespace(event.target.value)} /></label><label>Nombre visible<input required maxLength={200} value={displayName} placeholder="Greenbone Producción" onChange={(event) => setDisplayName(event.target.value)} /></label><button className="button primary" disabled={busy || !selected}>Crear fuente</button></form> : null}<section className="content-section"><div className="section-heading"><div><p className="eyebrow">Registro activo</p><h2>Source instances</h2></div></div><div className="data-card table-wrap"><table><thead><tr><th>Nombre</th><th>Namespace</th><th>Sistema / contrato</th><th>Estado</th><th>Acción</th></tr></thead><tbody>{instances.data?.items.map((item) => <tr key={item.id}><td>{item.display_name}</td><td className="mono">{item.namespace}</td><td>{item.source_code}<small>{item.contract_code}</small></td><td><span className="status-pill">{item.status}</span></td><td>{canManage ? <button className="button ghost" disabled={busy} onClick={() => void toggle(item)}>{item.status === "ACTIVE" ? "Desactivar" : "Activar"}</button> : "—"}</td></tr>)}</tbody></table></div></section></>;
}
