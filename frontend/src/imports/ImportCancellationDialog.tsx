import { useEffect, useState } from "react";

import type { ScannerReportSummary } from "../api/contracts";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { cancelImport } from "./api";
import { importStateLabel } from "./importState";

export function ImportCancellationDialog({
  target,
  onClose,
  onCancelled,
}: {
  target: ScannerReportSummary;
  onClose: () => void;
  onCancelled: () => void;
}) {
  const { tenantId } = useTenantAccess();
  const [reason, setReason] = useState("");
  const [correlationId, setCorrelationId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setReason("");
    setCorrelationId(crypto.randomUUID());
    setError(null);
  }, [target.import_id]);

  async function confirm() {
    if (reason.trim().length < 3 || !correlationId) return;
    setBusy(true);
    setError(null);
    try {
      await cancelImport(tenantId, target.import_id, reason.trim(), correlationId);
      onCancelled();
    } catch (caught) {
      setError(
        caught instanceof Error ? caught.message : "No fue posible cancelar la importación.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="modal-backdrop" role="presentation">
      <section className="confirmation-dialog" role="dialog" aria-modal="true" aria-labelledby="cancel-import-title">
        <h2 id="cancel-import-title">Cancelar importación</h2>
        <dl className="intake-evidence">
          <div><dt>Archivo</dt><dd>{target.original_filename}</dd></div>
          <div><dt>Estado actual</dt><dd>{importStateLabel(target.status)}</dd></div>
          <div><dt>Import ID</dt><dd className="mono">{target.import_id}</dd></div>
        </dl>
        <p className="security-note">El archivo original y la evidencia generada se conservarán para trazabilidad.</p>
        {error ? <div className="alert error" role="alert"><p>{error}</p></div> : null}
        <label>
          Motivo
          <textarea
            required
            minLength={3}
            maxLength={1000}
            value={reason}
            onChange={(event) => setReason(event.target.value)}
          />
        </label>
        <div className="topbar-actions">
          <button type="button" className="button ghost" disabled={busy} onClick={onClose}>Volver</button>
          <button type="button" className="button danger" disabled={busy || reason.trim().length < 3} onClick={() => void confirm()}>Confirmar cancelación</button>
        </div>
      </section>
    </div>
  );
}
