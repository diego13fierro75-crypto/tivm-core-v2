import { useState } from "react";

import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { CursorControls } from "../components/CursorControls";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { listFindingObservations, type FindingKind } from "./api";
import { ObservationList } from "./ObservationList";

export function ObservationsPanel({ findingId, kind }: { findingId: string; kind: FindingKind }) {
  const { tenantId, hasCapability } = useTenantAccess();
  const [requested, setRequested] = useState(false);
  const [cursor, setCursor] = useState<string | undefined>();
  const [history, setHistory] = useState<(string | undefined)[]>([]);
  const canRead = hasCapability("vulnerabilities.evidence.read");
  const state = useApiResource(
    (signal) => listFindingObservations(tenantId, kind, findingId, cursor, signal),
    [tenantId, kind, findingId, cursor, requested],
    canRead && requested,
  );

  if (!canRead) return null;
  if (!requested) return <section className="data-card evidence-gate"><div><h2>Evidencia y reobservaciones</h2><p>La evidencia se solicita bajo demanda y no se almacena en el navegador.</p></div><button type="button" className="button secondary" onClick={() => setRequested(true)}>Cargar evidencia</button></section>;
  return <section aria-labelledby="evidence-title"><div className="section-heading"><h2 id="evidence-title">Evidencia y reobservaciones</h2></div><AsyncState loading={state.loading} error={state.error} empty={state.data?.items.length === 0} emptyTitle="Sin observaciones" emptyDetail="No existe evidencia publicada visible para este finding."><ObservationList observations={state.data?.items ?? []} friendlySources={kind === "actionable"} /><CursorControls canGoBack={history.length > 0} nextCursor={state.data?.next_cursor ?? null} onBack={() => { const previous = history.at(-1); setHistory((items) => items.slice(0, -1)); setCursor(previous); }} onNext={(next) => { setHistory((items) => [...items, cursor]); setCursor(next); }} /></AsyncState></section>;
}
