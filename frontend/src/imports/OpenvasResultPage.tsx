import { Link, useParams } from "react-router-dom";

import { useApiResource } from "../api/useApiResource";
import { AsyncState } from "../components/AsyncState";
import { useTenantAccess } from "../tenants/useTenantAccess";
import { getOpenvasPublication } from "./api";
import { OpenvasResultView } from "./OpenvasCsvPanel";

export function OpenvasResultPage() {
  const { importId = "" } = useParams();
  const { tenantId } = useTenantAccess();
  const state = useApiResource(
    (signal) => getOpenvasPublication(tenantId, importId, signal),
    [tenantId, importId],
  );
  return <>
    <Link className="back-link" to={`/tenants/${tenantId}/imports`}>← Volver a importaciones</Link>
    <header className="page-header"><div><p className="eyebrow">OpenVAS CSV</p><h1>Resultado de publicación</h1></div></header>
    <AsyncState loading={state.loading} error={state.error}>
      {state.data ? <OpenvasResultView result={state.data} tenantId={tenantId} /> : null}
    </AsyncState>
  </>;
}
