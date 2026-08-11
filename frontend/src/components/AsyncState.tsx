import type { PropsWithChildren } from "react";

import { EmptyState } from "./EmptyState";
import { ErrorState } from "./ErrorState";

type Props = PropsWithChildren<{
  loading: boolean;
  error: unknown;
  empty?: boolean;
  emptyTitle?: string;
  emptyDetail?: string;
  onReset?: () => void;
}>;

export function AsyncState({
  loading,
  error,
  empty = false,
  emptyTitle = "Sin resultados",
  emptyDetail = "No hay datos para mostrar.",
  onReset,
  children,
}: Props) {
  if (loading) return <div className="loading" role="status" aria-live="polite">Cargando…</div>;
  if (error) return <ErrorState error={error} onReset={onReset} />;
  if (empty) return <EmptyState title={emptyTitle} detail={emptyDetail} />;
  return children;
}
