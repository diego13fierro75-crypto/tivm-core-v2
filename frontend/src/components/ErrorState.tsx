import { ApiError, NetworkError, safeMessage } from "../api/errors";

type Props = {
  error: unknown;
  compact?: boolean;
  onReset?: () => void;
};

function messageFor(error: unknown): string {
  if (error instanceof ApiError) return safeMessage(error.status, error.code);
  if (error instanceof NetworkError) return error.message;
  return "Ocurrió un error inesperado.";
}

export function ErrorState({ error, compact = false, onReset }: Props) {
  return (
    <section className={compact ? "alert error compact" : "state-panel error"} role="alert">
      {!compact ? <h2>No pudimos cargar este contenido</h2> : null}
      <p>{messageFor(error)}</p>
      {onReset ? (
        <button type="button" className="button secondary" onClick={onReset}>
          Limpiar filtros y volver a intentar
        </button>
      ) : null}
    </section>
  );
}
