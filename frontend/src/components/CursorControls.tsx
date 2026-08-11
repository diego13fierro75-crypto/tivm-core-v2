type Props = {
  canGoBack: boolean;
  nextCursor: string | null;
  loading?: boolean;
  onBack: () => void;
  onNext: (cursor: string) => void;
};

export function CursorControls({ canGoBack, nextCursor, loading = false, onBack, onNext }: Props) {
  if (!canGoBack && !nextCursor) return null;
  return (
    <nav className="cursor-controls" aria-label="Paginación">
      <button type="button" className="button secondary" disabled={!canGoBack || loading} onClick={onBack}>
        Anterior
      </button>
      <button
        type="button"
        className="button secondary"
        disabled={!nextCursor || loading}
        onClick={() => nextCursor && onNext(nextCursor)}
      >
        Siguiente
      </button>
    </nav>
  );
}
