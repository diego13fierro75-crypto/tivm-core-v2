import { useEffect, useState } from "react";

export type RemoteState<T> = {
  data: T | null;
  error: unknown;
  loading: boolean;
};

export function useApiResource<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  dependencies: readonly unknown[],
  enabled = true,
): RemoteState<T> {
  const [state, setState] = useState<RemoteState<T>>({ data: null, error: null, loading: enabled });

  useEffect(() => {
    if (!enabled) {
      setState({ data: null, error: null, loading: false });
      return;
    }
    const controller = new AbortController();
    let current = true;
    setState({ data: null, error: null, loading: true });
    loader(controller.signal).then(
      (data) => {
        if (current) setState({ data, error: null, loading: false });
      },
      (error: unknown) => {
        if (current && !(error instanceof DOMException && error.name === "AbortError")) {
          setState({ data: null, error, loading: false });
        }
      },
    );
    return () => {
      current = false;
      controller.abort();
    };
    // The caller provides stable primitive dependencies for each request.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, dependencies);

  return state;
}
