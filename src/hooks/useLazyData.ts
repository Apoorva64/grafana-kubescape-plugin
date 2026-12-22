import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiError, isAbortError, normalizeApiError } from '../api/client';

export type LazyDataResult<T> = {
  data: T | null;
  loading: boolean;
  error: ApiError | null;
  reload: () => void;
};

/**
 * Lazy detail/child request with cancellation and revision conflict reporting.
 * `key` must include every input (revision, parent ID, filters, page).
 */
export function useLazyData<T>(
  key: string,
  loader: (signal: AbortSignal) => Promise<T>,
  onConflict?: () => void
): LazyDataResult<T> {
  const loaderRef = useRef(loader);
  const onConflictRef = useRef(onConflict);

  useEffect(() => {
    loaderRef.current = loader;
  }, [loader]);

  useEffect(() => {
    onConflictRef.current = onConflict;
  }, [onConflict]);

  type Snapshot = { key: string; data: T | null; loading: boolean; error: ApiError | null };
  const [state, setState] = useState<Snapshot>({ key: '', data: null, loading: Boolean(key), error: null });
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (!key) {
      return;
    }
    let cancelled = false;
    const controller = new AbortController();

    loaderRef
      .current(controller.signal)
      .then((result) => {
        if (cancelled) {
          return;
        }
        setState({ key, data: result, loading: false, error: null });
      })
      .catch((rawError) => {
        if (cancelled || isAbortError(rawError)) {
          return;
        }
        const apiError = normalizeApiError(rawError);
        if (apiError.code === 'revision_changed') {
          setState({ key, data: null, loading: false, error: null });
          onConflictRef.current?.();
          return;
        }
        setState({ key, data: null, loading: false, error: apiError });
      });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [key, nonce]);

  const current: Snapshot = state.key === key ? state : { key, data: null, loading: Boolean(key), error: null };

  const reload = useCallback(() => {
    setState((previous) =>
      previous.key === key
        ? { ...previous, data: null, loading: Boolean(key), error: null }
        : { key, data: null, loading: Boolean(key), error: null }
    );
    setNonce((value) => value + 1);
  }, [key]);

  return { data: current.data, loading: current.loading, error: current.error, reload };
}
