import { useCallback, useEffect, useRef, useState } from 'react';
import { apiClient, ApiError, isAbortError, normalizeApiError } from '../api/client';
import { DataResponse, Meta } from '../api/types';

export type RevisionedDataOptions<TSummary, TData> = {
  /** Identity of inventory scope (domain + namespace/kind). */
  scopeKey: string;
  /** Identity of summary-affecting filters (framework or finding filters, not pagination). */
  summaryKey?: string;
  /** Identity of the dependent list/detail request (filters, sort, page...). */
  dataKey?: string;
  loadSummary: (revision: string | undefined, signal: AbortSignal) => Promise<DataResponse<TSummary>>;
  loadData?: (revision: string, signal: AbortSignal) => Promise<TData>;
  /** Called once when a revision conflict resets pagination. */
  onConflictReset?: () => void;
  /** Keep the previous rows visible while a tab/page/filter change loads. */
  keepPreviousData?: boolean;
};

export type RevisionedDataResult<TSummary, TData> = {
  summary: TSummary | null;
  meta: Meta | null;
  data: TData | null;
  summaryLoading: boolean;
  dataLoading: boolean;
  summaryError: ApiError | null;
  dataError: ApiError | null;
  conflictStopped: boolean;
  refresh: () => void;
  retry: () => void;
  /** Report a revision conflict from a lazily loaded child request. */
  reportConflict: () => void;
};

/**
 * Coordinates the summary revision protocol:
 * 1. Bootstrap the summary without a revision and bind the returned token.
 * 2. Send the token plus identical inventory filters on dependent requests.
 * 3. On 409 `revision_changed`, clear dependent data, reset pagination and
 *    rebootstrap the summary once. A second conflict stops automatic retries.
 *
 * Search/sort/pagination changes reuse the existing revision. Only scope or
 * summary-filter changes request a new summary.
 */
export function useRevisionedData<TSummary, TData>(
  options: RevisionedDataOptions<TSummary, TData>
): RevisionedDataResult<TSummary, TData> {
  const {
    scopeKey,
    summaryKey = '',
    dataKey = '',
    loadSummary,
    loadData,
    onConflictReset,
    keepPreviousData = false,
  } = options;

  const loadersRef = useRef({ loadSummary, loadData, onConflictReset });

  useEffect(() => {
    loadersRef.current = { loadSummary, loadData, onConflictReset };
  }, [loadSummary, loadData, onConflictReset]);

  const [summary, setSummary] = useState<TSummary | null>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [data, setData] = useState<TData | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(true);
  const [dataLoading, setDataLoading] = useState(Boolean(loadData));
  const [summaryError, setSummaryError] = useState<ApiError | null>(null);
  const [dataError, setDataError] = useState<ApiError | null>(null);
  const [conflictStopped, setConflictStopped] = useState(false);
  const [refreshNonce, setRefreshNonce] = useState(0);
  const [bootstrapNonce, setBootstrapNonce] = useState(0);

  const revisionRef = useRef<string | null>(null);
  const retryRef = useRef(false);
  const conflictStoppedRef = useRef(false);
  const resolvedSummaryIdentityRef = useRef<string | null>(null);
  const resolvedDataIdentityRef = useRef<string | null>(null);
  const prevScopeKeyRef = useRef<string | null>(null);
  const initPollRef = useRef<{ start: number; attempt: number }>({ start: 0, attempt: 0 });

  const summaryIdentity = `${scopeKey}|${summaryKey}`;
  const dataIdentity = `${scopeKey}|${summaryKey}|${dataKey}`;

  const clearAll = useCallback(() => {
    setSummary(null);
    setMeta(null);
    setData(null);
    resolvedSummaryIdentityRef.current = null;
    resolvedDataIdentityRef.current = null;
  }, []);

  const triggerConflict = useCallback(() => {
    if (!retryRef.current) {
      retryRef.current = true;
      revisionRef.current = null;
      resolvedSummaryIdentityRef.current = null;
      resolvedDataIdentityRef.current = null;
      conflictStoppedRef.current = false;
      setConflictStopped(false);
      setSummary(null);
      setMeta(null);
      setData(null);
      setSummaryError(null);
      setDataError(null);
      setSummaryLoading(true);
      setDataLoading(Boolean(loadersRef.current.loadData));
      apiClient.clearCache();
      loadersRef.current.onConflictReset?.();
      setBootstrapNonce((n) => n + 1);
    } else {
      conflictStoppedRef.current = true;
      revisionRef.current = null;
      resolvedSummaryIdentityRef.current = null;
      resolvedDataIdentityRef.current = null;
      setConflictStopped(true);
      setSummary(null);
      setMeta(null);
      setData(null);
      setSummaryError(null);
      setDataError(null);
      setSummaryLoading(false);
      setDataLoading(false);
    }
  }, []);

  const refresh = useCallback(() => {
    apiClient.clearCache();
    revisionRef.current = null;
    retryRef.current = false;
    conflictStoppedRef.current = false;
    setConflictStopped(false);
    setRefreshNonce((n) => n + 1);
  }, []);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();

    if (prevScopeKeyRef.current !== scopeKey) {
      prevScopeKeyRef.current = scopeKey;
      revisionRef.current = null;
      resolvedSummaryIdentityRef.current = null;
      resolvedDataIdentityRef.current = null;
      setSummary(null);
      setMeta(null);
      setData(null);
      setSummaryError(null);
      setDataError(null);
    }

    if (conflictStoppedRef.current) {
      conflictStoppedRef.current = false;
      retryRef.current = false;
      setConflictStopped(false);
    }

    const bootstrap = revisionRef.current === null;
    const hasDataLoader = Boolean(loadersRef.current.loadData);
    const summaryNeeded = bootstrap || resolvedSummaryIdentityRef.current !== summaryIdentity;
    const dataNeeded = hasDataLoader && (bootstrap || resolvedDataIdentityRef.current !== dataIdentity);

    if (summaryNeeded) {
      if (!bootstrap && resolvedSummaryIdentityRef.current !== summaryIdentity) {
        setSummary(null);
        setMeta(null);
      }
      setSummaryLoading(true);
      // Keep an initializing error visible while the retry is in flight so the
      // first-sync progress bar does not unmount and flicker between polls.
      setSummaryError((previous) => (previous?.code === 'initializing' ? previous : null));
    }
    if (dataNeeded) {
      if (!keepPreviousData && resolvedDataIdentityRef.current !== dataIdentity) {
        setData(null);
      }
      setDataLoading(true);
      setDataError(null);
    }

    const handleAuthFailure = (error: ApiError) => {
      if (
        error.status === 401 ||
        error.status === 403 ||
        error.code === 'unauthenticated' ||
        error.code === 'forbidden' ||
        error.code === 'source_access_denied'
      ) {
        revisionRef.current = null;
        clearAll();
        return true;
      }
      return false;
    };

    const fetchSummary = async (revision: string | undefined): Promise<boolean> => {
      try {
        const response = await loadersRef.current.loadSummary(revision, controller.signal);
        if (cancelled) {
          return false;
        }
        revisionRef.current = response.meta.revision;
        resolvedSummaryIdentityRef.current = summaryIdentity;
        setMeta(response.meta);
        setSummary(response.data);
        setSummaryError(null);
        initPollRef.current = { start: 0, attempt: 0 };
        return true;
      } catch (error) {
        if (cancelled || isAbortError(error)) {
          return false;
        }
        const apiError = normalizeApiError(error);
        if (apiError.code === 'revision_changed') {
          cancelled = true;
          controller.abort();
          triggerConflict();
          return false;
        }
        resolvedSummaryIdentityRef.current = null;
        handleAuthFailure(apiError);
        setSummaryError(apiError);
        return false;
      }
    };

    const fetchData = async (revision: string): Promise<boolean> => {
      const loader = loadersRef.current.loadData;
      if (!loader) {
        return true;
      }
      try {
        const response = await loader(revision, controller.signal);
        if (cancelled) {
          return false;
        }
        resolvedDataIdentityRef.current = dataIdentity;
        setData(response);
        setDataError(null);
        return true;
      } catch (error) {
        if (cancelled || isAbortError(error)) {
          return false;
        }
        const apiError = normalizeApiError(error);
        if (apiError.code === 'revision_changed') {
          cancelled = true;
          controller.abort();
          triggerConflict();
          return false;
        }
        resolvedDataIdentityRef.current = null;
        // Never leave stale rows from a previous tab/filter visible after a
        // failed request; error state must be explicit and fail closed.
        setData(null);
        handleAuthFailure(apiError);
        setDataError(apiError);
        return false;
      }
    };

    const run = async () => {
      let ok = true;
      if (bootstrap) {
        if (summaryNeeded) {
          const summaryOk = await fetchSummary(undefined);
          if (!summaryOk) {
            if (!cancelled) {
              if (summaryNeeded) {
                setSummaryLoading(false);
              }
              if (dataNeeded) {
                setDataLoading(false);
              }
            }
            return;
          }
        }
        if (dataNeeded) {
          const revision = revisionRef.current;
          if (revision) {
            const dataOk = await fetchData(revision);
            ok = dataOk;
          }
        }
      } else {
        const revision = revisionRef.current;
        if (!revision) {
          if (!cancelled) {
            setSummaryLoading(false);
            setDataLoading(false);
          }
          return;
        }
        const [summaryOk, dataOk] = await Promise.all([
          summaryNeeded ? fetchSummary(revision) : Promise.resolve(true),
          dataNeeded ? fetchData(revision) : Promise.resolve(true),
        ]);
        ok = summaryOk && dataOk;
      }

      if (!cancelled) {
        if (summaryNeeded) {
          setSummaryLoading(false);
        }
        if (dataNeeded) {
          setDataLoading(false);
        }
        if (ok) {
          retryRef.current = false;
        }
      }
    };

    void run();

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [
    scopeKey,
    summaryKey,
    dataKey,
    summaryIdentity,
    dataIdentity,
    refreshNonce,
    bootstrapNonce,
    keepPreviousData,
    clearAll,
    triggerConflict,
  ]);

  // Bounded polling while the first snapshot is initializing (max two minutes).
  useEffect(() => {
    if (summaryError?.code !== 'initializing' || conflictStopped) {
      return;
    }
    if (typeof document !== 'undefined' && document.hidden) {
      return;
    }
    const info = initPollRef.current;
    if (!info.start) {
      info.start = Date.now();
    }
    if (Date.now() - info.start > 120_000) {
      return;
    }
    const delay = Math.min(30_000, 2000 * Math.pow(2, info.attempt));
    info.attempt += 1;
    const timer = window.setTimeout(() => {
      if (typeof document === 'undefined' || !document.hidden) {
        refresh();
      }
    }, delay);
    return () => window.clearTimeout(timer);
  }, [summaryError, conflictStopped, refresh]);

  const reportConflict = useCallback(() => {
    triggerConflict();
  }, [triggerConflict]);

  return {
    summary,
    meta,
    data,
    summaryLoading,
    dataLoading,
    summaryError,
    dataError,
    conflictStopped,
    refresh,
    retry: refresh,
    reportConflict,
  };
}
