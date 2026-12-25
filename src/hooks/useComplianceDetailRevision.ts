import { useCallback, useMemo } from 'react';
import { useSearchParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import { ComplianceSummary, QueryParams } from '../api/types';
import { compactParams, keyFromParams, parseListParam, parseStringParam } from '../utils/urlState';
import { useRevisionedData } from './useRevisionedData';

const FRAMEWORK_ID = /^[A-Za-z0-9_-][A-Za-z0-9._~-]*$/;

/**
 * Bootstraps the scoped compliance revision for dedicated detail pages.
 * Inventory selectors and the selected framework are preserved across child
 * requests so the detail view uses the same revision as the parent table.
 */
export function useComplianceDetailRevision(forcedNamespaces?: string[]) {
  const [searchParams] = useSearchParams();
  const namespaces = forcedNamespaces ?? parseListParam(searchParams, 'namespace', 50);
  const kinds = parseListParam(searchParams, 'kind', 50);
  const rawFramework = parseStringParam(searchParams, 'framework', { maxLength: 256 });
  const framework = FRAMEWORK_ID.test(rawFramework) ? rawFramework : '';
  const namespaceParam = namespaces.length ? namespaces : undefined;
  const kindParam = kinds.length ? kinds : undefined;
  const frameworkParam = framework || undefined;

  const inventoryParams = useMemo(
    () => compactParams({ namespace: namespaceParam, kind: kindParam }),
    [namespaceParam, kindParam]
  );
  const scopeParams = useMemo(
    () => compactParams({ namespace: namespaceParam, kind: kindParam, framework: frameworkParam }),
    [namespaceParam, kindParam, frameworkParam]
  );
  const inventoryKey = keyFromParams(inventoryParams);
  const scopeKey = keyFromParams(scopeParams);

  const loadSummary = useCallback(
    (revision: string | undefined, signal: AbortSignal) =>
      apiClient.getComplianceSummary(
        { namespace: namespaceParam, kind: kindParam, framework: frameworkParam, revision },
        { signal }
      ),
    [namespaceParam, kindParam, frameworkParam]
  );

  const state = useRevisionedData<ComplianceSummary, never>({
    scopeKey: `detail-compliance|${inventoryKey}`,
    summaryKey: scopeKey,
    loadSummary,
  });

  return {
    namespaces,
    kinds,
    framework,
    inventoryParams: inventoryParams as QueryParams,
    scopeParams: scopeParams as QueryParams,
    scopeKey,
    revision: state.meta?.revision ?? null,
    meta: state.meta,
    summary: state.summary,
    loading: state.summaryLoading,
    error: state.summaryError,
    refresh: state.refresh,
    retry: state.retry,
    reportConflict: state.reportConflict,
  };
}
