import React, { useCallback, useMemo, useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { PluginPage } from '@grafana/runtime';
import { Button, Spinner, Tab, TabsBar, useStyles2 } from '@grafana/ui';
import { useSearchParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  Advisory,
  AdvisoryPage,
  Diagnostic,
  DiagnosticOutcome,
  DiagnosticPage,
  DIAGNOSTIC_OUTCOMES,
  FindingFilters,
  Image,
  ImagePage,
  Namespace,
  NamespacePage,
  QueryParams,
  Severity,
  TRI_FILTERS,
  TriFilter,
  VulnerabilitySummary,
  Workload,
  WorkloadPage,
} from '../api/types';
import { DataTable, DataTableColumn, SortState } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { AppNav } from '../components/common/AppNav';
import { MetaHeader } from '../components/common/MetaHeader';
import { DataPagination } from '../components/common/Pagination';
import { ScopeBar } from '../components/common/ScopeBar';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { StatusBanner } from '../components/common/StatusBanner';
import { AdvisoryExpanded } from '../components/vulnerabilities/AdvisoryExpanded';
import { ImageExpanded } from '../components/vulnerabilities/ImageExpanded';
import { OverviewPanel } from '../components/vulnerabilities/OverviewPanel';
import { WorkloadExpanded } from '../components/vulnerabilities/WorkloadExpanded';
import { DrilldownContext, FixBreakdown, SeveritySummary, TargetCell } from '../components/vulnerabilities/shared';
import { useFilterChoices } from '../hooks/useFilterChoices';
import { useRevisionedData } from '../hooks/useRevisionedData';
import { EM_DASH, formatDateTime, shortDigest } from '../utils/format';
import {
  keyFromParams,
  compactParams,
  parseEnumParam,
  parseIntParam,
  parseListParam,
  parseOrder,
  parsePageSize,
  parseSeverityParams,
  parseStringParam,
  updateSearchParams,
} from '../utils/urlState';

const TABS = ['overview', 'advisories', 'workloads', 'images', 'namespaces', 'diagnostics'] as const;
type VulnerabilitiesTab = (typeof TABS)[number];

const TAB_LABELS: Record<VulnerabilitiesTab, string> = {
  overview: 'Overview',
  advisories: 'CVEs & advisories',
  workloads: 'Workloads',
  images: 'Images',
  namespaces: 'Namespaces',
  diagnostics: 'Diagnostics',
};

const TAB_SORTS: Record<Exclude<VulnerabilitiesTab, 'overview'>, readonly string[]> = {
  advisories: ['severity', 'cvss', 'id', 'affectedImages', 'affectedWorkloads', 'lastScanAt'],
  workloads: ['critical', 'high', 'findings', 'name', 'lastScanAt'],
  images: ['critical', 'high', 'findings', 'name', 'lastScanAt'],
  namespaces: ['critical', 'high', 'findings', 'name', 'lastScanAt'],
  diagnostics: ['observedAt', 'outcome', 'reason'],
};

const TAB_DEFAULT_SORT: Record<Exclude<VulnerabilitiesTab, 'overview'>, string> = {
  advisories: 'severity',
  workloads: 'critical',
  images: 'critical',
  namespaces: 'critical',
  diagnostics: 'observedAt',
};

type VulnerabilitiesData =
  | { tab: 'advisories'; page: AdvisoryPage }
  | { tab: 'workloads'; page: WorkloadPage }
  | { tab: 'images'; page: ImagePage }
  | { tab: 'namespaces'; page: NamespacePage }
  | { tab: 'diagnostics'; page: DiagnosticPage };

function defaultSortOrder(tab: Exclude<VulnerabilitiesTab, 'overview'>): 'asc' | 'desc' {
  if (tab === 'diagnostics') {
    return 'desc';
  }
  return 'desc';
}

function fieldDefaultsAsc(field: string): boolean {
  return ['id', 'name', 'outcome', 'reason'].includes(field);
}

function VulnerabilitiesPage() {
  const styles = useStyles2(getStyles);
  const [searchParams, setSearchParams] = useSearchParams();
  const { namespaceChoices, kindChoices, loading: choicesLoading } = useFilterChoices('vulnerabilities');

  const tab = (parseEnumParam(searchParams, 'tab', TABS, 'overview') || 'overview') as VulnerabilitiesTab;
  const namespaces = parseListParam(searchParams, 'namespace', 50);
  const kinds = parseListParam(searchParams, 'kind', 50);
  const severities = parseSeverityParams(searchParams) as Severity[];
  const fixable = parseEnumParam(searchParams, 'fixable', TRI_FILTERS, '') as TriFilter | '';
  const inUse = parseEnumParam(searchParams, 'inUse', TRI_FILTERS, '') as TriFilter | '';
  const search = parseStringParam(searchParams, 'search', { maxLength: 128 });
  const limit = parsePageSize(searchParams);
  const offset = parseIntParam(searchParams, 'offset', 0, 0, 1_000_000);
  const diagnosticStatus = parseEnumParam(searchParams, 'status', DIAGNOSTIC_OUTCOMES, '') as DiagnosticOutcome | '';

  const sortTab = tab === 'overview' ? 'advisories' : tab;
  const allowedSorts = TAB_SORTS[sortTab];
  const parsedSort = parseStringParam(searchParams, 'sort', { allowed: allowedSorts });
  const sort = parsedSort || TAB_DEFAULT_SORT[sortTab];
  const order = parseOrder(searchParams, defaultSortOrder(sortTab));

  const [expandedState, setExpandedState] = useState<{
    scopeKey: string;
    advisories: Set<string>;
    workloads: Set<string>;
    images: Set<string>;
  }>(() => ({ scopeKey: '', advisories: new Set(), workloads: new Set(), images: new Set() }));

  const updateParams = useCallback(
    (updates: Record<string, string | string[] | null | undefined>, resetPage = true) => {
      const next = updateSearchParams(searchParams, {
        ...updates,
        ...(resetPage ? { offset: null } : {}),
      });
      setSearchParams(next, { replace: true });
    },
    [searchParams, setSearchParams]
  );

  const resetPage = useCallback(() => {
    const next = updateSearchParams(searchParams, { offset: null });
    setSearchParams(next, { replace: true });
  }, [searchParams, setSearchParams]);

  const inventoryParams = useMemo(
    () =>
      compactParams({
        namespace: namespaces.length ? namespaces : undefined,
        kind: kinds.length ? kinds : undefined,
      }),
    [namespaces, kinds]
  );

  const findingFilters: FindingFilters = useMemo(
    () => ({
      namespace: namespaces.length ? namespaces : undefined,
      kind: kinds.length ? kinds : undefined,
      severity: severities.length ? severities : undefined,
      fixable: fixable || undefined,
      inUse: inUse || undefined,
      search: search || undefined,
    }),
    [namespaces, kinds, severities, fixable, inUse, search]
  );

  const scopeKey = keyFromParams(inventoryParams);
  const summaryKey = keyFromParams(findingFilters as QueryParams);
  const dataKey = keyFromParams({
    tab,
    ...(findingFilters as QueryParams),
    sort: sortTab === 'diagnostics' ? undefined : sort,
    order,
    limit,
    offset,
    status: tab === 'diagnostics' ? diagnosticStatus : undefined,
  });

  const loadSummary = useCallback(
    (revision: string | undefined, signal: AbortSignal) =>
      apiClient.getVulnerabilitySummary({ ...findingFilters, revision }, { signal }),
    [findingFilters]
  );

  const loadData = useMemo(() => {
    if (tab === 'overview') {
      return undefined;
    }
    return async (revision: string, signal: AbortSignal): Promise<VulnerabilitiesData> => {
      if (tab === 'advisories') {
        const page = await apiClient.listAdvisories(
          {
            ...findingFilters,
            revision,
            sort: sort as 'severity' | 'cvss' | 'id' | 'affectedImages' | 'affectedWorkloads' | 'lastScanAt',
            order,
            limit,
            offset,
          },
          { signal }
        );
        return { tab: 'advisories', page };
      }
      if (tab === 'workloads') {
        const page = await apiClient.listWorkloads(
          {
            ...findingFilters,
            revision,
            sort: sort as 'critical' | 'high' | 'findings' | 'name' | 'lastScanAt',
            order,
            limit,
            offset,
          },
          { signal }
        );
        return { tab: 'workloads', page };
      }
      if (tab === 'images') {
        const page = await apiClient.listImages(
          {
            ...findingFilters,
            revision,
            sort: sort as 'critical' | 'high' | 'findings' | 'name' | 'lastScanAt',
            order,
            limit,
            offset,
          },
          { signal }
        );
        return { tab: 'images', page };
      }
      if (tab === 'namespaces') {
        const page = await apiClient.listNamespaces(
          {
            ...findingFilters,
            revision,
            sort: sort as 'critical' | 'high' | 'findings' | 'name' | 'lastScanAt',
            order,
            limit,
            offset,
          },
          { signal }
        );
        return { tab: 'namespaces', page };
      }
      const page = await apiClient.listDiagnostics(
        {
          namespace: namespaces.length ? namespaces : undefined,
          kind: kinds.length ? kinds : undefined,
          revision,
          search: search || undefined,
          status: diagnosticStatus || undefined,
          limit,
          offset,
          sort: sort as 'observedAt' | 'outcome' | 'reason',
          order,
        },
        { signal }
      );
      return { tab: 'diagnostics', page };
    };
  }, [tab, findingFilters, sort, order, limit, offset, namespaces, kinds, search, diagnosticStatus]);

  const {
    summary,
    meta,
    data,
    summaryLoading,
    dataLoading,
    summaryError,
    dataError,
    conflictStopped,
    refresh,
    retry,
    reportConflict,
  } = useRevisionedData<VulnerabilitySummary, VulnerabilitiesData>({
    scopeKey,
    summaryKey,
    dataKey,
    loadSummary,
    loadData,
    onConflictReset: resetPage,
  });

  const drilldown: DrilldownContext | null = meta?.revision
    ? {
        revision: meta.revision,
        baseParams: compactParams(findingFilters as QueryParams),
        onConflict: reportConflict,
      }
    : null;

  const currentExpanded =
    expandedState.scopeKey === scopeKey
      ? expandedState
      : { scopeKey, advisories: new Set<string>(), workloads: new Set<string>(), images: new Set<string>() };

  const activeFilters = useMemo(() => {
    const values: string[] = [];
    if (namespaces.length) {
      values.push(`Namespace: ${namespaces.join(', ')}`);
    }
    if (kinds.length) {
      values.push(`Kind: ${kinds.join(', ')}`);
    }
    if (severities.length) {
      values.push(`Severity: ${severities.join(', ')}`);
    }
    if (fixable) {
      values.push(`Fix availability: ${fixable}`);
    }
    if (inUse) {
      values.push(`Runtime relevance: ${inUse}`);
    }
    if (search) {
      values.push(`Search: ${search}`);
    }
    if (tab === 'diagnostics' && diagnosticStatus) {
      values.push(`Diagnostic status: ${diagnosticStatus}`);
    }
    return values;
  }, [namespaces, kinds, severities, fixable, inUse, search, tab, diagnosticStatus]);

  const clearFilters = () => {
    updateParams({
      namespace: null,
      kind: null,
      severity: null,
      fixable: null,
      inUse: null,
      search: null,
      status: null,
    });
  };

  const changeTab = (nextTab: VulnerabilitiesTab) => {
    updateParams({ tab: nextTab, sort: null, order: null, status: null, offset: null }, false);
  };

  const handleSortChange = (field: string) => {
    if (sort === field) {
      updateParams({ sort: field, order: order === 'asc' ? 'desc' : 'asc' });
    } else {
      updateParams({ sort: field, order: fieldDefaultsAsc(field) ? 'asc' : 'desc' });
    }
  };

  const toggleExpanded = (field: 'advisories' | 'workloads' | 'images', id: string) => {
    setExpandedState((previous) => {
      const base =
        previous.scopeKey === scopeKey
          ? previous
          : { scopeKey, advisories: new Set<string>(), workloads: new Set<string>(), images: new Set<string>() };
      const nextSet = new Set(base[field]);
      if (nextSet.has(id)) {
        nextSet.delete(id);
      } else {
        nextSet.add(id);
      }
      return { ...base, [field]: nextSet };
    });
  };

  const currentPage = data && data.tab === tab ? data.page : null;
  const sortState: SortState | undefined = tab === 'overview' ? undefined : { field: sort, order };

  const emptyForTab = (title: string) => {
    if (meta?.state === 'empty') {
      return (
        <EmptyState
          title="No scan records observed"
          message="No visible scan records were observed for this scope. Unmeasurable totals are unavailable, not zero."
        />
      );
    }
    return (
      <EmptyState
        title={title}
        message="No rows match the active filters and authorized scope. Clear filters to restore the authorized scope."
      />
    );
  };

  // Advisory table columns.
  const advisoryColumns: Array<DataTableColumn<Advisory>> = [
    {
      key: 'id',
      header: 'Advisory',
      sortKey: 'id',
      render: (row) => (
        <div>
          <strong>{row.displayId}</strong>
          {row.aliases.length > 0 ? <div className={styles.subtle}>Aliases: {row.aliases.join(', ')}</div> : null}
          {row.conflictingEvidence ? <div className={styles.warningText}>Conflicting evidence flagged</div> : null}
        </div>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      sortKey: 'severity',
      render: (row) => <SeverityBadge severity={row.severity} />,
    },
    {
      key: 'cvss',
      header: 'CVSS',
      sortKey: 'cvss',
      render: (row) =>
        row.cvss ? (
          <span title={row.cvss.vector ?? undefined}>
            {row.cvss.baseScore} {row.cvss.version ? `(v${row.cvss.version})` : ''}
          </span>
        ) : (
          EM_DASH
        ),
    },
    {
      key: 'packages',
      header: 'Packages',
      render: (row) => row.packageCount,
    },
    {
      key: 'fixes',
      header: 'Fix breakdown',
      render: (row) => <FixBreakdown fixes={row.fixes} />,
    },
    {
      key: 'images',
      header: 'Images',
      sortKey: 'affectedImages',
      render: (row) => row.affectedImages,
    },
    {
      key: 'workloads',
      header: 'Workloads',
      sortKey: 'affectedWorkloads',
      render: (row) => row.affectedWorkloads,
    },
    {
      key: 'scan',
      header: 'Latest scan',
      sortKey: 'lastScanAt',
      hideOnNarrow: true,
      render: (row) => formatDateTime(row.lastScanAt),
    },
  ];

  const workloadColumns: Array<DataTableColumn<Workload>> = [
    {
      key: 'name',
      header: 'Kind / name',
      sortKey: 'name',
      render: (row) => <TargetCell target={row.target} />,
    },
    {
      key: 'namespace',
      header: 'Namespace',
      render: (row) => row.target.namespace ?? EM_DASH,
    },
    {
      key: 'containers',
      header: 'Containers',
      render: (row) => row.containerCount,
    },
    {
      key: 'images',
      header: 'Images',
      render: (row) => row.imageCount,
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (row) => (
        <SeveritySummary
          counts={row.counts?.severity}
          unavailableLabel={!row.counts && row.coverage.unsupported > 0 ? 'Unknown' : 'No measured reports'}
        />
      ),
      hideOnNarrow: true,
    },
    {
      key: 'findings',
      header: 'Matched findings',
      render: (row) =>
        row.counts ? row.counts.imageFindings : !row.counts && row.coverage.unsupported > 0 ? 'Unknown' : 'No measured reports',
    },
    {
      key: 'fixes',
      header: 'Available fixes',
      hideOnNarrow: true,
      render: (row) => (row.counts ? row.counts.fixes.available : EM_DASH),
    },
    {
      key: 'association',
      header: 'Association / scan',
      render: (row) => (
        <div>
          <div>{row.associationStatus}</div>
          <div className={styles.subtle}>{formatDateTime(row.lastScanAt)}</div>
        </div>
      ),
    },
  ];

  const imageColumns: Array<DataTableColumn<Image>> = [
    {
      key: 'digest',
      header: 'Image digest',
      sortKey: 'name',
      render: (row) => (
        <div>
          <span title={row.digest} className={styles.mono}>
            {shortDigest(row.digest)}
          </span>{' '}
          <span className={styles.inlineAction}>
            <CopyDigestButton digest={row.digest} />
          </span>
        </div>
      ),
    },
    {
      key: 'tags',
      header: 'Visible tags',
      hideOnNarrow: true,
      render: (row) => (row.tags.length ? row.tags.join(', ') : EM_DASH),
    },
    {
      key: 'severity',
      header: 'Severity / fixes',
      render: (row) => (
        <div>
          <div>
            <SeveritySummary counts={row.counts.severity} />
          </div>
          <div className={styles.subtle}>
            Fixes: available {row.counts.fixes.available}, unavailable {row.counts.fixes.unavailable}, unknown{' '}
            {row.counts.fixes.unknown}
          </div>
        </div>
      ),
    },
    {
      key: 'workloads',
      header: 'Workloads',
      render: (row) => row.workloadCount,
    },
    {
      key: 'namespaces',
      header: 'Namespaces',
      render: (row) => row.namespaceCount,
    },
    {
      key: 'scan',
      header: 'Latest scan',
      sortKey: 'lastScanAt',
      hideOnNarrow: true,
      render: (row) => formatDateTime(row.lastScanAt),
    },
  ];

  const namespaceColumns: Array<DataTableColumn<Namespace>> = [
    {
      key: 'name',
      header: 'Namespace',
      sortKey: 'name',
      render: (row) => (
        <Button
          type="button"
          size="sm"
          variant="secondary"
          fill="text"
          aria-label={`Filter by namespace ${row.name}`}
          onClick={() => updateParams({ namespace: [row.name] })}
        >
          {row.name}
        </Button>
      ),
    },
    {
      key: 'advisories',
      header: 'Advisories / findings',
      render: (row) =>
        row.counts
          ? `${row.counts.uniqueAdvisories} advisories · ${row.counts.imageFindings} findings`
          : 'No measured reports',
    },
    {
      key: 'images',
      header: 'Affected images',
      render: (row) => (row.counts ? row.counts.affectedImages : EM_DASH),
    },
    {
      key: 'workloads',
      header: 'Affected workloads',
      render: (row) => (row.counts ? row.counts.affectedWorkloads : EM_DASH),
    },
    {
      key: 'fixes',
      header: 'Fix distribution',
      hideOnNarrow: true,
      render: (row) => <FixBreakdown fixes={row.counts?.fixes} />,
    },
    {
      key: 'coverage',
      header: 'Observed coverage',
      render: (row) => (
        <span title={`${row.coverage.analyzed} of ${row.coverage.observed} observed container records analyzed`}>
          {row.coverage.coveragePercent === null ? EM_DASH : `${row.coverage.coveragePercent}%`} (
          {row.coverage.analyzed}/{row.coverage.observed})
        </span>
      ),
    },
    {
      key: 'scan',
      header: 'Latest scan',
      sortKey: 'lastScanAt',
      hideOnNarrow: true,
      render: (row) => formatDateTime(row.lastScanAt),
    },
  ];

  const diagnosticColumns: Array<DataTableColumn<Diagnostic>> = [
    {
      key: 'outcome',
      header: 'Status',
      sortKey: 'outcome',
      render: (row) => row.outcome,
    },
    {
      key: 'target',
      header: 'Target',
      render: (row) =>
        row.target ? (
          <div>
            <TargetCell target={row.target} />
            {row.containerName ? <div className={styles.subtle}>Container: {row.containerName}</div> : null}
          </div>
        ) : (
          <span className={styles.subtle}>Not attributed</span>
        ),
    },
    {
      key: 'reason',
      header: 'Reason code',
      sortKey: 'reason',
      render: (row) => row.reason,
    },
    {
      key: 'observedAt',
      header: 'Time',
      sortKey: 'observedAt',
      render: (row) => formatDateTime(row.observedAt),
    },
    {
      key: 'action',
      header: 'Next step',
      hideOnNarrow: true,
      render: (row) => row.action ?? EM_DASH,
    },
  ];

  const contentReady = Boolean(meta && (summary || data)) && !conflictStopped;

  return (
    <PluginPage>
      <div className={styles.page}>
        <AppNav current="vulnerabilities" />
        <MetaHeader
          meta={meta}
          clusterName={summary?.clusterName}
          selectedNamespaces={namespaces}
          selectedKinds={kinds}
          title="Kubescape Security — Vulnerabilities"
        />
        <StatusBanner
          meta={meta}
          error={summaryError || (!meta ? dataError : null)}
          conflictStopped={conflictStopped}
          loading={summaryLoading}
          onReload={refresh}
        />
        {dataError && meta ? (
          <div className={styles.localError}>
            <ErrorState error={dataError} onRetry={retry} title="Could not load table rows" compact />
          </div>
        ) : null}
        <ScopeBar
          domain="vulnerabilities"
          namespaceChoices={namespaceChoices}
          kindChoices={kindChoices}
          choicesLoading={choicesLoading}
          namespaces={namespaces}
          kinds={kinds}
          onNamespacesChange={(values) => updateParams({ namespace: values })}
          onKindsChange={(values) => updateParams({ kind: values })}
          search={search}
          onSearchChange={(value) => updateParams({ search: value })}
          showVulnerabilityFilters={tab !== 'diagnostics'}
          severityChoices={summary?.severityChoices ?? null}
          selectedSeverities={severities}
          onSeveritiesChange={(values) => updateParams({ severity: values })}
          fixable={fixable}
          onFixableChange={(value) => updateParams({ fixable: value || null })}
          inUse={inUse}
          onInUseChange={(value) => updateParams({ inUse: value || null })}
          onRefresh={refresh}
          refreshing={summaryLoading}
        />

        <TabsBar>
          {TABS.map((item) => (
            <Tab
              key={item}
              label={TAB_LABELS[item]}
              active={tab === item}
              onChangeTab={() => changeTab(item)}
              data-testid={`vuln-tab-${item}`}
            />
          ))}
        </TabsBar>

        {tab === 'overview' ? <OverviewPanel summary={summary} loading={summaryLoading} /> : null}

        {tab !== 'overview' && !contentReady ? (
          summaryLoading ? (
            <div className={styles.loading} role="status">
              <Spinner size="md" /> Loading published observations…
            </div>
          ) : null
        ) : null}

        {tab === 'advisories' && contentReady ? (
          <>
            <DataTable
              rows={data?.tab === 'advisories' ? data.page.items : []}
              columns={advisoryColumns}
              getRowId={(row) => row.id}
              caption="Advisory rows, one per primary advisory. Expanding a row loads details and child pages."
              sort={sortState}
              onSortChange={handleSortChange}
              expandedRowIds={currentExpanded.advisories}
              onToggleExpand={(row) => toggleExpanded('advisories', row.id)}
              rowLabel={(row) => row.displayId}
              loading={dataLoading}
              renderExpanded={(row) =>
                drilldown ? (
                  <AdvisoryExpanded advisory={row} {...drilldown} />
                ) : (
                  <span className={styles.subtle}>No active revision; refresh the view.</span>
                )
              }
              emptyState={emptyForTab('No advisories match this scope')}
            />
            {currentPage ? (
              <DataPagination
                total={currentPage.total}
                limit={currentPage.limit}
                offset={currentPage.offset}
                onOffsetChange={(value) => updateParams({ offset: value === 0 ? null : String(value) }, false)}
                onLimitChange={(value) => updateParams({ limit: String(value) })}
                activeFilters={activeFilters}
                onClearFilters={clearFilters}
                loading={dataLoading}
              />
            ) : null}
          </>
        ) : null}

        {tab === 'workloads' && contentReady ? (
          <>
            <DataTable
              rows={data?.tab === 'workloads' ? data.page.items : []}
              columns={workloadColumns}
              getRowId={(row) => row.id}
              caption="Workloads with observed container records in the selected scope."
              sort={sortState}
              onSortChange={handleSortChange}
              expandedRowIds={currentExpanded.workloads}
              onToggleExpand={(row) => toggleExpanded('workloads', row.id)}
              rowLabel={(row) => `${row.target.kind} ${row.target.name}`}
              loading={dataLoading}
              renderExpanded={(row) =>
                drilldown ? (
                  <WorkloadExpanded workload={row} {...drilldown} />
                ) : (
                  <span className={styles.subtle}>No active revision; refresh the view.</span>
                )
              }
              emptyState={emptyForTab('No workloads match this scope')}
            />
            {currentPage ? (
              <DataPagination
                total={currentPage.total}
                limit={currentPage.limit}
                offset={currentPage.offset}
                onOffsetChange={(value) => updateParams({ offset: value === 0 ? null : String(value) }, false)}
                onLimitChange={(value) => updateParams({ limit: String(value) })}
                activeFilters={activeFilters}
                onClearFilters={clearFilters}
                loading={dataLoading}
              />
            ) : null}
          </>
        ) : null}

        {tab === 'images' && contentReady ? (
          <>
            <DataTable
              rows={data?.tab === 'images' ? data.page.items : []}
              columns={imageColumns}
              getRowId={(row) => row.id}
              caption="Verified image identities in the selected scope."
              sort={sortState}
              onSortChange={handleSortChange}
              expandedRowIds={currentExpanded.images}
              onToggleExpand={(row) => toggleExpanded('images', row.id)}
              rowLabel={(row) => row.digest}
              loading={dataLoading}
              renderExpanded={(row) =>
                drilldown ? (
                  <ImageExpanded image={row} {...drilldown} />
                ) : (
                  <span className={styles.subtle}>No active revision; refresh the view.</span>
                )
              }
              emptyState={emptyForTab('No images match this scope')}
            />
            {currentPage ? (
              <DataPagination
                total={currentPage.total}
                limit={currentPage.limit}
                offset={currentPage.offset}
                onOffsetChange={(value) => updateParams({ offset: value === 0 ? null : String(value) }, false)}
                onLimitChange={(value) => updateParams({ limit: String(value) })}
                activeFilters={activeFilters}
                onClearFilters={clearFilters}
                loading={dataLoading}
              />
            ) : null}
          </>
        ) : null}

        {tab === 'namespaces' && contentReady ? (
          <>
            <DataTable
              rows={data?.tab === 'namespaces' ? data.page.items : []}
              columns={namespaceColumns}
              getRowId={(row) => row.id}
              caption="Authorized namespace aggregates over visible associations."
              sort={sortState}
              onSortChange={handleSortChange}
              rowLabel={(row) => row.name}
              loading={dataLoading}
              emptyState={emptyForTab('No namespaces observed')}
            />
            {currentPage ? (
              <DataPagination
                total={currentPage.total}
                limit={currentPage.limit}
                offset={currentPage.offset}
                onOffsetChange={(value) => updateParams({ offset: value === 0 ? null : String(value) }, false)}
                onLimitChange={(value) => updateParams({ limit: String(value) })}
                activeFilters={activeFilters}
                onClearFilters={clearFilters}
                loading={dataLoading}
              />
            ) : null}
          </>
        ) : null}

        {tab === 'diagnostics' && contentReady ? (
          <>
            <div className={styles.diagnosticsFilter}>
              <label className={styles.inlineLabel}>
                <span>Diagnostic status</span>
                <select
                  aria-label="Diagnostic status"
                  className={styles.select}
                  value={diagnosticStatus}
                  onChange={(event) => updateParams({ status: event.target.value || null })}
                >
                  <option value="">All statuses</option>
                  {DIAGNOSTIC_OUTCOMES.map((outcome) => (
                    <option key={outcome} value={outcome}>
                      {outcome}
                    </option>
                  ))}
                </select>
              </label>
              <span className={styles.subtle}>Diagnostics use inventory filters and search only.</span>
            </div>
            <DataTable
              rows={data?.tab === 'diagnostics' ? data.page.items : []}
              columns={diagnosticColumns}
              getRowId={(row) => row.id}
              caption="Scoped observations and diagnostic reasons."
              sort={sortState}
              onSortChange={handleSortChange}
              rowLabel={(row) => row.reason}
              loading={dataLoading}
              emptyState={
                <EmptyState
                  title="No diagnostics observed"
                  message="No diagnostic records match the current inventory filters. Empty diagnostics do not imply that every workload was scanned or safe."
                />
              }
            />
            {currentPage ? (
              <DataPagination
                total={currentPage.total}
                limit={currentPage.limit}
                offset={offset}
                onOffsetChange={(value) => updateParams({ offset: value === 0 ? null : String(value) }, false)}
                onLimitChange={(value) => updateParams({ limit: String(value) })}
                activeFilters={activeFilters}
                onClearFilters={clearFilters}
                loading={dataLoading}
              />
            ) : null}
          </>
        ) : null}
      </div>
    </PluginPage>
  );
}

function CopyDigestButton({ digest }: { digest: string }) {
  const [copied, setCopied] = useState(false);
  const onClick = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(digest);
        setCopied(true);
      }
    } catch {
      // Clipboard access is optional in restricted browser contexts.
    }
  };
  return (
    <Button
      type="button"
      size="sm"
      variant="secondary"
      fill="text"
      aria-label={`Copy digest ${digest}`}
      onClick={onClick}
    >
      {copied ? 'Copied' : 'Copy'}
    </Button>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  page: css`
    padding: ${theme.spacing(2)};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
    min-width: 0;
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(3)};
    color: ${theme.colors.text.secondary};
  `,
  localError: css`
    margin-bottom: ${theme.spacing(1)};
  `,
  subtle: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  warningText: css`
    color: ${theme.colors.warning.text};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  mono: css`
    font-family: ${theme.typography.fontFamilyMonospace};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  inlineAction: css`
    white-space: nowrap;
  `,
  diagnosticsFilter: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(1.5)};
  `,
  inlineLabel: css`
    display: inline-flex;
    align-items: center;
    gap: ${theme.spacing(0.75)};
    font-size: ${theme.typography.bodySmall.fontSize};
    color: ${theme.colors.text.secondary};
  `,
  select: css`
    background: ${theme.colors.background.primary};
    color: ${theme.colors.text.primary};
    border: 1px solid ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.default};
    padding: ${theme.spacing(0.5)};
    font: inherit;
  `,
});

export default VulnerabilitiesPage;
