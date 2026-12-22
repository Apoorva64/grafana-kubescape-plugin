import React, { useCallback, useMemo, useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { PluginPage } from '@grafana/runtime';
import { Button, Spinner, Tab, TabsBar, useStyles2 } from '@grafana/ui';
import { useSearchParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  ComplianceSummary,
  Control,
  ControlPage,
  EVALUATION_RESULTS,
  Evaluation,
  EvaluationPage,
  FrameworkPage,
  QueryParams,
  Resource,
  ResourcePage,
  RESULTS,
  Severity,
  SEVERITIES,
} from '../api/types';
import { ControlDrawer } from '../components/compliance/ControlDrawer';
import { ComplianceOverview } from '../components/compliance/ComplianceOverview';
import { EvidenceDrawer } from '../components/compliance/EvidenceDrawer';
import { FrameworkCards } from '../components/compliance/FrameworkCards';
import { ResourceDrawer } from '../components/compliance/ResourceDrawer';
import { DataTable, DataTableColumn, SortState } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { AppNav } from '../components/common/AppNav';
import { MetaHeader } from '../components/common/MetaHeader';
import { DataPagination } from '../components/common/Pagination';
import { DebouncedSearch, ScopeBar } from '../components/common/ScopeBar';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { StatusBanner } from '../components/common/StatusBanner';
import { SeveritySummary } from '../components/vulnerabilities/shared';
import { useFilterChoices } from '../hooks/useFilterChoices';
import { useLazyData } from '../hooks/useLazyData';
import { useRevisionedData } from '../hooks/useRevisionedData';
import { EM_DASH, formatDateTime, formatPercent, resourcesLabel } from '../utils/format';
import {
  compactParams,
  keyFromParams,
  parseEnumParam,
  parseIntParam,
  parseListParam,
  parseOrder,
  parsePageSize,
  parseSeverityParams,
  parseStringParam,
  updateSearchParams,
} from '../utils/urlState';

const TABS = ['controls', 'resources', 'evaluations'] as const;
type ComplianceTab = (typeof TABS)[number];

const TAB_LABELS: Record<ComplianceTab, string> = {
  controls: 'Controls',
  resources: 'Resources',
  evaluations: 'Evaluations',
};

const TAB_SORTS: Record<ComplianceTab, readonly string[]> = {
  controls: ['status', 'severity', 'id', 'name', 'observedScore'],
  resources: ['status', 'severity', 'name', 'failedControls', 'lastScanAt'],
  evaluations: ['severity', 'status', 'controlId', 'resource', 'lastScanAt'],
};

const TAB_DEFAULT_SORT: Record<ComplianceTab, string> = {
  controls: 'status',
  resources: 'status',
  evaluations: 'severity',
};

type ComplianceData =
  | { tab: 'controls'; page: ControlPage }
  | { tab: 'resources'; page: ResourcePage }
  | { tab: 'evaluations'; page: EvaluationPage };

function defaultOrder(tab: ComplianceTab): 'asc' | 'desc' {
  return tab === 'evaluations' ? 'desc' : 'asc';
}

function fieldDefaultsAsc(field: string): boolean {
  return ['status', 'id', 'name', 'controlId', 'resource'].includes(field);
}

function resultCountsText(counts: {
  passed: number;
  failed: number;
  skipped: number;
  excepted: number;
  other: number;
  total: number;
}): string {
  return `Passed: ${counts.passed} · Failed: ${counts.failed} · Skipped: ${counts.skipped} · Excepted: ${counts.excepted} · Other: ${counts.other} · Total: ${counts.total}`;
}

function CompliancePage() {
  const styles = useStyles2(getStyles);
  const [searchParams, setSearchParams] = useSearchParams();
  const { namespaceChoices, kindChoices, loading: choicesLoading } = useFilterChoices('compliance');

  const tab = (parseEnumParam(searchParams, 'tab', TABS, 'controls') || 'controls') as ComplianceTab;
  const namespaces = parseListParam(searchParams, 'namespace', 50);
  const kinds = parseListParam(searchParams, 'kind', 50);
  const rawFramework = parseStringParam(searchParams, 'framework', { maxLength: 256 });
  const framework = /^[A-Za-z0-9_-][A-Za-z0-9._~-]*$/.test(rawFramework) ? rawFramework : '';
  const search = parseStringParam(searchParams, 'search', { maxLength: 128 });
  const severities = parseSeverityParams(searchParams) as Severity[];
  const statusAllowed = tab === 'evaluations' ? EVALUATION_RESULTS : RESULTS;
  const statusFilter = parseEnumParam(searchParams, 'status', statusAllowed, '');
  const limit = parsePageSize(searchParams);
  const offset = parseIntParam(searchParams, 'offset', 0, 0, 1_000_000);
  const allowedSorts = TAB_SORTS[tab];
  const parsedSort = parseStringParam(searchParams, 'sort', { allowed: allowedSorts });
  const sort = parsedSort || TAB_DEFAULT_SORT[tab];
  const order = parseOrder(searchParams, defaultOrder(tab));

  const [openControl, setOpenControl] = useState<{ id: string; scope: string } | null>(null);
  const [openResource, setOpenResource] = useState<{ id: string; scope: string } | null>(null);
  const [openEvaluationState, setOpenEvaluationState] = useState<{ evaluation: Evaluation; scope: string } | null>(
    null
  );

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

  const namespaceParam = namespaces.length ? namespaces : undefined;
  const kindParam = kinds.length ? kinds : undefined;

  const inventoryParams = useMemo(
    () => compactParams({ namespace: namespaceParam, kind: kindParam }),
    [namespaceParam, kindParam]
  );

  const scoreParams = useMemo(
    () =>
      compactParams({
        namespace: namespaceParam,
        kind: kindParam,
        framework: framework || undefined,
      }),
    [namespaceParam, kindParam, framework]
  );

  const scopeKey = keyFromParams(inventoryParams);
  const summaryKey = keyFromParams(scoreParams);
  const dataKey = keyFromParams({
    ...(scoreParams as QueryParams),
    tab,
    search: search || undefined,
    severity: severities.length ? severities : undefined,
    status: statusFilter || undefined,
    sort,
    order,
    limit,
    offset,
  });

  const loadSummary = useCallback(
    (revision: string | undefined, signal: AbortSignal) =>
      apiClient.getComplianceSummary(
        {
          namespace: namespaces.length ? namespaces : undefined,
          kind: kinds.length ? kinds : undefined,
          framework: framework || undefined,
          revision,
        },
        { signal }
      ),
    [namespaces, kinds, framework]
  );

  const loadData = useMemo(() => {
    return async (revision: string, signal: AbortSignal): Promise<ComplianceData> => {
      if (tab === 'controls') {
        const page = await apiClient.listControls(
          {
            namespace: namespaces.length ? namespaces : undefined,
            kind: kinds.length ? kinds : undefined,
            revision,
            framework: framework || undefined,
            search: search || undefined,
            severity: severities.length ? severities : undefined,
            status: statusFilter || undefined,
            limit,
            offset,
            sort: sort as 'status' | 'severity' | 'id' | 'name' | 'observedScore',
            order,
          },
          { signal }
        );
        return { tab: 'controls', page };
      }
      if (tab === 'resources') {
        const page = await apiClient.listResources(
          {
            namespace: namespaces.length ? namespaces : undefined,
            kind: kinds.length ? kinds : undefined,
            revision,
            framework: framework || undefined,
            search: search || undefined,
            severity: severities.length ? severities : undefined,
            status: statusFilter || undefined,
            limit,
            offset,
            sort: sort as 'status' | 'severity' | 'name' | 'failedControls' | 'lastScanAt',
            order,
          },
          { signal }
        );
        return { tab: 'resources', page };
      }
      const page = await apiClient.listEvaluations(
        {
          namespace: namespaces.length ? namespaces : undefined,
          kind: kinds.length ? kinds : undefined,
          revision,
          framework: framework || undefined,
          search: search || undefined,
          severity: severities.length ? severities : undefined,
          status: statusFilter || undefined,
          limit,
          offset,
          sort: sort as 'severity' | 'status' | 'controlId' | 'resource' | 'lastScanAt',
          order,
        },
        { signal }
      );
      return { tab: 'evaluations', page };
    };
  }, [tab, namespaces, kinds, framework, search, severities, statusFilter, limit, offset, sort, order]);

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
  } = useRevisionedData<ComplianceSummary, ComplianceData>({
    scopeKey,
    summaryKey,
    dataKey,
    loadSummary,
    loadData,
    onConflictReset: resetPage,
  });

  const frameworks = useLazyData<FrameworkPage>(
    meta?.revision ? `frameworks|${meta.revision}|${scopeKey}` : '',
    (signal) =>
      apiClient.listFrameworks(
        {
          namespace: namespaces.length ? namespaces : undefined,
          kind: kinds.length ? kinds : undefined,
          revision: meta?.revision,
          limit: 50,
          offset: 0,
          sort: 'name',
          order: 'asc',
        },
        { signal }
      ),
    reportConflict
  );

  const drawerScopeKey = `${scopeKey}|${framework}`;
  const openControlId = openControl && openControl.scope === drawerScopeKey ? openControl.id : null;
  const openResourceId = openResource && openResource.scope === drawerScopeKey ? openResource.id : null;
  const openEvaluation =
    openEvaluationState && openEvaluationState.scope === drawerScopeKey ? openEvaluationState.evaluation : null;

  const activeTableFilters = useMemo(() => {
    const values: string[] = [];
    if (search) {
      values.push(`Search: ${search}`);
    }
    if (severities.length) {
      values.push(`Severity: ${severities.join(', ')}`);
    }
    if (statusFilter) {
      values.push(`Status: ${statusFilter}`);
    }
    return values;
  }, [search, severities, statusFilter]);

  const clearTableFilters = () => {
    updateParams({ search: null, severity: null, status: null });
  };

  const changeTab = (nextTab: ComplianceTab) => {
    updateParams({ tab: nextTab, status: null, sort: null, order: null, offset: null }, false);
  };

  const handleSortChange = (field: string) => {
    if (sort === field) {
      updateParams({ sort: field, order: order === 'asc' ? 'desc' : 'asc' });
    } else {
      updateParams({ sort: field, order: fieldDefaultsAsc(field) ? 'asc' : 'desc' });
    }
  };

  const toggleSeverity = (severity: Severity) => {
    const next = severities.includes(severity)
      ? severities.filter((value) => value !== severity)
      : [...severities, severity];
    updateParams({ severity: next });
  };

  const baseDrawerParams: Record<string, string | string[] | undefined> = {
    namespace: namespaceParam,
    kind: kindParam,
    framework: framework || undefined,
  };
  const drawerRevision = meta?.revision || '';
  const currentPage = data && data.tab === tab ? data.page : null;
  const sortState: SortState = { field: sort, order };
  const contentReady = Boolean(meta && (summary || data)) && !conflictStopped;
  const statusOptions = tab === 'evaluations' ? EVALUATION_RESULTS : RESULTS;

  const controlColumns: Array<DataTableColumn<Control>> = [
    { key: 'status', header: 'Result', sortKey: 'status', render: (row) => row.status },
    {
      key: 'severity',
      header: 'Severity',
      sortKey: 'severity',
      render: (row) => <SeverityBadge severity={row.severity} />,
    },
    {
      key: 'id',
      header: 'ID',
      sortKey: 'id',
      render: (row) => (
        <Button
          type="button"
          size="sm"
          variant="secondary"
          fill="text"
          aria-label={`Open control ${row.id}`}
          onClick={() => setOpenControl({ id: row.id, scope: drawerScopeKey })}
        >
          {row.id}
        </Button>
      ),
    },
    { key: 'name', header: 'Control', sortKey: 'name', render: (row) => row.name },
    {
      key: 'score',
      header: 'Observed compliance',
      sortKey: 'observedScore',
      render: (row) =>
        row.observedScore === null ? (
          <span title="No evaluated controls">{EM_DASH}</span>
        ) : (
          formatPercent(row.observedScore)
        ),
    },
    {
      key: 'resources',
      header: 'Resource results',
      render: (row) => <span className={styles.countsText}>{resultCountsText(row.resources)}</span>,
    },
    {
      key: 'frameworks',
      header: 'Framework membership',
      hideOnNarrow: true,
      render: (row) => (row.frameworkIds.length ? row.frameworkIds.join(', ') : 'No catalog membership'),
    },
  ];

  const resourceColumns: Array<DataTableColumn<Resource>> = [
    { key: 'kind', header: 'Kind', render: (row) => row.target.kind },
    {
      key: 'namespace',
      header: 'Namespace',
      render: (row) => row.target.namespace ?? 'Cluster-scoped',
    },
    {
      key: 'name',
      header: 'Name',
      sortKey: 'name',
      render: (row) => (
        <Button
          type="button"
          size="sm"
          variant="secondary"
          fill="text"
          aria-label={`Open resource ${resourcesLabel(row.target.kind, row.target.namespace, row.target.name)}`}
          onClick={() => setOpenResource({ id: row.id, scope: drawerScopeKey })}
        >
          {row.target.name}
        </Button>
      ),
    },
    {
      key: 'apiVersion',
      header: 'API version',
      hideOnNarrow: true,
      render: (row) => row.target.apiVersion ?? EM_DASH,
    },
    { key: 'status', header: 'Status', sortKey: 'status', render: (row) => row.status },
    {
      key: 'failedSeverity',
      header: 'Failed controls by severity',
      sortKey: 'severity',
      render: (row) => <SeveritySummary counts={row.failedBySeverity} />,
    },
    {
      key: 'failedControls',
      header: 'Failed controls',
      sortKey: 'failedControls',
      render: (row) => row.controls.failed,
    },
    {
      key: 'results',
      header: 'Counts by result',
      hideOnNarrow: true,
      render: (row) => <span className={styles.countsText}>{resultCountsText(row.controls)}</span>,
    },
    {
      key: 'scan',
      header: 'Scan time',
      sortKey: 'lastScanAt',
      hideOnNarrow: true,
      render: (row) => formatDateTime(row.lastScanAt),
    },
    {
      key: 'evidence',
      header: 'Evidence state',
      render: (row) => row.evidenceState,
    },
    {
      key: 'pass',
      header: 'Observed pass',
      hideOnNarrow: true,
      render: (row) => (row.observedPassPercent === null ? EM_DASH : formatPercent(row.observedPassPercent)),
    },
  ];

  const evaluationColumns: Array<DataTableColumn<Evaluation>> = [
    {
      key: 'control',
      header: 'Control',
      sortKey: 'controlId',
      render: (row) => (
        <Button
          type="button"
          size="sm"
          variant="secondary"
          fill="text"
          aria-label={`Open control ${row.controlId}`}
          onClick={() => setOpenControl({ id: row.controlId, scope: drawerScopeKey })}
        >
          {row.controlId}
        </Button>
      ),
    },
    {
      key: 'resource',
      header: 'Resource',
      sortKey: 'resource',
      render: (row) => resourcesLabel(row.resource.kind, row.resource.namespace, row.resource.name),
    },
    { key: 'status', header: 'Status', sortKey: 'status', render: (row) => row.status },
    {
      key: 'severity',
      header: 'Severity',
      sortKey: 'severity',
      render: (row) => <SeverityBadge severity={row.severity} />,
    },
    {
      key: 'subStatus',
      header: 'Sub-status',
      hideOnNarrow: true,
      render: (row) => row.subStatus ?? EM_DASH,
    },
    { key: 'evidence', header: 'Evidence state', render: (row) => row.evidenceState },
    {
      key: 'scan',
      header: 'Last scan',
      sortKey: 'lastScanAt',
      hideOnNarrow: true,
      render: (row) => formatDateTime(row.lastScanAt),
    },
    {
      key: 'action',
      header: 'Evidence',
      render: (row) => (
        <Button
          type="button"
          size="sm"
          variant="secondary"
          aria-label={`View evidence for ${row.id}`}
          onClick={() => setOpenEvaluationState({ evaluation: row, scope: drawerScopeKey })}
        >
          View evidence
        </Button>
      ),
    },
  ];

  return (
    <PluginPage>
      <div className={styles.page}>
        <AppNav current="compliance" />
        <MetaHeader
          meta={meta}
          clusterName={summary?.clusterName}
          selectedNamespaces={namespaces}
          selectedKinds={kinds}
          title="Kubescape Security — Compliance"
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
          domain="compliance"
          namespaceChoices={namespaceChoices}
          kindChoices={kindChoices}
          choicesLoading={choicesLoading}
          namespaces={namespaces}
          kinds={kinds}
          onNamespacesChange={(values) => updateParams({ namespace: values })}
          onKindsChange={(values) => updateParams({ kind: values })}
          onRefresh={refresh}
          refreshing={summaryLoading}
        />
        <div className={styles.scopeNote} role="note">
          Score population uses namespaces, kinds and the selected framework only. Search, severity and status are
          table-only filters and never change observed scores.
        </div>

        {contentReady ? (
          <>
            <ComplianceOverview summary={summary} loading={summaryLoading} selectedFramework={framework} />
            <FrameworkCards
              frameworks={frameworks.data?.items || []}
              loading={frameworks.loading}
              error={frameworks.error}
              onRetry={frameworks.reload}
              selectedFramework={framework}
              onSelectFramework={(nextFramework) => updateParams({ framework: nextFramework || null })}
              allObservedSummary={framework === '' ? summary : null}
            />
          </>
        ) : summaryLoading ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading published compliance observations…
          </div>
        ) : null}

        <TabsBar>
          {TABS.map((item) => (
            <Tab
              key={item}
              label={TAB_LABELS[item]}
              active={tab === item}
              onChangeTab={() => changeTab(item)}
              data-testid={`compliance-tab-${item}`}
            />
          ))}
        </TabsBar>

        <div className={styles.tableFilters} aria-label="Table-only filters">
          <DebouncedSearch
            value={search}
            onChange={(value) => updateParams({ search: value })}
            label="Table search"
            placeholder="Search control IDs, names, and resource identifiers"
          />
          <div className={styles.severityFilter} role="group" aria-label="Table severity filter">
            <span className={styles.filterLabel}>Table severity</span>
            {SEVERITIES.map((severity) => {
              const pressed = severities.includes(severity);
              return (
                <button
                  key={severity}
                  type="button"
                  className={`${styles.severityChip} ${pressed ? styles.severityChipSelected : ''}`}
                  aria-pressed={pressed}
                  onClick={() => toggleSeverity(severity)}
                >
                  {severity}
                </button>
              );
            })}
          </div>
          <label className={styles.selectLabel}>
            <span>Row status</span>
            <select
              aria-label="Row status"
              className={styles.select}
              value={statusFilter}
              onChange={(event) => updateParams({ status: event.target.value || null })}
            >
              <option value="">All statuses</option>
              {statusOptions.map((status) => (
                <option key={status} value={status}>
                  {status}
                </option>
              ))}
            </select>
          </label>
        </div>

        {!contentReady && summaryLoading ? null : null}

        {tab === 'controls' && contentReady ? (
          <>
            <DataTable
              rows={data?.tab === 'controls' ? data.page.items : []}
              columns={controlColumns}
              getRowId={(row) => row.id}
              caption="Controls for the selected framework and scope."
              sort={sortState}
              onSortChange={handleSortChange}
              rowLabel={(row) => `${row.id} ${row.name}`}
              loading={dataLoading}
              emptyState={
                <EmptyState
                  title="No controls match this scope"
                  message="No controls are visible for the selected framework, scope and table filters. Absence of evaluated controls is not evidence of compliance."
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
                activeFilters={activeTableFilters}
                onClearFilters={clearTableFilters}
                loading={dataLoading}
              />
            ) : null}
          </>
        ) : null}

        {tab === 'resources' && contentReady ? (
          <>
            <DataTable
              rows={data?.tab === 'resources' ? data.page.items : []}
              columns={resourceColumns}
              getRowId={(row) => row.id}
              caption="Resources for the selected framework and scope."
              sort={sortState}
              onSortChange={handleSortChange}
              rowLabel={(row) => resourcesLabel(row.target.kind, row.target.namespace, row.target.name)}
              loading={dataLoading}
              emptyState={
                <EmptyState
                  title="No resources match this scope"
                  message="No evaluated resources are visible for the selected framework, scope and table filters."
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
                activeFilters={activeTableFilters}
                onClearFilters={clearTableFilters}
                loading={dataLoading}
              />
            ) : null}
          </>
        ) : null}

        {tab === 'evaluations' && contentReady ? (
          <>
            <DataTable
              rows={data?.tab === 'evaluations' ? data.page.items : []}
              columns={evaluationColumns}
              getRowId={(row) => row.id}
              caption="Resource-control evaluations for the selected framework and scope."
              sort={sortState}
              onSortChange={handleSortChange}
              rowLabel={(row) => `${row.controlId} ${row.resource.name}`}
              loading={dataLoading}
              emptyState={
                <EmptyState
                  title="No evaluations match this scope"
                  message="No resource-control evaluations match the selected framework, scope and table filters."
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
                activeFilters={activeTableFilters}
                onClearFilters={clearTableFilters}
                loading={dataLoading}
              />
            ) : null}
          </>
        ) : null}
      </div>

      {openControlId && drawerRevision ? (
        <ControlDrawer
          controlId={openControlId}
          revision={drawerRevision}
          baseParams={baseDrawerParams}
          onClose={() => setOpenControl(null)}
          onConflict={reportConflict}
        />
      ) : null}
      {openResourceId && drawerRevision ? (
        <ResourceDrawer
          resourceId={openResourceId}
          revision={drawerRevision}
          baseParams={baseDrawerParams}
          onClose={() => setOpenResource(null)}
          onConflict={reportConflict}
        />
      ) : null}
      {openEvaluation && drawerRevision ? (
        <EvidenceDrawer
          evaluation={openEvaluation}
          revision={drawerRevision}
          baseParams={baseDrawerParams}
          onClose={() => setOpenEvaluationState(null)}
          onConflict={reportConflict}
        />
      ) : null}
    </PluginPage>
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
  scopeNote: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  tableFilters: css`
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: ${theme.spacing(1.5)};
    padding: ${theme.spacing(1.5)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
  `,
  severityFilter: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(0.5)};
  `,
  filterLabel: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    margin-right: ${theme.spacing(0.5)};
  `,
  severityChip: css`
    padding: ${theme.spacing(0.5, 1)};
    border: 1px solid ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.pill};
    background: ${theme.colors.background.primary};
    color: ${theme.colors.text.primary};
    font-size: ${theme.typography.bodySmall.fontSize};
    cursor: pointer;

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  severityChipSelected: css`
    border-color: ${theme.colors.primary.main};
    box-shadow: inset 0 0 0 1px ${theme.colors.primary.main};
    background: ${theme.colors.action.selected};
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  selectLabel: css`
    display: inline-flex;
    flex-direction: column;
    gap: ${theme.spacing(0.5)};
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
  countsText: css`
    display: inline-block;
    max-width: 42ch;
    overflow-wrap: anywhere;
  `,
});

export default CompliancePage;
