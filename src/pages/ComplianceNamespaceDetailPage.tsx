import React, { useState } from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner, Tab, TabsBar } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import { ControlPage, EvaluationPage, ResourcePage } from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { DataTable, DataTableColumn, SortState } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { DataPagination } from '../components/common/Pagination';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { ComplianceOverview } from '../components/compliance/ComplianceOverview';
import {
  ComplianceDetailScope,
  complianceBaseHref,
  compliancePageNav,
  controlDetailHref,
  evaluationDetailHref,
  resourceDetailHref,
} from '../components/compliance/detailShared';
import {
  DetailFact,
  DetailFactGrid,
  DetailSection,
  useDetailStyles,
  VulnerabilityDetailHeader,
} from '../components/vulnerabilities/detailShared';
import { SeveritySummary } from '../components/vulnerabilities/shared';
import { useComplianceDetailRevision } from '../hooks/useComplianceDetailRevision';
import { useLazyData } from '../hooks/useLazyData';
import { useTableSort } from '../hooks/useTableSort';
import { EM_DASH, formatDateTime, formatPercent, resourcesLabel } from '../utils/format';

type DetailTab = 'overview' | 'controls' | 'resources' | 'evaluations';
const TABS: DetailTab[] = ['overview', 'controls', 'resources', 'evaluations'];
const TAB_LABELS: Record<DetailTab, string> = {
  overview: 'Overview',
  controls: 'Controls',
  resources: 'Resources',
  evaluations: 'Evaluations',
};
const SORT_DEFAULTS: Partial<Record<DetailTab, SortState>> = {
  controls: { field: 'status', order: 'asc' },
  resources: { field: 'status', order: 'asc' },
  evaluations: { field: 'severity', order: 'desc' },
};

function resultCountsText(counts: ControlPage['items'][number]['resources']): string {
  return `Passed: ${counts.passed} · Failed: ${counts.failed} · Skipped: ${counts.skipped} · Excepted: ${counts.excepted} · Other: ${counts.other} · Total: ${counts.total}`;
}

function ComplianceNamespaceDetailPage() {
  const styles = useDetailStyles();
  const params = useParams<{ name: string }>();
  const namespaceName = params.name || '';
  const scope = useComplianceDetailRevision([namespaceName]);
  const detailScope: ComplianceDetailScope = {
    namespace: [namespaceName],
    kind: scope.kinds.length ? scope.kinds : undefined,
    framework: scope.framework || undefined,
  };
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const pageKey = `${scope.revision || ''}|${namespaceName}|${scope.scopeKey}|${activeTab}`;
  const [pageState, setPageState] = useState<{ key: string; offset: number; limit: number }>({
    key: pageKey,
    offset: 0,
    limit: 50,
  });
  const offset = pageState.key === pageKey ? pageState.offset : 0;
  const limit = pageState.key === pageKey ? pageState.limit : 50;
  const setOffset = (value: number) => setPageState({ key: pageKey, offset: Math.max(0, value), limit });
  const setLimit = (value: number) => setPageState({ key: pageKey, offset: 0, limit: value });
  const { sort: tableSort, onSortChange } = useTableSort(activeTab, SORT_DEFAULTS, () =>
    setPageState({ key: pageKey, offset: 0, limit })
  );
  const baseParams = {
    namespace: [namespaceName],
    kind: scope.kinds.length ? scope.kinds : undefined,
    framework: scope.framework || undefined,
    revision: scope.revision || undefined,
  };

  const controls = useLazyData<ControlPage>(
    activeTab === 'controls' && scope.revision != null
      ? `namespace-compliance-controls|${scope.revision}|${namespaceName}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listControls(
        {
          ...baseParams,
          limit,
          offset,
          sort: tableSort.field as 'status' | 'severity' | 'id' | 'name' | 'observedScore',
          order: tableSort.order,
        },
        { signal }
      ),
    scope.reportConflict
  );

  const resources = useLazyData<ResourcePage>(
    activeTab === 'resources' && scope.revision != null
      ? `namespace-compliance-resources|${scope.revision}|${namespaceName}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listResources(
        {
          ...baseParams,
          limit,
          offset,
          sort: tableSort.field as 'status' | 'severity' | 'name' | 'failedControls' | 'lastScanAt',
          order: tableSort.order,
        },
        { signal }
      ),
    scope.reportConflict
  );

  const evaluations = useLazyData<EvaluationPage>(
    activeTab === 'evaluations' && scope.revision != null
      ? `namespace-compliance-evaluations|${scope.revision}|${namespaceName}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listEvaluations(
        {
          ...baseParams,
          limit,
          offset,
          sort: tableSort.field as 'severity' | 'status' | 'controlId' | 'resource' | 'lastScanAt',
          order: tableSort.order,
        },
        { signal }
      ),
    scope.reportConflict
  );

  const controlColumns: Array<DataTableColumn<ControlPage['items'][number]>> = [
    { key: 'status', header: 'Result', sortKey: 'status', render: (row) => row.status },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    {
      key: 'id',
      header: 'ID',
      sortKey: 'id',
      render: (row) => (
        <a className={styles.link} href={controlDetailHref(row.id, detailScope)}>
          {row.id}
        </a>
      ),
    },
    { key: 'name', header: 'Control', sortKey: 'name', render: (row) => row.name },
    {
      key: 'score',
      header: 'Observed compliance',
      sortKey: 'observedScore',
      render: (row) => (row.observedScore === null ? EM_DASH : formatPercent(row.observedScore)),
    },
    { key: 'resources', header: 'Resource results', render: (row) => <span>{resultCountsText(row.resources)}</span> },
  ];

  const resourceColumns: Array<DataTableColumn<ResourcePage['items'][number]>> = [
    { key: 'kind', header: 'Kind', render: (row) => row.target.kind },
    {
      key: 'name',
      header: 'Name',
      sortKey: 'name',
      render: (row) => (
        <a className={styles.link} href={resourceDetailHref(row.id, detailScope)}>
          {row.target.name}
        </a>
      ),
    },
    { key: 'status', header: 'Status', sortKey: 'status', render: (row) => row.status },
    {
      key: 'failedSeverity',
      header: 'Failed controls by severity',
      sortKey: 'severity',
      render: (row) => <SeveritySummary counts={row.failedBySeverity} />,
    },
    { key: 'failedControls', header: 'Failed controls', sortKey: 'failedControls', render: (row) => row.controls.failed },
    { key: 'evidence', header: 'Evidence state', render: (row) => row.evidenceState },
    {
      key: 'pass',
      header: 'Observed pass',
      render: (row) => (row.observedPassPercent === null ? EM_DASH : formatPercent(row.observedPassPercent)),
    },
    { key: 'scan', header: 'Last scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const evaluationColumns: Array<DataTableColumn<EvaluationPage['items'][number]>> = [
    {
      key: 'control',
      header: 'Control',
      sortKey: 'controlId',
      render: (row) => (
        <a className={styles.link} href={controlDetailHref(row.controlId, detailScope)}>
          {row.controlId}
        </a>
      ),
    },
    {
      key: 'resource',
      header: 'Resource',
      sortKey: 'resource',
      render: (row) =>
        row.resource.id ? (
          <a className={styles.link} href={resourceDetailHref(row.resource.id, detailScope)}>
            {resourcesLabel(row.resource.kind, row.resource.namespace, row.resource.name)}
          </a>
        ) : (
          resourcesLabel(row.resource.kind, row.resource.namespace, row.resource.name)
        ),
    },
    { key: 'status', header: 'Status', sortKey: 'status', render: (row) => row.status },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    { key: 'evidence', header: 'Evidence state', render: (row) => row.evidenceState },
    { key: 'scan', header: 'Last scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
    {
      key: 'action',
      header: 'Evidence',
      render: (row) => (
        <a
          className={styles.link}
          href={evaluationDetailHref(row.id, detailScope)}
          aria-label={`View evidence for ${row.id}`}
        >
          View evidence
        </a>
      ),
    },
  ];

  const currentPage =
    activeTab === 'controls' ? controls.data : activeTab === 'resources' ? resources.data : activeTab === 'evaluations' ? evaluations.data : null;
  const activeLoading =
    activeTab === 'controls' ? controls.loading : activeTab === 'resources' ? resources.loading : evaluations.loading;
  const activeError =
    activeTab === 'controls' ? controls.error : activeTab === 'resources' ? resources.error : evaluations.error;
  const reloadActive =
    activeTab === 'controls' ? controls.reload : activeTab === 'resources' ? resources.reload : evaluations.reload;

  const renderTable = () => {
    if (activeTab === 'controls') {
      return (
        <DataTable
          rows={controls.data?.items || []}
          columns={controlColumns}
          getRowId={(row) => row.id}
          caption={`Compliance controls observed in namespace ${namespaceName}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={controls.loading}
          emptyState={<EmptyState title="No controls observed" message="No compliance controls are visible for this namespace in the selected scope." />}
        />
      );
    }
    if (activeTab === 'resources') {
      return (
        <DataTable
          rows={resources.data?.items || []}
          columns={resourceColumns}
          getRowId={(row) => row.id}
          caption={`Compliance resources in namespace ${namespaceName}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={resources.loading}
          emptyState={<EmptyState title="No resources observed" message="No compliance resources are visible for this namespace in the selected scope." />}
        />
      );
    }
    return (
      <DataTable
        rows={evaluations.data?.items || []}
        columns={evaluationColumns}
        getRowId={(row) => row.id}
        caption={`Compliance evaluations in namespace ${namespaceName}`}
        sort={tableSort}
        onSortChange={onSortChange}
        loading={evaluations.loading}
        emptyState={<EmptyState title="No evaluations observed" message="No compliance evaluations are visible for this namespace in the selected scope." />}
      />
    );
  };

  const backHref = complianceBaseHref(detailScope);

  return (
    <PluginPage
      pageNav={compliancePageNav(detailScope, `Namespace ${namespaceName}`, [
        { label: 'Namespaces', href: backHref },
      ])}
      renderTitle={() => null}
    >
      <div className={styles.page}>
        <AppNav current="compliance" />
        <VulnerabilityDetailHeader
          backLabel="Back to Compliance"
          backHref={backHref}
          title={`Namespace ${namespaceName}`}
          meta={scope.meta}
          error={scope.error}
          loading={scope.loading}
          onReload={scope.refresh}
          subtitle={
            <>
              <span>Compliance namespace view</span>
              {scope.framework ? <span>Framework: {scope.framework}</span> : null}
              {scope.meta ? <span>Freshness: {scope.meta.scanAge}</span> : null}
            </>
          }
        />

        {!scope.revision ? (
          scope.loading ? (
            <div className={styles.loading} role="status">
              <Spinner size="md" /> Loading scoped compliance revision…
            </div>
          ) : null
        ) : (
          <>
            <div className={styles.tabs}>
              <TabsBar>
                {TABS.map((tab) => (
                  <Tab
                    key={tab}
                    label={TAB_LABELS[tab]}
                    active={activeTab === tab}
                    onChangeTab={() => setActiveTab(tab)}
                    data-testid={`compliance-namespace-tab-${tab}`}
                  />
                ))}
              </TabsBar>
            </div>

            {activeTab === 'overview' ? (
              <>
                <DetailSection title="Namespace compliance summary">
                  <DetailFactGrid>
                    <DetailFact label="Namespace">{namespaceName}</DetailFact>
                    <DetailFact label="Selected framework">{scope.framework || 'All observed controls'}</DetailFact>
                    <DetailFact label="Observed resources">
                      {scope.summary ? scope.summary.observedResources : EM_DASH}
                    </DetailFact>
                    <DetailFact label="Resources with evaluations">
                      {scope.summary ? scope.summary.resourcesWithEvaluations : EM_DASH}
                    </DetailFact>
                    <DetailFact label="Unmapped observed controls">
                      {scope.summary ? scope.summary.unmappedControlCount : EM_DASH}
                    </DetailFact>
                  </DetailFactGrid>
                </DetailSection>
                <ComplianceOverview summary={scope.summary} loading={scope.loading} selectedFramework={scope.framework} />
              </>
            ) : (
              <DetailSection
                title={TAB_LABELS[activeTab]}
                action={<span className={styles.subtle}>{currentPage ? `${currentPage.total} visible` : EM_DASH}</span>}
              >
                {activeError ? <ErrorState error={activeError} onRetry={reloadActive} compact /> : null}
                {renderTable()}
                {currentPage ? (
                  <DataPagination
                    total={currentPage.total}
                    limit={currentPage.limit}
                    offset={offset}
                    onOffsetChange={setOffset}
                    onLimitChange={setLimit}
                    loading={activeLoading}
                  />
                ) : null}
              </DetailSection>
            )}
          </>
        )}
      </div>
    </PluginPage>
  );
}

export default ComplianceNamespaceDetailPage;
