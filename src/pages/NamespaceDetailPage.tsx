import React, { useState } from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner, Tab, TabsBar } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  AdvisoryPage,
  DiagnosticPage,
  FindingFilters,
  ImagePage,
  NamespacePage,
  QueryParams,
  WorkloadPage,
} from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { CoverageStrip } from '../components/common/CoverageStrip';
import { DataTable, DataTableColumn, SortState } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { DataPagination } from '../components/common/Pagination';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { FixBreakdown, SeveritySummary, TargetCell } from '../components/vulnerabilities/shared';
import {
  DetailFact,
  DetailFactGrid,
  DetailScope,
  DetailSection,
  cveDetailHref,
  detailHref,
  diagnosticDetailHref,
  imageDetailHref,
  useDetailStyles,
  vulnerabilityPageNav,
  VulnerabilityDetailHeader,
  workloadDetailHref,
} from '../components/vulnerabilities/detailShared';
import { useLazyData } from '../hooks/useLazyData';
import { useTableSort } from '../hooks/useTableSort';
import { useVulnerabilityDetailRevision } from '../hooks/useVulnerabilityDetailRevision';
import { ROUTES } from '../constants';
import { EM_DASH, formatCount, formatDateTime, shortDigest } from '../utils/format';

type DetailTab = 'overview' | 'cves' | 'workloads' | 'images' | 'diagnostics';
const TABS: DetailTab[] = ['overview', 'cves', 'workloads', 'images', 'diagnostics'];
const TAB_LABELS: Record<DetailTab, string> = {
  overview: 'Overview',
  cves: 'CVEs',
  workloads: 'Workloads',
  images: 'Images',
  diagnostics: 'Diagnostics',
};
const SORT_DEFAULTS: Partial<Record<DetailTab, SortState>> = {
  cves: { field: 'severity', order: 'desc' },
  workloads: { field: 'critical', order: 'desc' },
  images: { field: 'critical', order: 'desc' },
  diagnostics: { field: 'observedAt', order: 'desc' },
};

function NamespaceDetailPage() {
  const styles = useDetailStyles();
  const params = useParams<{ name: string }>();
  const namespaceName = params.name || '';
  const scope = useVulnerabilityDetailRevision([namespaceName]);
  const detailScope: DetailScope = { namespace: scope.namespaces, kind: scope.kinds };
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
  const baseParams = { ...(scope.inventoryParams as FindingFilters), revision: scope.revision || undefined };

  const namespace = useLazyData<NamespacePage>(
    scope.revision && namespaceName
      ? `namespace-detail|${scope.revision}|${namespaceName}|${scope.scopeKey}`
      : '',
    (signal) =>
      apiClient.listNamespaces(
        { ...baseParams, namespace: [namespaceName], limit: 10, offset: 0, sort: 'critical', order: 'desc' },
        { signal }
      )
  );

  const cves = useLazyData<AdvisoryPage>(
    activeTab === 'cves' && scope.revision != null
      ? `namespace-cves|${scope.revision}|${namespaceName}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listAdvisories(
        { ...baseParams, namespace: [namespaceName], limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const workloads = useLazyData<WorkloadPage>(
    activeTab === 'workloads' && scope.revision != null
      ? `namespace-workloads|${scope.revision}|${namespaceName}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listWorkloads(
        { ...baseParams, namespace: [namespaceName], limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const images = useLazyData<ImagePage>(
    activeTab === 'images' && scope.revision != null
      ? `namespace-images|${scope.revision}|${namespaceName}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listImages(
        { ...baseParams, namespace: [namespaceName], limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const diagnostics = useLazyData<DiagnosticPage>(
    activeTab === 'diagnostics' && scope.revision != null
      ? `namespace-diagnostics|${scope.revision}|${namespaceName}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listDiagnostics(
        {
          ...(scope.inventoryParams as QueryParams),
          namespace: [namespaceName],
          revision: scope.revision || undefined,
          limit,
          offset,
          sort: tableSort.field as 'observedAt' | 'outcome' | 'reason',
          order: tableSort.order,
        },
        { signal }
      )
  );

  const namespaceRow = namespace.data?.items.find((item) => item.name === namespaceName) || namespace.data?.items[0] || null;

  const cveColumns: Array<DataTableColumn<AdvisoryPage['items'][number]>> = [
    {
      key: 'id',
      header: 'CVE ID',
      sortKey: 'id',
      render: (row) => (
        <a className={`${styles.link} ${styles.mono}`} href={cveDetailHref(row.id, detailScope)}>
          {row.displayId}
        </a>
      ),
    },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    {
      key: 'cvss',
      header: 'CVSS',
      sortKey: 'cvss',
      render: (row) => (row.cvss ? `${row.cvss.baseScore.toFixed(1)}${row.cvss.version ? ` (v${row.cvss.version})` : ''}` : EM_DASH),
    },
    { key: 'packages', header: 'Packages', render: (row) => row.packageCount },
    { key: 'fixes', header: 'Fixes', render: (row) => <FixBreakdown fixes={row.fixes} /> },
    { key: 'images', header: 'Images', sortKey: 'affectedImages', render: (row) => row.affectedImages },
    { key: 'workloads', header: 'Workloads', sortKey: 'affectedWorkloads', render: (row) => row.affectedWorkloads },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const workloadColumns: Array<DataTableColumn<WorkloadPage['items'][number]>> = [
    {
      key: 'workload',
      header: 'Workload',
      sortKey: 'name',
      render: (row) => (
        <a className={styles.link} href={workloadDetailHref(row.id, detailScope)}>
          <TargetCell target={row.target} />
        </a>
      ),
    },
    { key: 'containers', header: 'Containers', render: (row) => row.containerCount },
    { key: 'images', header: 'Images', render: (row) => row.imageCount },
    { key: 'severity', header: 'Severity', sortKey: 'critical', render: (row) => <SeveritySummary counts={row.counts?.severity} /> },
    { key: 'findings', header: 'Matched findings', sortKey: 'findings', render: (row) => (row.counts ? row.counts.imageFindings : EM_DASH) },
    { key: 'association', header: 'Association', render: (row) => row.associationStatus },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const imageColumns: Array<DataTableColumn<ImagePage['items'][number]>> = [
    {
      key: 'digest',
      header: 'Image',
      sortKey: 'name',
      render: (row) => (
        <a className={`${styles.link} ${styles.mono}`} href={imageDetailHref(row.id, detailScope)} title={row.digest}>
          {shortDigest(row.digest)}
        </a>
      ),
    },
    { key: 'tags', header: 'Tags', render: (row) => (row.tags.length ? row.tags.join(', ') : EM_DASH) },
    { key: 'severity', header: 'Severity', sortKey: 'critical', render: (row) => <SeveritySummary counts={row.counts.severity} /> },
    { key: 'fixes', header: 'Fixes', render: (row) => <FixBreakdown fixes={row.counts.fixes} /> },
    { key: 'workloads', header: 'Workloads', render: (row) => row.workloadCount },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const diagnosticColumns: Array<DataTableColumn<DiagnosticPage['items'][number]>> = [
    {
      key: 'outcome',
      header: 'Status',
      sortKey: 'outcome',
      render: (row) => <a className={styles.link} href={diagnosticDetailHref(row.id, detailScope)}>{row.outcome}</a>,
    },
    {
      key: 'target',
      header: 'Target',
      render: (row) =>
        row.target ? (
          row.target.id ? (
            <a className={styles.link} href={workloadDetailHref(row.target.id, detailScope)}>
              <TargetCell target={row.target} />
            </a>
          ) : (
            <TargetCell target={row.target} />
          )
        ) : (
          <span className={styles.subtle}>Not attributed</span>
        ),
    },
    { key: 'reason', header: 'Reason code', sortKey: 'reason', render: (row) => row.reason },
    { key: 'observedAt', header: 'Time', sortKey: 'observedAt', render: (row) => formatDateTime(row.observedAt) },
    { key: 'action', header: 'Next step', render: (row) => row.action ?? EM_DASH },
  ];

  const currentPage =
    activeTab === 'cves'
      ? cves.data
      : activeTab === 'workloads'
        ? workloads.data
        : activeTab === 'images'
          ? images.data
          : activeTab === 'diagnostics'
            ? diagnostics.data
            : null;
  const activeLoading =
    activeTab === 'cves'
      ? cves.loading
      : activeTab === 'workloads'
        ? workloads.loading
        : activeTab === 'images'
          ? images.loading
          : diagnostics.loading;
  const activeError =
    activeTab === 'cves'
      ? cves.error
      : activeTab === 'workloads'
        ? workloads.error
        : activeTab === 'images'
          ? images.error
          : diagnostics.error;
  const reloadActive =
    activeTab === 'cves'
      ? cves.reload
      : activeTab === 'workloads'
        ? workloads.reload
        : activeTab === 'images'
          ? images.reload
          : diagnostics.reload;

  const renderTable = () => {
    if (activeTab === 'cves') {
      return (
        <DataTable
          rows={cves.data?.items || []}
          columns={cveColumns}
          getRowId={(row) => row.id}
          caption={`CVEs affecting namespace ${namespaceName}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={cves.loading}
          emptyState={<EmptyState title="No CVEs observed" message="No advisories are visible in this namespace for the selected scope." />}
        />
      );
    }
    if (activeTab === 'workloads') {
      return (
        <DataTable
          rows={workloads.data?.items || []}
          columns={workloadColumns}
          getRowId={(row) => row.id}
          caption={`Workloads in namespace ${namespaceName}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={workloads.loading}
          emptyState={<EmptyState title="No workloads observed" message="No visible workloads are present in this namespace." />}
        />
      );
    }
    if (activeTab === 'images') {
      return (
        <DataTable
          rows={images.data?.items || []}
          columns={imageColumns}
          getRowId={(row) => row.id}
          caption={`Images used in namespace ${namespaceName}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={images.loading}
          emptyState={<EmptyState title="No images observed" message="No verified images are visible in this namespace." />}
        />
      );
    }
    return (
      <DataTable
        rows={diagnostics.data?.items || []}
        columns={diagnosticColumns}
        getRowId={(row) => row.id}
        caption={`Diagnostic records for namespace ${namespaceName}`}
        sort={tableSort}
        onSortChange={onSortChange}
        loading={diagnostics.loading}
        emptyState={<EmptyState title="No diagnostics observed" message="No diagnostic records are visible in this namespace." />}
      />
    );
  };

  return (
    <PluginPage
      pageNav={vulnerabilityPageNav(detailScope, `Namespace ${namespaceName}`, [
        { label: 'Namespaces', href: detailHref(ROUTES.Vulnerabilities, detailScope, { tab: 'namespaces' }) },
      ])}
      renderTitle={() => null}
    >
      <div className={styles.page}>
        <AppNav current="vulnerabilities" />
        <VulnerabilityDetailHeader
          backHref={detailHref(ROUTES.Vulnerabilities, detailScope)}
          title={`Namespace ${namespaceName}`}
          meta={scope.meta}
          error={scope.error || (!scope.meta ? namespace.error : null)}
          loading={scope.loading}
          onReload={scope.refresh}
          subtitle={
            <>
              <span>Namespace vulnerability and compliance scope</span>
              {namespaceRow?.lastScanAt ? <span>Latest scan: {formatDateTime(namespaceRow.lastScanAt)}</span> : null}
              {scope.meta ? <span>Freshness: {scope.meta.scanAge}</span> : null}
            </>
          }
        />

        {!scope.revision ? (
          scope.loading ? (
            <div className={styles.loading} role="status">
              <Spinner size="md" /> Loading scoped vulnerability revision…
            </div>
          ) : null
        ) : namespace.error ? (
          <ErrorState error={namespace.error} onRetry={namespace.reload} title="Could not load namespace details" />
        ) : namespace.loading && !namespaceRow ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading namespace details…
          </div>
        ) : !namespaceRow ? (
          <EmptyState
            title="Namespace not observed"
            message="No visible vulnerability aggregates exist for this namespace in the selected scope."
          />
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
                    data-testid={`namespace-detail-tab-${tab}`}
                  />
                ))}
              </TabsBar>
            </div>

            {activeTab === 'overview' ? (
              <>
                <DetailSection title="Namespace summary">
                  <DetailFactGrid>
                    <DetailFact label="Namespace">{namespaceRow.name}</DetailFact>
                    <DetailFact label="Advisories / findings">
                      {namespaceRow.counts
                        ? `${namespaceRow.counts.uniqueAdvisories} advisories · ${namespaceRow.counts.imageFindings} findings`
                        : 'No measured reports'}
                    </DetailFact>
                    <DetailFact label="Affected images">
                      {namespaceRow.counts ? namespaceRow.counts.affectedImages : EM_DASH}
                    </DetailFact>
                    <DetailFact label="Affected workloads">
                      {namespaceRow.counts ? namespaceRow.counts.affectedWorkloads : EM_DASH}
                    </DetailFact>
                    <DetailFact label="Package variants / exposures">
                      {namespaceRow.counts
                        ? `${namespaceRow.counts.packageVariants} variants · ${namespaceRow.counts.exposures} exposures`
                        : 'No measured reports'}
                    </DetailFact>
                    <DetailFact label="Fixes">
                      {namespaceRow.counts ? <FixBreakdown fixes={namespaceRow.counts.fixes} /> : 'No measured reports'}
                    </DetailFact>
                    <DetailFact label="Severity">
                      {namespaceRow.counts ? <SeveritySummary counts={namespaceRow.counts.severity} /> : 'No measured reports'}
                    </DetailFact>
                    <DetailFact label="Latest scan">{formatDateTime(namespaceRow.lastScanAt)}</DetailFact>
                  </DetailFactGrid>
                </DetailSection>
                <DetailSection title="Observed coverage">
                  <CoverageStrip coverage={namespaceRow.coverage} />
                </DetailSection>
              </>
            ) : (
              <DetailSection
                title={TAB_LABELS[activeTab]}
                action={<span className={styles.subtle}>{currentPage ? `${formatCount(currentPage.total)} visible` : EM_DASH}</span>}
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

export default NamespaceDetailPage;
