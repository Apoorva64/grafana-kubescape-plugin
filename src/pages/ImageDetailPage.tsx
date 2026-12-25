import React, { useState } from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner, Tab, TabsBar } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  AdvisoryPage,
  ExposurePage,
  FindingPage,
  FindingFilters,
  ImageDetailResponse,
  NamespacePage,
  WorkloadPage,
} from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { DataTable, DataTableColumn, SortState } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { DataPagination } from '../components/common/Pagination';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { FixBreakdown, PackageCell, SeveritySummary, TargetCell } from '../components/vulnerabilities/shared';
import {
  DetailFact,
  DetailFactGrid,
  DetailScope,
  DetailSection,
  NamespaceLink,
  cveDetailHref,
  detailHref,
  namespaceDetailHref,
  packageDetailHref,
  useDetailStyles,
  vulnerabilityPageNav,
  VulnerabilityDetailHeader,
  workloadDetailHref,
} from '../components/vulnerabilities/detailShared';
import { useLazyData } from '../hooks/useLazyData';
import { useTableSort } from '../hooks/useTableSort';
import { useVulnerabilityDetailRevision } from '../hooks/useVulnerabilityDetailRevision';
import { ROUTES } from '../constants';
import { EM_DASH, formatBoolean, formatCount, formatDateTime, formatPercent, shortDigest } from '../utils/format';

type DetailTab = 'overview' | 'cves' | 'workloads' | 'findings' | 'exposures' | 'namespaces';
const TABS: DetailTab[] = ['overview', 'cves', 'workloads', 'findings', 'exposures', 'namespaces'];
const TAB_LABELS: Record<DetailTab, string> = {
  overview: 'Overview',
  cves: 'CVEs',
  workloads: 'Workloads',
  findings: 'Findings',
  exposures: 'Exposures',
  namespaces: 'Namespaces',
};
const SORT_DEFAULTS: Partial<Record<DetailTab, SortState>> = {
  cves: { field: 'severity', order: 'desc' },
  workloads: { field: 'critical', order: 'desc' },
  findings: { field: 'severity', order: 'desc' },
  exposures: { field: 'severity', order: 'desc' },
  namespaces: { field: 'critical', order: 'desc' },
};

function ImageDetailPage() {
  const styles = useDetailStyles();
  const params = useParams<{ id: string }>();
  const id = params.id || '';
  const scope = useVulnerabilityDetailRevision();
  const detailScope: DetailScope = { namespace: scope.namespaces, kind: scope.kinds };
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const pageKey = `${scope.revision || ''}|${id}|${scope.scopeKey}|${activeTab}`;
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
    ...(scope.inventoryParams as FindingFilters),
    revision: scope.revision || undefined,
  };

  const detail = useLazyData<ImageDetailResponse>(
    scope.revision && id ? `image-detail|${scope.revision}|${id}|${scope.scopeKey}` : '',
    (signal) => apiClient.getImage(id, baseParams, { signal })
  );

  const cves = useLazyData<AdvisoryPage>(
    activeTab === 'cves' && scope.revision != null
      ? `image-cves|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listAdvisories(
        { ...baseParams, imageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const workloads = useLazyData<WorkloadPage>(
    activeTab === 'workloads' && scope.revision != null
      ? `image-workloads|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listWorkloads(
        { ...baseParams, imageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const findings = useLazyData<FindingPage>(
    activeTab === 'findings' && scope.revision != null
      ? `image-findings|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listFindings(
        { ...baseParams, imageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const exposures = useLazyData<ExposurePage>(
    activeTab === 'exposures' && scope.revision != null
      ? `image-exposures|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listExposures(
        { ...baseParams, imageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const namespaces = useLazyData<NamespacePage>(
    activeTab === 'namespaces' && scope.revision != null
      ? `image-namespaces|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listNamespaces(
        { ...baseParams, imageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const detailData = detail.data?.data;
  const title = detailData ? shortDigest(detailData.digest) : id || 'Image details';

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
      render: (row) =>
        row.cvss ? `${row.cvss.baseScore.toFixed(1)}${row.cvss.version ? ` (v${row.cvss.version})` : ''}` : EM_DASH,
    },
    { key: 'packages', header: 'Packages', render: (row) => row.packageCount },
    { key: 'fixes', header: 'Fixes', render: (row) => <FixBreakdown fixes={row.fixes} /> },
    {
      key: 'scan',
      header: 'Latest scan',
      sortKey: 'lastScanAt',
      render: (row) => formatDateTime(row.lastScanAt),
    },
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
    {
      key: 'namespace',
      header: 'Namespace',
      render: (row) => <NamespaceLink name={row.target.namespace} scope={detailScope} />,
    },
    { key: 'containers', header: 'Containers', render: (row) => row.containerCount },
    { key: 'images', header: 'Images', render: (row) => row.imageCount },
    { key: 'severity', header: 'Severity', sortKey: 'critical', render: (row) => <SeveritySummary counts={row.counts?.severity} /> },
    { key: 'findings', header: 'Matched findings', sortKey: 'findings', render: (row) => (row.counts ? row.counts.imageFindings : EM_DASH) },
    { key: 'association', header: 'Association', render: (row) => row.associationStatus },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const findingColumns: Array<DataTableColumn<FindingPage['items'][number]>> = [
    {
      key: 'advisory',
      header: 'CVE / advisory',
      sortKey: 'advisory',
      render: (row) => <a className={styles.link} href={cveDetailHref(row.advisoryId, detailScope)}>{row.advisoryLabel}</a>,
    },
    {
      key: 'package',
      header: 'Package',
      sortKey: 'package',
      render: (row) => <PackageCell pkg={row.package} href={packageDetailHref(row.package.id, detailScope)} />,
    },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    {
      key: 'fix',
      header: 'Fix',
      render: (row) =>
        row.fixable === null ? 'Unknown' : row.fixable ? `Available${row.fixedVersions.length ? `: ${row.fixedVersions.join(', ')}` : ''}` : 'Unavailable',
    },
    { key: 'workloads', header: 'Workloads', render: (row) => row.affectedWorkloads },
    { key: 'locations', header: 'Locations', render: (row) => row.locationCount },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const exposureColumns: Array<DataTableColumn<ExposurePage['items'][number]>> = [
    {
      key: 'workload',
      header: 'Workload',
      sortKey: 'workload',
      render: (row) => (
        <a className={styles.link} href={workloadDetailHref(row.workload.id, detailScope)}>
          <TargetCell target={row.workload} />
        </a>
      ),
    },
    { key: 'namespace', header: 'Namespace', render: (row) => <NamespaceLink name={row.workload.namespace} scope={detailScope} /> },
    { key: 'container', header: 'Container', render: (row) => row.containerName },
    {
      key: 'advisory',
      header: 'CVE / advisory',
      sortKey: 'advisory',
      render: (row) => <a className={styles.link} href={cveDetailHref(row.advisoryId, detailScope)}>{row.advisoryId}</a>,
    },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    { key: 'inUse', header: 'In use', render: (row) => formatBoolean(row.inUse) },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const namespaceColumns: Array<DataTableColumn<NamespacePage['items'][number]>> = [
    {
      key: 'name',
      header: 'Namespace',
      sortKey: 'name',
      render: (row) => <a className={styles.link} href={namespaceDetailHref(row.name, detailScope)}>{row.name}</a>,
    },
    {
      key: 'counts',
      header: 'Advisories / findings',
      sortKey: 'findings',
      render: (row) =>
        row.counts ? `${row.counts.uniqueAdvisories} advisories · ${row.counts.imageFindings} findings` : 'No measured reports',
    },
    { key: 'workloads', header: 'Affected workloads', render: (row) => (row.counts ? row.counts.affectedWorkloads : EM_DASH) },
    { key: 'images', header: 'Affected images', render: (row) => (row.counts ? row.counts.affectedImages : EM_DASH) },
    {
      key: 'coverage',
      header: 'Coverage',
      render: (row) =>
        row.coverage.coveragePercent === null ? EM_DASH : `${formatPercent(row.coverage.coveragePercent)} (${row.coverage.analyzed}/${row.coverage.observed})`,
    },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const currentPage =
    activeTab === 'cves'
      ? cves.data
      : activeTab === 'workloads'
        ? workloads.data
        : activeTab === 'findings'
          ? findings.data
          : activeTab === 'exposures'
            ? exposures.data
            : activeTab === 'namespaces'
              ? namespaces.data
              : null;
  const activeLoading =
    activeTab === 'cves'
      ? cves.loading
      : activeTab === 'workloads'
        ? workloads.loading
        : activeTab === 'findings'
          ? findings.loading
          : activeTab === 'exposures'
            ? exposures.loading
            : namespaces.loading;
  const activeError =
    activeTab === 'cves'
      ? cves.error
      : activeTab === 'workloads'
        ? workloads.error
        : activeTab === 'findings'
          ? findings.error
          : activeTab === 'exposures'
            ? exposures.error
            : namespaces.error;
  const reloadActive =
    activeTab === 'cves'
      ? cves.reload
      : activeTab === 'workloads'
        ? workloads.reload
        : activeTab === 'findings'
          ? findings.reload
          : activeTab === 'exposures'
            ? exposures.reload
            : namespaces.reload;

  const renderTable = () => {
    if (activeTab === 'cves') {
      return (
        <DataTable
          rows={cves.data?.items || []}
          columns={cveColumns}
          getRowId={(row) => row.id}
          caption={`CVEs affecting ${title}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={cves.loading}
          emptyState={<EmptyState title="No CVEs observed" message="No advisories are visible for this image in the selected scope." />}
        />
      );
    }
    if (activeTab === 'workloads') {
      return (
        <DataTable
          rows={workloads.data?.items || []}
          columns={workloadColumns}
          getRowId={(row) => row.id}
          caption={`Workloads using ${title}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={workloads.loading}
          emptyState={<EmptyState title="No workloads observed" message="No visible workloads use this image in the selected scope." />}
        />
      );
    }
    if (activeTab === 'findings') {
      return (
        <DataTable
          rows={findings.data?.items || []}
          columns={findingColumns}
          getRowId={(row) => row.id}
          caption={`Findings in ${title}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={findings.loading}
          emptyState={<EmptyState title="No findings observed" message="No verified findings are visible for this image in the selected scope." />}
        />
      );
    }
    if (activeTab === 'exposures') {
      return (
        <DataTable
          rows={exposures.data?.items || []}
          columns={exposureColumns}
          getRowId={(row) => row.id}
          caption={`Container exposures for ${title}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={exposures.loading}
          emptyState={<EmptyState title="No exposures observed" message="No container exposures are visible for this image in the selected scope." />}
        />
      );
    }
    return (
      <DataTable
        rows={namespaces.data?.items || []}
        columns={namespaceColumns}
        getRowId={(row) => row.id}
        caption={`Namespaces using ${title}`}
        sort={tableSort}
        onSortChange={onSortChange}
        loading={namespaces.loading}
        emptyState={<EmptyState title="No namespaces observed" message="No visible namespaces use this image in the selected scope." />}
      />
    );
  };

  return (
    <PluginPage
      pageNav={vulnerabilityPageNav(detailScope, title, [
        { label: 'Images', href: detailHref(ROUTES.Vulnerabilities, detailScope, { tab: 'images' }) },
      ])}
      renderTitle={() => null}
    >
      <div className={styles.page}>
        <AppNav current="vulnerabilities" />
        <VulnerabilityDetailHeader
          backHref={detailHref(ROUTES.Vulnerabilities, detailScope)}
          title={title}
          meta={scope.meta}
          error={scope.error || (!scope.meta ? detail.error : null)}
          loading={scope.loading}
          onReload={scope.refresh}
          subtitle={
            <>
              <span>Verified image identity</span>
              {detailData?.digest ? <span className={styles.mono}>{detailData.digest}</span> : null}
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
        ) : detail.error ? (
          <ErrorState error={detail.error} onRetry={detail.reload} title="Could not load image details" />
        ) : !detailData ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading image details…
          </div>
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
                    data-testid={`image-detail-tab-${tab}`}
                  />
                ))}
              </TabsBar>
            </div>

            {activeTab === 'overview' ? (
              <>
                <DetailSection title="Image summary">
                  <DetailFactGrid>
                    <DetailFact label="Digest">
                      <span className={styles.mono}>{detailData.digest}</span>
                    </DetailFact>
                    <DetailFact label="Tags">
                      {detailData.tags.length > 0 ? detailData.tags.join(', ') : EM_DASH}
                      {detailData.previewTruncated ? <div className={styles.subtle}>Tag preview truncated</div> : null}
                    </DetailFact>
                    <DetailFact label="Platform">{detailData.platform ?? EM_DASH}</DetailFact>
                    <DetailFact label="Digest type">{detailData.digestType}</DetailFact>
                    <DetailFact label="Scan ID">{detailData.scanId ?? EM_DASH}</DetailFact>
                    <DetailFact label="Workloads / namespaces">
                      {detailData.workloadCount} workloads · {detailData.namespaceCount} namespaces
                    </DetailFact>
                    <DetailFact label="Latest scan">{formatDateTime(detailData.lastScanAt)}</DetailFact>
                  </DetailFactGrid>
                </DetailSection>
                <DetailSection title="Findings summary">
                  <DetailFactGrid>
                    <DetailFact label="Unique advisories">{detailData.counts.uniqueAdvisories}</DetailFact>
                    <DetailFact label="Distinct image findings">{detailData.counts.imageFindings}</DetailFact>
                    <DetailFact label="Package variants">{detailData.counts.packageVariants}</DetailFact>
                    <DetailFact label="Container exposures">{detailData.counts.exposures}</DetailFact>
                    <DetailFact label="Severity">
                      <SeveritySummary counts={detailData.counts.severity} />
                    </DetailFact>
                    <DetailFact label="Fixes">
                      <FixBreakdown fixes={detailData.counts.fixes} />
                    </DetailFact>
                  </DetailFactGrid>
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

export default ImageDetailPage;
