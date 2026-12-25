import React, { useState } from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner, Tab, TabsBar } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  AdvisoryPage,
  ExposurePage,
  FindingFilters,
  FindingPage,
  ImagePage,
  PackageDetailResponse,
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
import { EM_DASH, formatBoolean, formatDateTime, shortDigest } from '../utils/format';

type DetailTab = 'overview' | 'cves' | 'images' | 'workloads' | 'findings' | 'exposures';
const TABS: DetailTab[] = ['overview', 'cves', 'images', 'workloads', 'findings', 'exposures'];
const TAB_LABELS: Record<DetailTab, string> = {
  overview: 'Overview',
  cves: 'CVEs',
  images: 'Images',
  workloads: 'Workloads',
  findings: 'Findings',
  exposures: 'Exposures',
};
const SORT_DEFAULTS: Partial<Record<DetailTab, SortState>> = {
  cves: { field: 'severity', order: 'desc' },
  images: { field: 'critical', order: 'desc' },
  workloads: { field: 'critical', order: 'desc' },
  findings: { field: 'severity', order: 'desc' },
  exposures: { field: 'severity', order: 'desc' },
};

function PackageDetailPage() {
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
  const baseParams = { ...(scope.inventoryParams as FindingFilters), revision: scope.revision || undefined };

  const detail = useLazyData<PackageDetailResponse>(
    scope.revision && id ? `package-detail|${scope.revision}|${id}|${scope.scopeKey}` : '',
    (signal) => apiClient.getPackage(id, baseParams, { signal })
  );

  const cves = useLazyData<AdvisoryPage>(
    activeTab === 'cves' && scope.revision != null
      ? `package-cves|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listAdvisories(
        { ...baseParams, packageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const images = useLazyData<ImagePage>(
    activeTab === 'images' && scope.revision != null
      ? `package-images|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listImages(
        { ...baseParams, packageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const workloads = useLazyData<WorkloadPage>(
    activeTab === 'workloads' && scope.revision != null
      ? `package-workloads|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listWorkloads(
        { ...baseParams, packageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const findings = useLazyData<FindingPage>(
    activeTab === 'findings' && scope.revision != null
      ? `package-findings|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listFindings(
        { ...baseParams, packageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const exposures = useLazyData<ExposurePage>(
    activeTab === 'exposures' && scope.revision != null
      ? `package-exposures|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listExposures(
        { ...baseParams, packageId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const detailData = detail.data?.data;
  const pkg = detailData?.package;
  const version = pkg?.installedVersion ? ` ${pkg.installedVersion}` : '';
  const title = pkg ? `${pkg.name}${version}` : id || 'Package details';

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
    { key: 'findings', header: 'Findings', render: (row) => row.findings },
    {
      key: 'assets',
      header: 'Affected assets',
      sortKey: 'affectedImages',
      render: (row) => `Images: ${row.affectedImages} | Workloads: ${row.affectedWorkloads}`,
    },
    { key: 'fixes', header: 'Fixes', render: (row) => <FixBreakdown fixes={row.fixes} /> },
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
    { key: 'tags', header: 'Visible tags', render: (row) => (row.tags.length ? row.tags.join(', ') : EM_DASH) },
    { key: 'severity', header: 'Severity', sortKey: 'critical', render: (row) => <SeveritySummary counts={row.counts.severity} /> },
    { key: 'assets', header: 'Affected assets', render: (row) => `Workloads: ${row.workloadCount} | Namespaces: ${row.namespaceCount}` },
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
    { key: 'namespace', header: 'Namespace', render: (row) => <NamespaceLink name={row.target.namespace} scope={detailScope} /> },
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
      render: (row) => (
        <a className={styles.link} href={cveDetailHref(row.advisoryId, detailScope)}>
          {row.advisoryLabel}
        </a>
      ),
    },
    {
      key: 'image',
      header: 'Image',
      render: (row) =>
        row.imageId ? (
          <a className={`${styles.link} ${styles.mono}`} href={imageDetailHref(row.imageId, detailScope)}>
            {shortDigest(row.imageId)}
          </a>
        ) : (
          EM_DASH
        ),
    },
    { key: 'package', header: 'Package', sortKey: 'package', render: (row) => <PackageCell pkg={row.package} /> },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    {
      key: 'fix',
      header: 'Fix',
      render: (row) =>
        row.fixable === null
          ? 'Unknown'
          : row.fixable
            ? `Available${row.fixedVersions.length ? `: ${row.fixedVersions.join(', ')}` : ''}`
            : 'Unavailable',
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
      render: (row) => (
        <a className={styles.link} href={cveDetailHref(row.advisoryId, detailScope)}>
          {row.advisoryId}
        </a>
      ),
    },
    {
      key: 'image',
      header: 'Image',
      render: (row) => (
        <a className={`${styles.link} ${styles.mono}`} href={imageDetailHref(row.imageId, detailScope)}>
          {shortDigest(row.imageId)}
        </a>
      ),
    },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    { key: 'inUse', header: 'In use', render: (row) => formatBoolean(row.inUse) },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const currentPage =
    activeTab === 'cves'
      ? cves.data
      : activeTab === 'images'
        ? images.data
        : activeTab === 'workloads'
          ? workloads.data
          : activeTab === 'findings'
            ? findings.data
            : activeTab === 'exposures'
              ? exposures.data
              : null;
  const activeLoading =
    activeTab === 'cves'
      ? cves.loading
      : activeTab === 'images'
        ? images.loading
        : activeTab === 'workloads'
          ? workloads.loading
          : activeTab === 'findings'
            ? findings.loading
            : exposures.loading;
  const activeError =
    activeTab === 'cves'
      ? cves.error
      : activeTab === 'images'
        ? images.error
        : activeTab === 'workloads'
          ? workloads.error
          : activeTab === 'findings'
            ? findings.error
            : exposures.error;
  const reloadActive =
    activeTab === 'cves'
      ? cves.reload
      : activeTab === 'images'
        ? images.reload
        : activeTab === 'workloads'
          ? workloads.reload
          : activeTab === 'findings'
            ? findings.reload
            : exposures.reload;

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
          emptyState={<EmptyState title="No CVEs observed" message="No advisories are visible for this package in the selected scope." />}
        />
      );
    }
    if (activeTab === 'images') {
      return (
        <DataTable
          rows={images.data?.items || []}
          columns={imageColumns}
          getRowId={(row) => row.id}
          caption={`Images containing ${title}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={images.loading}
          emptyState={<EmptyState title="No images observed" message="No verified images containing this package are visible in the selected scope." />}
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
          emptyState={<EmptyState title="No workloads observed" message="No visible workloads use this package in the selected scope." />}
        />
      );
    }
    if (activeTab === 'findings') {
      return (
        <DataTable
          rows={findings.data?.items || []}
          columns={findingColumns}
          getRowId={(row) => row.id}
          caption={`Findings for ${title}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={findings.loading}
          emptyState={<EmptyState title="No findings observed" message="No verified findings are visible for this package in the selected scope." />}
        />
      );
    }
    return (
      <DataTable
        rows={exposures.data?.items || []}
        columns={exposureColumns}
        getRowId={(row) => row.id}
        caption={`Exposures for ${title}`}
        sort={tableSort}
        onSortChange={onSortChange}
        loading={exposures.loading}
        emptyState={<EmptyState title="No exposures observed" message="No visible container exposures are present for this package in the selected scope." />}
      />
    );
  };

  return (
    <PluginPage
      pageNav={vulnerabilityPageNav(detailScope, title, [{ label: 'Packages' }])}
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
              <span>Package details</span>
              {pkg?.packageType ? <span>Type: {pkg.packageType}</span> : null}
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
          <ErrorState error={detail.error} onRetry={detail.reload} title="Could not load package details" />
        ) : !detailData || !pkg ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading package details…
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
                    data-testid={`package-detail-tab-${tab}`}
                  />
                ))}
              </TabsBar>
            </div>

            {activeTab === 'overview' ? (
              <>
                <DetailSection title="Package summary">
                  <DetailFactGrid>
                    <DetailFact label="Name">
                      <span className={styles.mono}>{pkg.name}</span>
                    </DetailFact>
                    <DetailFact label="Installed version">{pkg.installedVersion ?? EM_DASH}</DetailFact>
                    <DetailFact label="Package type">{pkg.packageType ?? EM_DASH}</DetailFact>
                    <DetailFact label="PURL">
                      {pkg.purl ? <span className={styles.mono}>{pkg.purl}</span> : EM_DASH}
                    </DetailFact>
                    <DetailFact label="Package ID">
                      <span className={styles.mono}>{pkg.id}</span>
                    </DetailFact>
                    <DetailFact label="Advisories">{detailData.counts.uniqueAdvisories}</DetailFact>
                    <DetailFact label="Image findings">{detailData.counts.imageFindings}</DetailFact>
                    <DetailFact label="Package variants">{detailData.counts.packageVariants}</DetailFact>
                    <DetailFact label="Container exposures">{detailData.counts.exposures}</DetailFact>
                    <DetailFact label="Affected assets">
                      Images: {detailData.counts.affectedImages} | Workloads: {detailData.counts.affectedWorkloads}
                    </DetailFact>
                    <DetailFact label="Latest scan">{formatDateTime(detailData.lastScanAt)}</DetailFact>
                  </DetailFactGrid>
                </DetailSection>
                <DetailSection title="Severity and fixes">
                  <DetailFactGrid>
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

export default PackageDetailPage;
