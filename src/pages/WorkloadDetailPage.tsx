import React, { useState } from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner, Tab, TabsBar } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  AdvisoryPage,
  ContainerObservationPage,
  ExposurePage,
  FindingPage,
  FindingFilters,
  ImagePage,
  WorkloadDetailResponse,
} from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { CoverageStrip } from '../components/common/CoverageStrip';
import { DataTable, DataTableColumn, SortState } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { DataPagination } from '../components/common/Pagination';
import { SeverityBadge } from '../components/common/SeverityBadge';
import { FixBreakdown, PackageCell, SeveritySummary } from '../components/vulnerabilities/shared';
import {
  DetailFact,
  DetailFactGrid,
  DetailScope,
  DetailSection,
  NamespaceLink,
  cveDetailHref,
  detailHref,
  imageDetailHref,
  packageDetailHref,
  useDetailStyles,
  vulnerabilityPageNav,
  VulnerabilityDetailHeader,
} from '../components/vulnerabilities/detailShared';
import { useLazyData } from '../hooks/useLazyData';
import { useTableSort } from '../hooks/useTableSort';
import { useVulnerabilityDetailRevision } from '../hooks/useVulnerabilityDetailRevision';
import { ROUTES } from '../constants';
import { EM_DASH, formatBoolean, formatCount, formatDateTime, resourcesLabel, shortDigest } from '../utils/format';

type DetailTab = 'overview' | 'containers' | 'images' | 'cves' | 'findings' | 'exposures';
const TABS: DetailTab[] = ['overview', 'containers', 'images', 'cves', 'findings', 'exposures'];
const TAB_LABELS: Record<DetailTab, string> = {
  overview: 'Overview',
  containers: 'Containers',
  images: 'Images',
  cves: 'CVEs',
  findings: 'Findings',
  exposures: 'Exposures',
};
const SORT_DEFAULTS: Partial<Record<DetailTab, SortState>> = {
  containers: { field: 'name', order: 'asc' },
  images: { field: 'critical', order: 'desc' },
  cves: { field: 'severity', order: 'desc' },
  findings: { field: 'severity', order: 'desc' },
  exposures: { field: 'severity', order: 'desc' },
};

function WorkloadDetailPage() {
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

  const detail = useLazyData<WorkloadDetailResponse>(
    scope.revision && id ? `workload-detail|${scope.revision}|${id}|${scope.scopeKey}` : '',
    (signal) => apiClient.getWorkload(id, baseParams, { signal })
  );

  const containers = useLazyData<ContainerObservationPage>(
    activeTab === 'containers' && scope.revision != null
      ? `workload-containers|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listContainers(
        id,
        { ...baseParams, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const images = useLazyData<ImagePage>(
    activeTab === 'images' && scope.revision != null
      ? `workload-images|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listImages(
        { ...baseParams, workloadId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const cves = useLazyData<AdvisoryPage>(
    activeTab === 'cves' && scope.revision != null
      ? `workload-cves|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listAdvisories(
        { ...baseParams, workloadId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const findings = useLazyData<FindingPage>(
    activeTab === 'findings' && scope.revision != null
      ? `workload-findings|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listFindings(
        { ...baseParams, workloadId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const exposures = useLazyData<ExposurePage>(
    activeTab === 'exposures' && scope.revision != null
      ? `workload-exposures|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listExposures(
        { ...baseParams, workloadId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const detailData = detail.data?.data;
  const title = detailData ? resourcesLabel(detailData.target.kind, detailData.target.namespace, detailData.target.name) : id || 'Workload details';

  const containerColumns: Array<DataTableColumn<ContainerObservationPage['items'][number]>> = [
    { key: 'name', header: 'Container', sortKey: 'name', render: (row) => row.name },
    { key: 'class', header: 'Class', render: (row) => row.containerClass ?? EM_DASH },
    {
      key: 'image',
      header: 'Image',
      render: (row) =>
        row.imageId ? (
          <a className={styles.link} href={imageDetailHref(row.imageId, detailScope)} title={row.imageReference ?? row.imageId}>
            {row.imageReference ?? shortDigest(row.imageId)}
          </a>
        ) : (
          row.imageReference ?? EM_DASH
        ),
    },
    { key: 'outcome', header: 'Outcome', sortKey: 'outcome', render: (row) => row.outcome },
    { key: 'association', header: 'Association', render: (row) => row.associationStatus },
    {
      key: 'findings',
      header: 'Findings',
      render: (row) => (row.findingCount === null ? EM_DASH : formatCount(row.findingCount)),
    },
    { key: 'reason', header: 'Reason', render: (row) => row.reason ?? EM_DASH },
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
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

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
      render: (row) => (row.fixable === null ? 'Unknown' : row.fixable ? `Available${row.fixedVersions.length ? `: ${row.fixedVersions.join(', ')}` : ''}` : 'Unavailable'),
    },
    { key: 'locations', header: 'Locations', render: (row) => row.locationCount },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const exposureColumns: Array<DataTableColumn<ExposurePage['items'][number]>> = [
    { key: 'container', header: 'Container', render: (row) => row.containerName },
    {
      key: 'advisory',
      header: 'CVE / advisory',
      sortKey: 'advisory',
      render: (row) => <a className={styles.link} href={cveDetailHref(row.advisoryId, detailScope)}>{row.advisoryId}</a>,
    },
    {
      key: 'image',
      header: 'Image',
      render: (row) => <a className={styles.link} href={imageDetailHref(row.imageId, detailScope)}>{shortDigest(row.imageId)}</a>,
    },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    { key: 'inUse', header: 'In use', render: (row) => formatBoolean(row.inUse) },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const currentPage =
    activeTab === 'containers'
      ? containers.data
      : activeTab === 'images'
        ? images.data
        : activeTab === 'cves'
          ? cves.data
          : activeTab === 'findings'
            ? findings.data
            : activeTab === 'exposures'
              ? exposures.data
              : null;
  const activeLoading =
    activeTab === 'containers'
      ? containers.loading
      : activeTab === 'images'
        ? images.loading
        : activeTab === 'cves'
          ? cves.loading
          : activeTab === 'findings'
            ? findings.loading
            : exposures.loading;
  const activeError =
    activeTab === 'containers'
      ? containers.error
      : activeTab === 'images'
        ? images.error
        : activeTab === 'cves'
          ? cves.error
          : activeTab === 'findings'
            ? findings.error
            : exposures.error;
  const reloadActive =
    activeTab === 'containers'
      ? containers.reload
      : activeTab === 'images'
        ? images.reload
        : activeTab === 'cves'
          ? cves.reload
          : activeTab === 'findings'
            ? findings.reload
            : exposures.reload;

  const renderTable = () => {
    if (activeTab === 'containers') {
      return (
        <DataTable
          rows={containers.data?.items || []}
          columns={containerColumns}
          getRowId={(row) => row.id}
          caption={`Container observations for ${title}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={containers.loading}
          emptyState={<EmptyState title="No container observations" message="No container observations are visible for this workload in the selected scope." />}
        />
      );
    }
    if (activeTab === 'images') {
      return (
        <DataTable
          rows={images.data?.items || []}
          columns={imageColumns}
          getRowId={(row) => row.id}
          caption={`Images used by ${title}`}
          sort={tableSort}
          onSortChange={onSortChange}
          loading={images.loading}
          emptyState={<EmptyState title="No images observed" message="No verified images are visible for this workload in the selected scope." />}
        />
      );
    }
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
          emptyState={<EmptyState title="No CVEs observed" message="No advisories are visible for this workload in the selected scope." />}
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
          emptyState={<EmptyState title="No findings observed" message="No verified findings are visible for this workload in the selected scope." />}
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
        emptyState={<EmptyState title="No exposures observed" message="No visible container exposures are present for this workload in the selected scope." />}
      />
    );
  };

  return (
    <PluginPage
      pageNav={vulnerabilityPageNav(detailScope, title, [
        { label: 'Workloads', href: detailHref(ROUTES.Vulnerabilities, detailScope, { tab: 'workloads' }) },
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
              <span>{detailData?.target.kind ?? 'Workload'} details</span>
              {detailData?.target.namespace ? (
                <span>
                  Namespace: <NamespaceLink name={detailData.target.namespace} scope={detailScope} />
                </span>
              ) : null}
              {scope.meta ? <span>Freshness: {scope.meta.scanAge}</span> : null}
            </>
          }
          badges={detailData ? <span className={styles.subtle}>Association: {detailData.associationStatus}</span> : null}
        />

        {!scope.revision ? (
          scope.loading ? (
            <div className={styles.loading} role="status">
              <Spinner size="md" /> Loading scoped vulnerability revision…
            </div>
          ) : null
        ) : detail.error ? (
          <ErrorState error={detail.error} onRetry={detail.reload} title="Could not load workload details" />
        ) : !detailData ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading workload details…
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
                    data-testid={`workload-detail-tab-${tab}`}
                  />
                ))}
              </TabsBar>
            </div>

            {activeTab === 'overview' ? (
              <>
                <DetailSection title="Workload summary">
                  <DetailFactGrid>
                    <DetailFact label="Target">{resourcesLabel(detailData.target.kind, detailData.target.namespace, detailData.target.name)}</DetailFact>
                    {detailData.target.namespace ? (
                      <DetailFact label="Namespace">
                        <NamespaceLink name={detailData.target.namespace} scope={detailScope} />
                      </DetailFact>
                    ) : null}
                    <DetailFact label="API version">
                      {detailData.target.apiGroup ? `${detailData.target.apiGroup}/` : ''}
                      {detailData.target.apiVersion ?? EM_DASH}
                    </DetailFact>
                    <DetailFact label="Containers / images">
                      {detailData.containerCount} containers · {detailData.imageCount} images
                    </DetailFact>
                    <DetailFact label="Association status">{detailData.associationStatus}</DetailFact>
                    <DetailFact label="Latest scan">{formatDateTime(detailData.lastScanAt)}</DetailFact>
                    <DetailFact label="Severity">
                      {detailData.counts ? <SeveritySummary counts={detailData.counts.severity} /> : 'No measured reports'}
                    </DetailFact>
                    <DetailFact label="Fixes">
                      {detailData.counts ? <FixBreakdown fixes={detailData.counts.fixes} /> : 'No measured reports'}
                    </DetailFact>
                    <DetailFact label="Distinct image findings">
                      {detailData.counts ? detailData.counts.imageFindings : 'No measured reports'}
                    </DetailFact>
                  </DetailFactGrid>
                </DetailSection>
                <DetailSection title="Observed coverage">
                  <CoverageStrip coverage={detailData.coverage} />
                </DetailSection>
                {detailData.reasons.length > 0 ? (
                  <DetailSection title="Unresolved reasons">
                    <div className={styles.metaRow}>
                      {detailData.reasons.map((reason, index) => (
                        <span key={`${reason}-${index}`} className={styles.subtle}>
                          {reason}
                        </span>
                      ))}
                    </div>
                  </DetailSection>
                ) : null}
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

export default WorkloadDetailPage;
