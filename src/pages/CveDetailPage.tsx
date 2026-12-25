import React, { useState } from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner, Tab, TabsBar } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  AdvisoryDetailResponse,
  FindingFilters,
  ImagePage,
  NamespacePage,
  PackageVariantPage,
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
  DetailSection,
  DetailScope,
  NamespaceLink,
  detailHref,
  imageDetailHref,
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
import { EM_DASH, formatDateTime, formatPercent, isSafeHttpsUrl, shortDigest } from '../utils/format';

type DetailTab = 'overview' | 'packages' | 'images' | 'workloads' | 'namespaces';
const TABS: DetailTab[] = ['overview', 'packages', 'images', 'workloads', 'namespaces'];
const TAB_LABELS: Record<DetailTab, string> = {
  overview: 'Overview',
  packages: 'Packages',
  images: 'Images',
  workloads: 'Workloads',
  namespaces: 'Namespaces',
};
const SORT_DEFAULTS: Partial<Record<DetailTab, SortState>> = {
  packages: { field: 'name', order: 'asc' },
  images: { field: 'critical', order: 'desc' },
  workloads: { field: 'critical', order: 'desc' },
  namespaces: { field: 'critical', order: 'desc' },
};

function CveDetailPage() {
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

  const detail = useLazyData<AdvisoryDetailResponse>(
    scope.revision && id ? `cve-detail|${scope.revision}|${id}|${scope.scopeKey}` : '',
    (signal) => apiClient.getAdvisory(id, baseParams, { signal })
  );

  const packages = useLazyData<PackageVariantPage>(
    activeTab === 'packages' && scope.revision != null
      ? `cve-packages|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listAdvisoryPackages(
        id,
        { ...baseParams, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const images = useLazyData<ImagePage>(
    activeTab === 'images' && scope.revision != null
      ? `cve-images|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listAdvisoryImages(
        id,
        { ...baseParams, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const workloads = useLazyData<WorkloadPage>(
    activeTab === 'workloads' && scope.revision != null
      ? `cve-workloads|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listAdvisoryWorkloads(
        id,
        { ...baseParams, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const namespaces = useLazyData<NamespacePage>(
    activeTab === 'namespaces' && scope.revision != null
      ? `cve-namespaces|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listNamespaces(
        { ...baseParams, advisoryId: id, limit, offset, sort: tableSort.field, order: tableSort.order },
        { signal }
      )
  );

  const detailData = detail.data?.data;
  const title = detailData?.displayId || id || 'CVE details';
  const freshness = scope.meta ? `Freshness: ${scope.meta.scanAge}` : '';

  const packageColumns: Array<DataTableColumn<PackageVariantPage['items'][number]>> = [
    {
      key: 'package',
      header: 'Package',
      sortKey: 'name',
      render: (row) => <PackageCell pkg={row.package} href={packageDetailHref(row.package.id, detailScope)} />,
    },
    { key: 'severity', header: 'Severity', sortKey: 'severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    { key: 'images', header: 'Affected images', sortKey: 'affectedImages', render: (row) => row.affectedImages },
    { key: 'workloads', header: 'Affected workloads', sortKey: 'affectedWorkloads', render: (row) => row.affectedWorkloads },
    { key: 'fixes', header: 'Fixes', render: (row) => <FixBreakdown fixes={row.fixes} /> },
  ];

  const imageColumns: Array<DataTableColumn<ImagePage['items'][number]>> = [
    {
      key: 'digest',
      header: 'Image',
      sortKey: 'name',
      render: (row) => (
        <a
          className={`${styles.link} ${styles.mono}`}
          href={imageDetailHref(row.id, detailScope)}
          title={row.digest}
        >
          {shortDigest(row.digest)}
        </a>
      ),
    },
    {
      key: 'tags',
      header: 'Visible tags',
      render: (row) => (row.tags.length > 0 ? row.tags.join(', ') : EM_DASH),
    },
    { key: 'severity', header: 'Severity', sortKey: 'critical', render: (row) => <SeveritySummary counts={row.counts.severity} /> },
    {
      key: 'assets',
      header: 'Affected assets',
      render: (row) => `Workloads: ${row.workloadCount} | Namespaces: ${row.namespaceCount}`,
    },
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
    {
      key: 'namespace',
      header: 'Namespace',
      render: (row) => <NamespaceLink name={row.target.namespace} scope={detailScope} />,
    },
    { key: 'containers', header: 'Containers', render: (row) => row.containerCount },
    { key: 'images', header: 'Images', render: (row) => row.imageCount },
    { key: 'severity', header: 'Severity', sortKey: 'critical', render: (row) => <SeveritySummary counts={row.counts?.severity} /> },
    { key: 'association', header: 'Association', render: (row) => row.associationStatus },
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
      key: 'advisories',
      header: 'Advisories / findings',
      sortKey: 'findings',
      render: (row) =>
        row.counts
          ? `${row.counts.uniqueAdvisories} advisories · ${row.counts.imageFindings} findings`
          : 'No measured reports',
    },
    { key: 'images', header: 'Affected images', render: (row) => (row.counts ? row.counts.affectedImages : EM_DASH) },
    {
      key: 'workloads',
      header: 'Affected workloads',
      render: (row) => (row.counts ? row.counts.affectedWorkloads : EM_DASH),
    },
    {
      key: 'coverage',
      header: 'Coverage',
      render: (row) =>
        row.coverage.coveragePercent === null ? EM_DASH : `${formatPercent(row.coverage.coveragePercent)} (${row.coverage.analyzed}/${row.coverage.observed})`,
    },
    { key: 'scan', header: 'Latest scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const page = activeTab === 'packages' ? packages : activeTab === 'images' ? images : activeTab === 'workloads' ? workloads : activeTab === 'namespaces' ? namespaces : null;
  const pageData = page?.data;

  const renderActiveTable = () => {
    if (!scope.revision) {
      return null;
    }
    if (activeTab === 'packages') {
      return (
        <>
          {packages.error ? <ErrorState error={packages.error} onRetry={packages.reload} compact /> : null}
          <DataTable
            rows={packages.data?.items || []}
            columns={packageColumns}
            getRowId={(row) => row.package.id}
            caption={`Packages for ${title}`}
            sort={tableSort}
            onSortChange={onSortChange}
            loading={packages.loading}
            emptyState={<EmptyState title="No package variants" message="No package variants are visible for this advisory and scope." />}
          />
        </>
      );
    }
    if (activeTab === 'images') {
      return (
        <>
          {images.error ? <ErrorState error={images.error} onRetry={images.reload} compact /> : null}
          <DataTable
            rows={images.data?.items || []}
            columns={imageColumns}
            getRowId={(row) => row.id}
            caption={`Images affected by ${title}`}
            sort={tableSort}
            onSortChange={onSortChange}
            loading={images.loading}
            emptyState={<EmptyState title="No affected images" message="No verified images are visible for this advisory and scope." />}
          />
        </>
      );
    }
    if (activeTab === 'workloads') {
      return (
        <>
          {workloads.error ? <ErrorState error={workloads.error} onRetry={workloads.reload} compact /> : null}
          <DataTable
            rows={workloads.data?.items || []}
            columns={workloadColumns}
            getRowId={(row) => row.id}
            caption={`Workloads exposed to ${title}`}
            sort={tableSort}
            onSortChange={onSortChange}
            loading={workloads.loading}
            emptyState={<EmptyState title="No affected workloads" message="No visible workloads are exposed to this advisory in the selected scope." />}
          />
        </>
      );
    }
    if (activeTab === 'namespaces') {
      return (
        <>
          {namespaces.error ? <ErrorState error={namespaces.error} onRetry={namespaces.reload} compact /> : null}
          <DataTable
            rows={namespaces.data?.items || []}
            columns={namespaceColumns}
            getRowId={(row) => row.id}
            caption={`Namespaces affected by ${title}`}
            sort={tableSort}
            onSortChange={onSortChange}
            loading={namespaces.loading}
            emptyState={<EmptyState title="No affected namespaces" message="No visible namespaces are exposed to this advisory in the selected scope." />}
          />
        </>
      );
    }
    return null;
  };

  return (
    <PluginPage
      pageNav={vulnerabilityPageNav(detailScope, title, [
        { label: 'CVEs', href: detailHref(ROUTES.Vulnerabilities, detailScope, { tab: 'advisories' }) },
      ])}
      renderTitle={() => null}
    >
      <div className={styles.page}>
        <AppNav current="vulnerabilities" />
        <VulnerabilityDetailHeader
          backLabel="Back to Vulnerabilities"
          backHref={detailHref(ROUTES.Vulnerabilities, detailScope)}
          title={title}
          meta={scope.meta}
          error={scope.error || (!scope.meta ? detail.error : null)}
          loading={scope.loading}
          onReload={scope.refresh}
          subtitle={
            <>
              <span>CVE / advisory details</span>
              {detailData?.cvss ? (
                <span>
                  CVSS: <strong>{detailData.cvss.baseScore.toFixed(1)}</strong>
                  {detailData.cvss.version ? ` (v${detailData.cvss.version})` : ''}
                </span>
              ) : null}
              {freshness ? <span>{freshness}</span> : null}
            </>
          }
          badges={
            detailData ? (
              <>
                <SeverityBadge severity={detailData.severity} />
                {detailData.conflictingEvidence ? <span className={styles.subtle}>Conflicting evidence</span> : null}
              </>
            ) : null
          }
        />

        {!scope.revision ? (
          scope.loading ? (
            <div className={styles.loading} role="status">
              <Spinner size="md" /> Loading scoped vulnerability revision…
            </div>
          ) : null
        ) : detail.error ? (
          <ErrorState error={detail.error} onRetry={detail.reload} title="Could not load CVE details" />
        ) : !detailData ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading CVE details…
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
                    data-testid={`cve-detail-tab-${tab}`}
                  />
                ))}
              </TabsBar>
            </div>

            {activeTab === 'overview' ? (
              <>
                <DetailSection title="Risk summary">
                  <DetailFactGrid>
                    <DetailFact label="Severity">
                      <SeverityBadge severity={detailData.severity} />
                    </DetailFact>
                    <DetailFact label="CVSS">
                      {detailData.cvss
                        ? `${detailData.cvss.baseScore.toFixed(1)}${detailData.cvss.version ? ` (v${detailData.cvss.version})` : ''}`
                        : EM_DASH}
                      {detailData.cvss?.vector ? <div className={styles.mono}>{detailData.cvss.vector}</div> : null}
                    </DetailFact>
                    <DetailFact label="Packages / findings">
                      {detailData.packageCount} packages · {detailData.findings} findings
                    </DetailFact>
                    <DetailFact label="Affected assets">
                      Images: {detailData.affectedImages} | Workloads: {detailData.affectedWorkloads}
                    </DetailFact>
                    <DetailFact label="Fixes">
                      <FixBreakdown fixes={detailData.fixes} />
                    </DetailFact>
                    <DetailFact label="EPSS">{detailData.epss === null ? 'Not supplied' : detailData.epss}</DetailFact>
                    <DetailFact label="Exploitable">
                      {detailData.exploitable === null ? 'Unknown' : detailData.exploitable ? 'Yes' : 'No'}
                    </DetailFact>
                    <DetailFact label="Latest scan">{formatDateTime(detailData.lastScanAt)}</DetailFact>
                  </DetailFactGrid>
                </DetailSection>

                <DetailSection title="Description">
                  <p className={styles.description}>
                    {detailData.description || 'No description available for this advisory.'}
                  </p>
                  {detailData.aliases.length > 0 ? (
                    <div className={styles.metaRow}>
                      <span className={styles.metaLabel}>Aliases</span>
                      <span>{detailData.aliases.join(', ')}</span>
                    </div>
                  ) : null}
                  {detailData.relatedIds.length > 0 ? (
                    <div className={styles.metaRow}>
                      <span className={styles.metaLabel}>Related identifiers</span>
                      <span>{detailData.relatedIds.join(', ')}</span>
                    </div>
                  ) : null}
                </DetailSection>

                <DetailSection title="References">
                  {detailData.references.length > 0 ? (
                    <ul className={styles.referenceList}>
                      {detailData.references.map((reference, index) => (
                        <li key={`${reference}-${index}`}>
                          {isSafeHttpsUrl(reference) ? (
                            <a className={styles.link} href={reference} target="_blank" rel="noopener noreferrer">
                              {reference}
                            </a>
                          ) : (
                            reference
                          )}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <div className={styles.subtle}>No approved documentation references are available.</div>
                  )}
                </DetailSection>
              </>
            ) : (
              <DetailSection
                title={TAB_LABELS[activeTab]}
                action={
                  <span className={styles.subtle}>
                    {activeTab === 'packages'
                      ? 'Installed package variants affected by this CVE'
                      : activeTab === 'images'
                        ? 'Verified images containing this vulnerability'
                        : activeTab === 'workloads'
                          ? 'Workloads with a visible exposure to this CVE'
                          : 'Namespaces with a visible exposure to this CVE'}
                  </span>
                }
              >
                {renderActiveTable()}
                {pageData ? (
                  <DataPagination
                    total={pageData.total}
                    limit={pageData.limit}
                    offset={offset}
                    onOffsetChange={setOffset}
                    onLimitChange={setLimit}
                    loading={page?.loading}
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

export default CveDetailPage;
