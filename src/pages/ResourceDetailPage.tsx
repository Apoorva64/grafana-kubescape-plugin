import React, { useState } from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner, Tab, TabsBar } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import { EvaluationPage, ResourceDetailResponse } from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { DataTable, DataTableColumn, SortState } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { DataPagination } from '../components/common/Pagination';
import { SeverityBadge } from '../components/common/SeverityBadge';
import {
  ComplianceDetailScope,
  ComplianceNamespaceLink,
  complianceBaseHref,
  complianceHref,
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
import { ROUTES } from '../constants';
import { EM_DASH, formatCount, formatDateTime, formatPercent, resourcesLabel } from '../utils/format';

type DetailTab = 'overview' | 'evaluations';
const TABS: DetailTab[] = ['overview', 'evaluations'];
const TAB_LABELS: Record<DetailTab, string> = {
  overview: 'Overview',
  evaluations: 'Evaluations',
};
const SORT_DEFAULTS: Partial<Record<DetailTab, SortState>> = {
  evaluations: { field: 'severity', order: 'desc' },
};

function ResourceDetailPage() {
  const styles = useDetailStyles();
  const params = useParams<{ id: string }>();
  const id = params.id || '';
  const scope = useComplianceDetailRevision();
  const detailScope: ComplianceDetailScope = {
    namespace: scope.namespaces,
    kind: scope.kinds,
    framework: scope.framework || undefined,
  };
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
    namespace: scope.namespaces.length ? scope.namespaces : undefined,
    kind: scope.kinds.length ? scope.kinds : undefined,
    framework: scope.framework || undefined,
    revision: scope.revision || undefined,
  };

  const detail = useLazyData<ResourceDetailResponse>(
    scope.revision && id ? `resource-detail|${scope.revision}|${id}|${scope.scopeKey}` : '',
    (signal) => apiClient.getResource(id, baseParams, { signal }),
    scope.reportConflict
  );

  const evaluations = useLazyData<EvaluationPage>(
    activeTab === 'evaluations' && scope.revision != null
      ? `resource-evaluations|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listEvaluations(
        {
          ...baseParams,
          resourceId: id,
          limit,
          offset,
          sort: tableSort.field as 'severity' | 'status' | 'controlId' | 'resource' | 'lastScanAt',
          order: tableSort.order,
        },
        { signal }
      ),
    scope.reportConflict
  );

  const detailData = detail.data?.data;
  const title = detailData
    ? resourcesLabel(detailData.target.kind, detailData.target.namespace, detailData.target.name)
    : `Resource ${id}`;
  const currentPage = activeTab === 'evaluations' ? evaluations.data : null;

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
    { key: 'status', header: 'Status', sortKey: 'status', render: (row) => row.status },
    {
      key: 'severity',
      header: 'Severity',
      sortKey: 'severity',
      render: (row) => <SeverityBadge severity={row.severity} />,
    },
    { key: 'subStatus', header: 'Sub-status', render: (row) => row.subStatus ?? EM_DASH },
    { key: 'evidence', header: 'Evidence state', render: (row) => row.evidenceState },
    { key: 'scan', header: 'Last scan', sortKey: 'lastScanAt', render: (row) => formatDateTime(row.lastScanAt) },
    {
      key: 'action',
      header: 'Evidence',
      render: (row) => (
        <a className={styles.link} href={evaluationDetailHref(row.id, detailScope)}>
          View evidence
        </a>
      ),
    },
  ];

  return (
    <PluginPage
      pageNav={compliancePageNav(detailScope, title, [
        { label: 'Resources', href: complianceHref(ROUTES.Compliance, detailScope, { tab: 'resources' }) },
      ])}
      renderTitle={() => null}
    >
      <div className={styles.page}>
        <AppNav current="compliance" />
        <VulnerabilityDetailHeader
          backLabel="Back to Compliance"
          backHref={complianceBaseHref(detailScope)}
          title={title}
          meta={scope.meta}
          error={scope.error || (!scope.meta ? detail.error : null)}
          loading={scope.loading}
          onReload={scope.refresh}
          subtitle={
            <>
              <span>Resource compliance details</span>
              {detailData ? <span>Evidence state: {detailData.evidenceState}</span> : null}
              {scope.meta ? <span>Freshness: {scope.meta.scanAge}</span> : null}
            </>
          }
          badges={detailData ? <span className={styles.subtle}>Status: {detailData.status}</span> : null}
        />

        {!scope.revision ? (
          scope.loading ? (
            <div className={styles.loading} role="status">
              <Spinner size="md" /> Loading scoped compliance revision…
            </div>
          ) : null
        ) : detail.error ? (
          <ErrorState error={detail.error} onRetry={detail.reload} title="Could not load resource details" />
        ) : !detailData ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading resource details…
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
                    data-testid={`resource-detail-tab-${tab}`}
                  />
                ))}
              </TabsBar>
            </div>

            {activeTab === 'overview' ? (
              <>
                <DetailSection title="Resource summary">
                  <DetailFactGrid>
                    <DetailFact label="Kind">{detailData.target.kind}</DetailFact>
                    <DetailFact label="Namespace">
                      {detailData.target.namespace ? (
                        <ComplianceNamespaceLink
                          name={detailData.target.namespace}
                          scope={{
                            namespace: [detailData.target.namespace],
                            kind: scope.kinds.length ? scope.kinds : undefined,
                            framework: scope.framework || undefined,
                          }}
                        />
                      ) : (
                        'Cluster-scoped'
                      )}
                    </DetailFact>
                    <DetailFact label="Name">{detailData.target.name}</DetailFact>
                    <DetailFact label="API group / version">
                      {detailData.target.apiGroup ?? EM_DASH} / {detailData.target.apiVersion ?? EM_DASH}
                    </DetailFact>
                    <DetailFact label="Status">{detailData.status}</DetailFact>
                    <DetailFact label="Observed pass rate">
                      {detailData.observedPassPercent === null ? EM_DASH : formatPercent(detailData.observedPassPercent)}
                    </DetailFact>
                    <DetailFact label="Evidence state">{detailData.evidenceState}</DetailFact>
                    <DetailFact label="Latest scan">{formatDateTime(detailData.lastScanAt)}</DetailFact>
                    <DetailFact label="Resource ID">
                      <span className={styles.mono}>{detailData.id}</span>
                    </DetailFact>
                  </DetailFactGrid>
                </DetailSection>

                <DetailSection title="Control evaluation counts">
                  <DetailFactGrid>
                    <DetailFact label="Passed">{detailData.controls.passed}</DetailFact>
                    <DetailFact label="Failed">{detailData.controls.failed}</DetailFact>
                    <DetailFact label="Skipped">{detailData.controls.skipped}</DetailFact>
                    <DetailFact label="Excepted">{detailData.controls.excepted}</DetailFact>
                    <DetailFact label="Other">{detailData.controls.other}</DetailFact>
                    <DetailFact label="Total">{detailData.controls.total}</DetailFact>
                  </DetailFactGrid>
                </DetailSection>

                <DetailSection title="Failed controls by severity">
                  <SeveritySummary counts={detailData.failedBySeverity} />
                </DetailSection>

                <DetailSection title="Related targets">
                  {detailData.relatedTargets.length === 0 ? (
                    <p className={styles.subtle}>No related targets are visible in this scope.</p>
                  ) : (
                    <ul className={styles.referenceList}>
                      {detailData.relatedTargets.map((target) => (
                        <li key={target.id}>
                          {target.id ? (
                            <a className={styles.link} href={resourceDetailHref(target.id, detailScope)}>
                              {resourcesLabel(target.kind, target.namespace, target.name)}
                            </a>
                          ) : (
                            resourcesLabel(target.kind, target.namespace, target.name)
                          )}
                        </li>
                      ))}
                    </ul>
                  )}
                  {detailData.previewTruncated ? (
                    <div className={styles.subtle}>
                      Related target preview truncated. Use the Evaluations tab for full paginated rows.
                    </div>
                  ) : null}
                </DetailSection>
              </>
            ) : (
              <DetailSection
                title="Evaluations"
                action={<span className={styles.subtle}>{currentPage ? `${formatCount(currentPage.total)} visible` : EM_DASH}</span>}
              >
                {evaluations.error ? (
                  <ErrorState error={evaluations.error} onRetry={evaluations.reload} compact />
                ) : null}
                <DataTable
                  rows={evaluations.data?.items || []}
                  columns={evaluationColumns}
                  getRowId={(row) => row.id}
                  caption={`Resource-control evaluations for ${title}`}
                  sort={tableSort}
                  onSortChange={onSortChange}
                  loading={evaluations.loading}
                  emptyState={<EmptyState title="No evaluations observed" message="No resource-control evaluations are visible for this resource in the selected scope." />}
                />
                {currentPage ? (
                  <DataPagination
                    total={currentPage.total}
                    limit={currentPage.limit}
                    offset={offset}
                    onOffsetChange={setOffset}
                    onLimitChange={setLimit}
                    loading={evaluations.loading}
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

export default ResourceDetailPage;
