import React, { useState } from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner, Tab, TabsBar } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import { ControlDetailResponse, EvaluationPage } from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { DataTable, DataTableColumn, SortState } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { DataPagination } from '../components/common/Pagination';
import { SeverityBadge } from '../components/common/SeverityBadge';
import {
  ComplianceDetailScope,
  complianceBaseHref,
  complianceHref,
  compliancePageNav,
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
import { useComplianceDetailRevision } from '../hooks/useComplianceDetailRevision';
import { useLazyData } from '../hooks/useLazyData';
import { useTableSort } from '../hooks/useTableSort';
import { ROUTES } from '../constants';
import { EM_DASH, formatCount, formatDateTime, formatPercent, isSafeHttpsUrl, resourcesLabel } from '../utils/format';

type DetailTab = 'overview' | 'evaluations';
const TABS: DetailTab[] = ['overview', 'evaluations'];
const TAB_LABELS: Record<DetailTab, string> = {
  overview: 'Overview',
  evaluations: 'Evaluations',
};
const SORT_DEFAULTS: Partial<Record<DetailTab, SortState>> = {
  evaluations: { field: 'severity', order: 'desc' },
};

function ControlDetailPage() {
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

  const detail = useLazyData<ControlDetailResponse>(
    scope.revision && id ? `control-detail|${scope.revision}|${id}|${scope.scopeKey}` : '',
    (signal) => apiClient.getControl(id, baseParams, { signal }),
    scope.reportConflict
  );

  const evaluations = useLazyData<EvaluationPage>(
    activeTab === 'evaluations' && scope.revision != null
      ? `control-evaluations|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}|${tableSort.field}|${tableSort.order}`
      : '',
    (signal) =>
      apiClient.listEvaluations(
        {
          ...baseParams,
          controlId: id,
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
  const title = detailData?.name || `Control ${id}`;
  const currentPage = activeTab === 'evaluations' ? evaluations.data : null;

  const evaluationColumns: Array<DataTableColumn<EvaluationPage['items'][number]>> = [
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
        { label: 'Controls', href: complianceHref(ROUTES.Compliance, detailScope, { tab: 'controls' }) },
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
              <span>Control {id}</span>
              {detailData ? <span>Framework membership: {detailData.frameworkIds.length ? detailData.frameworkIds.join(', ') : 'No catalog membership'}</span> : null}
              {scope.meta ? <span>Freshness: {scope.meta.scanAge}</span> : null}
            </>
          }
          badges={
            detailData ? (
              <>
                <SeverityBadge severity={detailData.severity} />
                <span className={styles.subtle}>Status: {detailData.status}</span>
              </>
            ) : null
          }
        />

        {!scope.revision ? (
          scope.loading ? (
            <div className={styles.loading} role="status">
              <Spinner size="md" /> Loading scoped compliance revision…
            </div>
          ) : null
        ) : detail.error ? (
          <ErrorState error={detail.error} onRetry={detail.reload} title="Could not load control details" />
        ) : !detailData ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading control details…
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
                    data-testid={`control-detail-tab-${tab}`}
                  />
                ))}
              </TabsBar>
            </div>

            {activeTab === 'overview' ? (
              <>
                <DetailSection title="Control summary">
                  <DetailFactGrid>
                    <DetailFact label="Control ID">
                      <span className={styles.mono}>{detailData.id}</span>
                    </DetailFact>
                    <DetailFact label="Severity">
                      <SeverityBadge severity={detailData.severity} />
                    </DetailFact>
                    <DetailFact label="Status">{detailData.status}</DetailFact>
                    <DetailFact label="Observed compliance">
                      {detailData.observedScore === null ? EM_DASH : formatPercent(detailData.observedScore)}
                    </DetailFact>
                    <DetailFact label="Name source">{detailData.nameSource}</DetailFact>
                    <DetailFact label="Framework membership">
                      {detailData.frameworkIds.length ? detailData.frameworkIds.join(', ') : 'No catalog membership'}
                    </DetailFact>
                  </DetailFactGrid>
                </DetailSection>

                <DetailSection title="Resource results">
                  <DetailFactGrid>
                    <DetailFact label="Passed">{detailData.resources.passed}</DetailFact>
                    <DetailFact label="Failed">{detailData.resources.failed}</DetailFact>
                    <DetailFact label="Skipped">{detailData.resources.skipped}</DetailFact>
                    <DetailFact label="Excepted">{detailData.resources.excepted}</DetailFact>
                    <DetailFact label="Other">{detailData.resources.other}</DetailFact>
                    <DetailFact label="Total">{detailData.resources.total}</DetailFact>
                  </DetailFactGrid>
                </DetailSection>

                <DetailSection title="Definition">
                  <p className={styles.description}>
                    {detailData.description || 'No description is available for this control.'}
                  </p>
                </DetailSection>

                <DetailSection title="Remediation summary">
                  <p className={styles.description}>
                    {detailData.remediationSummary || 'No reviewed remediation summary is available.'}
                  </p>
                </DetailSection>

                <DetailSection title="Documentation">
                  {detailData.references.length === 0 ? (
                    <p className={styles.subtle}>No external documentation references are available.</p>
                  ) : (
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
                  )}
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
                  emptyState={<EmptyState title="No evaluations observed" message="No resource-control evaluations are visible for this control in the selected scope." />}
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

export default ControlDetailPage;
