import React, { useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Spinner, Tab, TabsBar, useStyles2 } from '@grafana/ui';
import { apiClient } from '../../api/client';
import { Advisory, AdvisoryDetailResponse, ImagePage, PackageVariantPage, WorkloadPage } from '../../api/types';
import { useLazyData } from '../../hooks/useLazyData';
import { EM_DASH, formatBoolean, formatDateTime, formatPercent, isSafeHttpsUrl, shortDigest } from '../../utils/format';
import { DataTable, DataTableColumn } from '../common/DataTable';
import { EmptyState } from '../common/EmptyState';
import { ErrorState } from '../common/ErrorState';
import { DataPagination } from '../common/Pagination';
import { SeverityBadge } from '../common/SeverityBadge';
import { DrilldownContext, FixBreakdown, PackageCell, SeveritySummary, TargetCell, mergeParams } from './shared';

type Props = DrilldownContext & {
  advisory: Advisory;
};

type SubTab = 'overview' | 'packages' | 'images' | 'workloads';

export function AdvisoryExpanded({ advisory, revision, baseParams, onConflict }: Props) {
  const styles = useStyles2(getStyles);
  const [activeTab, setActiveTab] = useState<SubTab>('overview');
  const baseKey = JSON.stringify(baseParams);
  const pageKey = `${baseKey}|${revision}|${activeTab}`;
  const [pageState, setPageState] = useState<{ key: string; offset: number; limit: number }>({
    key: pageKey,
    offset: 0,
    limit: 50,
  });
  const offset = pageState.key === pageKey ? pageState.offset : 0;
  const limit = pageState.key === pageKey ? pageState.limit : 50;
  const setOffset = (value: number) => setPageState({ key: pageKey, offset: Math.max(0, value), limit });
  const setLimit = (value: number) => setPageState({ key: pageKey, offset: 0, limit: value });

  const detail = useLazyData<AdvisoryDetailResponse>(
    activeTab === 'overview' ? `advisory|${revision}|${advisory.id}|${baseKey}` : '',
    (signal) => apiClient.getAdvisory(advisory.id, mergeParams(baseParams, revision), { signal }),
    onConflict
  );

  const packages = useLazyData<PackageVariantPage>(
    activeTab === 'packages' ? `packages|${revision}|${advisory.id}|${baseKey}|${offset}|${limit}` : '',
    (signal) =>
      apiClient.listAdvisoryPackages(
        advisory.id,
        mergeParams(baseParams, revision, { limit, offset, sort: 'name', order: 'asc' }),
        { signal }
      ),
    onConflict
  );

  const images = useLazyData<ImagePage>(
    activeTab === 'images' ? `advisory-images|${revision}|${advisory.id}|${baseKey}|${offset}|${limit}` : '',
    (signal) =>
      apiClient.listAdvisoryImages(
        advisory.id,
        mergeParams(baseParams, revision, { limit, offset, sort: 'critical', order: 'desc' }),
        { signal }
      ),
    onConflict
  );

  const workloads = useLazyData<WorkloadPage>(
    activeTab === 'workloads' ? `advisory-workloads|${revision}|${advisory.id}|${baseKey}|${offset}|${limit}` : '',
    (signal) =>
      apiClient.listAdvisoryWorkloads(
        advisory.id,
        mergeParams(baseParams, revision, { limit, offset, sort: 'critical', order: 'desc' }),
        { signal }
      ),
    onConflict
  );

  const packageColumns: Array<DataTableColumn<PackageVariantPage['items'][number]>> = [
    {
      key: 'package',
      header: 'Package',
      headerText: 'Package',
      render: (row) => <PackageCell pkg={row.package} />,
    },
    { key: 'severity', header: 'Severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    { key: 'images', header: 'Affected images', render: (row) => row.affectedImages },
    { key: 'workloads', header: 'Affected workloads', render: (row) => row.affectedWorkloads },
    { key: 'fixes', header: 'Fixes', render: (row) => <FixBreakdown fixes={row.fixes} /> },
  ];

  const imageColumns: Array<DataTableColumn<ImagePage['items'][number]>> = [
    {
      key: 'digest',
      header: 'Image digest',
      render: (row) => <span title={row.digest}>{shortDigest(row.digest)}</span>,
    },
    {
      key: 'tags',
      header: 'Visible tags',
      hideOnNarrow: true,
      render: (row) => (row.tags.length > 0 ? row.tags.join(', ') : EM_DASH),
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (row) => <SeveritySummary counts={row.counts.severity} />,
    },
    { key: 'workloads', header: 'Workloads', render: (row) => row.workloadCount },
    { key: 'scan', header: 'Latest scan', render: (row) => formatDateTime(row.lastScanAt) },
  ];

  const workloadColumns: Array<DataTableColumn<WorkloadPage['items'][number]>> = [
    {
      key: 'target',
      header: 'Workload',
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
      key: 'severity',
      header: 'Severity',
      render: (row) => <SeveritySummary counts={row.counts?.severity} />,
    },
    {
      key: 'association',
      header: 'Association',
      render: (row) => row.associationStatus,
    },
    {
      key: 'scan',
      header: 'Latest scan',
      hideOnNarrow: true,
      render: (row) => formatDateTime(row.lastScanAt),
    },
  ];

  return (
    <div className={styles.container}>
      <TabsBar>
        <Tab
          label="Overview"
          active={activeTab === 'overview'}
          onChangeTab={() => setActiveTab('overview')}
          data-testid={`advisory-tab-overview-${advisory.id}`}
        />
        <Tab label="Packages" active={activeTab === 'packages'} onChangeTab={() => setActiveTab('packages')} />
        <Tab label="Images" active={activeTab === 'images'} onChangeTab={() => setActiveTab('images')} />
        <Tab label="Workloads" active={activeTab === 'workloads'} onChangeTab={() => setActiveTab('workloads')} />
      </TabsBar>

      {activeTab === 'overview' ? (
        <div className={styles.detail} data-testid={`advisory-overview-${advisory.id}`}>
          {detail.loading ? (
            <div className={styles.loading} role="status">
              <Spinner size="sm" /> Loading advisory details…
            </div>
          ) : detail.error ? (
            <ErrorState error={detail.error} onRetry={detail.reload} compact />
          ) : detail.data ? (
            <>
              <p className={styles.description}>
                {detail.data.data.description || 'No description available for this advisory.'}
              </p>
              <dl className={styles.facts}>
                <div>
                  <dt>CVSS</dt>
                  <dd>
                    {detail.data.data.cvss
                      ? `${detail.data.data.cvss.baseScore} (${detail.data.data.cvss.version ?? 'version unknown'})`
                      : EM_DASH}
                    {detail.data.data.cvss?.vector ? (
                      <div className={styles.mono}>{detail.data.data.cvss.vector}</div>
                    ) : null}
                    {detail.data.data.cvss?.source ? (
                      <div className={styles.muted}>Source: {detail.data.data.cvss.source}</div>
                    ) : null}
                  </dd>
                </div>
                <div>
                  <dt>Aliases</dt>
                  <dd>{detail.data.data.aliases.length ? detail.data.data.aliases.join(', ') : 'None recorded'}</dd>
                </div>
                <div>
                  <dt>Related identifiers</dt>
                  <dd>
                    {detail.data.data.relatedIds.length ? detail.data.data.relatedIds.join(', ') : 'None recorded'}
                  </dd>
                </div>
                <div>
                  <dt>EPSS</dt>
                  <dd>
                    {detail.data.data.epss === null ? 'Not supplied' : formatPercent(detail.data.data.epss * 100)}
                  </dd>
                </div>
                <div>
                  <dt>Exploitable</dt>
                  <dd>
                    {formatBoolean(detail.data.data.exploitable, 'Yes', 'No') === EM_DASH
                      ? 'Unknown'
                      : formatBoolean(detail.data.data.exploitable, 'Yes', 'No')}
                  </dd>
                </div>
                <div>
                  <dt>Conflicting evidence</dt>
                  <dd>{detail.data.data.conflictingEvidence ? 'Yes' : 'No'}</dd>
                </div>
              </dl>
              <div>
                <h3 className={styles.subTitle}>References</h3>
                {detail.data.data.references.length === 0 ? (
                  <span className={styles.muted}>No safe external references.</span>
                ) : (
                  <ul className={styles.references}>
                    {detail.data.data.references.map((reference) => (
                      <li key={reference}>
                        {isSafeHttpsUrl(reference) ? (
                          <a href={reference} target="_blank" rel="noopener noreferrer">
                            {reference}
                          </a>
                        ) : (
                          <span>{reference}</span>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
              {detail.data.data.previewTruncated ? (
                <div className={styles.note}>
                  Preview truncated. The Packages, Images and Workloads tabs use paginated collection routes for full
                  lists.
                </div>
              ) : null}
            </>
          ) : null}
        </div>
      ) : null}

      {activeTab === 'packages' ? (
        <div className={styles.detail}>
          {packages.error ? <ErrorState error={packages.error} onRetry={packages.reload} compact /> : null}
          <DataTable
            rows={packages.data?.items || []}
            columns={packageColumns}
            getRowId={(row) => row.package.id}
            loading={packages.loading}
            caption={`Installed package variants for ${advisory.displayId}`}
            emptyState={
              <EmptyState
                compact
                title="No package variants"
                message="No visible package variant matches this advisory and scope."
              />
            }
          />
          {packages.data ? (
            <DataPagination
              total={packages.data.total}
              limit={packages.data.limit}
              offset={packages.data.offset}
              onOffsetChange={setOffset}
              onLimitChange={setLimit}
              loading={packages.loading}
            />
          ) : null}
        </div>
      ) : null}

      {activeTab === 'images' ? (
        <div className={styles.detail}>
          {images.error ? <ErrorState error={images.error} onRetry={images.reload} compact /> : null}
          <DataTable
            rows={images.data?.items || []}
            columns={imageColumns}
            getRowId={(row) => row.id}
            loading={images.loading}
            caption={`Affected images for ${advisory.displayId}`}
            emptyState={
              <EmptyState
                compact
                title="No affected images"
                message="No visible image matches this advisory and scope."
              />
            }
          />
          {images.data ? (
            <DataPagination
              total={images.data.total}
              limit={images.data.limit}
              offset={images.data.offset}
              onOffsetChange={setOffset}
              onLimitChange={setLimit}
              loading={images.loading}
            />
          ) : null}
        </div>
      ) : null}

      {activeTab === 'workloads' ? (
        <div className={styles.detail}>
          {workloads.error ? <ErrorState error={workloads.error} onRetry={workloads.reload} compact /> : null}
          <DataTable
            rows={workloads.data?.items || []}
            columns={workloadColumns}
            getRowId={(row) => row.id}
            loading={workloads.loading}
            caption={`Affected workloads for ${advisory.displayId}`}
            emptyState={
              <EmptyState
                compact
                title="No affected workloads"
                message="No visible workload matches this advisory and scope."
              />
            }
          />
          {workloads.data ? (
            <DataPagination
              total={workloads.data.total}
              limit={workloads.data.limit}
              offset={workloads.data.offset}
              onOffsetChange={setOffset}
              onLimitChange={setLimit}
              loading={workloads.loading}
            />
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1)};
  `,
  detail: css`
    padding-top: ${theme.spacing(1)};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1)};
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
  `,
  description: css`
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  `,
  facts: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: ${theme.spacing(1.5)};
    margin: 0;

    dt {
      color: ${theme.colors.text.secondary};
      font-size: ${theme.typography.bodySmall.fontSize};
    }

    dd {
      margin: ${theme.spacing(0.25)} 0 0;
      overflow-wrap: anywhere;
    }
  `,
  mono: css`
    font-family: ${theme.typography.fontFamilyMonospace};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  muted: css`
    color: ${theme.colors.text.secondary};
  `,
  subTitle: css`
    margin: 0 0 ${theme.spacing(0.5)};
    font-size: ${theme.typography.body.fontSize};
  `,
  references: css`
    margin: 0;
    padding-left: ${theme.spacing(2.5)};
    overflow-wrap: anywhere;
  `,
  note: css`
    padding: ${theme.spacing(1)};
    background: ${theme.colors.background.primary};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
});
