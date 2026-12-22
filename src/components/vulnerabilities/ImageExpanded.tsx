import React, { useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Spinner, useStyles2 } from '@grafana/ui';
import { apiClient } from '../../api/client';
import { FindingPage, Image, ImageDetailResponse, WorkloadPage } from '../../api/types';
import { useLazyData } from '../../hooks/useLazyData';
import { EM_DASH, formatDateTime } from '../../utils/format';
import { DataTable, DataTableColumn } from '../common/DataTable';
import { EmptyState } from '../common/EmptyState';
import { ErrorState } from '../common/ErrorState';
import { DataPagination } from '../common/Pagination';
import { SeverityBadge } from '../common/SeverityBadge';
import { DrilldownContext, PackageCell, SeveritySummary, TargetCell, mergeParams } from './shared';

type Props = DrilldownContext & {
  image: Image;
};

export function ImageExpanded({ image, revision, baseParams, onConflict }: Props) {
  const styles = useStyles2(getStyles);
  const baseKey = JSON.stringify(baseParams);
  const [findingsOffset, setFindingsOffset] = useState(0);
  const [findingsLimit, setFindingsLimit] = useState(50);
  const [workloadsOffset, setWorkloadsOffset] = useState(0);
  const [workloadsLimit, setWorkloadsLimit] = useState(50);

  const detail = useLazyData<ImageDetailResponse>(
    `image-detail|${revision}|${image.id}|${baseKey}`,
    (signal) => apiClient.getImage(image.id, mergeParams(baseParams, revision), { signal }),
    onConflict
  );

  const findings = useLazyData<FindingPage>(
    `image-findings|${revision}|${image.id}|${baseKey}|${findingsOffset}|${findingsLimit}`,
    (signal) =>
      apiClient.listFindings(
        mergeParams(baseParams, revision, {
          imageId: image.id,
          limit: findingsLimit,
          offset: findingsOffset,
          sort: 'severity',
          order: 'desc',
        }),
        { signal }
      ),
    onConflict
  );

  const workloads = useLazyData<WorkloadPage>(
    `image-workloads|${revision}|${image.id}|${baseKey}|${workloadsOffset}|${workloadsLimit}`,
    (signal) =>
      apiClient.listWorkloads(
        mergeParams(baseParams, revision, {
          imageId: image.id,
          limit: workloadsLimit,
          offset: workloadsOffset,
          sort: 'critical',
          order: 'desc',
        }),
        { signal }
      ),
    onConflict
  );

  const findingColumns: Array<DataTableColumn<FindingPage['items'][number]>> = [
    {
      key: 'advisory',
      header: 'Advisory',
      render: (row) => `${row.advisoryLabel} (${row.advisoryId})`,
    },
    { key: 'severity', header: 'Severity', render: (row) => <SeverityBadge severity={row.severity} /> },
    { key: 'package', header: 'Package', render: (row) => <PackageCell pkg={row.package} /> },
    {
      key: 'cvss',
      header: 'CVSS',
      render: (row) =>
        row.cvss ? `${row.cvss.baseScore}${row.cvss.version ? ` (${row.cvss.version})` : ''}` : EM_DASH,
    },
    {
      key: 'fix',
      header: 'Fix evidence',
      render: (row) => (row.fixable === null ? 'Unknown' : row.fixable ? 'Available' : 'Unavailable'),
    },
    {
      key: 'fixedVersions',
      header: 'Fixed versions',
      hideOnNarrow: true,
      render: (row) => (row.fixedVersions.length > 0 ? row.fixedVersions.join(', ') : EM_DASH),
    },
    {
      key: 'workloads',
      header: 'Workloads',
      render: (row) => row.affectedWorkloads,
    },
    {
      key: 'scan',
      header: 'Latest scan',
      hideOnNarrow: true,
      render: (row) => formatDateTime(row.lastScanAt),
    },
  ];

  const workloadColumns: Array<DataTableColumn<WorkloadPage['items'][number]>> = [
    { key: 'target', header: 'Workload', render: (row) => <TargetCell target={row.target} /> },
    { key: 'namespace', header: 'Namespace', render: (row) => row.target.namespace ?? EM_DASH },
    { key: 'containers', header: 'Containers', render: (row) => row.containerCount },
    { key: 'severity', header: 'Severity', render: (row) => <SeveritySummary counts={row.counts?.severity} /> },
    { key: 'association', header: 'Association', render: (row) => row.associationStatus },
  ];

  const detailData = detail.data?.data;

  return (
    <div className={styles.container}>
      {detail.loading ? (
        <div className={styles.loading} role="status">
          <Spinner size="sm" /> Loading image details…
        </div>
      ) : detail.error ? (
        <ErrorState error={detail.error} onRetry={detail.reload} compact />
      ) : detailData ? (
        <dl className={styles.facts}>
          <div>
            <dt>Digest</dt>
            <dd className={styles.mono}>{detailData.digest}</dd>
          </div>
          <div>
            <dt>Digest type</dt>
            <dd>{detailData.digestType}</dd>
          </div>
          <div>
            <dt>Platform</dt>
            <dd>{detailData.platform ?? EM_DASH}</dd>
          </div>
          <div>
            <dt>Scan ID</dt>
            <dd className={styles.mono}>{detailData.scanId ?? EM_DASH}</dd>
          </div>
        </dl>
      ) : null}

      <section aria-label="Package findings for this image">
        <h3 className={styles.subTitle}>Package findings</h3>
        {findings.error ? <ErrorState error={findings.error} onRetry={findings.reload} compact /> : null}
        <DataTable
          rows={findings.data?.items || []}
          columns={findingColumns}
          getRowId={(row) => row.id}
          loading={findings.loading}
          caption={`Package findings for image ${image.digest}`}
          emptyState={
            <EmptyState
              compact
              title="No package findings"
              message="No visible finding matches this image and scope. A verified zero-match scan is shown as zero, not unknown."
            />
          }
        />
        {findings.data ? (
          <DataPagination
            total={findings.data.total}
            limit={findings.data.limit}
            offset={findings.data.offset}
            onOffsetChange={setFindingsOffset}
            onLimitChange={(value) => {
              setFindingsLimit(value);
              setFindingsOffset(0);
            }}
            loading={findings.loading}
          />
        ) : null}
      </section>

      <section aria-label="Visible workload references for this image">
        <h3 className={styles.subTitle}>Visible workload references</h3>
        {workloads.error ? <ErrorState error={workloads.error} onRetry={workloads.reload} compact /> : null}
        <DataTable
          rows={workloads.data?.items || []}
          columns={workloadColumns}
          getRowId={(row) => row.id}
          loading={workloads.loading}
          caption={`Workloads referencing image ${image.digest}`}
          emptyState={
            <EmptyState
              compact
              title="No workload references"
              message="No visible workload references this image in the selected scope."
            />
          }
        />
        {workloads.data ? (
          <DataPagination
            total={workloads.data.total}
            limit={workloads.data.limit}
            offset={workloads.data.offset}
            onOffsetChange={setWorkloadsOffset}
            onLimitChange={(value) => {
              setWorkloadsLimit(value);
              setWorkloadsOffset(0);
            }}
            loading={workloads.loading}
          />
        ) : null}
      </section>
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
  `,
  facts: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: ${theme.spacing(1)};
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
  subTitle: css`
    margin: 0 0 ${theme.spacing(1)};
    font-size: ${theme.typography.body.fontSize};
  `,
});
