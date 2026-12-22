import React, { useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Spinner, useStyles2 } from '@grafana/ui';
import { apiClient } from '../../api/client';
import { ContainerObservationPage, Workload, WorkloadDetailResponse } from '../../api/types';
import { useLazyData } from '../../hooks/useLazyData';
import { EM_DASH, formatCount, formatDateTime } from '../../utils/format';
import { DataTable, DataTableColumn } from '../common/DataTable';
import { EmptyState } from '../common/EmptyState';
import { ErrorState } from '../common/ErrorState';
import { DataPagination } from '../common/Pagination';
import { DrilldownContext, mergeParams } from './shared';

type Props = DrilldownContext & {
  workload: Workload;
};

export function WorkloadExpanded({ workload, revision, baseParams, onConflict }: Props) {
  const styles = useStyles2(getStyles);
  const [offset, setOffset] = useState(0);
  const [limit, setLimit] = useState(50);
  const baseKey = JSON.stringify(baseParams);

  const detail = useLazyData<WorkloadDetailResponse>(
    `workload-detail|${revision}|${workload.id}|${baseKey}`,
    (signal) => apiClient.getWorkload(workload.id, mergeParams(baseParams, revision), { signal }),
    onConflict
  );

  const containers = useLazyData<ContainerObservationPage>(
    `workload-containers|${revision}|${workload.id}|${baseKey}|${offset}|${limit}`,
    (signal) =>
      apiClient.listContainers(
        workload.id,
        mergeParams(baseParams, revision, { limit, offset, sort: 'name', order: 'asc' }),
        { signal }
      ),
    onConflict
  );

  const columns: Array<DataTableColumn<ContainerObservationPage['items'][number]>> = [
    { key: 'name', header: 'Container', render: (row) => row.name },
    {
      key: 'class',
      header: 'Class',
      hideOnNarrow: true,
      render: (row) => row.containerClass ?? EM_DASH,
    },
    {
      key: 'image',
      header: 'Image',
      render: (row) => (
        <span title={row.imageReference ?? row.imageId ?? undefined}>
          {row.imageReference ?? row.imageId ?? EM_DASH}
        </span>
      ),
    },
    { key: 'outcome', header: 'Outcome', render: (row) => row.outcome },
    { key: 'association', header: 'Association', render: (row) => row.associationStatus },
    {
      key: 'findings',
      header: 'Findings',
      render: (row) =>
        row.findingCount === null ? (
          <span title="Finding count unavailable; not measured as zero.">{EM_DASH}</span>
        ) : (
          formatCount(row.findingCount)
        ),
    },
    {
      key: 'reason',
      header: 'Reason',
      hideOnNarrow: true,
      render: (row) => row.reason ?? EM_DASH,
    },
    {
      key: 'scan',
      header: 'Latest scan',
      hideOnNarrow: true,
      render: (row) => formatDateTime(row.lastScanAt),
    },
  ];

  const detailData = detail.data?.data;
  const page = containers.data;

  return (
    <div className={styles.container}>
      {detail.loading ? (
        <div className={styles.loading} role="status">
          <Spinner size="sm" /> Loading workload details…
        </div>
      ) : detail.error ? (
        <ErrorState error={detail.error} onRetry={detail.reload} compact />
      ) : detailData ? (
        <dl className={styles.facts}>
          <div>
            <dt>Association status</dt>
            <dd>{detailData.associationStatus}</dd>
          </div>
          <div>
            <dt>Images</dt>
            <dd>{detailData.imageCount}</dd>
          </div>
          <div>
            <dt>Containers</dt>
            <dd>{detailData.containerCount}</dd>
          </div>
          <div>
            <dt>Latest scan</dt>
            <dd>{formatDateTime(detailData.lastScanAt)}</dd>
          </div>
        </dl>
      ) : null}

      {detailData && detailData.reasons.length > 0 ? (
        <div className={styles.reasons}>
          <strong>Unresolved reasons:</strong>{' '}
          {detailData.reasons.map((reason, index) => (
            <span key={`${reason}-${index}`}>
              {index > 0 ? ', ' : ''}
              {reason}
            </span>
          ))}
        </div>
      ) : null}

      <h3 className={styles.subTitle}>Container observations</h3>
      {containers.error ? <ErrorState error={containers.error} onRetry={containers.reload} compact /> : null}
      <DataTable
        rows={page?.items || []}
        columns={columns}
        getRowId={(row) => row.id}
        loading={containers.loading}
        caption={`Container observations for ${workload.target.name}`}
        emptyState={
          <EmptyState
            compact
            title="No container records observed"
            message="No container observations are visible for this workload in the selected scope."
          />
        }
      />
      {page ? (
        <DataPagination
          total={page.total}
          limit={page.limit}
          offset={page.offset}
          onOffsetChange={setOffset}
          onLimitChange={(value) => {
            setLimit(value);
            setOffset(0);
          }}
          loading={containers.loading}
        />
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
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
  `,
  facts: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: ${theme.spacing(1)};
    margin: 0;

    dt {
      color: ${theme.colors.text.secondary};
      font-size: ${theme.typography.bodySmall.fontSize};
    }

    dd {
      margin: ${theme.spacing(0.25)} 0 0;
    }
  `,
  reasons: css`
    padding: ${theme.spacing(1)};
    border: 1px solid ${theme.colors.warning.border};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.warning.transparent};
    color: ${theme.colors.warning.text};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  subTitle: css`
    margin: ${theme.spacing(1)} 0 0;
    font-size: ${theme.typography.body.fontSize};
  `,
});
