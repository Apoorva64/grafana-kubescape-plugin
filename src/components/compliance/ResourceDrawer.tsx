import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Spinner, useStyles2 } from '@grafana/ui';
import { apiClient } from '../../api/client';
import { Id, ResourceDetailResponse } from '../../api/types';
import { useLazyData } from '../../hooks/useLazyData';
import { EM_DASH, formatDateTime, formatPercent, resourcesLabel } from '../../utils/format';
import { Drawer } from '../common/Drawer';
import { ErrorState } from '../common/ErrorState';
import { SeveritySummary } from '../vulnerabilities/shared';

type Props = {
  resourceId: Id;
  revision: string;
  baseParams: Record<string, string | string[] | undefined>;
  onClose: () => void;
  onConflict: () => void;
};

export function ResourceDrawer({ resourceId, revision, baseParams, onClose, onConflict }: Props) {
  const styles = useStyles2(getStyles);
  const baseKey = JSON.stringify(baseParams);
  const detail = useLazyData<ResourceDetailResponse>(
    `resource|${revision}|${resourceId}|${baseKey}`,
    (signal) =>
      apiClient.getResource(
        resourceId,
        {
          namespace: Array.isArray(baseParams.namespace) ? baseParams.namespace : undefined,
          kind: Array.isArray(baseParams.kind) ? baseParams.kind : undefined,
          framework: typeof baseParams.framework === 'string' ? baseParams.framework : undefined,
          revision,
        },
        { signal }
      ),
    onConflict
  );

  const resource = detail.data?.data;
  const title = resource
    ? resourcesLabel(resource.target.kind, resource.target.namespace, resource.target.name)
    : `Resource ${resourceId}`;

  return (
    <Drawer title={title} onClose={onClose} size="md">
      {detail.loading ? (
        <div className={styles.loading} role="status">
          <Spinner size="md" /> Loading resource detail…
        </div>
      ) : detail.error ? (
        <ErrorState error={detail.error} onRetry={detail.reload} title="Could not load resource detail" />
      ) : resource ? (
        <div className={styles.content}>
          <dl className={styles.facts}>
            <div>
              <dt>Kind</dt>
              <dd>{resource.target.kind}</dd>
            </div>
            <div>
              <dt>Namespace</dt>
              <dd>{resource.target.namespace ?? 'Cluster-scoped'}</dd>
            </div>
            <div>
              <dt>Name</dt>
              <dd>{resource.target.name}</dd>
            </div>
            <div>
              <dt>API group / version</dt>
              <dd>
                {resource.target.apiGroup ?? EM_DASH} / {resource.target.apiVersion ?? EM_DASH}
              </dd>
            </div>
            <div>
              <dt>Status</dt>
              <dd>{resource.status}</dd>
            </div>
            <div>
              <dt>Observed pass rate</dt>
              <dd>{resource.observedPassPercent === null ? EM_DASH : formatPercent(resource.observedPassPercent)}</dd>
            </div>
            <div>
              <dt>Evidence state</dt>
              <dd>{resource.evidenceState}</dd>
            </div>
            <div>
              <dt>Latest scan</dt>
              <dd>{formatDateTime(resource.lastScanAt)}</dd>
            </div>
          </dl>

          <section>
            <h3 className={styles.sectionTitle}>Control evaluation counts</h3>
            <dl className={styles.counts}>
              <div>
                <dt>Passed</dt>
                <dd>{resource.controls.passed}</dd>
              </div>
              <div>
                <dt>Failed</dt>
                <dd>{resource.controls.failed}</dd>
              </div>
              <div>
                <dt>Skipped</dt>
                <dd>{resource.controls.skipped}</dd>
              </div>
              <div>
                <dt>Excepted</dt>
                <dd>{resource.controls.excepted}</dd>
              </div>
              <div>
                <dt>Other</dt>
                <dd>{resource.controls.other}</dd>
              </div>
              <div>
                <dt>Total</dt>
                <dd>{resource.controls.total}</dd>
              </div>
            </dl>
          </section>

          <section>
            <h3 className={styles.sectionTitle}>Failed controls by severity</h3>
            <div>
              <SeveritySummary counts={resource.failedBySeverity} />
            </div>
          </section>

          <section>
            <h3 className={styles.sectionTitle}>Related targets</h3>
            {resource.relatedTargets.length === 0 ? (
              <p className={styles.text}>No related targets are visible in this scope.</p>
            ) : (
              <ul className={styles.list}>
                {resource.relatedTargets.map((target) => (
                  <li key={target.id}>{resourcesLabel(target.kind, target.namespace, target.name)}</li>
                ))}
              </ul>
            )}
          </section>

          {resource.previewTruncated ? (
            <div className={styles.note}>
              Related target preview truncated. Use the Evaluations tab for full paginated rows.
            </div>
          ) : null}
        </div>
      ) : null}
    </Drawer>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
  `,
  content: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(2)};
  `,
  facts: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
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
  counts: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(90px, 1fr));
    gap: ${theme.spacing(1)};
    margin: 0;

    dt {
      color: ${theme.colors.text.secondary};
      font-size: ${theme.typography.bodySmall.fontSize};
    }

    dd {
      margin: ${theme.spacing(0.25)} 0 0;
      font-weight: ${theme.typography.fontWeightMedium};
    }
  `,
  sectionTitle: css`
    margin: 0 0 ${theme.spacing(0.75)};
    font-size: ${theme.typography.body.fontSize};
  `,
  text: css`
    margin: 0;
    color: ${theme.colors.text.secondary};
  `,
  list: css`
    margin: 0;
    padding-left: ${theme.spacing(2.5)};
  `,
  note: css`
    padding: ${theme.spacing(1)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
});
