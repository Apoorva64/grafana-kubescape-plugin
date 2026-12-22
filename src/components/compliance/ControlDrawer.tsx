import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Spinner, useStyles2 } from '@grafana/ui';
import { apiClient } from '../../api/client';
import { ControlDetailResponse, Id } from '../../api/types';
import { useLazyData } from '../../hooks/useLazyData';
import { EM_DASH, formatPercent, isSafeHttpsUrl } from '../../utils/format';
import { Drawer } from '../common/Drawer';
import { ErrorState } from '../common/ErrorState';
import { SeverityBadge } from '../common/SeverityBadge';

type Props = {
  controlId: Id;
  revision: string;
  baseParams: Record<string, string | string[] | undefined>;
  onClose: () => void;
  onConflict: () => void;
};

export function ControlDrawer({ controlId, revision, baseParams, onClose, onConflict }: Props) {
  const styles = useStyles2(getStyles);
  const baseKey = JSON.stringify(baseParams);
  const detail = useLazyData<ControlDetailResponse>(
    `control|${revision}|${controlId}|${baseKey}`,
    (signal) =>
      apiClient.getControl(
        controlId,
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

  const control = detail.data?.data;

  return (
    <Drawer title={`Control ${controlId}`} onClose={onClose} size="md">
      {detail.loading ? (
        <div className={styles.loading} role="status">
          <Spinner size="md" /> Loading control detail…
        </div>
      ) : detail.error ? (
        <ErrorState error={detail.error} onRetry={detail.reload} title="Could not load control detail" />
      ) : control ? (
        <div className={styles.content}>
          <div>
            <h2 className={styles.name}>{control.name}</h2>
            <div className={styles.badges}>
              <SeverityBadge severity={control.severity} />
              <span>Status: {control.status}</span>
              <span>
                Observed compliance: {control.observedScore === null ? EM_DASH : formatPercent(control.observedScore)}
              </span>
            </div>
          </div>

          <section>
            <h3 className={styles.sectionTitle}>Resource results</h3>
            <dl className={styles.counts}>
              <div>
                <dt>Passed</dt>
                <dd>{control.resources.passed}</dd>
              </div>
              <div>
                <dt>Failed</dt>
                <dd>{control.resources.failed}</dd>
              </div>
              <div>
                <dt>Skipped</dt>
                <dd>{control.resources.skipped}</dd>
              </div>
              <div>
                <dt>Excepted</dt>
                <dd>{control.resources.excepted}</dd>
              </div>
              <div>
                <dt>Other</dt>
                <dd>{control.resources.other}</dd>
              </div>
              <div>
                <dt>Total</dt>
                <dd>{control.resources.total}</dd>
              </div>
            </dl>
          </section>

          <section>
            <h3 className={styles.sectionTitle}>Definition</h3>
            <p className={styles.text}>{control.description || 'No description is available for this control.'}</p>
            <div className={styles.meta}>Name source: {control.nameSource}</div>
            <div className={styles.meta}>
              Framework membership:{' '}
              {control.frameworkIds.length ? control.frameworkIds.join(', ') : 'No catalog membership'}
            </div>
          </section>

          <section>
            <h3 className={styles.sectionTitle}>Remediation summary</h3>
            <p className={styles.text}>
              {control.remediationSummary || 'No reviewed remediation summary is available.'}
            </p>
          </section>

          <section>
            <h3 className={styles.sectionTitle}>Documentation</h3>
            {control.references.length === 0 ? (
              <p className={styles.text}>No external documentation references are available.</p>
            ) : (
              <ul className={styles.references}>
                {control.references.map((reference) => (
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
          </section>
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
  name: css`
    margin: 0 0 ${theme.spacing(0.75)};
    font-size: ${theme.typography.h4.fontSize};
  `,
  badges: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(1)};
    align-items: center;
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  sectionTitle: css`
    margin: 0 0 ${theme.spacing(0.75)};
    font-size: ${theme.typography.body.fontSize};
  `,
  text: css`
    margin: 0;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  `,
  meta: css`
    margin-top: ${theme.spacing(0.5)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    overflow-wrap: anywhere;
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
  references: css`
    margin: 0;
    padding-left: ${theme.spacing(2.5)};
    overflow-wrap: anywhere;
  `,
});
