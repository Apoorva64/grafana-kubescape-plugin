import React, { useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Alert, Button, Spinner, useStyles2 } from '@grafana/ui';
import { apiClient } from '../../api/client';
import { Evaluation, EvidencePage } from '../../api/types';
import { useLazyData } from '../../hooks/useLazyData';
import { EM_DASH, resourcesLabel } from '../../utils/format';
import { Drawer } from '../common/Drawer';
import { EmptyState } from '../common/EmptyState';
import { ErrorState } from '../common/ErrorState';
import { DataPagination } from '../common/Pagination';
import { SeverityBadge } from '../common/SeverityBadge';

type Props = {
  evaluation: Evaluation;
  revision: string;
  baseParams: Record<string, string | string[] | undefined>;
  onClose: () => void;
  onConflict: () => void;
};

function evidenceStateMessage(state: Evaluation['evidenceState']): string {
  switch (state) {
    case 'pending':
      return 'Evidence is pending background retrieval. The evaluation summary remains available; refresh this view after a short delay.';
    case 'unavailable':
      return 'Evidence is unavailable for this evaluation. The evaluation summary remains authoritative.';
    case 'withheld':
      return 'Details withheld. The sanitizer could not prove that the evidence fields are safe to display.';
    case 'disabled':
      return 'Evidence collection is disabled in this deployment profile. Catalog guidance remains available.';
    case 'ready':
    default:
      return 'Evidence is ready.';
  }
}

function CopyGuidanceButton({ guidance }: { guidance: string }) {
  const [copied, setCopied] = useState(false);
  const onClick = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(guidance);
        setCopied(true);
      }
    } catch {
      // Clipboard access is optional in restricted browser contexts.
    }
  };
  return (
    <Button type="button" size="sm" variant="secondary" onClick={onClick}>
      {copied ? 'Copied' : 'Copy remediation'}
    </Button>
  );
}

export function EvidenceDrawer({ evaluation, revision, baseParams, onClose, onConflict }: Props) {
  const styles = useStyles2(getStyles);
  const [offset, setOffset] = useState(0);
  const [limit, setLimit] = useState(50);
  const baseKey = JSON.stringify(baseParams);
  const isReady = evaluation.evidenceState === 'ready';

  const evidence = useLazyData<EvidencePage>(
    isReady ? `evidence|${revision}|${evaluation.id}|${baseKey}|${offset}|${limit}` : '',
    (signal) =>
      apiClient.listEvidence(
        evaluation.id,
        {
          namespace: Array.isArray(baseParams.namespace) ? baseParams.namespace : undefined,
          kind: Array.isArray(baseParams.kind) ? baseParams.kind : undefined,
          framework: typeof baseParams.framework === 'string' ? baseParams.framework : undefined,
          revision,
          limit,
          offset,
          sort: 'ruleName',
          order: 'asc',
        },
        { signal }
      ),
    onConflict
  );

  const page = evidence.data;
  const resourceLabel = resourcesLabel(
    evaluation.resource.kind,
    evaluation.resource.namespace,
    evaluation.resource.name
  );

  return (
    <Drawer
      title={`Evidence for evaluation ${evaluation.id}`}
      subtitle={
        <span>
          {evaluation.controlId} · {resourceLabel}
        </span>
      }
      onClose={onClose}
      size="md"
    >
      <div className={styles.content}>
        <div className={styles.summaryRow}>
          <SeverityBadge severity={evaluation.severity} />
          <span>Status: {evaluation.status}</span>
          <span>Evidence state: {evaluation.evidenceState}</span>
          {evaluation.subStatus ? <span>Sub-status: {evaluation.subStatus}</span> : null}
        </div>

        {!isReady ? (
          <Alert
            severity={evaluation.evidenceState === 'withheld' ? 'warning' : 'info'}
            title={
              evaluation.evidenceState === 'withheld'
                ? 'Details withheld'
                : evaluation.evidenceState === 'pending'
                  ? 'Evidence pending'
                  : evaluation.evidenceState === 'disabled'
                    ? 'Evidence disabled'
                    : 'Evidence unavailable'
            }
          >
            {evidenceStateMessage(evaluation.evidenceState)}
          </Alert>
        ) : null}

        {isReady ? (
          <>
            <div className={styles.readyNote} role="status">
              {evidenceStateMessage('ready')} Sanitized rule paths and reviewed guidance are shown below.
            </div>
            {evidence.error ? (
              <ErrorState error={evidence.error} onRetry={evidence.reload} compact title="Could not load evidence" />
            ) : null}
            {evidence.loading ? (
              <div className={styles.loading} role="status">
                <Spinner size="sm" /> Loading sanitized evidence…
              </div>
            ) : null}
            {!evidence.loading && !evidence.error && page && page.items.length === 0 ? (
              <EmptyState
                compact
                title="No sanitized rule paths"
                message="No sanitized rule paths were recorded for this evaluation."
              />
            ) : null}
            {page && page.items.length > 0 ? (
              <ul className={styles.evidenceList}>
                {page.items.map((item) => (
                  <li key={item.id} className={styles.evidenceItem}>
                    {item.withheld ? (
                      <Alert severity="warning" title="Details withheld">
                        Details withheld. This evidence entry could not be verified as safe to display.
                      </Alert>
                    ) : (
                      <>
                        <div className={styles.evidenceHeader}>
                          <strong>{item.ruleName || 'Rule path'}</strong>
                          <span className={styles.muted}>Source: {item.source}</span>
                        </div>
                        <dl className={styles.paths}>
                          <div>
                            <dt>Failed path</dt>
                            <dd>{item.failedPath ?? EM_DASH}</dd>
                          </div>
                          <div>
                            <dt>Fix path</dt>
                            <dd>{item.fixPath ?? EM_DASH}</dd>
                          </div>
                        </dl>
                        {item.guidance ? (
                          <div className={styles.guidance}>
                            <div className={styles.guidanceText}>{item.guidance}</div>
                            <CopyGuidanceButton guidance={item.guidance} />
                          </div>
                        ) : null}
                      </>
                    )}
                  </li>
                ))}
              </ul>
            ) : null}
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
                loading={evidence.loading}
              />
            ) : null}
          </>
        ) : null}
      </div>
    </Drawer>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  content: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
  `,
  summaryRow: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
  `,
  readyNote: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  evidenceList: css`
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
  `,
  evidenceItem: css`
    padding: ${theme.spacing(1.5)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1)};
  `,
  evidenceHeader: css`
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  muted: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  paths: css`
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
      font-family: ${theme.typography.fontFamilyMonospace};
      font-size: ${theme.typography.bodySmall.fontSize};
      overflow-wrap: anywhere;
    }
  `,
  guidance: css`
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  guidanceText: css`
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    flex: 1 1 220px;
  `,
});
