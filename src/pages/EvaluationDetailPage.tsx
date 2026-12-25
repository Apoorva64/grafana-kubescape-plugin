import React, { useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { PluginPage } from '@grafana/runtime';
import { Alert, Button, Spinner, useStyles2 } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import { Evaluation, EvidencePage } from '../api/types';
import { AppNav } from '../components/common/AppNav';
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
import { ROUTES } from '../constants';
import { EM_DASH, formatDateTime, resourcesLabel } from '../utils/format';

function evidenceStateMessage(state: Evaluation['evidenceState']): string {
  switch (state) {
    case 'pending':
      return 'Evidence is pending background retrieval. The evaluation summary remains available; refresh this view after a short delay.';
    case 'unavailable':
      return 'Evidence is unavailable for this evaluation. The evaluation summary remains authoritative. Catalog guidance is shown below when available.';
    case 'withheld':
      return 'Details withheld. The sanitizer could not prove that some evidence fields are safe to display. Catalog guidance and withheld markers are shown below.';
    case 'disabled':
      return 'Evidence collection is disabled in this deployment profile. Catalog guidance remains available below.';
    case 'ready':
    default:
      return 'Evidence is ready.';
  }
}

async function findEvaluation(
  id: string,
  scope: ReturnType<typeof useComplianceDetailRevision>,
  revision: string,
  signal: AbortSignal
): Promise<Evaluation | null> {
  const limit = 200;
  const base = {
    namespace: scope.namespaces.length ? scope.namespaces : undefined,
    kind: scope.kinds.length ? scope.kinds : undefined,
    framework: scope.framework || undefined,
    revision,
    search: id,
    limit,
    sort: 'severity' as const,
    order: 'desc' as const,
  };
  for (let page = 0; page < 10; page++) {
    const offset = page * limit;
    const response = await apiClient.listEvaluations({ ...base, offset }, { signal });
    const match = response.items.find((item) => item.id === id);
    if (match) {
      return match;
    }
    if (offset + response.items.length >= response.total || response.items.length === 0) {
      break;
    }
  }
  return null;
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

function EvaluationDetailPage() {
  const styles = useDetailStyles();
  const evidenceStyles = useStyles2(getEvidenceStyles);
  const params = useParams<{ id: string }>();
  const id = params.id || '';
  const scope = useComplianceDetailRevision();
  const detailScope: ComplianceDetailScope = {
    namespace: scope.namespaces,
    kind: scope.kinds,
    framework: scope.framework || undefined,
  };
  const pageKey = `${scope.revision || ''}|${id}|${scope.scopeKey}`;
  const [pageState, setPageState] = useState<{ key: string; offset: number; limit: number }>({
    key: pageKey,
    offset: 0,
    limit: 50,
  });
  const offset = pageState.key === pageKey ? pageState.offset : 0;
  const limit = pageState.key === pageKey ? pageState.limit : 50;
  const setOffset = (value: number) => setPageState({ key: pageKey, offset: Math.max(0, value), limit });
  const setLimit = (value: number) => setPageState({ key: pageKey, offset: 0, limit: value });
  const baseParams = {
    namespace: scope.namespaces.length ? scope.namespaces : undefined,
    kind: scope.kinds.length ? scope.kinds : undefined,
    framework: scope.framework || undefined,
    revision: scope.revision || undefined,
  };

  const evaluation = useLazyData<Evaluation | null>(
    scope.revision && id ? `evaluation-detail|${scope.revision}|${id}|${scope.scopeKey}` : '',
    async (signal) => {
      if (!scope.revision) {
        return null;
      }
      return findEvaluation(id, scope, scope.revision, signal);
    },
    scope.reportConflict
  );

  const data = evaluation.data;
  const isReady = data?.evidenceState === 'ready';
  const evidence = useLazyData<EvidencePage>(
    data && scope.revision && id
      ? `evaluation-evidence|${scope.revision}|${id}|${scope.scopeKey}|${offset}|${limit}`
      : '',
    (signal) =>
      apiClient.listEvidence(
        id,
        { ...baseParams, limit, offset, sort: 'ruleName', order: 'asc' },
        { signal }
      ),
    scope.reportConflict
  );

  const title = data ? `Evaluation ${data.controlId}` : `Evaluation ${id}`;
  const page = evidence.data;

  return (
    <PluginPage
      pageNav={compliancePageNav(detailScope, title, [
        { label: 'Evaluations', href: complianceHref(ROUTES.Compliance, detailScope, { tab: 'evaluations' }) },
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
          error={scope.error || (!scope.meta ? evaluation.error : null)}
          loading={scope.loading}
          onReload={scope.refresh}
          subtitle={
            <>
              <span>Resource-control evaluation</span>
              {data ? (
                <span>{resourcesLabel(data.resource.kind, data.resource.namespace, data.resource.name)}</span>
              ) : null}
              {scope.meta ? <span>Freshness: {scope.meta.scanAge}</span> : null}
            </>
          }
          badges={
            data ? (
              <>
                <SeverityBadge severity={data.severity} />
                <span className={styles.subtle}>Status: {data.status}</span>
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
        ) : evaluation.error ? (
          <ErrorState error={evaluation.error} onRetry={evaluation.reload} title="Could not load evaluation details" />
        ) : evaluation.loading ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading evaluation record…
          </div>
        ) : !data ? (
          <EmptyState
            title="Evaluation not found"
            message="No visible resource-control evaluation matches this identifier in the selected scope."
          />
        ) : (
          <>
            <DetailSection title="Evaluation summary">
              <DetailFactGrid>
                <DetailFact label="Evaluation ID">
                  <span className={styles.mono}>{data.id}</span>
                </DetailFact>
                <DetailFact label="Control">
                  <a className={styles.link} href={controlDetailHref(data.controlId, detailScope)}>
                    {data.controlId}
                  </a>
                </DetailFact>
                <DetailFact label="Resource">
                  {data.resource.id ? (
                    <a className={styles.link} href={resourceDetailHref(data.resource.id, detailScope)}>
                      {resourcesLabel(data.resource.kind, data.resource.namespace, data.resource.name)}
                    </a>
                  ) : (
                    resourcesLabel(data.resource.kind, data.resource.namespace, data.resource.name)
                  )}
                </DetailFact>
                {data.resource.namespace ? (
                  <DetailFact label="Namespace">
                    <ComplianceNamespaceLink
                      name={data.resource.namespace}
                      scope={{
                        namespace: [data.resource.namespace],
                        kind: scope.kinds.length ? scope.kinds : undefined,
                        framework: scope.framework || undefined,
                      }}
                    />
                  </DetailFact>
                ) : null}
                <DetailFact label="Status">{data.status}</DetailFact>
                <DetailFact label="Severity">
                  <SeverityBadge severity={data.severity} />
                </DetailFact>
                <DetailFact label="Sub-status">{data.subStatus ?? EM_DASH}</DetailFact>
                <DetailFact label="Evidence state">{data.evidenceState}</DetailFact>
                <DetailFact label="Last scan">{formatDateTime(data.lastScanAt)}</DetailFact>
              </DetailFactGrid>
            </DetailSection>

            <DetailSection
              title="Evidence"
              action={
                page ? (
                  <span className={styles.subtle}>{page.total} evidence record{page.total === 1 ? '' : 's'}</span>
                ) : undefined
              }
            >
              {!isReady ? (
                <Alert
                  severity={data.evidenceState === 'withheld' ? 'warning' : 'info'}
                  title={
                    data.evidenceState === 'withheld'
                      ? 'Details withheld'
                      : data.evidenceState === 'pending'
                        ? 'Evidence pending'
                        : data.evidenceState === 'disabled'
                          ? 'Evidence disabled'
                          : 'Evidence unavailable'
                  }
                >
                  {evidenceStateMessage(data.evidenceState)}
                </Alert>
              ) : (
                <div className={evidenceStyles.readyNote} role="status">
                  {evidenceStateMessage('ready')} Sanitized rule paths and reviewed guidance are shown below.
                </div>
              )}
              {evidence.error ? (
                <ErrorState error={evidence.error} onRetry={evidence.reload} compact title="Could not load evidence" />
              ) : null}
              {evidence.loading ? (
                <div className={evidenceStyles.loading} role="status">
                  <Spinner size="sm" /> Loading sanitized evidence…
                </div>
              ) : null}
              {!evidence.loading && !evidence.error && page && page.items.length === 0 ? (
                <EmptyState
                  compact
                  title={isReady ? 'No sanitized rule paths' : 'No additional evidence records'}
                  message={
                    isReady
                      ? 'No sanitized rule paths were recorded for this evaluation.'
                      : 'No catalog guidance or sanitized rule paths are available for this evaluation state.'
                  }
                />
              ) : null}
              {page && page.items.length > 0 ? (
                <ul className={evidenceStyles.evidenceList}>
                  {page.items.map((item) => (
                    <li key={item.id} className={evidenceStyles.evidenceItem}>
                      {item.withheld ? (
                        <Alert severity="warning" title="Evidence entry withheld">
                          This evidence entry could not be verified as safe to display.
                        </Alert>
                      ) : (
                        <>
                          <div className={evidenceStyles.evidenceHeader}>
                            <strong>{item.ruleName || 'Rule path'}</strong>
                            <span className={evidenceStyles.muted}>Source: {item.source}</span>
                          </div>
                          <dl className={evidenceStyles.paths}>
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
                            <div className={evidenceStyles.guidance}>
                              <div className={evidenceStyles.guidanceText}>{item.guidance}</div>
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
                  offset={offset}
                  onOffsetChange={setOffset}
                  onLimitChange={setLimit}
                  loading={evidence.loading}
                />
              ) : null}
            </DetailSection>
          </>
        )}
      </div>
    </PluginPage>
  );
}

const getEvidenceStyles = (theme: GrafanaTheme2) => ({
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

export default EvaluationDetailPage;
