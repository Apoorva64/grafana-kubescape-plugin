import React from 'react';
import { PluginPage } from '@grafana/runtime';
import { Spinner } from '@grafana/ui';
import { useParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import { Diagnostic } from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import {
  DetailFact,
  DetailFactGrid,
  DetailScope,
  DetailSection,
  NamespaceLink,
  detailHref,
  useDetailStyles,
  vulnerabilityPageNav,
  VulnerabilityDetailHeader,
  workloadDetailHref,
} from '../components/vulnerabilities/detailShared';
import { useLazyData } from '../hooks/useLazyData';
import { useVulnerabilityDetailRevision } from '../hooks/useVulnerabilityDetailRevision';
import { ROUTES } from '../constants';
import { EM_DASH, formatDateTime, resourcesLabel } from '../utils/format';

async function findDiagnostic(
  id: string,
  revision: string,
  scope: ReturnType<typeof useVulnerabilityDetailRevision>,
  signal: AbortSignal
): Promise<Diagnostic | null> {
  const limit = 200;
  for (let page = 0; page < 10; page++) {
    const offset = page * limit;
    const response = await apiClient.listDiagnostics(
      {
        ...scope.inventoryParams,
        revision,
        limit,
        offset,
        sort: 'observedAt',
        order: 'desc',
      },
      { signal }
    );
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

function DiagnosticDetailPage() {
  const styles = useDetailStyles();
  const params = useParams<{ id: string }>();
  const id = params.id || '';
  const scope = useVulnerabilityDetailRevision();
  const detailScope: DetailScope = { namespace: scope.namespaces, kind: scope.kinds };

  const diagnostic = useLazyData<Diagnostic | null>(
    scope.revision && id ? `diagnostic-detail|${scope.revision}|${id}|${scope.scopeKey}` : '',
    async (signal) => {
      if (!scope.revision) {
        return null;
      }
      return findDiagnostic(id, scope.revision, scope, signal);
    }
  );

  const data = diagnostic.data;
  const title = data ? `Diagnostic ${data.reason}` : `Diagnostic ${id}`;

  return (
    <PluginPage
      pageNav={vulnerabilityPageNav(detailScope, title, [
        { label: 'Diagnostics', href: detailHref(ROUTES.Vulnerabilities, detailScope, { tab: 'diagnostics' }) },
      ])}
      renderTitle={() => null}
    >
      <div className={styles.page}>
        <AppNav current="vulnerabilities" />
        <VulnerabilityDetailHeader
          backHref={detailHref(ROUTES.Vulnerabilities, detailScope)}
          title={title}
          meta={scope.meta}
          error={scope.error || (!scope.meta ? diagnostic.error : null)}
          loading={scope.loading}
          onReload={scope.refresh}
          subtitle={
            <>
              <span>Observation diagnostic record</span>
              {data?.observedAt ? <span>Observed: {formatDateTime(data.observedAt)}</span> : null}
              {scope.meta ? <span>Freshness: {scope.meta.scanAge}</span> : null}
            </>
          }
        />

        {!scope.revision ? (
          scope.loading ? (
            <div className={styles.loading} role="status">
              <Spinner size="md" /> Loading scoped vulnerability revision…
            </div>
          ) : null
        ) : diagnostic.error ? (
          <ErrorState error={diagnostic.error} onRetry={diagnostic.reload} title="Could not load diagnostic details" />
        ) : diagnostic.loading ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading diagnostic record…
          </div>
        ) : !data ? (
          <EmptyState
            title="Diagnostic not found"
            message="No visible diagnostic record matches this identifier in the selected scope."
          />
        ) : (
          <DetailSection title="Observation diagnostic">
            <DetailFactGrid>
              <DetailFact label="Outcome">{data.outcome}</DetailFact>
              <DetailFact label="Reason code">{data.reason}</DetailFact>
              <DetailFact label="Observed at">{formatDateTime(data.observedAt)}</DetailFact>
              <DetailFact label="Container">{data.containerName ?? EM_DASH}</DetailFact>
              <DetailFact label="Target">
                {data.target ? (
                  <a className={styles.link} href={workloadDetailHref(data.target.id, detailScope)}>
                    {resourcesLabel(data.target.kind, data.target.namespace, data.target.name)}
                  </a>
                ) : (
                  'Not attributed'
                )}
              </DetailFact>
              {data.target?.namespace ? (
                <DetailFact label="Namespace">
                  <NamespaceLink name={data.target.namespace} scope={detailScope} />
                </DetailFact>
              ) : null}
              <DetailFact label="Next step">{data.action ?? EM_DASH}</DetailFact>
              <DetailFact label="Record ID">
                <span className={styles.mono}>{data.id}</span>
              </DetailFact>
            </DetailFactGrid>
          </DetailSection>
        )}
      </div>
    </PluginPage>
  );
}

export default DiagnosticDetailPage;
