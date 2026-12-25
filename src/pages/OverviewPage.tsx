import React, { useCallback, useMemo } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { PluginPage } from '@grafana/runtime';
import { useStyles2, useTheme2 } from '@grafana/ui';
import { useSearchParams } from 'react-router-dom';
import { apiClient } from '../api/client';
import { ComplianceSummary, VulnerabilitySummary } from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { Breadcrumbs } from '../components/common/Breadcrumbs';
import { MetaHeader } from '../components/common/MetaHeader';
import { ScopeBar } from '../components/common/ScopeBar';
import { StatusBanner } from '../components/common/StatusBanner';
import { ComplianceOverview } from '../components/compliance/ComplianceOverview';
import { OverviewPanel } from '../components/vulnerabilities/OverviewPanel';
import { useFilterChoices } from '../hooks/useFilterChoices';
import { useRevisionedData } from '../hooks/useRevisionedData';
import { ROUTES } from '../constants';
import { formatDateTime } from '../utils/format';
import { prefixRoute } from '../utils/utils.routing';
import { compactParams, keyFromParams, parseListParam, updateSearchParams } from '../utils/urlState';

function OverviewPage() {
  const styles = useStyles2(getStyles);
  const theme = useTheme2();
  const [searchParams, setSearchParams] = useSearchParams();
  const { namespaceChoices, kindChoices, loading: choicesLoading } = useFilterChoices('overview');

  const namespaces = parseListParam(searchParams, 'namespace', 50);
  const kinds = parseListParam(searchParams, 'kind', 50);
  const namespaceParam = namespaces.length ? namespaces : undefined;
  const kindParam = kinds.length ? kinds : undefined;
  const inventoryParams = useMemo(
    () => compactParams({ namespace: namespaceParam, kind: kindParam }),
    [namespaceParam, kindParam]
  );
  const scopeKey = keyFromParams(inventoryParams);

  const updateParams = useCallback(
    (updates: Record<string, string | string[] | null | undefined>) => {
      setSearchParams(updateSearchParams(searchParams, updates), { replace: true });
    },
    [searchParams, setSearchParams]
  );

  const loadVulnerabilitySummary = useCallback(
    (revision: string | undefined, signal: AbortSignal) =>
      apiClient.getVulnerabilitySummary({ namespace: namespaceParam, kind: kindParam, revision }, { signal }),
    [namespaceParam, kindParam]
  );
  const loadComplianceSummary = useCallback(
    (revision: string | undefined, signal: AbortSignal) =>
      apiClient.getComplianceSummary({ namespace: namespaceParam, kind: kindParam, revision }, { signal }),
    [namespaceParam, kindParam]
  );

  const vulnerabilities = useRevisionedData<VulnerabilitySummary, never>({
    scopeKey: `vulnerabilities|${scopeKey}`,
    loadSummary: loadVulnerabilitySummary,
  });
  const compliance = useRevisionedData<ComplianceSummary, never>({
    scopeKey: `compliance|${scopeKey}`,
    loadSummary: loadComplianceSummary,
  });

  const refreshAll = useCallback(() => {
    vulnerabilities.refresh();
    compliance.refresh();
  }, [vulnerabilities, compliance]);

  const clusterName = vulnerabilities.summary?.clusterName ?? compliance.summary?.clusterName ?? 'Unnamed cluster';
  const headerMeta = vulnerabilities.meta ?? compliance.meta ?? null;
  const loading = vulnerabilities.summaryLoading || compliance.summaryLoading;

  return (
    <PluginPage>
      <div className={styles.page}>
        <AppNav current="overview" />
        <Breadcrumbs
          items={[
            { label: 'Kubescape Security', href: prefixRoute(ROUTES.Overview) },
            { label: 'Overview' },
          ]}
        />
        <MetaHeader
          meta={headerMeta}
          clusterName={clusterName}
          selectedNamespaces={namespaces}
          selectedKinds={kinds}
        />

        <ScopeBar
          domain="vulnerabilities"
          scopeLabel="Overview"
          namespaceChoices={namespaceChoices}
          kindChoices={kindChoices}
          choicesLoading={choicesLoading}
          namespaces={namespaces}
          kinds={kinds}
          onNamespacesChange={(values) => updateParams({ namespace: values })}
          onKindsChange={(values) => updateParams({ kind: values })}
          onRefresh={refreshAll}
          refreshing={loading}
        />

        <section className={styles.section} aria-label="Vulnerability overview statistics">
          <div className={styles.sectionHeader}>
            <div>
              <h2 className={styles.sectionTitle}>Vulnerabilities</h2>
              <div className={styles.sectionSubtitle}>
                Container image findings, severity distribution, fixes and observed scan coverage.
              </div>
            </div>
            <a className={styles.sectionLink} href={prefixRoute(ROUTES.Vulnerabilities)}>
              Open vulnerabilities
            </a>
          </div>
          <StatusBanner
            meta={vulnerabilities.meta}
            error={vulnerabilities.summaryError}
            loading={vulnerabilities.summaryLoading}
            onReload={vulnerabilities.refresh}
          />
          <OverviewPanel summary={vulnerabilities.summary} loading={vulnerabilities.summaryLoading} />
        </section>

        <section className={styles.section} aria-label="Compliance overview statistics">
          <div className={styles.sectionHeader}>
            <div>
              <h2 className={styles.sectionTitle}>Compliance</h2>
              <div className={styles.sectionSubtitle}>
                Scoped observed compliance score, failed evaluations and evidence completeness.
                {compliance.meta ? (
                  <>
                    {' '}
                    <span className={styles.freshness}>
                      Freshness: {compliance.meta.scanAge} · Last scan:{' '}
                      {compliance.meta.lastScanAt ? formatDateTime(compliance.meta.lastScanAt) : 'No verified scan time'}
                    </span>
                  </>
                ) : null}
              </div>
            </div>
            <a className={styles.sectionLink} href={prefixRoute(ROUTES.Compliance)}>
              Open compliance
            </a>
          </div>
          <StatusBanner
            meta={compliance.meta}
            error={compliance.summaryError}
            loading={compliance.summaryLoading}
            onReload={compliance.refresh}
          />
          <div
            className={styles.complianceSurface}
            style={{ borderColor: theme.colors.border.weak, background: theme.colors.background.primary }}
          >
            <ComplianceOverview summary={compliance.summary} loading={compliance.summaryLoading} selectedFramework="" />
          </div>
        </section>
      </div>
    </PluginPage>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  page: css`
    padding: ${theme.spacing(2)};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(2)};
    min-width: 0;
  `,
  section: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
    padding: ${theme.spacing(2)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.primary};
    min-width: 0;
  `,
  sectionHeader: css`
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  sectionTitle: css`
    margin: 0;
    font-size: ${theme.typography.h4.fontSize};
    line-height: ${theme.typography.h4.lineHeight};
  `,
  sectionSubtitle: css`
    margin-top: ${theme.spacing(0.5)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  freshness: css`
    white-space: normal;
  `,
  sectionLink: css`
    color: ${theme.colors.primary.text};
    font-weight: ${theme.typography.fontWeightMedium};
    font-size: ${theme.typography.bodySmall.fontSize};
    text-decoration: none;

    &:hover {
      text-decoration: underline;
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  complianceSurface: css`
    padding: ${theme.spacing(1.5)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};

    & > section {
      margin-bottom: 0;
    }
  `,
});

export default OverviewPage;
