import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2 } from '@grafana/ui';
import { Meta } from '../../api/types';
import { EM_DASH } from '../../utils/format';
import { ROUTES } from '../../constants';
import { prefixRoute } from '../../utils/utils.routing';
import { StatusBanner } from '../common/StatusBanner';
import { BreadcrumbItem, Breadcrumbs } from '../common/Breadcrumbs';

export type DetailScope = {
  namespace?: string[];
  kind?: string[];
};

export function detailHref(route: string, scope: DetailScope = {}, extra: Record<string, string | undefined> = {}): string {
  const query = new URLSearchParams();
  (scope.namespace || []).forEach((value) => query.append('namespace', value));
  (scope.kind || []).forEach((value) => query.append('kind', value));
  Object.entries(extra).forEach(([key, value]) => {
    if (value) {
      query.set(key, value);
    }
  });
  const suffix = query.toString();
  return prefixRoute(`${route}${suffix ? `?${suffix}` : ''}`);
}

export function cveDetailHref(id: string, scope: DetailScope = {}): string {
  return detailHref(`${ROUTES.Vulnerabilities}/cves/${encodeURIComponent(id)}`, scope);
}

export function imageDetailHref(id: string, scope: DetailScope = {}): string {
  return detailHref(`${ROUTES.Vulnerabilities}/images/${encodeURIComponent(id)}`, scope);
}

export function workloadDetailHref(id: string, scope: DetailScope = {}): string {
  return detailHref(`${ROUTES.Vulnerabilities}/workloads/${encodeURIComponent(id)}`, scope);
}

export function namespaceDetailHref(name: string, scope: DetailScope = {}): string {
  return detailHref(`${ROUTES.Vulnerabilities}/namespaces/${encodeURIComponent(name)}`, scope);
}

export function diagnosticDetailHref(id: string, scope: DetailScope = {}): string {
  return detailHref(`${ROUTES.Vulnerabilities}/diagnostics/${encodeURIComponent(id)}`, scope);
}

export function packageDetailHref(id: string, scope: DetailScope = {}): string {
  return detailHref(`${ROUTES.Vulnerabilities}/packages/${encodeURIComponent(id)}`, scope);
}

export function vulnerabilityBreadcrumbs(
  scope: DetailScope,
  leaf: React.ReactNode,
  trail: BreadcrumbItem[] = []
): BreadcrumbItem[] {
  return [
    { label: 'Kubescape Security', href: prefixRoute(ROUTES.Overview) },
    { label: 'Vulnerabilities', href: detailHref(ROUTES.Vulnerabilities, scope) },
    ...trail,
    { label: leaf },
  ];
}

export function NamespaceLink({ name, scope }: { name?: string | null; scope: DetailScope }) {
  const styles = useStyles2(getStyles);
  if (!name) {
    return <>{EM_DASH}</>;
  }
  return (
    <a className={styles.link} href={namespaceDetailHref(name, scope)}>
      {name}
    </a>
  );
}

type HeaderProps = {
  backLabel?: string;
  backHref?: string;
  breadcrumbs?: BreadcrumbItem[];
  title: React.ReactNode;
  badges?: React.ReactNode;
  subtitle?: React.ReactNode;
  meta?: Meta | null;
  error?: Parameters<typeof StatusBanner>[0]['error'];
  loading?: boolean;
  onReload?: () => void;
};

export function VulnerabilityDetailHeader({
  backLabel = 'Back to Vulnerabilities',
  backHref = prefixRoute(ROUTES.Vulnerabilities),
  breadcrumbs,
  title,
  badges,
  subtitle,
  meta,
  error,
  loading,
  onReload,
}: HeaderProps) {
  const styles = useStyles2(getStyles);
  return (
    <>
      {breadcrumbs && breadcrumbs.length > 0 ? <Breadcrumbs items={breadcrumbs} /> : null}
      <div className={styles.topRow}>
        <a className={styles.backLink} href={backHref}>
          <span aria-hidden="true">←</span> {backLabel}
        </a>
      </div>
      <header className={styles.header}>
        <div className={styles.titleRow}>
          <div>
            <h1 className={styles.title}>{title}</h1>
            {subtitle ? <div className={styles.subtitle}>{subtitle}</div> : null}
          </div>
          {badges ? <div className={styles.badges}>{badges}</div> : null}
        </div>
      </header>
      <StatusBanner meta={meta} error={error} loading={loading} onReload={onReload} />
    </>
  );
}

export function DetailSection({
  title,
  action,
  children,
}: {
  title?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
}) {
  const styles = useStyles2(getStyles);
  return (
    <section className={styles.section}>
      {title || action ? (
        <div className={styles.sectionHeader}>
          {title ? <h2 className={styles.sectionTitle}>{title}</h2> : <span />}
          {action}
        </div>
      ) : null}
      {children}
    </section>
  );
}

export function DetailFactGrid({ children }: { children: React.ReactNode }) {
  const styles = useStyles2(getStyles);
  return <dl className={styles.facts}>{children}</dl>;
}

export function DetailFact({ label, children }: { label: string; children: React.ReactNode }) {
  const styles = useStyles2(getStyles);
  return (
    <div className={styles.fact}>
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function DetailPageStyles() {
  const styles = useStyles2(getStyles);
  return styles.page;
}

export function useDetailStyles() {
  return useStyles2(getStyles);
}

const getStyles = (theme: GrafanaTheme2) => ({
  page: css`
    padding: ${theme.spacing(2)};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
    min-width: 0;
  `,
  topRow: css`
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  link: css`
    color: ${theme.colors.primary.text};
    font-weight: ${theme.typography.fontWeightMedium};
    text-decoration: none;

    &:hover {
      text-decoration: underline;
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  backLink: css`
    display: inline-flex;
    align-items: center;
    gap: ${theme.spacing(0.5)};
    color: ${theme.colors.primary.text};
    font-size: ${theme.typography.bodySmall.fontSize};
    font-weight: ${theme.typography.fontWeightMedium};
    text-decoration: none;

    &:hover {
      text-decoration: underline;
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  header: css`
    padding: ${theme.spacing(1.5, 2)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.primary};
    box-shadow: ${theme.shadows.z1};
  `,
  titleRow: css`
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  title: css`
    margin: 0;
    font-size: ${theme.typography.h4.fontSize};
    line-height: ${theme.typography.h4.lineHeight};
    font-family: ${theme.typography.fontFamilyMonospace};
    word-break: break-word;
  `,
  subtitle: css`
    margin-top: ${theme.spacing(0.5)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(0.5, 1.5)};
  `,
  badges: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(1)};
  `,
  section: css`
    padding: ${theme.spacing(1.5, 2)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.primary};
    box-shadow: ${theme.shadows.z1};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
    min-width: 0;
  `,
  sectionHeader: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  sectionTitle: css`
    margin: 0;
    font-size: ${theme.typography.h5.fontSize};
    line-height: ${theme.typography.h5.lineHeight};
  `,
  facts: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: ${theme.spacing(1.5)};
    margin: 0;
  `,
  fact: css`
    min-width: 0;

    dt {
      color: ${theme.colors.text.secondary};
      font-size: ${theme.typography.bodySmall.fontSize};
    }

    dd {
      margin: ${theme.spacing(0.5)} 0 0;
      font-size: ${theme.typography.body.fontSize};
      overflow-wrap: anywhere;
    }
  `,
  subtle: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  mono: css`
    font-family: ${theme.typography.fontFamilyMonospace};
    font-size: ${theme.typography.bodySmall.fontSize};
    word-break: break-all;
  `,
  description: css`
    margin: 0;
    font-size: ${theme.typography.body.fontSize};
    line-height: 1.55;
    overflow-wrap: anywhere;
    white-space: pre-wrap;
  `,
  metaRow: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(0.5, 1)};
    align-items: baseline;
  `,
  metaLabel: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    min-width: 140px;
  `,
  referenceList: css`
    margin: 0;
    padding-left: ${theme.spacing(2)};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(0.5)};
    font-size: ${theme.typography.bodySmall.fontSize};
    overflow-wrap: anywhere;

    a {
      color: ${theme.colors.primary.text};
    }
  `,
  tabs: css`
    display: flex;
    align-items: center;

    [role='tablist'] {
      display: inline-flex;
      width: auto;
      gap: 0;
      border: 1px solid ${theme.colors.border.medium};
      border-radius: ${theme.shape.radius.default};
      overflow: hidden;
      background: ${theme.colors.background.primary};
    }

    [role='tablist'] > div {
      margin: 0;
      border-right: 1px solid ${theme.colors.border.medium};
    }

    [role='tablist'] > div:last-child {
      border-right: none;
    }

    [role='tablist'] button {
      border: none;
      border-radius: 0;
      margin: 0;
      padding: ${theme.spacing(0.75, 2)};
      background: transparent;
      color: ${theme.colors.text.secondary};
      font-weight: ${theme.typography.fontWeightMedium};
      font-size: ${theme.typography.bodySmall.fontSize};
    }

    [role='tablist'] button[aria-selected='true'] {
      background: ${theme.colors.primary.main};
      color: ${theme.colors.primary.contrastText};
    }

    [role='tablist'] button:hover:not([aria-selected='true']) {
      color: ${theme.colors.text.primary};
      background: ${theme.colors.action.hover};
    }
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(3)};
    color: ${theme.colors.text.secondary};
  `,
});
