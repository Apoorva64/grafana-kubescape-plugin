import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2 } from '@grafana/ui';
import { EM_DASH } from '../../utils/format';
import { BreadcrumbItem } from '../common/Breadcrumbs';
import { ROUTES } from '../../constants';
import { prefixRoute } from '../../utils/utils.routing';

export type ComplianceDetailScope = {
  namespace?: string[];
  kind?: string[];
  framework?: string;
};

export function complianceHref(
  route: string,
  scope: ComplianceDetailScope = {},
  extra: Record<string, string | undefined> = {}
): string {
  const query = new URLSearchParams();
  (scope.namespace || []).forEach((value) => query.append('namespace', value));
  (scope.kind || []).forEach((value) => query.append('kind', value));
  if (scope.framework) {
    query.set('framework', scope.framework);
  }
  Object.entries(extra).forEach(([key, value]) => {
    if (value) {
      query.set(key, value);
    }
  });
  const suffix = query.toString();
  return prefixRoute(`${route}${suffix ? `?${suffix}` : ''}`);
}

export function complianceBaseHref(scope: ComplianceDetailScope = {}, extra: Record<string, string | undefined> = {}): string {
  return complianceHref(ROUTES.Compliance, scope, extra);
}

export function controlDetailHref(id: string, scope: ComplianceDetailScope = {}): string {
  return complianceHref(`${ROUTES.Compliance}/controls/${encodeURIComponent(id)}`, scope);
}

export function resourceDetailHref(id: string, scope: ComplianceDetailScope = {}): string {
  return complianceHref(`${ROUTES.Compliance}/resources/${encodeURIComponent(id)}`, scope);
}

export function evaluationDetailHref(id: string, scope: ComplianceDetailScope = {}): string {
  return complianceHref(`${ROUTES.Compliance}/evaluations/${encodeURIComponent(id)}`, scope);
}

export function complianceBreadcrumbs(
  scope: ComplianceDetailScope,
  leaf: React.ReactNode,
  trail: BreadcrumbItem[] = []
): BreadcrumbItem[] {
  return [
    { label: 'Kubescape Security', href: prefixRoute(ROUTES.Overview) },
    { label: 'Compliance', href: complianceBaseHref(scope) },
    ...trail,
    { label: leaf },
  ];
}

export function complianceNamespaceDetailHref(name: string, scope: ComplianceDetailScope = {}): string {
  return complianceHref(`${ROUTES.Compliance}/namespaces/${encodeURIComponent(name)}`, scope);
}

export function ComplianceNamespaceLink({ name, scope }: { name?: string | null; scope: ComplianceDetailScope }) {
  const styles = useStyles2(getStyles);
  if (!name) {
    return <>{EM_DASH}</>;
  }
  return (
    <a className={styles.link} href={complianceNamespaceDetailHref(name, scope)}>
      {name}
    </a>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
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
});
