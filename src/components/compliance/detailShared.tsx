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
