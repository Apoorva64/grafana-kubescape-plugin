import { Severity, SeverityCounts, SEVERITY_KEYS } from '../api/types';

export const EM_DASH = '\u2014';

export function formatDateTime(value: string | null | undefined): string {
  if (!value) {
    return EM_DASH;
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return EM_DASH;
  }
  return `${date.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

export function formatPercent(value: number | null | undefined, maxDecimals = 2): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return EM_DASH;
  }
  const rounded = Number(value.toFixed(maxDecimals));
  return `${rounded}%`;
}

export function formatCount(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) {
    return EM_DASH;
  }
  return String(value);
}

export function formatBoolean(value: boolean | null | undefined, trueLabel = 'Yes', falseLabel = 'No'): string {
  if (value === null || value === undefined) {
    return EM_DASH;
  }
  return value ? trueLabel : falseLabel;
}

export function formatTriValue(value: string | null | undefined): string {
  if (!value) {
    return EM_DASH;
  }
  if (value === 'true') {
    return 'Available';
  }
  if (value === 'false') {
    return 'Unavailable';
  }
  if (value === 'unknown') {
    return 'Unknown';
  }
  return value;
}

export function isSafeHttpsUrl(value: string): boolean {
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'https:' || !parsed.hostname || parsed.username || parsed.password) {
      return false;
    }
    return parsed.href.length <= 2048;
  } catch {
    return false;
  }
}

export function shortDigest(digest: string): string {
  if (!digest) {
    return EM_DASH;
  }
  const colon = digest.indexOf(':');
  if (colon > 0) {
    const algorithm = digest.slice(0, colon + 1);
    const hash = digest.slice(colon + 1);
    if (hash.length <= 16) {
      return digest;
    }
    return `${algorithm}${hash.slice(0, 12)}\u2026${hash.slice(-4)}`;
  }
  if (digest.length <= 20) {
    return digest;
  }
  return `${digest.slice(0, 16)}\u2026`;
}

export function severityCount(severity: Severity, counts: SeverityCounts | null | undefined): number | null {
  if (!counts) {
    return null;
  }
  const key = severity.toLowerCase() as keyof SeverityCounts;
  return counts[key];
}

export function totalSeverity(counts: SeverityCounts): number {
  return SEVERITY_KEYS.reduce((total, key) => total + counts[key], 0);
}

export function targetLabel(
  target:
    | {
        kind: string;
        name: string;
        namespace: string | null;
      }
    | null
    | undefined
): string {
  if (!target) {
    return 'Not attributed';
  }
  return target.namespace ? `${target.kind} ${target.namespace}/${target.name}` : `${target.kind} ${target.name}`;
}

export function resourcesLabel(kind: string, namespace: string | null, name: string): string {
  return namespace ? `${kind} ${namespace}/${name}` : `${kind} ${name}`;
}

export function isAbortLike(error: unknown): boolean {
  if (!error || typeof error !== 'object') {
    return false;
  }
  const candidate = error as { name?: string; code?: string };
  return candidate.name === 'AbortError' || candidate.code === 'aborted';
}
