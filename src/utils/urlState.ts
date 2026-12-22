import { QueryParams } from '../api/types';

export const PAGE_SIZE_OPTIONS = [25, 50, 100] as const;
export const DEFAULT_PAGE_SIZE = 50;

export function parseListParam(params: URLSearchParams, key: string, max = 50): string[] {
  const values = params
    .getAll(key)
    .flatMap((value) => value.split(','))
    .map((value) => value.trim())
    .filter((value) => value.length > 0);
  const seen = new Set<string>();
  const result: string[] = [];
  for (const value of values) {
    if (!seen.has(value)) {
      seen.add(value);
      result.push(value);
    }
    if (result.length >= max) {
      break;
    }
  }
  return result;
}

export function parseStringParam(
  params: URLSearchParams,
  key: string,
  options: { maxLength?: number; allowed?: readonly string[]; fallback?: string } = {}
): string {
  const raw = (params.get(key) || '').trim();
  const maxLength = options.maxLength ?? 256;
  if (!raw || raw.length > maxLength) {
    return options.fallback ?? '';
  }
  if (options.allowed && !options.allowed.includes(raw)) {
    return options.fallback ?? '';
  }
  return raw;
}

export function parseIntParam(
  params: URLSearchParams,
  key: string,
  fallback: number,
  min: number,
  max: number
): number {
  const raw = params.get(key);
  if (raw === null || raw === '') {
    return fallback;
  }
  if (!/^\d+$/.test(raw)) {
    return fallback;
  }
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    return fallback;
  }
  return parsed;
}

export function parsePageSize(params: URLSearchParams): number {
  const parsed = parseIntParam(params, 'limit', DEFAULT_PAGE_SIZE, 1, 200);
  return (PAGE_SIZE_OPTIONS as readonly number[]).includes(parsed) ? parsed : DEFAULT_PAGE_SIZE;
}

export function parseOrder(params: URLSearchParams, fallback: 'asc' | 'desc' = 'desc'): 'asc' | 'desc' {
  return parseStringParam(params, 'order', { allowed: ['asc', 'desc'], fallback }) as 'asc' | 'desc';
}

export function parseEnumParam<T extends string>(
  params: URLSearchParams,
  key: string,
  allowed: readonly T[],
  fallback: T | ''
): T | '' {
  const raw = params.get(key) || '';
  if ((allowed as readonly string[]).includes(raw)) {
    return raw as T;
  }
  return fallback;
}

export function parseSeverityParams(params: URLSearchParams): string[] {
  const allowed = ['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown'];
  const values = parseListParam(params, 'severity', 6).filter((value) => allowed.includes(value));
  return Array.from(new Set(values));
}

export function updateSearchParams(
  current: URLSearchParams,
  updates: Record<string, string | string[] | null | undefined>
): URLSearchParams {
  const next = new URLSearchParams(current);
  for (const [key, value] of Object.entries(updates)) {
    next.delete(key);
    if (value === null || value === undefined) {
      continue;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        if (item !== '') {
          next.append(key, item);
        }
      }
    } else if (value !== '') {
      next.set(key, value);
    }
  }
  return next;
}

export function compactParams(params: QueryParams): QueryParams {
  const result: QueryParams = {};
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null) {
      continue;
    }
    if (Array.isArray(value)) {
      const cleaned = value.filter((item) => item !== undefined && item !== null && String(item).length > 0);
      if (cleaned.length > 0) {
        result[key] = cleaned;
      }
      continue;
    }
    if (String(value).length > 0) {
      result[key] = value;
    }
  }
  return result;
}

export function keyFromParams(params: QueryParams): string {
  return JSON.stringify(compactParams(params));
}
