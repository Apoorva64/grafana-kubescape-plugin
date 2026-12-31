import { getBackendSrv } from '@grafana/runtime';
import { lastValueFrom } from 'rxjs';
import {
  AdvisoryDetailResponse,
  AdvisoryPage,
  ChoicePage,
  ComplianceSummaryResponse,
  ContainerObservationPage,
  ControlDetailResponse,
  ControlPage,
  DiagnosticPage,
  Domain,
  ErrorCode,
  EvaluationPage,
  EvidencePage,
  ExposurePage,
  FindingFilters,
  FindingPage,
  FrameworkPage,
  ImageDetailResponse,
  ImagePage,
  NamespacePage,
  PackageDetailResponse,
  PackageVariantPage,
  PageParams,
  QueryParams,
  QueryValue,
  RankPage,
  RequestOptions,
  ResourceDetailResponse,
  ResourcePage,
  Status,
  ScanStatus,
  SyncAccepted,
  SyncStatus,
  Token,
  TriFilter,
  VulnerabilitySummaryResponse,
  WorkloadDetailResponse,
  WorkloadPage,
  Advisory,
  Image,
  Workload,
  Severity,
  Id,
} from './types';

export const API_BASE_URL = '/api/plugins/apoorva64-kubescape-app/resources/v1';

const FALLBACK_MESSAGES: Record<string, string> = {
  invalid_request: 'The request was rejected. Check the selected filters.',
  invalid_filter: 'One or more filters are not valid for this view.',
  unauthenticated: 'Your session is not authenticated. Sign in again.',
  forbidden: 'You do not have access to this scope.',
  not_found: 'The requested resource is not available in this scope.',
  method_not_allowed: 'This operation is not supported.',
  revision_changed: 'Results changed. Reload this view.',
  request_too_large: 'The request was too large.',
  uri_too_long: 'The request selected too many filters.',
  response_too_large: 'The response was too large. Reduce the page size or narrow the request.',
  rate_limited: 'Too many requests. Retry after the indicated delay.',
  internal_error: 'An internal error occurred.',
  initializing: 'Data is still initializing.',
  sync_unavailable: 'Synchronization is unavailable because no usable snapshot exists.',
  source_access_denied: 'Required source access was denied.',
  invalid_config: 'This app instance is not validly configured.',
  query_timeout: 'The query timed out. Narrow the request.',
};

const CODE_BY_STATUS: Record<number, ErrorCode> = {
  400: 'invalid_request',
  401: 'unauthenticated',
  403: 'forbidden',
  404: 'not_found',
  405: 'method_not_allowed',
  409: 'revision_changed',
  413: 'request_too_large',
  414: 'uri_too_long',
  422: 'response_too_large',
  429: 'rate_limited',
  500: 'internal_error',
  503: 'sync_unavailable',
  504: 'query_timeout',
};

const MAX_CACHE_ENTRIES = 20;

export class ApiError extends Error {
  status: number;
  code: string;
  requestId: string;
  retryAfterSeconds: number | null;

  constructor(
    message: string,
    options: {
      status: number;
      code: string;
      requestId?: string;
      retryAfterSeconds?: number | null;
    }
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = options.status;
    this.code = options.code;
    this.requestId = options.requestId || '';
    this.retryAfterSeconds = options.retryAfterSeconds ?? null;
  }
}

export function createAbortError(): Error {
  const error = new Error('The request was aborted.');
  error.name = 'AbortError';
  return error;
}

export function isAbortError(error: unknown): boolean {
  if (!error || typeof error !== 'object') {
    return false;
  }
  const candidate = error as { name?: string; code?: string; cancelled?: boolean };
  return candidate.name === 'AbortError' || candidate.code === 'aborted' || candidate.cancelled === true;
}

function parseRetryAfter(headers: unknown): number | null {
  if (!headers) {
    return null;
  }
  let raw: string | null | undefined;
  if (typeof (headers as Headers).get === 'function') {
    raw = (headers as Headers).get('Retry-After') ?? (headers as Headers).get('retry-after');
  } else if (typeof headers === 'object') {
    const record = headers as Record<string, unknown>;
    const key = Object.keys(record).find((k) => k.toLowerCase() === 'retry-after');
    if (key && typeof record[key] === 'string') {
      raw = record[key] as string;
    }
  }
  if (!raw) {
    return null;
  }
  const seconds = Number(raw);
  if (Number.isFinite(seconds) && seconds > 0) {
    return Math.ceil(seconds);
  }
  return null;
}

export function normalizeApiError(error: unknown): ApiError {
  if (error instanceof ApiError) {
    return error;
  }
  if (isAbortError(error)) {
    return new ApiError('The request was aborted.', { status: 0, code: 'aborted' });
  }

  const candidate = (error && typeof error === 'object' ? error : {}) as {
    status?: unknown;
    statusText?: unknown;
    data?: unknown;
    headers?: unknown;
  };
  const status = typeof candidate.status === 'number' ? candidate.status : 0;
  let code: string = CODE_BY_STATUS[status] || 'internal_error';
  let message = FALLBACK_MESSAGES[code] || FALLBACK_MESSAGES.internal_error;
  let requestId = '';

  const data = candidate.data;
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    const detail = (data as { error?: unknown }).error;
    if (detail && typeof detail === 'object' && !Array.isArray(detail)) {
      const contract = detail as { code?: unknown; message?: unknown; requestId?: unknown };
      if (typeof contract.code === 'string' && contract.code.length > 0) {
        code = contract.code;
        message = FALLBACK_MESSAGES[code] || message;
      }
      if (typeof contract.message === 'string' && contract.message.length > 0 && contract.message.length <= 512) {
        message = contract.message;
      }
      if (typeof contract.requestId === 'string' && contract.requestId.length > 0) {
        requestId = contract.requestId;
      }
    }
  }

  return new ApiError(message, {
    status,
    code,
    requestId,
    retryAfterSeconds: parseRetryAfter(candidate.headers),
  });
}

function appendQuery(url: string, params?: QueryParams): string {
  if (!params) {
    return url;
  }
  const search = new URLSearchParams();
  const keys = Object.keys(params).sort();
  for (const key of keys) {
    const raw = params[key];
    if (raw === undefined || raw === null) {
      continue;
    }
    if (Array.isArray(raw)) {
      const values = raw
        .filter((item) => item !== undefined && item !== null && String(item).length > 0)
        .map((item) => String(item))
        .sort();
      for (const value of values) {
        search.append(key, value);
      }
      continue;
    }
    const value = String(raw);
    if (value.length === 0) {
      continue;
    }
    search.append(key, value);
  }
  const serialized = search.toString();
  return serialized ? `${url}?${serialized}` : url;
}

function encodeId(id: Id): string {
  return encodeURIComponent(id);
}

type InflightEntry = {
  raw: Promise<unknown>;
  controller: AbortController;
  waiters: number;
};

type RequestConfig = {
  method: string;
  path: string;
  params?: QueryParams;
  data?: unknown;
  signal?: AbortSignal;
};

/**
 * Runtime client for the plugin resource API. Uses Grafana's backendSrv so
 * authentication, CSRF, and deployment subpaths are handled by Grafana.
 *
 * - Responses are cached in memory (bounded to 20 recent GET responses).
 * - Cache keys include the session scope, route, revision, domain and all
 *   normalized query values (filters, sort, page, parent IDs).
 * - Identical in-flight GET requests are coalesced.
 * - Nothing is stored in localStorage/sessionStorage.
 */
export class KubescapeApiClient {
  private readonly baseUrl: string;
  private readonly maxCacheEntries: number;
  private readonly cache = new Map<string, unknown>();
  private readonly inflight = new Map<string, InflightEntry>();
  private sessionScope = 'anonymous';

  constructor(baseUrl: string = API_BASE_URL, maxCacheEntries: number = MAX_CACHE_ENTRIES) {
    this.baseUrl = baseUrl;
    this.maxCacheEntries = maxCacheEntries;
  }

  setSessionScope(scope: string): void {
    if (scope !== this.sessionScope) {
      this.sessionScope = scope;
      this.clearCache();
    }
  }

  clearCache(): void {
    this.cache.clear();
    for (const entry of this.inflight.values()) {
      entry.controller.abort();
    }
    this.inflight.clear();
  }

  private cacheKey(method: string, url: string): string {
    return `${this.sessionScope}|${method}|${url}`;
  }

  private readCache(key: string): { hit: boolean; value?: unknown } {
    if (!this.cache.has(key)) {
      return { hit: false };
    }
    const value = this.cache.get(key);
    // Refresh recency for the bounded LRU-style cache.
    this.cache.delete(key);
    this.cache.set(key, value);
    return { hit: true, value };
  }

  private writeCache(key: string, value: unknown): void {
    if (this.cache.has(key)) {
      this.cache.delete(key);
    }
    this.cache.set(key, value);
    while (this.cache.size > this.maxCacheEntries) {
      const oldest = this.cache.keys().next().value;
      if (oldest === undefined) {
        break;
      }
      this.cache.delete(oldest);
    }
  }

  private async executeRequest<T>(config: RequestConfig, controller: AbortController): Promise<T> {
    const method = config.method;
    const url = appendQuery(`${this.baseUrl}${config.path}`, config.params);
    try {
      const response = await lastValueFrom(
        getBackendSrv().fetch<T>({
          url,
          method,
          data: config.data,
          showErrorAlert: false,
          showSuccessAlert: false,
          hideFromInspector: true,
          abortSignal: controller.signal,
        })
      );
      return response.data;
    } catch (error) {
      if (isAbortError(error)) {
        throw createAbortError();
      }
      const apiError = normalizeApiError(error);
      if (
        apiError.status === 401 ||
        apiError.status === 403 ||
        apiError.code === 'unauthenticated' ||
        apiError.code === 'forbidden' ||
        apiError.code === 'source_access_denied'
      ) {
        // Never retain rows across authorization changes.
        this.cache.clear();
      } else if (apiError.code === 'revision_changed') {
        this.cache.clear();
      }
      throw apiError;
    }
  }

  private waitForEntry<T>(entry: InflightEntry, key: string, signal?: AbortSignal): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        signal?.removeEventListener('abort', onAbort);
      };
      const onAbort = () => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();
        entry.waiters -= 1;
        if (entry.waiters <= 0) {
          entry.controller.abort();
          if (this.inflight.get(key) === entry) {
            this.inflight.delete(key);
          }
        }
        reject(createAbortError());
      };
      if (signal?.aborted) {
        onAbort();
        return;
      }
      signal?.addEventListener('abort', onAbort, { once: true });
      entry.raw.then(
        (value) => {
          if (settled) {
            return;
          }
          settled = true;
          cleanup();
          resolve(value as T);
        },
        (error) => {
          if (settled) {
            return;
          }
          settled = true;
          cleanup();
          reject(error);
        }
      );
    });
  }

  private get<T>(path: string, params?: QueryParams, options?: RequestOptions): Promise<T> {
    const url = appendQuery(`${this.baseUrl}${path}`, params);
    const key = this.cacheKey('GET', url);
    const bypassCache = Boolean(options?.noCache);
    if (!bypassCache) {
      const cached = this.readCache(key);
      if (cached.hit) {
        return Promise.resolve(cached.value as T);
      }
    }

    if (options?.signal?.aborted) {
      return Promise.reject(createAbortError());
    }

    if (!bypassCache) {
      const existing = this.inflight.get(key);
      if (existing) {
        existing.waiters += 1;
        return this.waitForEntry<T>(existing, key, options?.signal);
      }
    }

    const controller = new AbortController();
    const raw = this.executeRequest<T>({ method: 'GET', path, params }, controller).then((value) => {
      if (!bypassCache) {
        this.writeCache(key, value);
      }
      if (this.inflight.get(key)?.controller === controller) {
        this.inflight.delete(key);
      }
      return value;
    });
    // Keep an attached handler so aborting all waiters never produces an
    // unhandled rejection.
    raw.catch(() => undefined);

    const entry: InflightEntry = { raw, controller, waiters: 1 };
    if (!bypassCache) {
      this.inflight.set(key, entry);
    }
    return this.waitForEntry<T>(entry, key, options?.signal);
  }

  private post<T>(path: string, data: unknown, options?: RequestOptions): Promise<T> {
    if (options?.signal?.aborted) {
      return Promise.reject(createAbortError());
    }
    const controller = new AbortController();
    const onAbort = () => controller.abort();
    options?.signal?.addEventListener('abort', onAbort, { once: true });
    return this.executeRequest<T>({ method: 'POST', path, data }, controller).finally(() => {
      options?.signal?.removeEventListener('abort', onAbort);
    });
  }

  // Vulnerability routes.

  getVulnerabilitySummary(
    params: FindingFilters & { revision?: Token } = {},
    options?: RequestOptions
  ): Promise<VulnerabilitySummaryResponse> {
    return this.get('/vulnerabilities/summary', params as QueryParams, options);
  }

  getVulnerabilityRanking(
    params: FindingFilters & {
      groupBy: 'package' | 'image' | 'workload' | 'namespace';
      limit?: number;
      offset?: number;
      revision?: Token;
    },
    options?: RequestOptions
  ): Promise<RankPage> {
    return this.get('/vulnerabilities/ranking', params as QueryParams, options);
  }

  listAdvisories(
    params: FindingFilters &
      PageParams & {
        revision?: Token;
        advisoryId?: Id;
        imageId?: Id;
        workloadId?: Id;
        packageId?: Id;
      } = {},
    options?: RequestOptions
  ): Promise<AdvisoryPage> {
    return this.get('/vulnerabilities/cves', params as QueryParams, options);
  }

  getAdvisory(
    id: Id,
    params: Omit<FindingFilters, 'severity' | 'fixable' | 'inUse'> & {
      severity?: Severity[];
      fixable?: TriFilter;
      inUse?: TriFilter;
      revision?: Token;
      imageId?: Id;
      workloadId?: Id;
      packageId?: Id;
    } = {},
    options?: RequestOptions
  ): Promise<AdvisoryDetailResponse> {
    return this.get(`/vulnerabilities/cves/${encodeId(id)}`, params as QueryParams, options);
  }

  getPackage(
    id: Id,
    params: FindingFilters & {
      revision?: Token;
      imageId?: Id;
      workloadId?: Id;
      advisoryId?: Id;
    } = {},
    options?: RequestOptions
  ): Promise<PackageDetailResponse> {
    return this.get(`/vulnerabilities/packages/${encodeId(id)}`, params as QueryParams, options);
  }

  listAdvisoryPackages(
    id: Id,
    params: FindingFilters & PageParams & { revision?: Token; imageId?: Id; workloadId?: Id; packageId?: Id } = {},
    options?: RequestOptions
  ): Promise<PackageVariantPage> {
    return this.get(`/vulnerabilities/cves/${encodeId(id)}/packages`, params as QueryParams, options);
  }

  listAdvisoryImages(
    id: Id,
    params: FindingFilters & PageParams & { revision?: Token; workloadId?: Id; packageId?: Id } = {},
    options?: RequestOptions
  ): Promise<ImagePage> {
    return this.get(`/vulnerabilities/cves/${encodeId(id)}/images`, params as QueryParams, options);
  }

  listAdvisoryWorkloads(
    id: Id,
    params: FindingFilters & PageParams & { revision?: Token; imageId?: Id; packageId?: Id } = {},
    options?: RequestOptions
  ): Promise<WorkloadPage> {
    return this.get(`/vulnerabilities/cves/${encodeId(id)}/workloads`, params as QueryParams, options);
  }

  listImages(
    params: FindingFilters &
      PageParams & {
        revision?: Token;
        imageId?: Id;
        workloadId?: Id;
        advisoryId?: Id;
        packageId?: Id;
      } = {},
    options?: RequestOptions
  ): Promise<ImagePage> {
    return this.get('/vulnerabilities/images', params as QueryParams, options);
  }

  getImage(
    id: Id,
    params: FindingFilters & {
      revision?: Token;
      workloadId?: Id;
      advisoryId?: Id;
      packageId?: Id;
    } = {},
    options?: RequestOptions
  ): Promise<ImageDetailResponse> {
    return this.get(`/vulnerabilities/images/${encodeId(id)}`, params as QueryParams, options);
  }

  listWorkloads(
    params: FindingFilters &
      PageParams & {
        revision?: Token;
        imageId?: Id;
        workloadId?: Id;
        advisoryId?: Id;
        packageId?: Id;
      } = {},
    options?: RequestOptions
  ): Promise<WorkloadPage> {
    return this.get('/vulnerabilities/workloads', params as QueryParams, options);
  }

  getWorkload(
    id: Id,
    params: FindingFilters & {
      revision?: Token;
      imageId?: Id;
      advisoryId?: Id;
      packageId?: Id;
    } = {},
    options?: RequestOptions
  ): Promise<WorkloadDetailResponse> {
    return this.get(`/vulnerabilities/workloads/${encodeId(id)}`, params as QueryParams, options);
  }

  listContainers(
    id: Id,
    params: Omit<FindingFilters, 'inUse'> &
      PageParams & {
        revision?: Token;
        inUse?: TriFilter;
        imageId?: Id;
        advisoryId?: Id;
        packageId?: Id;
      } = {},
    options?: RequestOptions
  ): Promise<ContainerObservationPage> {
    return this.get(`/vulnerabilities/workloads/${encodeId(id)}/containers`, params as QueryParams, options);
  }

  listFindings(
    params: FindingFilters &
      PageParams & {
        revision?: Token;
        imageId?: Id;
        workloadId?: Id;
        advisoryId?: Id;
        packageId?: Id;
      } = {},
    options?: RequestOptions
  ): Promise<FindingPage> {
    return this.get('/vulnerabilities/findings', params as QueryParams, options);
  }

  listExposures(
    params: FindingFilters &
      PageParams & {
        revision?: Token;
        imageId?: Id;
        workloadId?: Id;
        advisoryId?: Id;
        packageId?: Id;
      } = {},
    options?: RequestOptions
  ): Promise<ExposurePage> {
    return this.get('/vulnerabilities/exposures', params as QueryParams, options);
  }

  listNamespaces(
    params: FindingFilters &
      PageParams & {
        revision?: Token;
        imageId?: Id;
        workloadId?: Id;
        advisoryId?: Id;
        packageId?: Id;
      } = {},
    options?: RequestOptions
  ): Promise<NamespacePage> {
    return this.get('/vulnerabilities/namespaces', params as QueryParams, options);
  }

  listDiagnostics(
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      search?: string;
      status?: string;
      limit?: number;
      offset?: number;
      sort?: 'observedAt' | 'outcome' | 'reason';
      order?: 'asc' | 'desc';
    } = {},
    options?: RequestOptions
  ): Promise<DiagnosticPage> {
    return this.get('/vulnerabilities/diagnostics', params as QueryParams, options);
  }

  // Compliance routes.

  getComplianceSummary(
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      framework?: Id;
    } = {},
    options?: RequestOptions
  ): Promise<ComplianceSummaryResponse> {
    return this.get('/compliance/summary', params as QueryParams, options);
  }

  listFrameworks(
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      limit?: number;
      offset?: number;
      sort?: 'name' | 'observedScore' | 'evaluatedControls' | 'failedControls';
      order?: 'asc' | 'desc';
    } = {},
    options?: RequestOptions
  ): Promise<FrameworkPage> {
    return this.get('/compliance/frameworks', params as QueryParams, options);
  }

  listControls(
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      framework?: Id;
      search?: string;
      severity?: Severity[];
      status?: string;
      limit?: number;
      offset?: number;
      sort?: 'status' | 'severity' | 'id' | 'name' | 'observedScore';
      order?: 'asc' | 'desc';
    } = {},
    options?: RequestOptions
  ): Promise<ControlPage> {
    return this.get('/compliance/controls', params as QueryParams, options);
  }

  getControl(
    id: Id,
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      framework?: Id;
    } = {},
    options?: RequestOptions
  ): Promise<ControlDetailResponse> {
    return this.get(`/compliance/controls/${encodeId(id)}`, params as QueryParams, options);
  }

  listResources(
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      framework?: Id;
      search?: string;
      severity?: Severity[];
      status?: string;
      limit?: number;
      offset?: number;
      sort?: 'status' | 'severity' | 'name' | 'failedControls' | 'lastScanAt';
      order?: 'asc' | 'desc';
    } = {},
    options?: RequestOptions
  ): Promise<ResourcePage> {
    return this.get('/compliance/resources', params as QueryParams, options);
  }

  getResource(
    id: Id,
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      framework?: Id;
    } = {},
    options?: RequestOptions
  ): Promise<ResourceDetailResponse> {
    return this.get(`/compliance/resources/${encodeId(id)}`, params as QueryParams, options);
  }

  listEvaluations(
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      framework?: Id;
      controlId?: Id;
      resourceId?: Id;
      severity?: Severity[];
      search?: string;
      status?: string;
      limit?: number;
      offset?: number;
      sort?: 'severity' | 'status' | 'controlId' | 'resource' | 'lastScanAt';
      order?: 'asc' | 'desc';
    } = {},
    options?: RequestOptions
  ): Promise<EvaluationPage> {
    return this.get('/compliance/evaluations', params as QueryParams, options);
  }

  listEvidence(
    id: Id,
    params: {
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      framework?: Id;
      limit?: number;
      offset?: number;
      sort?: 'ruleName' | 'id';
      order?: 'asc' | 'desc';
    } = {},
    options?: RequestOptions
  ): Promise<EvidencePage> {
    return this.get(`/compliance/evaluations/${encodeId(id)}/evidence`, params as QueryParams, options);
  }

  listFilters(
    params: {
      domain: Domain;
      field: string;
      namespace?: string[];
      kind?: string[];
      revision?: Token;
      search?: string;
      limit?: number;
      offset?: number;
      sort?: 'label';
      order?: 'asc' | 'desc';
    },
    options?: RequestOptions
  ): Promise<ChoicePage> {
    return this.get('/filters', params as QueryParams, options);
  }

  getStatus(options?: RequestOptions): Promise<Status> {
    return this.get('/status', undefined, options);
  }

  getScans(options?: RequestOptions): Promise<ScanStatus> {
    return this.get('/scans', undefined, { ...options, noCache: true });
  }

  getSyncStatus(options?: RequestOptions): Promise<SyncStatus> {
    return this.get('/sync', undefined, { ...options, noCache: true });
  }

  requestSync(options?: RequestOptions): Promise<SyncAccepted> {
    return this.post('/sync', {}, options);
  }
}

export const apiClient = new KubescapeApiClient();

export type { Advisory, Image, Workload, QueryValue };
