import { from, mergeMap, Observable, of, throwError } from 'rxjs';

export type MockFetchOptions = {
  url: string;
  method?: string;
  data?: unknown;
  abortSignal?: AbortSignal;
};

export type MockReply = {
  status?: number;
  data?: unknown;
  headers?: unknown;
  cancelled?: boolean;
};

export type FetchHandler = (options: MockFetchOptions, url: URL) => MockReply | Promise<MockReply>;

export function apiErrorReply(
  status: number,
  code: string,
  message: string = code,
  headers: unknown = { get: () => null }
): MockReply {
  return {
    status,
    data: { error: { code, message, requestId: 'req-test' } },
    headers,
  };
}

function replyToObservable(reply: MockReply, options: MockFetchOptions): Observable<unknown> {
  const status = reply.status ?? 200;
  if (status >= 400 || reply.cancelled) {
    return throwError(() => ({
      status,
      statusText: '',
      data: reply.data,
      headers: reply.headers ?? { get: () => null },
      cancelled: reply.cancelled,
      config: options,
    }));
  }
  return of({
    data: reply.data,
    status,
    statusText: '',
    ok: true,
    headers: reply.headers ?? { get: () => null },
    redirected: false,
    type: 'basic',
    url: options.url,
    config: options,
  });
}

export function installFetchMock(handler: FetchHandler) {
  const mock = jest.fn((options: MockFetchOptions) => {
    const url = new URL(options.url, 'http://localhost');
    try {
      const reply = handler(options, url);
      if (typeof (reply as Promise<MockReply>).then === 'function') {
        return from(reply as Promise<MockReply>).pipe(mergeMap((resolved) => replyToObservable(resolved, options)));
      }
      return replyToObservable(reply as MockReply, options);
    } catch (error) {
      return throwError(() => error);
    }
  });
  (globalThis as unknown as { __kubescapeFetch: unknown }).__kubescapeFetch = mock;
  return mock;
}

export function requestUrl(call: unknown): URL {
  const options = call as MockFetchOptions;
  return new URL(options.url, 'http://localhost');
}
