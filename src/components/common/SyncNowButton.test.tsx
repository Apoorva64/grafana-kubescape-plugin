import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { SyncDomain, SyncStatus } from '../../api/types';
import { apiErrorReply, installFetchMock } from '../../testUtils/mockFetch';
import { SyncNowButton } from './SyncNowButton';

jest.mock('@grafana/runtime', () => {
  const actual = jest.requireActual('@grafana/runtime');
  return {
    ...actual,
    getBackendSrv: () => ({
      fetch: (options: unknown) =>
        (globalThis as unknown as { __kubescapeFetch: (opts: unknown) => unknown }).__kubescapeFetch(options),
    }),
  };
});

function domain(overrides: Partial<SyncDomain> = {}): SyncDomain {
  return {
    domain: 'vulnerabilities',
    state: 'ready',
    lastSyncAt: '2026-12-22T11:00:00Z',
    lastSyncAttemptAt: '2026-12-22T11:00:00Z',
    refreshing: false,
    pending: 4,
    intervalSeconds: 60,
    warnings: [],
    ...overrides,
  };
}

function syncStatus(domains: SyncDomain[]): SyncStatus {
  return {
    generatedAt: '2026-12-22T11:00:01Z',
    replicaId: 'replica-1',
    domains,
    sources: [],
    orphanedReports: null,
    unattributedRecords: null,
  };
}

describe('SyncNowButton', () => {
  beforeEach(() => {
    jest.resetAllMocks();
    apiClientClear();
  });

  function apiClientClear() {
    // The client caches filter data only; clear it between tests for isolation.
    const client = require('../../api/client') as typeof import('../../api/client');
    client.apiClient.clearCache();
  }

  test('shows a progress bar and completes after polling sync status', async () => {
    let getCalls = 0;
    let postCalls = 0;
    installFetchMock((options, url) => {
      if (url.pathname.endsWith('/v1/sync') && (options.method || 'GET').toUpperCase() === 'POST') {
        postCalls += 1;
        return {
          status: 202,
          data: { replicaId: 'replica-1', requestId: 'req-1', coalesced: false, pollAfterSeconds: 1 },
        };
      }
      if (url.pathname.endsWith('/v1/sync')) {
        getCalls += 1;
        if (getCalls === 1) {
          return { data: syncStatus([domain({ pending: 4 })]) };
        }
        if (getCalls === 2) {
          return {
            data: syncStatus([
              domain({
                refreshing: true,
                pending: 2,
                lastSyncAttemptAt: '2026-12-22T11:00:01Z',
              }),
            ]),
          };
        }
        return {
          data: syncStatus([
            domain({
              refreshing: false,
              pending: 0,
              lastSyncAt: '2026-12-22T11:00:02Z',
              lastSyncAttemptAt: '2026-12-22T11:00:01Z',
            }),
          ]),
        };
      }
      return { data: {} };
    });

    render(<SyncNowButton />);
    fireEvent.click(screen.getByRole('button', { name: 'Sync now' }));

    const progressbar = await screen.findByRole('progressbar', { name: 'Sync progress' });
    expect(progressbar).toBeInTheDocument();
    expect(screen.getByTestId('sync-progress')).toBeInTheDocument();

    await waitFor(
      () => {
        expect(screen.getByText('Synchronizing…')).toBeInTheDocument();
        expect(progressbar).toHaveAttribute('aria-valuenow', '50');
      },
      { timeout: 3000 }
    );

    await waitFor(
      () => {
        expect(screen.getByText('Sync complete')).toBeInTheDocument();
        expect(progressbar).toHaveAttribute('aria-valuenow', '100');
        expect(screen.getByText('All visible records reconciled')).toBeInTheDocument();
      },
      { timeout: 4000 }
    );
    expect(postCalls).toBe(1);
    expect(getCalls).toBeGreaterThanOrEqual(3);
  });

  test('hides itself when operator sync access is forbidden', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/sync')) {
        return apiErrorReply(403, 'forbidden');
      }
      return { data: {} };
    });

    render(<SyncNowButton />);
    fireEvent.click(screen.getByRole('button', { name: 'Sync now' }));

    await waitFor(() => {
      expect(screen.queryByRole('button', { name: 'Sync now' })).not.toBeInTheDocument();
    });
  });
});
