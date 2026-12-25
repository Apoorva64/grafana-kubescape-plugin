import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { SyncStatus } from '../../api/types';
import { installFetchMock } from '../../testUtils/mockFetch';
import { InitialSyncProgress } from './InitialSyncProgress';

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

function syncStatus(active: boolean, phase: string, completed: number, total: number, percent: number): SyncStatus {
  return {
    generatedAt: '2026-12-25T10:00:00Z',
    replicaId: 'replica-1',
    domains: [],
    sources: [],
    orphanedReports: null,
    unattributedRecords: null,
    progress: { active, phase, completed, total, percent },
  };
}

describe('InitialSyncProgress', () => {
  test('renders first sync progress and calls onReady when complete', async () => {
    let calls = 0;
    const onReady = jest.fn();
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/sync')) {
        calls += 1;
        if (calls === 1) {
          return { data: syncStatus(true, 'fetching', 2, 8, 25) };
        }
        return { data: syncStatus(false, 'complete', 8, 8, 100) };
      }
      return { data: {} };
    });

    render(<InitialSyncProgress onReady={onReady} />);
    const progressbar = await screen.findByRole('progressbar', { name: 'First sync progress' });
    await waitFor(() => {
      expect(progressbar).toHaveAttribute('aria-valuenow', '25');
      expect(screen.getByText('2 of 8 records processed')).toBeInTheDocument();
    });
    await waitFor(
      () => {
        expect(progressbar).toHaveAttribute('aria-valuenow', '100');
        expect(screen.getByText('First snapshot published. Refreshing this view…')).toBeInTheDocument();
        expect(onReady).toHaveBeenCalledTimes(1);
      },
      { timeout: 3000 }
    );
  });


  test('does not move the visual percentage backwards when more work is discovered', async () => {
    let calls = 0;
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/sync')) {
        calls += 1;
        if (calls === 1) {
          return { data: syncStatus(true, 'fetching', 2, 5, 40) };
        }
        if (calls === 2) {
          return { data: syncStatus(true, 'fetching', 2, 20, 10) };
        }
        return { data: syncStatus(false, 'complete', 20, 20, 100) };
      }
      return { data: {} };
    });

    render(<InitialSyncProgress />);
    const progressbar = await screen.findByRole('progressbar', { name: 'First sync progress' });
    await waitFor(() => expect(progressbar).toHaveAttribute('aria-valuenow', '40'));
    await waitFor(() => expect(screen.getByText('2 of 20 records processed')).toBeInTheDocument(), { timeout: 3000 });
    expect(progressbar).toHaveAttribute('aria-valuenow', '40');
    await waitFor(() => expect(progressbar).toHaveAttribute('aria-valuenow', '100'), { timeout: 4000 });
  });
  test('falls back to indeterminate progress when sync status is forbidden', async () => {
    const { apiErrorReply } = require('../../testUtils/mockFetch') as typeof import('../../testUtils/mockFetch');
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/sync')) {
        return apiErrorReply(403, 'forbidden');
      }
      return { data: {} };
    });
    render(<InitialSyncProgress />);
    const progressbar = await screen.findByRole('progressbar', { name: 'First sync progress' });
    expect(progressbar).not.toHaveAttribute('aria-valuenow');
    expect(screen.getByText('Preparing first sync…')).toBeInTheDocument();
  });
});
