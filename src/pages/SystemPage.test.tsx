import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { apiClient } from '../api/client';
import { ScanStatus, Status, SyncStatus } from '../api/types';
import { apiErrorReply, installFetchMock } from '../testUtils/mockFetch';
import SystemPage from './SystemPage';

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

function makeStatus(overrides: Partial<Status> = {}): Status {
  return {
    generatedAt: '2026-12-22T12:00:05Z',
    replicaId: 'replica-1',
    profileId: 'profile-1',
    clusterName: 'demo',
    connectionMode: 'in-cluster',
    operatorNamespace: 'kubescape',
    kubernetesVersion: 'v1.31.1',
    reachable: true,
    checkedAt: '2026-12-22T12:00:00Z',
    sources: [
      {
        resource: 'vulnerabilitymanifestsummaries',
        available: true,
        required: true,
        versionMode: 'verified',
        lastInventoryAt: '2026-12-22T11:59:00Z',
        pending: 0,
        errorCode: null,
      },
    ],
    domains: [
      {
        domain: 'vulnerabilities',
        state: 'ready',
        lastSyncAt: '2026-12-22T11:59:00Z',
        lastSyncAttemptAt: '2026-12-22T11:59:00Z',
        refreshing: false,
        pending: 0,
        intervalSeconds: 60,
        warnings: [],
      },
    ],
    progress: { active: false, phase: 'idle', completed: 0, total: 0, percent: 100 },
    ...overrides,
  };
}

function makeSyncStatus(overrides: Partial<SyncStatus> = {}): SyncStatus {
  return {
    generatedAt: '2026-12-22T12:00:05Z',
    replicaId: 'replica-1',
    domains: makeStatus().domains,
    sources: makeStatus().sources,
    orphanedReports: 0,
    unattributedRecords: 0,
    progress: { active: false, phase: 'idle', completed: 0, total: 0, percent: 100 },
    ...overrides,
  };
}

function makeScanStatus(overrides: Partial<ScanStatus> = {}): ScanStatus {
  return {
    generatedAt: '2026-12-22T12:00:05Z',
    namespace: 'kubescape',
    cronJobs: [
      {
        name: 'kubevuln-scheduler',
        namespace: 'kubescape',
        scanType: 'vulnerability',
        schedule: '3 0 * * *',
        timeZone: 'UTC',
        suspend: false,
        active: 0,
        lastScheduleTime: '2026-12-22T00:03:00Z',
        lastSuccessfulTime: '2026-12-22T00:04:10Z',
        latestJobName: 'kubevuln-scheduler-29001',
        latestJobStatus: 'failed',
        latestJobReason: 'BackoffLimitExceeded',
        latestJobMessage: 'Job has reached the specified backoff limit',
        latestJobTime: '2026-12-22T00:04:10Z',
      },
    ],
    jobs: [
      {
        name: 'kubevuln-scheduler-29001',
        namespace: 'kubescape',
        cronJobName: 'kubevuln-scheduler',
        scanType: 'vulnerability',
        status: 'failed',
        reason: 'BackoffLimitExceeded',
        message: 'Job has reached the specified backoff limit',
        createdAt: '2026-12-22T00:03:00Z',
        startTime: '2026-12-22T00:03:01Z',
        completionTime: '2026-12-22T00:04:10Z',
        durationSeconds: 69,
        active: 0,
        succeeded: 0,
        failed: 4,
      },
    ],
    ...overrides,
  };
}

describe('SystemPage', () => {
  beforeEach(() => {
    jest.resetAllMocks();
    apiClient.clearCache();
  });

  test('shows system details and currently running scan progress', async () => {
    const status = makeStatus({
      progress: { active: true, phase: 'fetching', completed: 27, total: 50, percent: 54 },
    });
    const sync = makeSyncStatus({
      domains: [
        {
          domain: 'vulnerabilities',
          state: 'ready',
          lastSyncAt: '2026-12-22T11:59:00Z',
          lastSyncAttemptAt: '2026-12-22T12:00:00Z',
          refreshing: true,
          pending: 23,
          intervalSeconds: 60,
          warnings: [],
        },
      ],
      progress: status.progress,
    });
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/status')) {
        return { data: status };
      }
      if (url.pathname.endsWith('/v1/sync')) {
        return { data: sync };
      }
      if (url.pathname.endsWith('/v1/scans')) {
        return { data: makeScanStatus() };
      }
      return { data: {} };
    });

    render(<SystemPage />);

    expect(await screen.findByRole('heading', { name: 'Kubescape System' })).toBeInTheDocument();
    expect(await screen.findByText('v1.31.1')).toBeInTheDocument();
    expect(screen.getByText('replica-1')).toBeInTheDocument();
    expect(screen.getByText('Kubescape system scan reconciliation')).toBeInTheDocument();
    const progressbar = await screen.findByRole('progressbar', { name: 'Scan progress' });
    expect(progressbar).toHaveAttribute('aria-valuenow', '54');
    expect(screen.getByText('27 of 50 records processed')).toBeInTheDocument();
    expect(screen.getAllByText('Vulnerabilities').length).toBeGreaterThanOrEqual(1);
    expect(await screen.findByRole('heading', { name: 'Scan CronJobs' })).toBeInTheDocument();
    expect(screen.getAllByText('kubevuln-scheduler').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('kubevuln-scheduler-29001').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText('Failed').length).toBeGreaterThanOrEqual(2);
    expect(screen.getAllByText(/Job has reached the specified backoff limit/i).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByRole('heading', { name: 'Kubescape vulnerability scans and results' })).toBeInTheDocument();
    expect(screen.getByText('1 failed job')).toBeInTheDocument();
  });

  test('shows an idle state when nothing is running', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/status')) {
        return { data: makeStatus() };
      }
      if (url.pathname.endsWith('/v1/sync')) {
        return { data: makeSyncStatus() };
      }
      if (url.pathname.endsWith('/v1/scans')) {
        return { data: makeScanStatus({ cronJobs: [], jobs: [] }) };
      }
      return { data: {} };
    });

    render(<SystemPage />);

    await waitFor(() => {
      expect(screen.getByText('No currently running scans')).toBeInTheDocument();
    });
  });

  test('explains operator access requirement when forbidden', async () => {
    installFetchMock(() => apiErrorReply(403, 'forbidden'));

    render(<SystemPage />);

    await waitFor(() => {
      expect(screen.getByText('Operator access required')).toBeInTheDocument();
    });
    expect(screen.queryByText('No currently running scans')).not.toBeInTheDocument();
  });
});
