import React from 'react';
import { css, keyframes } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { PluginPage } from '@grafana/runtime';
import { Alert, Badge, Button, Spinner, useStyles2 } from '@grafana/ui';
import { ApiError, apiClient, isAbortError, normalizeApiError } from '../api/client';
import {
  ScanCronJob,
  ScanJob,
  ScanStatus,
  SourceStatus,
  Status,
  SyncDomain,
  SyncProgress,
  SyncStatus,
} from '../api/types';
import { AppNav } from '../components/common/AppNav';
import { DataTable, DataTableColumn } from '../components/common/DataTable';
import { EmptyState } from '../components/common/EmptyState';
import { ErrorState } from '../components/common/ErrorState';
import { SyncNowButton } from '../components/common/SyncNowButton';
import { EM_DASH, formatDateTime } from '../utils/format';

type SystemDataState = {
  status: Status | null;
  sync: SyncStatus | null;
  scans: ScanStatus | null;
  statusError: ApiError | null;
  syncError: ApiError | null;
  scansError: ApiError | null;
  loading: boolean;
  refreshing: boolean;
  refresh: () => void;
};

const indeterminateAnimation = keyframes`
  0% {
    transform: translateX(-100%);
  }
  100% {
    transform: translateX(250%);
  }
`;

function safeArray<T>(value: T[] | null | undefined): T[] {
  return Array.isArray(value) ? value : [];
}

function domainLabel(domain: string): string {
  if (domain === 'vulnerabilities') {
    return 'Vulnerabilities';
  }
  if (domain === 'compliance') {
    return 'Compliance';
  }
  return domain;
}

function isForbidden(error: ApiError | null): boolean {
  return Boolean(error && (error.status === 403 || error.code === 'forbidden'));
}

function progressLabel(progress: SyncProgress | null): string {
  if (!progress) {
    return 'No active scan progress';
  }
  switch (progress.phase) {
    case 'preparing':
      return 'Preparing scan reconciliation…';
    case 'listing':
      return 'Discovering and listing scan records…';
    case 'fetching':
      return progress.total > 0
        ? `${progress.completed} of ${progress.total} records processed`
        : 'Fetching scan records…';
    case 'complete':
      return 'Scan reconciliation complete';
    case 'idle':
      return 'Idle';
    default:
      return progress.phase;
  }
}

function progressPercent(progress: SyncProgress | null): number | null {
  if (!progress || progress.total <= 0) {
    return null;
  }
  return Math.max(0, Math.min(100, progress.percent));
}

function useSystemData(): SystemDataState {
  const [status, setStatus] = React.useState<Status | null>(null);
  const [sync, setSync] = React.useState<SyncStatus | null>(null);
  const [scans, setScans] = React.useState<ScanStatus | null>(null);
  const [statusError, setStatusError] = React.useState<ApiError | null>(null);
  const [syncError, setSyncError] = React.useState<ApiError | null>(null);
  const [scansError, setScansError] = React.useState<ApiError | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [refreshing, setRefreshing] = React.useState(false);
  const [nonce, setNonce] = React.useState(0);

  React.useEffect(() => {
    let cancelled = false;
    let timer: number | null = null;
    let controller: AbortController | null = null;

    const poll = async () => {
      if (cancelled) {
        return;
      }
      controller?.abort();
      controller = new AbortController();
      const { signal } = controller;
      const [statusResult, syncResult, scansResult] = await Promise.allSettled([
        apiClient.getStatus({ signal, noCache: true }),
        apiClient.getSyncStatus({ signal }),
        apiClient.getScans({ signal }),
      ]);
      if (cancelled) {
        return;
      }

      let nextStatus: Status | null = null;
      let nextSync: SyncStatus | null = null;
      let nextScans: ScanStatus | null = null;
      if (statusResult.status === 'fulfilled') {
        nextStatus = statusResult.value;
        setStatus(nextStatus);
        setStatusError(null);
      } else if (!isAbortError(statusResult.reason)) {
        setStatusError(normalizeApiError(statusResult.reason));
      }
      if (syncResult.status === 'fulfilled') {
        nextSync = syncResult.value;
        setSync(nextSync);
        setSyncError(null);
      } else if (!isAbortError(syncResult.reason)) {
        setSyncError(normalizeApiError(syncResult.reason));
      }
      if (scansResult.status === 'fulfilled') {
        nextScans = scansResult.value;
        setScans(nextScans);
        setScansError(null);
      } else if (!isAbortError(scansResult.reason)) {
        setScansError(normalizeApiError(scansResult.reason));
      }

      setLoading(false);
      setRefreshing(false);

      const active =
        Boolean(nextStatus?.progress?.active) ||
        Boolean(nextSync?.progress?.active) ||
        safeArray(nextStatus?.domains).some((domain) => domain.refreshing) ||
        safeArray(nextSync?.domains).some((domain) => domain.refreshing) ||
        safeArray(nextScans?.jobs).some((job) => job.status === 'running' || job.status === 'pending');
      timer = window.setTimeout(
        () => {
          void poll();
        },
        active ? 1000 : 5000
      );
    };

    void poll();
    return () => {
      cancelled = true;
      if (timer !== null) {
        window.clearTimeout(timer);
      }
      controller?.abort();
    };
  }, [nonce]);

  const refresh = React.useCallback(() => {
    setRefreshing(true);
    setNonce((value) => value + 1);
  }, []);

  return { status, sync, scans, statusError, syncError, scansError, loading, refreshing, refresh };
}

function availabilityBadge(source: SourceStatus) {
  if (source.available) {
    return <Badge text="Available" color="green" />;
  }
  return <Badge text={source.required ? 'Unavailable' : 'Disabled'} color={source.required ? 'red' : 'darkgrey'} />;
}

function domainStateColor(state: string): 'green' | 'orange' | 'red' | 'darkgrey' {
  switch (state) {
    case 'ready':
      return 'green';
    case 'initializing':
    case 'partial':
    case 'empty':
    case 'stale':
      return 'orange';
    case 'unavailable':
    case 'blocked':
      return 'red';
    default:
      return 'darkgrey';
  }
}

function scanTypeLabel(scanType: string): string {
  switch (scanType) {
    case 'vulnerability':
      return 'Vulnerability';
    case 'posture':
      return 'Posture';
    default:
      return 'Other';
  }
}

function scanTypeColor(scanType: string): 'blue' | 'orange' | 'darkgrey' {
  switch (scanType) {
    case 'vulnerability':
      return 'blue';
    case 'posture':
      return 'orange';
    default:
      return 'darkgrey';
  }
}

function scanStatusColor(status: string | null | undefined): 'green' | 'red' | 'blue' | 'orange' | 'darkgrey' {
  switch (status) {
    case 'complete':
    case 'succeeded':
      return 'green';
    case 'failed':
      return 'red';
    case 'running':
      return 'blue';
    case 'pending':
      return 'orange';
    default:
      return 'darkgrey';
  }
}

function scanStatusLabel(status: string | null | undefined): string {
  switch (status) {
    case 'complete':
      return 'Complete';
    case 'failed':
      return 'Failed';
    case 'running':
      return 'Running';
    case 'pending':
      return 'Pending';
    default:
      return status || 'Unknown';
  }
}

function formatDuration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) {
    return EM_DASH;
  }
  if (seconds < 60) {
    return `${seconds}s`;
  }
  const minutes = Math.floor(seconds / 60);
  const remainder = seconds % 60;
  if (minutes < 60) {
    return remainder > 0 ? `${minutes}m ${remainder}s` : `${minutes}m`;
  }
  const hours = Math.floor(minutes / 60);
  const remMinutes = minutes % 60;
  return remMinutes > 0 ? `${hours}h ${remMinutes}m` : `${hours}h`;
}

function scanResultText(reason: string | null | undefined, message: string | null | undefined): string {
  if (message && reason && message !== reason) {
    return `${reason}: ${message}`;
  }
  return message || reason || EM_DASH;
}

const cronJobColumns: Array<DataTableColumn<ScanCronJob>> = [
  {
    key: 'name',
    header: 'CronJob',
    render: (row) => <span>{row.name}</span>,
  },
  {
    key: 'type',
    header: 'Scan type',
    render: (row) => <Badge text={scanTypeLabel(row.scanType)} color={scanTypeColor(row.scanType)} />,
  },
  {
    key: 'schedule',
    header: 'Schedule',
    render: (row) => (
      <span>
        {row.schedule}
        {row.timeZone ? ` (${row.timeZone})` : ''}
      </span>
    ),
  },
  {
    key: 'suspend',
    header: 'Suspended',
    render: (row) => (row.suspend ? 'Yes' : 'No'),
  },
  {
    key: 'active',
    header: 'Active jobs',
    align: 'right',
    render: (row) => row.active,
  },
  {
    key: 'lastScheduleTime',
    header: 'Last schedule',
    render: (row) => formatDateTime(row.lastScheduleTime),
  },
  {
    key: 'lastSuccessfulTime',
    header: 'Last successful',
    render: (row) => formatDateTime(row.lastSuccessfulTime),
  },
  {
    key: 'latestResult',
    header: 'Latest result',
    render: (row) => {
      if (!row.latestJobStatus) {
        return <span>{EM_DASH}</span>;
      }
      return (
        <div>
          <Badge text={scanStatusLabel(row.latestJobStatus)} color={scanStatusColor(row.latestJobStatus)} />
          {row.latestJobName ? <span> {row.latestJobName}</span> : null}
          {row.latestJobMessage || row.latestJobReason ? (
            <div>{scanResultText(row.latestJobReason, row.latestJobMessage)}</div>
          ) : null}
          {row.latestJobTime ? <div>{formatDateTime(row.latestJobTime)}</div> : null}
        </div>
      );
    },
  },
];

const scanJobColumns: Array<DataTableColumn<ScanJob>> = [
  {
    key: 'name',
    header: 'Job',
    render: (row) => <span>{row.name}</span>,
  },
  {
    key: 'type',
    header: 'Scan type',
    render: (row) => <Badge text={scanTypeLabel(row.scanType)} color={scanTypeColor(row.scanType)} />,
  },
  {
    key: 'cronJobName',
    header: 'CronJob',
    render: (row) => row.cronJobName || EM_DASH,
  },
  {
    key: 'status',
    header: 'Result',
    render: (row) => <Badge text={scanStatusLabel(row.status)} color={scanStatusColor(row.status)} />,
  },
  {
    key: 'startTime',
    header: 'Started',
    render: (row) => formatDateTime(row.startTime || row.createdAt),
  },
  {
    key: 'completionTime',
    header: 'Completed',
    render: (row) => formatDateTime(row.completionTime),
  },
  {
    key: 'duration',
    header: 'Duration',
    render: (row) => formatDuration(row.durationSeconds),
  },
  {
    key: 'counts',
    header: 'Succeeded / Failed / Active',
    render: (row) => `${row.succeeded} / ${row.failed} / ${row.active}`,
  },
  {
    key: 'detail',
    header: 'Failure / result detail',
    render: (row) => scanResultText(row.reason, row.message),
  },
];

const sourceColumns: Array<DataTableColumn<SourceStatus>> = [
  {
    key: 'resource',
    header: 'Resource',
    render: (row) => <span>{row.resource}</span>,
  },
  {
    key: 'available',
    header: 'Availability',
    render: (row) => availabilityBadge(row),
  },
  {
    key: 'required',
    header: 'Required',
    render: (row) => (row.required ? 'Yes' : 'No'),
  },
  {
    key: 'versionMode',
    header: 'Version mode',
    render: (row) => row.versionMode,
  },
  {
    key: 'pending',
    header: 'Pending',
    align: 'right',
    render: (row) => row.pending,
  },
  {
    key: 'lastInventoryAt',
    header: 'Last inventory',
    render: (row) => formatDateTime(row.lastInventoryAt),
  },
  {
    key: 'errorCode',
    header: 'Error',
    render: (row) => row.errorCode || EM_DASH,
  },
];

const domainColumns: Array<DataTableColumn<SyncDomain>> = [
  {
    key: 'domain',
    header: 'Domain',
    render: (row) => <span>{domainLabel(row.domain)}</span>,
  },
  {
    key: 'state',
    header: 'State',
    render: (row) => <Badge text={row.state} color={domainStateColor(row.state)} />,
  },
  {
    key: 'activity',
    header: 'Activity',
    render: (row) =>
      row.refreshing ? (
        <span>
          <Spinner size="sm" /> Running
        </span>
      ) : (
        'Idle'
      ),
  },
  {
    key: 'pending',
    header: 'Pending',
    align: 'right',
    render: (row) => row.pending,
  },
  {
    key: 'interval',
    header: 'Interval',
    render: (row) => `${row.intervalSeconds}s`,
  },
  {
    key: 'lastSyncAt',
    header: 'Last sync',
    render: (row) => formatDateTime(row.lastSyncAt),
  },
  {
    key: 'lastSyncAttemptAt',
    header: 'Last attempt',
    render: (row) => formatDateTime(row.lastSyncAttemptAt),
  },
  {
    key: 'warnings',
    header: 'Warnings',
    render: (row) => (row.warnings.length > 0 ? row.warnings.map((warning) => warning.message).join('; ') : EM_DASH),
  },
];

function SystemError({ error, title }: { error: ApiError; title: string }) {
  if (isForbidden(error)) {
    return (
      <Alert severity="warning" title="Operator access required">
        The System tab shows replica, source and live scan progress information. It requires an operator role with
        unrestricted access.
      </Alert>
    );
  }
  return <ErrorState error={error} title={title} compact />;
}

function RunningScans({ progress, domains }: { progress: SyncProgress | null; domains: SyncDomain[] }) {
  const styles = useStyles2(getStyles);
  const progressActive = Boolean(progress?.active);
  const runningDomains = domains.filter((domain) => domain.refreshing);
  const running = progressActive || runningDomains.length > 0;

  if (!running) {
    return (
      <EmptyState
        title="No currently running scans"
        message="No scan reconciliation is active on this Grafana replica. Completed Kubescape scans are read from Storage and appear in the Overview, Vulnerabilities and Compliance tabs."
      />
    );
  }

  const percent = progressPercent(progress);
  const label = progressLabel(progress);

  return (
    <div className={styles.runningList} data-testid="running-scans">
      {progressActive ? (
        <div className={styles.runningCard} data-testid="system-progress">
          <div className={styles.runningHeader}>
            <div>
              <div className={styles.runningTitle}>Kubescape system scan reconciliation</div>
              <div className={styles.runningSubtitle}>
                Phase: {progress?.phase || 'unknown'}
                {progress && progress.total > 0 ? ` · ${progress.completed} of ${progress.total} records` : null}
              </div>
            </div>
            {percent !== null ? <span className={styles.percent}>{percent}%</span> : <span>In progress</span>}
          </div>
          <div
            className={styles.progressTrack}
            role="progressbar"
            aria-label="Scan progress"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={percent ?? undefined}
            aria-valuetext={label}
          >
            <div
              className={`${styles.progressFill} ${percent === null ? styles.progressIndeterminate : ''}`}
              style={percent === null ? undefined : { width: `${percent}%` }}
            />
          </div>
          <span className={styles.runningLabel} role="status">
            {label}
          </span>
        </div>
      ) : null}

      {runningDomains.map((domain) => (
        <div key={domain.domain} className={styles.runningCard} data-testid={`system-domain-progress-${domain.domain}`}>
          <div className={styles.runningHeader}>
            <div>
              <div className={styles.runningTitle}>{domainLabel(domain.domain)} scan reconciliation</div>
              <div className={styles.runningSubtitle}>
                State: {domain.state} · {domain.pending} pending record{domain.pending === 1 ? '' : 's'}
              </div>
            </div>
            <Badge text="Running" color="blue" />
          </div>
          {!progressActive ? (
            <div
              className={styles.progressTrack}
              role="progressbar"
              aria-label={`${domainLabel(domain.domain)} scan progress`}
              aria-valuetext={`${domainLabel(domain.domain)} scan running`}
            >
              <div className={`${styles.progressFill} ${styles.progressIndeterminate}`} />
            </div>
          ) : null}
        </div>
      ))}
    </div>
  );
}

function SystemPage() {
  const styles = useStyles2(getStyles);
  const { status, sync, scans, statusError, syncError, scansError, loading, refreshing, refresh } = useSystemData();

  const syncDomains = safeArray(sync?.domains);
  const statusDomains = safeArray(status?.domains);
  const domains = syncDomains.length > 0 ? syncDomains : statusDomains;
  const syncSources = safeArray(sync?.sources);
  const statusSources = safeArray(status?.sources);
  const sources = syncSources.length > 0 ? syncSources : statusSources;
  const cronJobs = safeArray(scans?.cronJobs);
  const scanJobs = safeArray(scans?.jobs);
  const progress = sync?.progress ?? status?.progress ?? null;
  const clusterName = status?.clusterName || status?.profileId || 'Kubescape system';
  const sameError =
    statusError && syncError && statusError.code === syncError.code && statusError.status === syncError.status;

  return (
    <PluginPage pageNav={{ text: 'System' }}>
      <div className={styles.page} data-testid="system-page">
        <AppNav current="system" />

        <header className={styles.header}>
          <div>
            <h1 className={styles.title}>Kubescape System</h1>
            <div className={styles.subtitle}>
              Runtime, scan CronJobs, Kubescape vulnerability scan results and currently running scan reconciliation for{' '}
              {clusterName}.
            </div>
          </div>
          <div className={styles.actions}>
            <Button
              type="button"
              size="sm"
              variant="primary"
              icon="sync"
              onClick={refresh}
              disabled={refreshing || loading}
              tooltip="Reload system status. This does not run a scanner."
            >
              {refreshing ? 'Refreshing…' : 'Refresh system'}
            </Button>
            <SyncNowButton />
          </div>
        </header>

        {loading && !status && !sync && !scans ? (
          <div className={styles.loading} role="status">
            <Spinner size="md" /> Loading Kubescape system status…
          </div>
        ) : null}

        {sameError && statusError ? (
          <SystemError error={statusError} title="Could not load system status" />
        ) : (
          <>
            {statusError ? <SystemError error={statusError} title="Could not load system status" /> : null}
            {syncError ? <SystemError error={syncError} title="Could not load sync status" /> : null}
          </>
        )}
        {scansError ? (
          isForbidden(scansError) ? (
            <Alert severity="warning" title="Scan job access required">
              The System tab needs read-only access to batch/v1 cronjobs and jobs in the Kubescape operator namespace to
              show scan schedules and their results.
            </Alert>
          ) : (
            <ErrorState error={scansError} title="Could not load scan jobs" compact />
          )
        ) : null}

        {(status || sync || scans) && (
          <>
            <section className={styles.section} aria-label="Currently running scans">
              <div className={styles.sectionHeader}>
                <div>
                  <h2 className={styles.sectionTitle}>Currently running scans</h2>
                  <div className={styles.sectionSubtitle}>
                    Live reconciliation and scan progress on this Grafana replica. Updates automatically while work is
                    active; this view never triggers a Kubescape scan.
                  </div>
                </div>
                {progress?.active ? <Badge text="Active" color="blue" /> : <Badge text="Idle" color="darkgrey" />}
              </div>
              <RunningScans progress={progress} domains={domains} />
            </section>

            {scans ? (
              <>
                <section className={styles.section} aria-label="Scan CronJobs">
                  <div className={styles.sectionHeader}>
                    <div>
                      <h2 className={styles.sectionTitle}>Scan CronJobs</h2>
                      <div className={styles.sectionSubtitle}>
                        Kubescape posture and vulnerability scan schedules in namespace {scans.namespace || 'kubescape'}
                        , with the latest job result for each schedule.
                      </div>
                    </div>
                    {cronJobs.some((job) => job.latestJobStatus === 'failed') ? (
                      <Badge text="Failure detected" color="red" />
                    ) : null}
                  </div>
                  <DataTable
                    rows={cronJobs}
                    columns={cronJobColumns}
                    getRowId={(row) => `${row.namespace}/${row.name}`}
                    caption="Scan CronJobs"
                    loading={loading || refreshing}
                    emptyState={
                      <EmptyState
                        compact
                        title="No scan CronJobs found"
                        message={`No batch/v1 CronJobs were found in namespace ${scans.namespace || 'kubescape'}.`}
                      />
                    }
                  />
                </section>

                <section className={styles.section} aria-label="Kubescape vulnerability scans and results">
                  <div className={styles.sectionHeader}>
                    <div>
                      <h2 className={styles.sectionTitle}>Kubescape vulnerability scans and results</h2>
                      <div className={styles.sectionSubtitle}>
                        Recent vulnerability and posture scan Jobs, including failures, completion status, duration and
                        recorded failure details.
                      </div>
                    </div>
                    {scanJobs.some((job) => job.status === 'failed') ? (
                      <Badge
                        text={`${scanJobs.filter((job) => job.status === 'failed').length} failed job${
                          scanJobs.filter((job) => job.status === 'failed').length === 1 ? '' : 's'
                        }`}
                        color="red"
                      />
                    ) : null}
                  </div>
                  <DataTable
                    rows={scanJobs}
                    columns={scanJobColumns}
                    getRowId={(row) => `${row.namespace}/${row.name}`}
                    caption="Kubescape vulnerability scans and results"
                    loading={loading || refreshing}
                    emptyState={
                      <EmptyState
                        compact
                        title="No scan jobs found"
                        message={`No batch/v1 Jobs were found in namespace ${scans.namespace || 'kubescape'}.`}
                      />
                    }
                  />
                </section>
              </>
            ) : null}

            <section className={styles.section} aria-label="Kubescape system details">
              <div className={styles.sectionHeader}>
                <div>
                  <h2 className={styles.sectionTitle}>System</h2>
                  <div className={styles.sectionSubtitle}>
                    Deployment profile, Kubernetes connectivity and published snapshot metadata.
                  </div>
                </div>
              </div>
              <dl className={styles.metaGrid}>
                <div className={styles.metaItem}>
                  <dt>Cluster</dt>
                  <dd>{status?.clusterName || EM_DASH}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Profile</dt>
                  <dd>{status?.profileId || EM_DASH}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Replica</dt>
                  <dd className={styles.mono}>{status?.replicaId || sync?.replicaId || EM_DASH}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Connection mode</dt>
                  <dd>{status?.connectionMode || EM_DASH}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Operator namespace</dt>
                  <dd>{status?.operatorNamespace || EM_DASH}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Kubernetes version</dt>
                  <dd>{status?.kubernetesVersion || EM_DASH}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Storage reachability</dt>
                  <dd>
                    {status?.reachable === null || status?.reachable === undefined
                      ? 'Unknown'
                      : status.reachable
                        ? 'Reachable'
                        : 'Unreachable'}
                  </dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Last checked</dt>
                  <dd>{formatDateTime(status?.checkedAt ?? null)}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Generated at</dt>
                  <dd>{formatDateTime(status?.generatedAt ?? sync?.generatedAt ?? null)}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Orphaned reports</dt>
                  <dd>{sync?.orphanedReports ?? EM_DASH}</dd>
                </div>
                <div className={styles.metaItem}>
                  <dt>Unattributed records</dt>
                  <dd>{sync?.unattributedRecords ?? EM_DASH}</dd>
                </div>
              </dl>
            </section>

            <section className={styles.section} aria-label="Sync domains">
              <div className={styles.sectionHeader}>
                <div>
                  <h2 className={styles.sectionTitle}>Sync domains</h2>
                  <div className={styles.sectionSubtitle}>
                    Background reconciliation state, pending records and timing for vulnerability and compliance scan
                    data.
                  </div>
                </div>
              </div>
              <DataTable
                rows={domains}
                columns={domainColumns}
                getRowId={(row) => row.domain}
                caption="Sync domains"
                loading={loading || refreshing}
                emptyState={
                  <EmptyState compact title="No sync domains reported" message="No domain status is available yet." />
                }
              />
            </section>

            <section className={styles.section} aria-label="Kubescape sources">
              <div className={styles.sectionHeader}>
                <div>
                  <h2 className={styles.sectionTitle}>Kubescape sources</h2>
                  <div className={styles.sectionSubtitle}>
                    Read-only Kubescape Storage resources discovered for this deployment profile.
                  </div>
                </div>
              </div>
              <DataTable
                rows={sources}
                columns={sourceColumns}
                getRowId={(row) => row.resource}
                caption="Kubescape sources"
                loading={loading || refreshing}
                emptyState={
                  <EmptyState compact title="No sources reported" message="No source status is available yet." />
                }
              />
            </section>
          </>
        )}
      </div>
    </PluginPage>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  page: css`
    padding: ${theme.spacing(2)};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(2)};
    min-width: 0;
  `,
  header: css`
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  title: css`
    margin: 0;
    font-size: ${theme.typography.h3.fontSize};
    line-height: ${theme.typography.h3.lineHeight};
  `,
  subtitle: css`
    margin-top: ${theme.spacing(0.5)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  actions: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(1)};
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(3)};
    color: ${theme.colors.text.secondary};
  `,
  section: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
    padding: ${theme.spacing(2)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.primary};
    min-width: 0;
  `,
  sectionHeader: css`
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  sectionTitle: css`
    margin: 0;
    font-size: ${theme.typography.h4.fontSize};
    line-height: ${theme.typography.h4.lineHeight};
  `,
  sectionSubtitle: css`
    margin-top: ${theme.spacing(0.5)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  metaGrid: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(1, 3)};
    margin: 0;
    padding: ${theme.spacing(1.5)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
  `,
  metaItem: css`
    margin: 0;
    min-width: 140px;

    dt {
      color: ${theme.colors.text.secondary};
      font-size: ${theme.typography.bodySmall.fontSize};
    }

    dd {
      margin: ${theme.spacing(0.25)} 0 0;
      font-size: ${theme.typography.body.fontSize};
    }
  `,
  mono: css`
    font-family: ${theme.typography.fontFamilyMonospace};
    font-size: ${theme.typography.bodySmall.fontSize};
    word-break: break-all;
  `,
  runningList: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
  `,
  runningCard: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(1.5)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
  `,
  runningHeader: css`
    display: flex;
    flex-wrap: wrap;
    align-items: flex-start;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  runningTitle: css`
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  runningSubtitle: css`
    margin-top: ${theme.spacing(0.25)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  percent: css`
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  runningLabel: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  progressTrack: css`
    position: relative;
    height: 8px;
    width: 100%;
    overflow: hidden;
    border-radius: ${theme.shape.radius.pill};
    background: ${theme.colors.background.primary};
  `,
  progressFill: css`
    height: 100%;
    border-radius: ${theme.shape.radius.pill};
    background: ${theme.colors.primary.main};
    transition: width 0.25s ease;
  `,
  progressIndeterminate: css`
    width: 40%;
    animation: ${indeterminateAnimation} 1.2s ease-in-out infinite;
  `,
});

export default SystemPage;
