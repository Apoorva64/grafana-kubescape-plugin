import React, { useEffect, useRef, useState } from 'react';
import { css, keyframes } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Button, useStyles2 } from '@grafana/ui';
import { ApiError, apiClient } from '../../api/client';
import { SyncStatus } from '../../api/types';

type SyncPhase = 'idle' | 'queued' | 'running' | 'complete';

type SyncSnapshot = {
  pending: number;
  refreshing: boolean;
  attempts: string;
  hasDomains: boolean;
};

function syncSnapshot(status: SyncStatus | null | undefined): SyncSnapshot {
  const domains = Array.isArray(status?.domains) ? status.domains : [];
  const sources = Array.isArray(status?.sources) ? status.sources : [];
  const domainPending = domains.reduce((total, domain) => total + (Number.isFinite(domain.pending) ? domain.pending : 0), 0);
  const sourcePending = sources.reduce((total, source) => total + (Number.isFinite(source.pending) ? source.pending : 0), 0);
  return {
    pending: Math.max(domainPending, sourcePending),
    refreshing: domains.some((domain) => domain.refreshing),
    attempts: domains
      .map((domain) => `${domain.domain}:${domain.lastSyncAttemptAt ?? ''}:${domain.lastSyncAt ?? ''}`)
      .join('|'),
    hasDomains: domains.length > 0,
  };
}

const syncIndeterminate = keyframes`
  0% {
    transform: translateX(-100%);
  }
  100% {
    transform: translateX(250%);
  }
`;

export function SyncNowButton() {
  const styles = useStyles2(getStyles);
  const [sending, setSending] = useState(false);
  const [hidden, setHidden] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [phase, setPhase] = useState<SyncPhase>('idle');
  const [progress, setProgress] = useState<number | null>(null);
  const [progressLabel, setProgressLabel] = useState<string | null>(null);

  const mountedRef = useRef(true);
  const pollTimerRef = useRef<number | null>(null);
  const controllerRef = useRef<AbortController | null>(null);
  const baselineRef = useRef<SyncSnapshot | null>(null);
  const maxPendingRef = useRef(0);
  const activityRef = useRef(false);
  const pollsRef = useRef(0);
  const startedAtRef = useRef(0);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (pollTimerRef.current !== null) {
        window.clearTimeout(pollTimerRef.current);
      }
      controllerRef.current?.abort();
    };
  }, []);

  if (hidden) {
    return null;
  }

  const busy = sending || phase === 'queued' || phase === 'running';
  const phaseLabel =
    phase === 'complete'
      ? 'Sync complete'
      : phase === 'running'
        ? 'Synchronizing…'
        : phase === 'queued'
          ? 'Sync queued…'
          : '';

  const stopPolling = () => {
    if (pollTimerRef.current !== null) {
      window.clearTimeout(pollTimerRef.current);
      pollTimerRef.current = null;
    }
  };

  const onClick = async () => {
    stopPolling();
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setSending(true);
    setMessage(null);
    setPhase('queued');
    setProgress(null);
    setProgressLabel('Requesting sync…');
    activityRef.current = false;
    pollsRef.current = 0;
    maxPendingRef.current = 0;

    try {
      let baseline: SyncSnapshot | null = null;
      try {
        const initialStatus = await apiClient.getSyncStatus({ signal: controller.signal });
        if (!mountedRef.current) {
          return;
        }
        const initial = syncSnapshot(initialStatus);
        if (initial.hasDomains) {
          baseline = initial;
        }
      } catch (error) {
        const apiError = error instanceof ApiError ? error : null;
        if (apiError && (apiError.status === 403 || apiError.code === 'forbidden')) {
          setHidden(true);
          setPhase('idle');
          setSending(false);
          return;
        }
        // A missing baseline should not block a sync request; progress still
        // falls back to elapsed polling and any readable status.
      }

      const accepted = await apiClient.requestSync({ signal: controller.signal });
      if (!mountedRef.current) {
        return;
      }
      baselineRef.current = baseline;
      activityRef.current = Boolean(baseline?.refreshing);
      maxPendingRef.current = baseline?.pending ?? 0;
      startedAtRef.current = Date.now();
      setPhase('queued');
      setProgress(null);
      setProgressLabel(baseline?.refreshing ? 'Reconciling visible sources…' : 'Waiting for the background pass…');
      setMessage(
        accepted.coalesced
          ? `Sync already queued on replica ${accepted.replicaId}. This does not run a scanner.`
          : `Sync requested on replica ${accepted.replicaId}. This does not run a scanner.`
      );

      const poll = async (): Promise<void> => {
        if (!mountedRef.current) {
          return;
        }
        controllerRef.current?.abort();
        const pollController = new AbortController();
        controllerRef.current = pollController;
        pollsRef.current += 1;
        try {
          const status = await apiClient.getSyncStatus({ signal: pollController.signal });
          if (!mountedRef.current) {
            return;
          }
          const current = syncSnapshot(status);
          const baselineSnapshot = baselineRef.current;
          maxPendingRef.current = Math.max(maxPendingRef.current, current.pending);

          const meaningfulStatus = current.hasDomains || current.pending > 0 || current.refreshing;
          const changedFromBaseline = baselineSnapshot
            ? meaningfulStatus &&
              (current.attempts !== baselineSnapshot.attempts || current.pending !== baselineSnapshot.pending)
            : current.refreshing || current.pending > 0;
          const sawActivity = activityRef.current || current.refreshing || changedFromBaseline;
          if (current.refreshing) {
            activityRef.current = true;
          }

          if (Date.now() - startedAtRef.current > 5 * 60 * 1000) {
            stopPolling();
            setPhase('idle');
            setProgress(null);
            setProgressLabel(null);
            setMessage('Sync is still running in the background. Use Refresh view to load the next snapshot.');
            return;
          }

          const completed =
            !current.refreshing &&
            (sawActivity || (baselineSnapshot === null && pollsRef.current >= 2) || activityRef.current);
          if (completed) {
            activityRef.current = true;
            stopPolling();
            setPhase('complete');
            setProgress(100);
            setProgressLabel(
              current.pending > 0
                ? `${current.pending} record${current.pending === 1 ? '' : 's'} still pending`
                : 'All visible records reconciled'
            );
            return;
          }

          setPhase(current.refreshing || sawActivity ? 'running' : 'queued');
          if (maxPendingRef.current > 0 && current.pending < maxPendingRef.current) {
            const nextProgress = Math.min(
              95,
              Math.max(
                5,
                Math.round(((maxPendingRef.current - current.pending) / maxPendingRef.current) * 100)
              )
            );
            setProgress(nextProgress);
            setProgressLabel(
              `${current.pending} of ${maxPendingRef.current} pending record${maxPendingRef.current === 1 ? '' : 's'} remaining`
            );
          } else if (maxPendingRef.current > 0 && current.pending > 0) {
            setProgress(5);
            setProgressLabel(`${current.pending} pending record${current.pending === 1 ? '' : 's'}`);
          } else {
            setProgress(null);
            setProgressLabel(
              current.refreshing || sawActivity ? 'Reconciling visible sources…' : 'Waiting for the background pass…'
            );
          }
          pollTimerRef.current = window.setTimeout(() => {
            void poll();
          }, 1000);
        } catch (error) {
          if (!mountedRef.current) {
            return;
          }
          const apiError = error instanceof ApiError ? error : null;
          if (apiError && (apiError.status === 403 || apiError.code === 'forbidden')) {
            stopPolling();
            setHidden(true);
            setPhase('idle');
            setProgress(null);
            setProgressLabel(null);
            return;
          }
          if (Date.now() - startedAtRef.current > 5 * 60 * 1000) {
            stopPolling();
            setPhase('idle');
            setProgress(null);
            setProgressLabel(null);
            setMessage('Sync status could not be read. Try Refresh view later.');
            return;
          }
          pollTimerRef.current = window.setTimeout(() => {
            void poll();
          }, 2000);
        }
      };

      pollTimerRef.current = window.setTimeout(() => {
        void poll();
      }, 500);
    } catch (error) {
      const apiError = error instanceof ApiError ? error : null;
      if (mountedRef.current) {
        setPhase('idle');
        setProgress(null);
        setProgressLabel(null);
      }
      if (apiError && (apiError.status === 403 || apiError.code === 'forbidden')) {
        setHidden(true);
        return;
      }
      if (apiError && apiError.code === 'rate_limited') {
        setMessage(
          apiError.retryAfterSeconds !== null
            ? `Sync is rate limited. Retry after ${apiError.retryAfterSeconds} seconds.`
            : 'Sync is rate limited. Retry later.'
        );
      } else {
        setMessage(apiError?.message || 'Sync could not be requested.');
      }
    } finally {
      if (mountedRef.current) {
        setSending(false);
      }
    }
  };

  const progressValueText =
    phase === 'complete'
      ? progressLabel || 'Sync complete'
      : progressLabel || (phase === 'running' ? 'Synchronizing' : 'Waiting for sync');

  return (
    <div className={styles.container}>
      <Button
        type="button"
        size="sm"
        variant="secondary"
        disabled={busy}
        onClick={onClick}
        tooltip="Ask this Grafana replica to reconcile. This does not run a scanner."
      >
        {sending ? 'Requesting sync…' : busy ? 'Syncing…' : 'Sync now'}
      </Button>
      {phase !== 'idle' ? (
        <div className={styles.progress} data-testid="sync-progress">
          <div className={styles.progressHeader}>
            <span>{phaseLabel}</span>
            {progress !== null ? <span>{progress}%</span> : null}
          </div>
          <div
            className={styles.progressTrack}
            role="progressbar"
            aria-label="Sync progress"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={progress ?? undefined}
            aria-valuetext={progressValueText}
          >
            <div
              className={`${styles.progressFill} ${progress === null ? styles.progressIndeterminate : ''}`}
              style={progress === null ? undefined : { width: `${progress}%` }}
            />
          </div>
          {progressLabel ? (
            <span className={styles.progressLabel} role="status">
              {progressLabel}
            </span>
          ) : null}
        </div>
      ) : null}
      {message ? (
        <span className={styles.message} role="status">
          {message}
        </span>
      ) : null}
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(1)};
  `,
  message: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    max-width: 36ch;
  `,
  progress: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(0.25)};
    min-width: 160px;
    max-width: 240px;
  `,
  progressHeader: css`
    display: flex;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  progressTrack: css`
    position: relative;
    height: 6px;
    width: 100%;
    overflow: hidden;
    border-radius: ${theme.shape.radius.pill};
    background: ${theme.colors.background.secondary};
  `,
  progressFill: css`
    height: 100%;
    border-radius: ${theme.shape.radius.pill};
    background: ${theme.colors.primary.main};
    transition: width 0.25s ease;
  `,
  progressIndeterminate: css`
    width: 40%;
    animation: ${syncIndeterminate} 1.2s ease-in-out infinite;
  `,
  progressLabel: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    overflow-wrap: anywhere;
  `,
});
