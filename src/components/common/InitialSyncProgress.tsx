import React, { useEffect, useRef, useState } from 'react';
import { css, keyframes } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2 } from '@grafana/ui';
import { ApiError, apiClient, isAbortError } from '../../api/client';
import { SyncProgress } from '../../api/types';

type Props = {
  onReady?: () => void;
};

const indeterminateAnimation = keyframes`
  0% {
    transform: translateX(-100%);
  }
  100% {
    transform: translateX(250%);
  }
`;

function progressLabel(progress: SyncProgress | null): string {
  if (!progress) {
    return 'Preparing first sync…';
  }
  if (!progress.active && progress.phase === 'complete') {
    return 'First snapshot published. Refreshing this view…';
  }
  if (progress.phase === 'fetching' && progress.total > 0) {
    return `${progress.completed} of ${progress.total} records processed`;
  }
  if (progress.phase === 'listing') {
    return 'Discovering and listing scan records…';
  }
  return 'Preparing first sync…';
}

export function InitialSyncProgress({ onReady }: Props) {
  const styles = useStyles2(getStyles);
  const [progress, setProgress] = useState<SyncProgress | null>(null);
  const onReadyRef = useRef(onReady);
  const lastReadyAttemptRef = useRef(0);
  const maxPercentRef = useRef(0);

  useEffect(() => {
    onReadyRef.current = onReady;
  }, [onReady]);

  useEffect(() => {
    let cancelled = false;
    let timer: number | null = null;
    let controller: AbortController | null = null;
    let denied = false;

    const schedule = (delay: number) => {
      if (cancelled || denied) {
        return;
      }
      timer = window.setTimeout(() => {
        void poll();
      }, delay);
    };

    const poll = async () => {
      if (cancelled || denied) {
        return;
      }
      controller?.abort();
      controller = new AbortController();
      try {
        const status = await apiClient.getSyncStatus({ signal: controller.signal });
        if (cancelled) {
          return;
        }
        let next = status.progress ?? null;
        if (next) {
          if (next.total > 0) {
            const candidate = !next.active && next.phase === 'complete' ? 100 : next.percent;
            maxPercentRef.current = Math.max(maxPercentRef.current, Math.max(0, Math.min(100, candidate)));
          }
          if (next.active) {
            next = { ...next, percent: Math.max(next.percent, maxPercentRef.current) };
          }
        }
        setProgress((previous) => {
          if (
            previous &&
            next &&
            previous.active === next.active &&
            previous.phase === next.phase &&
            previous.completed === next.completed &&
            previous.total === next.total &&
            previous.percent === next.percent
          ) {
            return previous;
          }
          if (previous === null && next === null) {
            return previous;
          }
          return next;
        });
        if (next && !next.active && next.phase === 'complete') {
          const now = Date.now();
          if (now - lastReadyAttemptRef.current >= 2000) {
            lastReadyAttemptRef.current = now;
            onReadyRef.current?.();
          }
          schedule(2000);
          return;
        }
        schedule(1000);
      } catch (error) {
        if (cancelled || isAbortError(error)) {
          return;
        }
        const apiError = error instanceof ApiError ? error : null;
        if (apiError && (apiError.status === 403 || apiError.code === 'forbidden')) {
          denied = true;
          setProgress(null);
          // Viewers cannot read operator sync status. Fall back to a slower
          // summary retry until the first snapshot becomes readable.
          const retry = () => {
            if (cancelled) {
              return;
            }
            onReadyRef.current?.();
            timer = window.setTimeout(retry, 3000);
          };
          retry();
          return;
        }
        schedule(2000);
      }
    };

    void poll();
    return () => {
      cancelled = true;
      if (timer !== null) {
        window.clearTimeout(timer);
      }
      controller?.abort();
    };
  }, []);

  const complete = Boolean(progress && !progress.active && progress.phase === 'complete');
  const hasTotal = Boolean(progress && progress.total > 0);
  const percent = hasTotal && progress ? Math.max(0, Math.min(100, complete ? 100 : progress.percent)) : null;
  const label = progressLabel(progress);

  return (
    <div className={styles.container} data-testid="first-sync-progress">
      <div className={styles.header}>
        <span>First sync</span>
        {percent !== null ? <span>{percent}%</span> : null}
      </div>
      <div
        className={styles.track}
        role="progressbar"
        aria-label="First sync progress"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent ?? undefined}
        aria-valuetext={label}
      >
        <div
          className={`${styles.fill} ${percent === null ? styles.indeterminate : ''}`}
          style={percent === null ? undefined : { width: `${percent}%` }}
        />
      </div>
      <span className={styles.label} role="status">
        {label}
      </span>
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(0.5)};
    max-width: 520px;
    margin-top: ${theme.spacing(1)};
  `,
  header: css`
    display: flex;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  track: css`
    position: relative;
    height: 8px;
    width: 100%;
    overflow: hidden;
    border-radius: ${theme.shape.radius.pill};
    background: ${theme.colors.background.secondary};
  `,
  fill: css`
    height: 100%;
    border-radius: ${theme.shape.radius.pill};
    background: ${theme.colors.primary.main};
    transition: width 0.25s ease;
  `,
  indeterminate: css`
    width: 40%;
    animation: ${indeterminateAnimation} 1.2s ease-in-out infinite;
  `,
  label: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
});
