import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Alert, Button, Spinner, useStyles2 } from '@grafana/ui';
import { ApiError } from '../../api/client';
import { Meta } from '../../api/types';
import { formatDateTime } from '../../utils/format';

type Props = {
  meta?: Meta | null;
  error?: ApiError | null;
  conflictStopped?: boolean;
  loading?: boolean;
  onReload?: () => void;
};

function errorPresentation(error: ApiError): {
  severity: 'error' | 'warning' | 'info';
  title: string;
  message: string;
} {
  switch (error.code) {
    case 'initializing':
      return {
        severity: 'info',
        title: 'Initializing observations',
        message: 'No totals are shown until the first snapshot is published. This view will retry automatically.',
      };
    case 'sync_unavailable':
      return {
        severity: 'error',
        title: 'Synchronization unavailable',
        message: error.message || 'No usable snapshot is available. The collector will retry on its normal schedule.',
      };
    case 'source_access_denied':
      return {
        severity: 'error',
        title: 'Source access denied',
        message: 'Required source access was denied. Affected data has been withdrawn.',
      };
    case 'invalid_config':
      return {
        severity: 'error',
        title: 'Invalid app configuration',
        message: 'This app instance has an invalid deployment configuration. Contact the platform operator.',
      };
    case 'forbidden':
      return {
        severity: 'error',
        title: 'Access denied',
        message: 'You do not have access to this scope. Cached rows were cleared.',
      };
    case 'unauthenticated':
      return {
        severity: 'error',
        title: 'Session not authenticated',
        message: 'Sign in again to continue. Cached rows were cleared.',
      };
    case 'rate_limited':
      return {
        severity: 'warning',
        title: 'Rate limited',
        message:
          error.retryAfterSeconds !== null
            ? `Too many requests. Retry after ${error.retryAfterSeconds} seconds.`
            : error.message,
      };
    case 'query_timeout':
      return {
        severity: 'warning',
        title: 'Query timed out',
        message: 'Narrow the filters or try a smaller page size.',
      };
    case 'response_too_large':
      return {
        severity: 'warning',
        title: 'Response too large',
        message: 'Reduce the page size or narrow the request.',
      };
    case 'internal_error':
      return {
        severity: 'error',
        title: 'Internal error',
        message: error.requestId ? `Request ID: ${error.requestId}` : 'An internal error occurred.',
      };
    default:
      return {
        severity: 'error',
        title: 'Request failed',
        message: error.requestId ? `${error.message} (Request ID: ${error.requestId})` : error.message,
      };
  }
}

export function StatusBanner({ meta, error, conflictStopped, loading, onReload }: Props) {
  const styles = useStyles2(getStyles);
  const banners: React.ReactNode[] = [];

  if (conflictStopped) {
    banners.push(
      <Alert
        key="conflict"
        severity="error"
        title="Results changed"
        action={
          onReload ? (
            <Button size="sm" variant="secondary" onClick={onReload}>
              Reload this view
            </Button>
          ) : undefined
        }
      >
        Results changed. Reload this view.
      </Alert>
    );
  }

  if (error) {
    const presentation = errorPresentation(error);
    banners.push(
      <Alert
        key={`error-${error.code}-${error.status}`}
        severity={presentation.severity}
        title={presentation.title}
        action={
          onReload && error.code !== 'initializing' ? (
            <Button size="sm" variant="secondary" onClick={onReload}>
              Retry
            </Button>
          ) : undefined
        }
      >
        <div>{presentation.message}</div>
        {error.code === 'initializing' && loading ? (
          <div className={styles.inlineLoading}>
            <Spinner size="sm" /> Waiting for first snapshot…
          </div>
        ) : null}
      </Alert>
    );
  }

  if (meta) {
    if (meta.state === 'partial') {
      banners.push(
        <Alert key="partial" severity="warning" title="Partial observations">
          Some records could not be analyzed or linked. Known results are shown with explicit gaps; missing records are
          not treated as clean.
        </Alert>
      );
    }
    if (meta.state === 'stale') {
      banners.push(
        <Alert key="stale" severity="warning" title="Stale snapshot">
          A required source inventory failed or is overdue. Showing the last usable snapshot (last successful sync:{' '}
          {formatDateTime(meta.lastSyncAt)}).
        </Alert>
      );
    }
    if (meta.state === 'empty') {
      banners.push(
        <Alert key="empty" severity="info" title="No scan records observed">
          No visible scan records were observed for this scope. Counts that cannot be measured remain unknown.
        </Alert>
      );
    }
    if (meta.refreshing) {
      banners.push(
        <Alert key="refreshing" severity="info" title="Refreshing">
          <span className={styles.inlineLoading}>
            <Spinner size="sm" /> A background reconciliation is active. The current snapshot stays visible.
          </span>
        </Alert>
      );
    }
    if (meta.warnings.length > 0) {
      banners.push(
        <Alert key="warnings" severity="warning" title="Observation warnings">
          <ul className={styles.warningList}>
            {meta.warnings.map((warning, index) => (
              <li key={`${warning.code}-${index}`}>
                {warning.message}
                {warning.count !== null ? ` (${warning.count})` : ''}{' '}
                <span className={styles.code}>[{warning.code}]</span>
              </li>
            ))}
          </ul>
        </Alert>
      );
    }
  }

  if (banners.length === 0) {
    return null;
  }

  return <div className={styles.stack}>{banners}</div>;
}

const getStyles = (theme: GrafanaTheme2) => ({
  stack: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1)};
    margin-bottom: ${theme.spacing(2)};
  `,
  inlineLoading: css`
    display: inline-flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    margin-top: ${theme.spacing(1)};
  `,
  warningList: css`
    margin: 0;
    padding-left: ${theme.spacing(2.5)};
  `,
  code: css`
    color: ${theme.colors.text.secondary};
    font-family: ${theme.typography.fontFamilyMonospace};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
});
