import React, { useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Button, useStyles2 } from '@grafana/ui';
import { ApiError, apiClient } from '../../api/client';

export function SyncNowButton() {
  const styles = useStyles2(getStyles);
  const [sending, setSending] = useState(false);
  const [hidden, setHidden] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  if (hidden) {
    return null;
  }

  const onClick = async () => {
    setSending(true);
    setMessage(null);
    try {
      const accepted = await apiClient.requestSync();
      setMessage(
        accepted.coalesced
          ? `Sync already queued on replica ${accepted.replicaId}. This does not run a scanner.`
          : `Sync requested on replica ${accepted.replicaId}. This does not run a scanner.`
      );
    } catch (error) {
      const apiError = error instanceof ApiError ? error : null;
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
      setSending(false);
    }
  };

  return (
    <div className={styles.container}>
      <Button
        type="button"
        size="sm"
        variant="secondary"
        disabled={sending}
        onClick={onClick}
        tooltip="Ask this Grafana replica to reconcile. This does not run a scanner."
      >
        {sending ? 'Requesting sync…' : 'Sync now'}
      </Button>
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
});
