import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Alert, Button, useStyles2 } from '@grafana/ui';
import { ApiError, normalizeApiError } from '../../api/client';

type Props = {
  error: ApiError | unknown;
  onRetry?: () => void;
  title?: string;
  compact?: boolean;
};

export function ErrorState({ error, onRetry, title = 'Could not load this view', compact }: Props) {
  const styles = useStyles2(getStyles);
  const apiError = error instanceof ApiError ? error : normalizeApiError(error);
  const detail =
    apiError.code === 'internal_error' && apiError.requestId
      ? `Request ID: ${apiError.requestId}`
      : apiError.requestId
        ? `${apiError.message} (Request ID: ${apiError.requestId})`
        : apiError.message;

  return (
    <div className={compact ? styles.compact : undefined}>
      <Alert
        severity={apiError.code === 'not_found' ? 'warning' : 'error'}
        title={title}
        action={
          onRetry ? (
            <Button size="sm" variant="secondary" onClick={onRetry}>
              Retry
            </Button>
          ) : undefined
        }
      >
        {detail}
      </Alert>
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  compact: css`
    margin: ${theme.spacing(1, 0)};
  `,
});
