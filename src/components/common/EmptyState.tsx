import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2 } from '@grafana/ui';

type Props = {
  title: string;
  message?: React.ReactNode;
  action?: React.ReactNode;
  compact?: boolean;
};

export function EmptyState({ title, message, action, compact }: Props) {
  const styles = useStyles2(getStyles);
  return (
    <div className={`${styles.container} ${compact ? styles.compact : ''}`} role="status">
      <div className={styles.title}>{title}</div>
      {message ? <div className={styles.message}>{message}</div> : null}
      {action ? <div className={styles.action}>{action}</div> : null}
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(3)};
    border: 1px dashed ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
  `,
  compact: css`
    padding: ${theme.spacing(2)};
  `,
  title: css`
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  message: css`
    color: ${theme.colors.text.secondary};
    max-width: 80ch;
  `,
  action: css`
    margin-top: ${theme.spacing(0.5)};
  `,
});
