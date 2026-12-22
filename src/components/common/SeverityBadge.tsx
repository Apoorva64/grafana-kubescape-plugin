import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2, useTheme2 } from '@grafana/ui';
import { Severity } from '../../api/types';
import { getSeverityBackground, getSeverityBorder, getSeverityColor } from './severity';

type Props = {
  severity: Severity | string;
  className?: string;
};

export function SeverityBadge({ severity, className }: Props) {
  const theme = useTheme2();
  const styles = useStyles2(getStyles);
  return (
    <span
      className={`${styles.badge} ${className || ''}`}
      style={{
        color: getSeverityColor(theme, severity),
        backgroundColor: getSeverityBackground(theme, severity),
        borderColor: getSeverityBorder(theme, severity),
      }}
    >
      {severity}
    </span>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  badge: css`
    display: inline-flex;
    align-items: center;
    padding: ${theme.spacing(0.25, 1)};
    border-radius: ${theme.shape.radius.default};
    border: 1px solid;
    font-size: ${theme.typography.bodySmall.fontSize};
    font-weight: ${theme.typography.fontWeightMedium};
    line-height: ${theme.typography.bodySmall.lineHeight};
    white-space: nowrap;
  `,
});
