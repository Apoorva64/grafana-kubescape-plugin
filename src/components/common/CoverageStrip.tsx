import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2 } from '@grafana/ui';
import { Coverage } from '../../api/types';
import { EM_DASH, formatPercent } from '../../utils/format';

type Props = {
  coverage: Coverage;
  compact?: boolean;
};

export function coverageSummaryText(coverage: Coverage): string {
  if (coverage.coveragePercent === null) {
    if (coverage.observed === 0) {
      return 'No observed container records. Coverage is not measured.';
    }
    return `${coverage.analyzed} of ${coverage.observed} observed container records analyzed (${EM_DASH})`;
  }
  return `${coverage.analyzed} of ${coverage.observed} observed container records analyzed (${formatPercent(
    coverage.coveragePercent
  )})`;
}

export function CoverageStrip({ coverage, compact }: Props) {
  const styles = useStyles2(getStyles);
  const percent = coverage.coveragePercent;
  const text = coverageSummaryText(coverage);
  const width = percent === null ? 0 : Math.max(0, Math.min(100, percent));
  const allUnsupported = coverage.observed > 0 && coverage.analyzed === 0 && coverage.unsupported === coverage.observed;
  const noUsable = coverage.observed > 0 && coverage.analyzed === 0;

  return (
    <div className={`${styles.wrapper} ${compact ? styles.compact : ''}`} data-testid="coverage-strip">
      <div className={styles.header}>
        <span className={styles.label}>Container observations analyzed</span>
        <span className={styles.percent} aria-hidden="true">
          {percent === null ? EM_DASH : formatPercent(percent)}
        </span>
      </div>
      <div
        className={styles.track}
        role="progressbar"
        aria-label="Container observations analyzed"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={percent === null ? undefined : percent}
        aria-valuetext={text}
      >
        <div className={styles.fill} style={{ width: `${width}%` }} />
      </div>
      <div className={styles.summary}>{text}</div>
      {!compact ? (
        <div className={styles.breakdown}>
          <span>Pending: {coverage.pending}</span>
          <span>Unsupported: {coverage.unsupported}</span>
          <span>Failed: {coverage.failed}</span>
          <span>Unresolved: {coverage.unresolved}</span>
        </div>
      ) : null}
      {allUnsupported ? (
        <div className={styles.explanation}>
          All observed records are unsupported by this adapter. Measured findings are unavailable rather than zero.
        </div>
      ) : noUsable ? (
        <div className={styles.explanation}>
          No observed records could be analyzed. Measured findings are unavailable rather than zero.
        </div>
      ) : null}
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  wrapper: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(0.5)};
  `,
  compact: css`
    gap: ${theme.spacing(0.25)};
  `,
  header: css`
    display: flex;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  label: css`
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  percent: css`
    color: ${theme.colors.text.secondary};
  `,
  track: css`
    height: 8px;
    width: 100%;
    background: ${theme.colors.background.secondary};
    border-radius: ${theme.shape.radius.pill};
    overflow: hidden;
  `,
  fill: css`
    height: 100%;
    background: ${theme.colors.primary.main};
  `,
  summary: css`
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  breakdown: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(0.5, 2)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  explanation: css`
    color: ${theme.colors.warning.text};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
});
