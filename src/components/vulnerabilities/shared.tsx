import React, { useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Button, useStyles2, useTheme2 } from '@grafana/ui';
import { FindingCounts, FixCounts, Package, QueryParams, SeverityCounts, Target } from '../../api/types';
import { EM_DASH, resourcesLabel } from '../../utils/format';
import { compactParams } from '../../utils/urlState';
import { getSeverityBackground, getSeverityBorder, getSeverityColor } from '../common/severity';

export type DrilldownContext = {
  revision: string;
  baseParams: QueryParams;
  onConflict: () => void;
};

export function mergeParams(base: QueryParams, revision: string, extra: QueryParams = {}): QueryParams {
  return compactParams({ ...base, ...extra, revision });
}

export function FixBreakdown({ fixes }: { fixes: FixCounts | null | undefined }) {
  const styles = useStyles2(getStyles);
  if (!fixes) {
    return <span className={styles.muted}>No measured reports</span>;
  }
  return (
    <span className={styles.fixList}>
      <span className={`${styles.fixItem} ${styles.fixAvailable}`}>Available: {fixes.available}</span>
      <span className={`${styles.fixItem} ${styles.fixUnavailable}`}>Unavailable: {fixes.unavailable}</span>
      <span className={`${styles.fixItem} ${styles.fixUnknown}`}>Unknown: {fixes.unknown}</span>
    </span>
  );
}

export function SeveritySummary({
  counts,
  unavailableLabel = 'No measured reports',
}: {
  counts: SeverityCounts | null | undefined;
  unavailableLabel?: string;
}) {
  const theme = useTheme2();
  const styles = useStyles2(getStyles);
  if (!counts) {
    return <>{unavailableLabel}</>;
  }
  const entries: Array<[string, number]> = [
    ['Critical', counts.critical],
    ['High', counts.high],
    ['Medium', counts.medium],
    ['Low', counts.low],
    ['Negligible', counts.negligible],
    ['Unknown', counts.unknown],
  ];
  const nonZero = entries.filter(([, value]) => value > 0);
  if (nonZero.length === 0) {
    return <>0 findings</>;
  }
  return (
    <span className={styles.severityList}>
      {nonZero.map(([label, value]) => (
        <span
          key={label}
          className={styles.severityItem}
          style={{
            color: getSeverityColor(theme, label),
            backgroundColor: getSeverityBackground(theme, label),
            borderColor: getSeverityBorder(theme, label),
          }}
        >
          {label}: {value}
        </span>
      ))}
    </span>
  );
}

export function FindingCountsCell({ counts }: { counts: FindingCounts | null | undefined }) {
  if (!counts) {
    return <>No measured reports</>;
  }
  return <>{counts.imageFindings} image findings</>;
}

export function TargetCell({ target }: { target: Target }) {
  return (
    <span title={resourcesLabel(target.kind, target.namespace, target.name)}>
      {resourcesLabel(target.kind, target.namespace, target.name)}
    </span>
  );
}

export function PackageCell({ pkg, href }: { pkg: Package; href?: string }) {
  const styles = useStyles2(getStyles);
  const version = pkg.installedVersion ?? EM_DASH;
  const type = pkg.packageType ? ` (${pkg.packageType})` : '';
  const content = (
    <span>
      <span className={stylesStrong}>{pkg.name}</span> {version}
      {type}
    </span>
  );
  if (!href) {
    return content;
  }
  return (
    <a className={styles.packageLink} href={href}>
      {content}
    </a>
  );
}

const stylesStrong = css`
  font-weight: 600;
`;

export function CopyButton({ value, label }: { value: string; label: string }) {
  const [status, setStatus] = useState<'idle' | 'copied' | 'unavailable'>('idle');
  const onClick = async () => {
    try {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(value);
        setStatus('copied');
      } else {
        setStatus('unavailable');
      }
    } catch {
      setStatus('unavailable');
    }
  };
  return (
    <span>
      <Button type="button" size="sm" variant="secondary" fill="text" onClick={onClick} aria-label={label}>
        {status === 'copied' ? 'Copied' : 'Copy'}
      </Button>
      {status === 'unavailable' ? <span className={stylesMuted}>Copy unavailable</span> : null}
    </span>
  );
}

const stylesMuted = css`
  opacity: 0.75;
  font-size: 11px;
  margin-left: 4px;
`;

const getStyles = (theme: GrafanaTheme2) => ({
  severityList: css`
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(0.375)};
  `,
  severityItem: css`
    display: inline-flex;
    align-items: center;
    padding: ${theme.spacing(0.25, 0.75)};
    border: 1px solid transparent;
    border-radius: ${theme.shape.radius.default};
    font-size: ${theme.typography.bodySmall.fontSize};
    font-weight: ${theme.typography.fontWeightMedium};
    line-height: ${theme.typography.bodySmall.lineHeight};
    white-space: nowrap;
  `,
  fixList: css`
    display: inline-flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(0.375)};
  `,
  fixItem: css`
    display: inline-flex;
    align-items: center;
    padding: ${theme.spacing(0.25, 0.75)};
    border: 1px solid transparent;
    border-radius: ${theme.shape.radius.default};
    font-size: ${theme.typography.bodySmall.fontSize};
    font-weight: ${theme.typography.fontWeightMedium};
    line-height: ${theme.typography.bodySmall.lineHeight};
    white-space: nowrap;
  `,
  fixAvailable: css`
    color: ${theme.colors.success.text};
    background: ${theme.colors.success.transparent};
    border-color: ${theme.colors.success.border};
  `,
  fixUnavailable: css`
    color: ${theme.colors.error.text};
    background: ${theme.colors.error.transparent};
    border-color: ${theme.colors.error.border};
  `,
  fixUnknown: css`
    color: ${theme.colors.text.secondary};
    background: ${theme.colors.background.secondary};
    border-color: ${theme.colors.border.medium};
  `,
  muted: css`
    color: ${theme.colors.text.secondary};
  `,
  packageLink: css`
    color: ${theme.colors.primary.text};
    text-decoration: none;

    &:hover {
      text-decoration: underline;
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
});
