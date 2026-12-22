import React, { useState } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Button, useStyles2 } from '@grafana/ui';
import { FindingCounts, FixCounts, Package, QueryParams, SeverityCounts, Target } from '../../api/types';
import { EM_DASH, resourcesLabel } from '../../utils/format';
import { compactParams } from '../../utils/urlState';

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
      <span>Available: {fixes.available}</span>
      <span>Unavailable: {fixes.unavailable}</span>
      <span>Unknown: {fixes.unknown}</span>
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
  return <>{nonZero.map(([label, value]) => `${label}: ${value}`).join(' · ')}</>;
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

export function PackageCell({ pkg }: { pkg: Package }) {
  const version = pkg.installedVersion ?? EM_DASH;
  const type = pkg.packageType ? ` (${pkg.packageType})` : '';
  return (
    <span>
      <span className={stylesStrong}>{pkg.name}</span> {version}
      {type}
    </span>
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
  fixList: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(0.25)};
    white-space: nowrap;
  `,
  muted: css`
    color: ${theme.colors.text.secondary};
  `,
});
