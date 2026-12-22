import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Spinner, useStyles2, useTheme2 } from '@grafana/ui';
import { FindingCounts, VulnerabilitySummary } from '../../api/types';
import { AccessibleBars, AccessibleDonut } from '../common/Charts';
import { CoverageStrip } from '../common/CoverageStrip';
import { EmptyState } from '../common/EmptyState';
import { getSeverityColor } from '../common/severity';

type Props = {
  summary: VulnerabilitySummary | null;
  loading?: boolean;
};

type MetricProps = {
  label: string;
  value: number | null;
  unit?: string;
  note?: string;
};

function MetricCard({ label, value, unit, note }: MetricProps) {
  const styles = useStyles2(getStyles);
  return (
    <div className={styles.metricCard}>
      <div className={styles.metricLabel}>{label}</div>
      {value === null ? (
        <div className={styles.metricUnavailable}>No measured reports</div>
      ) : (
        <div className={styles.metricValue}>
          {value}
          {unit ? <span className={styles.metricUnit}> {unit}</span> : null}
        </div>
      )}
      {note ? <div className={styles.metricNote}>{note}</div> : null}
    </div>
  );
}

function countsCards(counts: FindingCounts | null): MetricProps[] {
  return [
    {
      label: 'Unique advisories',
      value: counts ? counts.uniqueAdvisories : null,
      note: counts ? undefined : 'Counts are unavailable until a measured report exists.',
    },
    {
      label: 'Distinct image findings',
      value: counts ? counts.imageFindings : null,
      note: counts ? undefined : 'Not zero: no usable report was measured.',
    },
    {
      label: 'Affected images',
      value: counts ? counts.affectedImages : null,
      note: counts ? undefined : 'Counts are unavailable until a measured report exists.',
    },
    {
      label: 'Affected workloads',
      value: counts ? counts.affectedWorkloads : null,
      note: counts ? undefined : 'Counts are unavailable until a measured report exists.',
    },
  ];
}

export function OverviewPanel({ summary, loading }: Props) {
  const theme = useTheme2();
  const styles = useStyles2(getStyles);

  if (!summary) {
    if (loading) {
      return (
        <div className={styles.loading} role="status">
          <Spinner size="md" /> Loading vulnerability summary…
        </div>
      );
    }
    return null;
  }

  const { counts, coverage, omittedMatches } = summary;
  const cards = countsCards(counts);

  const severityItems = counts
    ? [
        {
          key: 'critical',
          label: 'Critical',
          value: counts.severity.critical,
          color: getSeverityColor(theme, 'Critical'),
        },
        { key: 'high', label: 'High', value: counts.severity.high, color: getSeverityColor(theme, 'High') },
        { key: 'medium', label: 'Medium', value: counts.severity.medium, color: getSeverityColor(theme, 'Medium') },
        { key: 'low', label: 'Low', value: counts.severity.low, color: getSeverityColor(theme, 'Low') },
        {
          key: 'negligible',
          label: 'Negligible',
          value: counts.severity.negligible,
          color: getSeverityColor(theme, 'Negligible'),
        },
        { key: 'unknown', label: 'Unknown', value: counts.severity.unknown, color: getSeverityColor(theme, 'Unknown') },
      ]
    : [];

  const fixItems = counts
    ? [
        { key: 'available', label: 'Fix available', value: counts.fixes.available, color: theme.colors.success.main },
        {
          key: 'unavailable',
          label: 'Fix unavailable',
          value: counts.fixes.unavailable,
          color: theme.colors.error.main,
        },
        { key: 'unknown', label: 'Fix unknown', value: counts.fixes.unknown, color: theme.colors.text.secondary },
      ]
    : [];

  return (
    <div className={styles.container}>
      <div className={styles.metrics} role="list" aria-label="Vulnerability totals">
        {cards.map((card) => (
          <div key={card.label} role="listitem">
            <MetricCard {...card} />
          </div>
        ))}
      </div>

      {counts ? (
        <div className={styles.secondaryCounts}>
          Package variants: <strong>{counts.packageVariants}</strong> · Container exposures:{' '}
          <strong>{counts.exposures}</strong>
        </div>
      ) : null}

      {!counts ? (
        <EmptyState
          title="No measured reports"
          message="The vulnerability summary counts are unavailable because no usable report was measured. Local severity and fix charts and cards are not shown as zero. Coverage below shows what records were observed."
        />
      ) : (
        <div className={styles.charts}>
          <section className={styles.chartCard} aria-label="Severity distribution">
            <h2 className={styles.sectionTitle}>Severity distribution</h2>
            <AccessibleDonut
              items={severityItems}
              title="Image findings by severity"
              unitLabel="image findings"
              ariaLabel="Severity distribution of distinct image findings"
            />
          </section>
          <section className={styles.chartCard} aria-label="Fix breakdown">
            <h2 className={styles.sectionTitle}>Fix breakdown</h2>
            <AccessibleBars
              items={fixItems}
              title="Image findings by fix availability"
              unitLabel="image findings"
              ariaLabel="Fix availability breakdown of distinct image findings"
            />
          </section>
        </div>
      )}

      <section className={styles.coverageCard} aria-label="Observed scan coverage">
        <h2 className={styles.sectionTitle}>Coverage</h2>
        <CoverageStrip coverage={coverage} />
      </section>

      {omittedMatches > 0 ? (
        <div className={styles.omitted} role="note">
          {omittedMatches} individual package match{omittedMatches === 1 ? '' : 'es'} could not be decoded and were
          omitted from verified counts. The report is marked partial.
        </div>
      ) : null}

      <p className={styles.units}>
        Severity cards, the donut and bars count distinct image findings. The advisory table total counts unique
        advisory rows. Affected images and workloads are distinct identities over the same visible associations.
      </p>
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(2)};
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(3)};
    color: ${theme.colors.text.secondary};
  `,
  metrics: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: ${theme.spacing(1.5)};
  `,
  metricCard: css`
    height: 100%;
    padding: ${theme.spacing(2)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
  `,
  metricLabel: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  metricValue: css`
    margin-top: ${theme.spacing(0.5)};
    font-size: ${theme.typography.h3.fontSize};
    line-height: ${theme.typography.h3.lineHeight};
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  metricUnit: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    font-weight: ${theme.typography.fontWeightRegular};
  `,
  metricUnavailable: css`
    margin-top: ${theme.spacing(0.5)};
    font-size: ${theme.typography.h5.fontSize};
    color: ${theme.colors.text.secondary};
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  metricNote: css`
    margin-top: ${theme.spacing(0.5)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  secondaryCounts: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  charts: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
    gap: ${theme.spacing(2)};
  `,
  chartCard: css`
    padding: ${theme.spacing(2)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
    min-width: 0;
  `,
  coverageCard: css`
    padding: ${theme.spacing(2)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
  `,
  sectionTitle: css`
    margin: 0 0 ${theme.spacing(1.5)};
    font-size: ${theme.typography.h5.fontSize};
    line-height: ${theme.typography.h5.lineHeight};
  `,
  omitted: css`
    padding: ${theme.spacing(1.5)};
    border: 1px solid ${theme.colors.warning.border};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.warning.transparent};
    color: ${theme.colors.warning.text};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  units: css`
    margin: 0;
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
});
