import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Spinner, useStyles2, useTheme2 } from '@grafana/ui';
import { ComplianceSummary } from '../../api/types';
import { EM_DASH, formatPercent, totalSeverity } from '../../utils/format';
import { AccessibleBars } from '../common/Charts';
import { EmptyState } from '../common/EmptyState';
import { getSeverityColor } from '../common/severity';

type Props = {
  summary: ComplianceSummary | null;
  loading?: boolean;
  selectedFramework: string;
};

function Metric({ label, value, note }: { label: string; value: React.ReactNode; note?: string }) {
  const styles = useStyles2(getStyles);
  return (
    <div className={styles.metricCard}>
      <div className={styles.metricLabel}>{label}</div>
      <div className={styles.metricValue}>{value}</div>
      {note ? <div className={styles.metricNote}>{note}</div> : null}
    </div>
  );
}

export function ComplianceOverview({ summary, loading, selectedFramework }: Props) {
  const theme = useTheme2();
  const styles = useStyles2(getStyles);

  if (!summary) {
    if (loading) {
      return (
        <div className={styles.loading} role="status">
          <Spinner size="md" /> Loading compliance summary…
        </div>
      );
    }
    return null;
  }

  const { score, failedBySeverity, evidence } = summary;
  const hasEvaluated = Boolean(score && score.evaluatedControls > 0 && score.observedScore !== null);
  const severityItems = failedBySeverity
    ? [
        {
          key: 'critical',
          label: 'Critical',
          value: failedBySeverity.critical,
          color: getSeverityColor(theme, 'Critical'),
        },
        { key: 'high', label: 'High', value: failedBySeverity.high, color: getSeverityColor(theme, 'High') },
        { key: 'medium', label: 'Medium', value: failedBySeverity.medium, color: getSeverityColor(theme, 'Medium') },
        { key: 'low', label: 'Low', value: failedBySeverity.low, color: getSeverityColor(theme, 'Low') },
        {
          key: 'negligible',
          label: 'Negligible',
          value: failedBySeverity.negligible,
          color: getSeverityColor(theme, 'Negligible'),
        },
        {
          key: 'unknown',
          label: 'Unknown',
          value: failedBySeverity.unknown,
          color: getSeverityColor(theme, 'Unknown'),
        },
      ]
    : [];
  const totalFailed = failedBySeverity ? totalSeverity(failedBySeverity) : null;
  const evidenceTotal =
    evidence.ready + evidence.pending + evidence.withheld + evidence.unavailable + evidence.disabled;

  return (
    <section className={styles.container} aria-label="Scoped compliance overview">
      <div className={styles.metrics}>
        <Metric
          label="Observed compliance"
          value={hasEvaluated && score ? formatPercent(score.observedScore) : 'No evaluated controls'}
          note={
            score
              ? `${score.evaluatedControls} scored controls · source ${score.scoreSource}`
              : 'No observed score is available for this selection.'
          }
        />
        <Metric
          label="Fully passed controls"
          value={
            score && score.evaluatedControls > 0
              ? `${score.fullyPassedControls} (${score.fullyPassedPercent === null ? EM_DASH : formatPercent(score.fullyPassedPercent)})`
              : 'No evaluated controls'
          }
          note="Fully passed among evaluated controls only."
        />
        <Metric
          label="Failed evaluations"
          value={score ? score.failedEvaluations : EM_DASH}
          note={score ? `${score.failedResources} distinct failing resources` : 'Counts unavailable.'}
        />
        <Metric
          label="Observed resources"
          value={`${summary.observedResources} observed · ${summary.resourcesWithEvaluations} with evaluations`}
          note="Observed resources are not inferred from a cluster workload inventory."
        />
        <Metric
          label="Skipped / unscored controls"
          value={
            score
              ? `${score.skippedOnlyControls} skipped-only · ${score.noDataControls} no data · ${score.unscoredControls} unscored`
              : EM_DASH
          }
          note={
            score
              ? `${score.failedControls} failed controls · ${summary.unmappedControlCount} unmapped observed IDs`
              : undefined
          }
        />
        <Metric
          label="Evidence completeness"
          value={
            evidenceTotal === 0
              ? 'No failed evaluations requiring evidence'
              : `${evidence.ready} ready of ${evidenceTotal} failed pairs`
          }
          note={`Pending ${evidence.pending} · Unavailable ${evidence.unavailable} · Withheld ${evidence.withheld} · Disabled ${evidence.disabled}`}
        />
      </div>

      <div className={styles.chartCard}>
        <div className={styles.chartHeader}>
          <h2 className={styles.sectionTitle}>Failed resource–control evaluations by severity</h2>
          <span className={styles.muted}>
            {totalFailed === null ? 'Severity counts unavailable' : `Total ${totalFailed} failed evaluations`}
          </span>
        </div>
        {!failedBySeverity ? (
          <EmptyState
            compact
            title="No measured failed evaluations"
            message="Failed evaluation severity counts are unavailable for this selection; they are not shown as zero."
          />
        ) : (
          <AccessibleBars
            items={severityItems}
            title="Failed resource-control evaluations by severity"
            unitLabel="failed evaluations"
            ariaLabel="Failed compliance evaluations by severity"
          />
        )}
      </div>

      <p className={styles.note}>
        Observed compliance is a reconstruction over observed evaluations, not a certification statement.
        {selectedFramework
          ? ` Selected framework: ${selectedFramework}.`
          : ' Showing All observed controls, including observed IDs outside the bundled catalog.'}
      </p>
    </section>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(2)};
    margin-bottom: ${theme.spacing(2)};
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(2)};
    color: ${theme.colors.text.secondary};
  `,
  metrics: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: ${theme.spacing(1.5)};
  `,
  metricCard: css`
    padding: ${theme.spacing(1.5)};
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
    font-size: ${theme.typography.h5.fontSize};
    line-height: ${theme.typography.h5.lineHeight};
    font-weight: ${theme.typography.fontWeightMedium};
    overflow-wrap: anywhere;
  `,
  metricNote: css`
    margin-top: ${theme.spacing(0.5)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  chartCard: css`
    padding: ${theme.spacing(2)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
  `,
  chartHeader: css`
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
    margin-bottom: ${theme.spacing(1.5)};
  `,
  sectionTitle: css`
    margin: 0;
    font-size: ${theme.typography.h5.fontSize};
    line-height: ${theme.typography.h5.lineHeight};
  `,
  muted: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  note: css`
    margin: 0;
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
});
