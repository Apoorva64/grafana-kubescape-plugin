import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Badge, Spinner, useStyles2 } from '@grafana/ui';
import { ApiError } from '../../api/client';
import { ComplianceSummary, Framework, Score } from '../../api/types';
import { EM_DASH, formatPercent } from '../../utils/format';
import { ErrorState } from '../common/ErrorState';

type Props = {
  frameworks: Framework[];
  loading: boolean;
  error: ApiError | null;
  onRetry: () => void;
  selectedFramework: string;
  onSelectFramework: (frameworkId: string) => void;
  allObservedSummary: ComplianceSummary | null;
};

function ScoreBody({ score, isAllObserved }: { score: Score | null; isAllObserved: boolean }) {
  const styles = useStyles2(getStyles);
  if (!score) {
    return (
      <div className={styles.cardBody}>
        {isAllObserved
          ? 'Select to view observed controls across the entire catalog, including observed IDs missing from catalog frameworks.'
          : 'No evaluated controls.'}
      </div>
    );
  }
  const hasEvaluated = score.evaluatedControls > 0 && score.observedScore !== null;
  return (
    <div className={styles.cardBody}>
      <div className={styles.scoreRow}>
        <span className={styles.scoreLabel}>Observed compliance</span>
        <span className={styles.scoreValue}>
          {hasEvaluated ? formatPercent(score.observedScore) : 'No evaluated controls'}
        </span>
      </div>
      <div className={styles.cardLine}>
        Fully passed: {score.fullyPassedPercent === null ? EM_DASH : formatPercent(score.fullyPassedPercent)} (
        {score.fullyPassedControls})
      </div>
      <div className={styles.cardLine}>
        Evaluated: {score.evaluatedControls}{' '}
        {score.catalogControls !== null
          ? `of ${score.catalogControls} catalog controls`
          : 'observed controls (no catalog denominator)'}
      </div>
      <div className={styles.cardLine}>
        Failed controls: {score.failedControls} · Failed evaluations: {score.failedEvaluations}
      </div>
      <div className={styles.cardLine}>
        Data gaps: {score.unscoredControls} unscored (no data {score.noDataControls}, skipped only{' '}
        {score.skippedOnlyControls})
      </div>
      <div className={styles.cardMeta}>
        Source: {score.scoreSource === 'catalog-reconstructed' ? 'catalog-reconstructed' : 'observed-controls'}
      </div>
    </div>
  );
}

export function FrameworkCards({
  frameworks,
  loading,
  error,
  onRetry,
  selectedFramework,
  onSelectFramework,
  allObservedSummary,
}: Props) {
  const styles = useStyles2(getStyles);
  const allScore = selectedFramework === '' ? (allObservedSummary?.score ?? null) : null;

  return (
    <section className={styles.container} aria-label="Compliance framework selector">
      <div className={styles.sectionHeader}>
        <h2 className={styles.sectionTitle}>Frameworks</h2>
        <span className={styles.note}>
          Namespace and kind change the score population. Table search, severity and status filters do not change
          scores.
        </span>
      </div>

      {error ? <ErrorState error={error} onRetry={onRetry} compact title="Could not load framework cards" /> : null}

      <div className={styles.grid} role="group" aria-label="Framework cards">
        <button
          type="button"
          className={`${styles.card} ${selectedFramework === '' ? styles.cardSelected : ''}`}
          aria-pressed={selectedFramework === ''}
          onClick={() => onSelectFramework('')}
        >
          <span className={styles.cardHeader}>
            <span className={styles.cardName}>All observed controls</span>
            {selectedFramework === '' ? <Badge text="Selected" color="blue" /> : null}
          </span>
          <ScoreBody score={allScore} isAllObserved />
        </button>

        {loading && frameworks.length === 0 ? (
          <div className={styles.loading} role="status">
            <Spinner size="sm" /> Loading frameworks…
          </div>
        ) : null}

        {frameworks.map((framework) => {
          const selected = selectedFramework === framework.id;
          return (
            <button
              key={framework.id}
              type="button"
              className={`${styles.card} ${selected ? styles.cardSelected : ''}`}
              aria-pressed={selected}
              onClick={() => onSelectFramework(framework.id)}
            >
              <span className={styles.cardHeader}>
                <span className={styles.cardName}>{framework.name}</span>
                {selected ? <Badge text="Selected" color="blue" /> : null}
              </span>
              <ScoreBody score={framework.score} isAllObserved={false} />
              <span className={styles.cardMeta}>Catalog revision: {framework.catalogRevision}</span>
            </button>
          );
        })}
      </div>
    </section>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1.5)};
    margin-bottom: ${theme.spacing(2)};
  `,
  sectionHeader: css`
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: baseline;
    gap: ${theme.spacing(1)};
  `,
  sectionTitle: css`
    margin: 0;
    font-size: ${theme.typography.h5.fontSize};
    line-height: ${theme.typography.h5.lineHeight};
  `,
  note: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  grid: css`
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
    gap: ${theme.spacing(1.5)};
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
    padding: ${theme.spacing(2)};
  `,
  card: css`
    display: flex;
    flex-direction: column;
    align-items: stretch;
    text-align: left;
    gap: ${theme.spacing(0.75)};
    padding: ${theme.spacing(1.5)};
    border: 1px solid ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
    color: ${theme.colors.text.primary};
    cursor: pointer;
    font: inherit;

    &:hover {
      border-color: ${theme.colors.primary.main};
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  cardSelected: css`
    border-color: ${theme.colors.primary.main};
    box-shadow: inset 0 0 0 1px ${theme.colors.primary.main};
    background: ${theme.colors.action.selected};
  `,
  cardHeader: css`
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  cardName: css`
    font-weight: ${theme.typography.fontWeightMedium};
    overflow-wrap: anywhere;
  `,
  cardBody: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(0.35)};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  scoreRow: css`
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
  `,
  scoreLabel: css`
    color: ${theme.colors.text.secondary};
  `,
  scoreValue: css`
    font-size: ${theme.typography.h5.fontSize};
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  cardLine: css`
    color: ${theme.colors.text.secondary};
  `,
  cardMeta: css`
    color: ${theme.colors.text.disabled};
    font-size: ${theme.typography.bodySmall.fontSize};
    overflow-wrap: anywhere;
  `,
});
