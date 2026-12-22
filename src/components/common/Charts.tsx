import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2, useTheme2 } from '@grafana/ui';
import { EM_DASH, formatPercent } from '../../utils/format';

export type ChartItem = {
  key: string;
  label: string;
  value: number | null;
  color?: string;
};

type ChartProps = {
  items: ChartItem[];
  title: string;
  unitLabel: string;
  ariaLabel: string;
};

function visibleValue(value: number | null): string {
  return value === null ? EM_DASH : String(value);
}

function totalOf(items: ChartItem[]): number {
  return items.reduce((sum, item) => sum + (item.value ?? 0), 0);
}

function fallbackColors(theme: GrafanaTheme2): string[] {
  return [
    theme.colors.primary.main,
    theme.colors.info.main,
    theme.colors.warning.main,
    theme.colors.error.main,
    theme.colors.success.main,
    theme.colors.text.secondary,
  ];
}

function AccessibleTextTable({ items, title, unitLabel }: { items: ChartItem[]; title: string; unitLabel: string }) {
  const styles = useStyles2(getStyles);
  return (
    <table className={styles.visuallyHidden}>
      <caption>
        {title}. Unit: {unitLabel}.
      </caption>
      <thead>
        <tr>
          <th scope="col">Group</th>
          <th scope="col">Value ({unitLabel})</th>
        </tr>
      </thead>
      <tbody>
        {items.map((item) => (
          <tr key={item.key}>
            <th scope="row">{item.label}</th>
            <td>{item.value === null ? 'not measured' : item.value}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function AccessibleDonut({
  items,
  title,
  unitLabel,
  ariaLabel,
  showLegend = true,
}: ChartProps & { showLegend?: boolean }) {
  const theme = useTheme2();
  const styles = useStyles2(getStyles);
  const fallback = fallbackColors(theme);
  const total = totalOf(items);
  const measured = items.some((item) => item.value !== null);

  if (!measured) {
    return (
      <div className={styles.chartEmpty} role="note">
        No measured reports.
      </div>
    );
  }

  let cursor = 0;
  const stops: string[] = [];
  items.forEach((item, index) => {
    const value = item.value ?? 0;
    if (value <= 0) {
      return;
    }
    const start = total > 0 ? (cursor / total) * 100 : 0;
    cursor += value;
    const end = total > 0 ? (cursor / total) * 100 : 0;
    const color = item.color || fallback[index % fallback.length];
    stops.push(`${color} ${start}% ${end}%`);
  });
  const background = stops.length > 0 ? `conic-gradient(${stops.join(', ')})` : theme.colors.background.secondary;

  return (
    <figure className={styles.figure}>
      <div className={styles.donutLayout}>
        <div
          className={styles.donut}
          style={{ background }}
          role="img"
          aria-label={`${ariaLabel}. ${title}. Total ${total} ${unitLabel}.`}
        >
          <div className={styles.donutHole}>
            <span className={styles.donutTotal}>{total}</span>
            <span className={styles.donutUnit}>{unitLabel}</span>
          </div>
        </div>
        {showLegend ? (
          <ul className={styles.legend}>
            {items.map((item, index) => {
            const value = item.value;
            const share = total > 0 && value !== null ? formatPercent((value / total) * 100) : EM_DASH;
            return (
              <li key={item.key} className={styles.legendItem}>
                <span
                  className={styles.swatch}
                  style={{ background: item.color || fallback[index % fallback.length] }}
                  aria-hidden="true"
                />
                <span className={styles.legendLabel}>{item.label}</span>
                <span className={styles.legendValue}>
                  {visibleValue(value)} ({share})
                </span>
              </li>
            );
            })}
          </ul>
        ) : null}
      </div>
      <figcaption className={styles.caption}>
        {title} (unit: {unitLabel})
      </figcaption>
      <AccessibleTextTable items={items} title={title} unitLabel={unitLabel} />
    </figure>
  );
}

export function AccessibleBars({ items, title, unitLabel, ariaLabel }: ChartProps) {
  const theme = useTheme2();
  const styles = useStyles2(getStyles);
  const fallback = fallbackColors(theme);
  const measured = items.some((item) => item.value !== null);
  if (!measured) {
    return (
      <div className={styles.chartEmpty} role="note">
        No measured reports.
      </div>
    );
  }
  const values = items.map((item) => item.value ?? 0);
  const max = Math.max(1, ...values);

  return (
    <figure className={styles.figure} aria-label={ariaLabel}>
      <div className={styles.bars} role="list">
        {items.map((item, index) => {
          const width = item.value === null ? 0 : Math.max(0, Math.min(100, (item.value / max) * 100));
          const color = item.color || fallback[index % fallback.length];
          return (
            <div key={item.key} className={styles.barRow} role="listitem">
              <span className={styles.barLabel}>{item.label}</span>
              <div className={styles.barTrack} aria-hidden="true">
                <div className={styles.barFill} style={{ width: `${width}%`, background: color }} />
              </div>
              <span className={styles.barValue}>{visibleValue(item.value)}</span>
            </div>
          );
        })}
      </div>
      <figcaption className={styles.caption}>
        {title} (unit: {unitLabel})
      </figcaption>
      <AccessibleTextTable items={items} title={title} unitLabel={unitLabel} />
    </figure>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  figure: css`
    margin: 0;
    min-width: 0;
  `,
  caption: css`
    margin-top: ${theme.spacing(1)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  chartEmpty: css`
    padding: ${theme.spacing(2)};
    border: 1px dashed ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.default};
    color: ${theme.colors.text.secondary};
  `,
  donutLayout: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(2)};
  `,
  donut: css`
    width: 148px;
    height: 148px;
    border-radius: 50%;
    display: flex;
    align-items: center;
    justify-content: center;
    flex: 0 0 auto;
  `,
  donutHole: css`
    width: 92px;
    height: 92px;
    border-radius: 50%;
    background: ${theme.colors.background.primary};
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    line-height: 1.1;
  `,
  donutTotal: css`
    font-size: ${theme.typography.h4.fontSize};
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  donutUnit: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    text-align: center;
    padding: 0 ${theme.spacing(0.5)};
  `,
  legend: css`
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(0.5)};
    min-width: 0;
    flex: 1 1 180px;
  `,
  legendItem: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  swatch: css`
    display: inline-block;
    width: 10px;
    height: 10px;
    border-radius: 2px;
    flex: 0 0 auto;
  `,
  legendLabel: css`
    flex: 1 1 auto;
  `,
  legendValue: css`
    color: ${theme.colors.text.secondary};
    white-space: nowrap;
  `,
  bars: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(1)};
  `,
  barRow: css`
    display: grid;
    grid-template-columns: minmax(80px, 140px) 1fr 48px;
    align-items: center;
    gap: ${theme.spacing(1)};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  barLabel: css`
    overflow-wrap: anywhere;
  `,
  barTrack: css`
    height: 10px;
    background: ${theme.colors.background.secondary};
    border-radius: ${theme.shape.radius.pill};
    overflow: hidden;
  `,
  barFill: css`
    height: 100%;
  `,
  barValue: css`
    text-align: right;
    color: ${theme.colors.text.secondary};
  `,
  visuallyHidden: css`
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  `,
});
