import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Button, useStyles2 } from '@grafana/ui';
import { PAGE_SIZE_OPTIONS } from '../../utils/urlState';

type Props = {
  total: number;
  limit: number;
  offset: number;
  onOffsetChange: (offset: number) => void;
  onLimitChange: (limit: number) => void;
  activeFilters?: string[];
  onClearFilters?: () => void;
  loading?: boolean;
};

export function DataPagination({
  total,
  limit,
  offset,
  onOffsetChange,
  onLimitChange,
  activeFilters,
  onClearFilters,
  loading,
}: Props) {
  const styles = useStyles2(getStyles);
  const start = offset >= total || total === 0 ? 0 : offset + 1;
  const end = offset >= total ? 0 : Math.min(offset + limit, total);
  const canPrevious = offset > 0;
  const canNext = offset + limit < total;
  const filters = activeFilters?.filter((value) => value.length > 0) || [];

  return (
    <div className={styles.container} data-testid="pagination">
      <div className={styles.range} aria-live="polite">
        {total === 0 ? 'Showing 0 of 0' : `Showing ${start}\u2013${end} of ${total}`}
        {loading ? ' (updating\u2026)' : ''}
      </div>
      <div className={styles.controls}>
        <label className={styles.pageSize}>
          <span>Rows per page</span>
          <select
            aria-label="Rows per page"
            className={styles.select}
            value={limit}
            onChange={(event) => onLimitChange(Number(event.target.value))}
          >
            {PAGE_SIZE_OPTIONS.map((option) => (
              <option key={option} value={option}>
                {option}
              </option>
            ))}
          </select>
        </label>
        <Button
          type="button"
          size="sm"
          variant="secondary"
          disabled={!canPrevious || loading}
          onClick={() => onOffsetChange(Math.max(0, offset - limit))}
        >
          Previous
        </Button>
        <Button
          type="button"
          size="sm"
          variant="secondary"
          disabled={!canNext || loading}
          onClick={() => onOffsetChange(offset + limit)}
        >
          Next
        </Button>
      </div>
      {filters.length > 0 ? (
        <div className={styles.filters}>
          <span>Active filters: {filters.join(' \u00B7 ')}</span>
          {onClearFilters ? (
            <Button type="button" size="sm" variant="secondary" fill="text" onClick={onClearFilters}>
              Clear filters
            </Button>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(1.5)} 0;
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  range: css`
    color: ${theme.colors.text.secondary};
  `,
  controls: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(1)};
  `,
  pageSize: css`
    display: inline-flex;
    align-items: center;
    gap: ${theme.spacing(0.5)};
    color: ${theme.colors.text.secondary};
  `,
  select: css`
    background: ${theme.colors.background.primary};
    color: ${theme.colors.text.primary};
    border: 1px solid ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.default};
    padding: ${theme.spacing(0.5)};
    font: inherit;
  `,
  filters: css`
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: ${theme.spacing(0.5)};
    width: 100%;
    color: ${theme.colors.text.secondary};
  `,
});
