import React, { ReactNode } from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Button, Spinner, useStyles2 } from '@grafana/ui';

export type DataTableColumn<T> = {
  key: string;
  header: ReactNode;
  /** Accessible name used for sorting controls when header is not plain text. */
  headerText?: string;
  sortKey?: string;
  render: (row: T) => ReactNode;
  hideOnNarrow?: boolean;
  width?: string;
  align?: 'left' | 'right';
};

export type SortState = {
  field: string;
  order: 'asc' | 'desc';
};

type Props<T> = {
  rows: T[];
  columns: Array<DataTableColumn<T>>;
  getRowId: (row: T) => string;
  caption?: string;
  sort?: SortState;
  onSortChange?: (field: string) => void;
  expandedRowIds?: Set<string>;
  onToggleExpand?: (row: T) => void;
  renderExpanded?: (row: T) => ReactNode;
  loading?: boolean;
  emptyState?: ReactNode;
  rowLabel?: (row: T) => string;
};

export function DataTable<T>({
  rows,
  columns,
  getRowId,
  caption,
  sort,
  onSortChange,
  expandedRowIds,
  onToggleExpand,
  renderExpanded,
  loading,
  emptyState,
  rowLabel,
}: Props<T>) {
  const styles = useStyles2(getStyles);
  const expandable = Boolean(renderExpanded && onToggleExpand);
  const colSpan = columns.length + (expandable ? 1 : 0);

  if (loading && rows.length === 0) {
    return (
      <div className={styles.loading} role="status">
        <Spinner size="md" /> Loading results…
      </div>
    );
  }

  if (rows.length === 0) {
    return <>{emptyState || <div className={styles.empty}>No rows match the current filters.</div>}</>;
  }

  return (
    <div className={styles.wrapper}>
      {loading ? (
        <div className={styles.updating} role="status">
          <Spinner size="sm" /> Updating view…
        </div>
      ) : null}
      <div className={styles.scroll}>
        <table className={styles.table}>
          {caption ? <caption className={styles.caption}>{caption}</caption> : null}
          <thead>
            <tr>
              {expandable ? (
                <th scope="col" className={styles.expandHeader}>
                  <span className={styles.visuallyHidden}>Details</span>
                </th>
              ) : null}
              {columns.map((column) => {
                const isSorted = sort && column.sortKey && sort.field === column.sortKey;
                const ariaSort = isSorted
                  ? sort.order === 'asc'
                    ? 'ascending'
                    : 'descending'
                  : column.sortKey
                    ? 'none'
                    : undefined;
                const label = column.headerText || (typeof column.header === 'string' ? column.header : column.key);
                const align = column.align === 'right' ? styles.alignRight : undefined;
                return (
                  <th
                    key={column.key}
                    scope="col"
                    aria-sort={ariaSort}
                    className={`${column.hideOnNarrow ? styles.hideNarrow : ''} ${align || ''}`}
                    style={column.width ? { width: column.width } : undefined}
                  >
                    {column.sortKey && onSortChange ? (
                      <button
                        type="button"
                        className={styles.sortButton}
                        onClick={() => onSortChange(column.sortKey as string)}
                        aria-label={`Sort by ${label}${isSorted ? `, currently ${sort?.order}` : ''}`}
                      >
                        <span>{column.header}</span>
                        <span aria-hidden="true" className={styles.sortIcon}>
                          {isSorted ? (sort.order === 'asc' ? '\u25B2' : '\u25BC') : '\u21C5'}
                        </span>
                      </button>
                    ) : (
                      column.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => {
              const rowId = getRowId(row);
              const expanded = expandedRowIds?.has(rowId) ?? false;
              const label = rowLabel?.(row) || rowId;
              return (
                <React.Fragment key={rowId}>
                  <tr className={expanded ? styles.expandedRow : undefined}>
                    {expandable ? (
                      <td className={styles.expandCell}>
                        <Button
                          type="button"
                          size="sm"
                          fill="text"
                          variant="secondary"
                          aria-expanded={expanded}
                          aria-label={`${expanded ? 'Collapse' : 'Expand'} details for ${label}`}
                          onClick={() => onToggleExpand?.(row)}
                        >
                          <span aria-hidden="true">{expanded ? '\u25BE' : '\u25B8'}</span>
                        </Button>
                      </td>
                    ) : null}
                    {columns.map((column) => {
                      const align = column.align === 'right' ? styles.alignRight : undefined;
                      return (
                        <td
                          key={column.key}
                          className={`${column.hideOnNarrow ? styles.hideNarrow : ''} ${align || ''}`}
                        >
                          {column.render(row)}
                        </td>
                      );
                    })}
                  </tr>
                  {expandable && expanded ? (
                    <tr className={styles.detailRow}>
                      <td colSpan={colSpan}>{renderExpanded?.(row)}</td>
                    </tr>
                  ) : null}
                </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  wrapper: css`
    position: relative;
  `,
  scroll: css`
    overflow-x: auto;
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.primary};
  `,
  table: css`
    width: 100%;
    border-collapse: collapse;
    font-size: ${theme.typography.bodySmall.fontSize};

    th,
    td {
      padding: ${theme.spacing(1.25, 1)};
      text-align: left;
      vertical-align: middle;
      border-bottom: 1px solid ${theme.colors.border.weak};
    }

    thead th {
      background: ${theme.colors.background.primary};
      color: ${theme.colors.text.secondary};
      font-weight: ${theme.typography.fontWeightMedium};
      font-size: 11px;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      white-space: nowrap;
      position: sticky;
      top: 0;
      z-index: 1;
      border-bottom: 1px solid ${theme.colors.border.medium};
    }

    tbody tr:last-child td {
      border-bottom: none;
    }

    tbody tr:hover {
      background: ${theme.colors.action.hover};
    }
  `,
  caption: css`
    caption-side: top;
    text-align: left;
    padding: ${theme.spacing(1, 1.25)};
    color: ${theme.colors.text.primary};
    font-size: ${theme.typography.body.fontSize};
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  sortButton: css`
    display: inline-flex;
    align-items: center;
    gap: ${theme.spacing(0.5)};
    padding: 0;
    border: none;
    background: transparent;
    color: inherit;
    font: inherit;
    cursor: pointer;

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  sortIcon: css`
    font-size: 10px;
    color: ${theme.colors.text.secondary};
  `,
  expandHeader: css`
    width: 40px;
  `,
  expandCell: css`
    width: 40px;
    white-space: nowrap;
  `,
  detailRow: css`
    background: ${theme.colors.background.secondary};

    td {
      padding: ${theme.spacing(2)};
    }
  `,
  expandedRow: css`
    background: ${theme.colors.background.secondary};
  `,
  alignRight: css`
    text-align: right !important;
  `,
  hideNarrow: css`
    @media (max-width: ${theme.breakpoints.values.sm}px) {
      display: none;
    }
  `,
  loading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(3)};
    color: ${theme.colors.text.secondary};
  `,
  updating: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    padding: ${theme.spacing(0.5, 0)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  empty: css`
    padding: ${theme.spacing(3)};
    border: 1px dashed ${theme.colors.border.medium};
    border-radius: ${theme.shape.radius.default};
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
