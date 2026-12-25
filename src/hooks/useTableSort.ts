import { useState } from 'react';
import { SortState } from '../components/common/DataTable';

const ASCENDING_DEFAULT_FIELDS = new Set([
  'id',
  'name',
  'outcome',
  'reason',
  'status',
  'controlId',
  'resource',
  'advisory',
  'package',
  'ruleName',
  'workload',
]);

export function useTableSort<T extends string>(
  activeTab: T,
  defaults: Partial<Record<T, SortState>>,
  onSortChanged?: () => void
): { sort: SortState; onSortChange: (field: string) => void } {
  const defaultSort = defaults[activeTab] ?? { field: 'name', order: 'asc' as const };
  const [state, setState] = useState<{ tab: T; sort: SortState }>({ tab: activeTab, sort: defaultSort });
  const sort = state.tab === activeTab ? state.sort : defaultSort;
  const onSortChange = (field: string) => {
    const order: SortState['order'] =
      sort.field === field
        ? sort.order === 'asc'
          ? 'desc'
          : 'asc'
        : ASCENDING_DEFAULT_FIELDS.has(field)
          ? 'asc'
          : 'desc';
    setState({ tab: activeTab, sort: { field, order } });
    onSortChanged?.();
  };
  return { sort, onSortChange };
}
