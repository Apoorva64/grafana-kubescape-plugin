import { useEffect, useState } from 'react';
import { apiClient, isAbortError } from '../api/client';
import { Choice, Domain } from '../api/types';

export function useFilterChoices(domain: Domain): {
  namespaceChoices: Choice[];
  kindChoices: Choice[];
  loading: boolean;
} {
  const [namespaceChoices, setNamespaceChoices] = useState<Choice[]>([]);
  const [kindChoices, setKindChoices] = useState<Choice[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();

    const load = async (field: 'namespace' | 'kind'): Promise<Choice[]> => {
      try {
        const page = await apiClient.listFilters(
          { domain, field, limit: 50, offset: 0, sort: 'label', order: 'asc' },
          { signal: controller.signal }
        );
        return page.items;
      } catch (error) {
        if (cancelled || isAbortError(error)) {
          return [];
        }
        return [];
      }
    };

    Promise.all([load('namespace'), load('kind')]).then(([namespaces, kinds]) => {
      if (cancelled) {
        return;
      }
      setNamespaceChoices(namespaces);
      setKindChoices(kinds);
      setLoading(false);
    });

    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [domain]);

  return { namespaceChoices, kindChoices, loading };
}
