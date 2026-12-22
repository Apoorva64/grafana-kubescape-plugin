import { useEffect, useState } from 'react';
import { apiClient, isAbortError } from '../api/client';
import { Choice, Domain } from '../api/types';

export function useFilterChoices(domain: Domain | 'overview'): {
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

    const domains: Domain[] = domain === 'overview' ? ['vulnerabilities', 'compliance'] : [domain];
    const load = async (field: 'namespace' | 'kind'): Promise<Choice[]> => {
      const pages = await Promise.all(
        domains.map(async (currentDomain) => {
          try {
            const page = await apiClient.listFilters(
              { domain: currentDomain, field, limit: 50, offset: 0, sort: 'label', order: 'asc' },
              { signal: controller.signal }
            );
            return page.items;
          } catch (error) {
            if (cancelled || isAbortError(error)) {
              return [];
            }
            return [];
          }
        })
      );
      const merged = new Map<string, Choice>();
      pages.flat().forEach((choice) => merged.set(choice.value, choice));
      return Array.from(merged.values()).sort((a, b) => a.label.localeCompare(b.label) || a.value.localeCompare(b.value));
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
