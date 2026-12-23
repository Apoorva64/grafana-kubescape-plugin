import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  makeAdvisory,
  makeChoicePage,
  makeImagePage,
  makeMeta,
  makeNamespacePage,
  makeVulnSummaryResponse,
  makeWorkloadPage,
} from '../testUtils/fixtures';
import { installFetchMock } from '../testUtils/mockFetch';
import CveDetailPage from './CveDetailPage';
import NamespaceDetailPage from './NamespaceDetailPage';

jest.mock('@grafana/runtime', () => {
  const actual = jest.requireActual('@grafana/runtime');
  return {
    ...actual,
    getBackendSrv: () => ({
      fetch: (options: unknown) =>
        (globalThis as unknown as { __kubescapeFetch: (opts: unknown) => unknown }).__kubescapeFetch(options),
    }),
  };
});

describe('Vulnerability detail pages', () => {
  beforeEach(() => {
    jest.resetAllMocks();
    apiClient.clearCache();
  });

  test('CVE detail opens a dedicated page with inverse tabs and child links', async () => {
    const advisory = makeAdvisory({ id: 'ADV-1', displayId: 'CVE-2024-0001' });
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1')) {
        return {
          data: {
            meta: makeMeta(),
            data: {
              ...advisory,
              description: 'Test advisory description.',
              references: ['https://kubernetes.io/docs/'],
              relatedIds: ['CVE-2024-9999'],
              epss: null,
              exploitable: null,
              previewTruncated: false,
            },
          },
        };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1/images')) {
        return { data: makeImagePage() };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/vulnerabilities/cves/ADV-1?namespace=shop']}>
        <Routes>
          <Route path="/vulnerabilities/cves/:id" element={<CveDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: 'CVE-2024-0001' })).toBeInTheDocument();
    expect(await screen.findByText('Test advisory description.')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Overview' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Packages' })).toBeInTheDocument();

    screen.getByRole('tab', { name: 'Images' }).click();
    const imageLink = await screen.findByRole('link', { name: /sha256:/i });
    expect(imageLink).toHaveAttribute(
      'href',
      expect.stringContaining('/a/apoorva64-kubescape-app/vulnerabilities/images/img-1?namespace=shop')
    );
  });

  test('CVE detail rows per page updates the child table limit', async () => {
    const advisory = makeAdvisory({ id: 'ADV-1', displayId: 'CVE-2024-0001' });
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1')) {
        return {
          data: {
            meta: makeMeta(),
            data: {
              ...advisory,
              description: null,
              references: [],
              relatedIds: [],
              epss: null,
              exploitable: null,
              previewTruncated: false,
            },
          },
        };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1/images')) {
        const limit = Number(url.searchParams.get('limit') || '50');
        return {
          data: { ...makeImagePage(), limit, total: 120, offset: Number(url.searchParams.get('offset') || '0') },
        };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/vulnerabilities/cves/ADV-1']}>
        <Routes>
          <Route path="/vulnerabilities/cves/:id" element={<CveDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: 'CVE-2024-0001' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Images' }));
    await screen.findByRole('link', { name: /sha256:/i });

    fireEvent.change(screen.getByLabelText('Rows per page'), { target: { value: '25' } });

    await waitFor(() => {
      expect(screen.getByLabelText('Rows per page')).toHaveValue('25');
      const calls = mock.mock.calls.map(([options]) => {
        const opts = options as { url: string };
        return new URL(opts.url, 'http://localhost');
      });
      const imageCall = calls
        .filter((url) => url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1/images'))
        .find((url) => url.searchParams.get('limit') === '25');
      expect(imageCall).toBeDefined();
      expect(imageCall?.searchParams.get('offset')).toBe('0');
    });
  });

  test('Namespace detail opens a dedicated page with CVEs/workloads/images/diagnostics tabs', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/namespaces')) {
        if (url.searchParams.get('offset') === '0' && url.searchParams.get('limit') === '10') {
          return { data: makeNamespacePage(makeMeta(), [makeNamespacePage().items[0]]) };
        }
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/workloads')) {
        return { data: makeWorkloadPage() };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/vulnerabilities/namespaces/shop']}>
        <Routes>
          <Route path="/vulnerabilities/namespaces/:name" element={<NamespaceDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: 'Namespace shop' })).toBeInTheDocument();
    expect(await screen.findByText(/Advisories \/ findings/i)).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'CVEs' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Workloads' })).toBeInTheDocument();

    screen.getByRole('tab', { name: 'Workloads' }).click();
    const workloadLink = await screen.findByRole('link', { name: /frontend/i });
    expect(workloadLink).toHaveAttribute(
      'href',
      expect.stringContaining('/a/apoorva64-kubescape-app/vulnerabilities/workloads/wl-1')
    );
    await waitFor(() => expect(screen.getByRole('tab', { name: 'Images' })).toBeInTheDocument());
  });
});
