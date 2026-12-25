import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  makeAdvisory,
  makeAdvisoryPage,
  makeChoicePage,
  makeImagePage,
  makeMeta,
  makeNamespacePage,
  makeVulnSummaryResponse,
  makeWorkloadPage,
} from '../testUtils/fixtures';
import { installFetchMock } from '../testUtils/mockFetch';
import CveDetailPage from './CveDetailPage';
import ImageDetailPage from './ImageDetailPage';
import NamespaceDetailPage from './NamespaceDetailPage';
import PackageDetailPage from './PackageDetailPage';

jest.mock('@grafana/runtime', () => {
  const actual = jest.requireActual('@grafana/runtime');
  const { TestPluginPage } = jest.requireActual('../testUtils/mockGrafanaRuntime');
  return {
    ...actual,
    PluginPage: TestPluginPage,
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
    const breadcrumbs = screen.getByRole('navigation', { name: 'Breadcrumbs' });
    expect(breadcrumbs).toHaveTextContent('Vulnerabilities');
    expect(breadcrumbs).toHaveTextContent('CVEs');
    expect(breadcrumbs).toHaveTextContent('CVE-2024-0001');
    expect(within(breadcrumbs).getByRole('link', { name: 'Vulnerabilities' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/vulnerabilities?namespace=shop'
    );
    expect(within(breadcrumbs).getByRole('link', { name: 'CVEs' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/vulnerabilities?namespace=shop&tab=advisories'
    );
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

  test('CVE detail child tabs sort through the API', async () => {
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
    fireEvent.click(screen.getByRole('tab', { name: 'Images' }));
    await screen.findByRole('link', { name: /sha256:/i });

    fireEvent.click(screen.getByRole('button', { name: /Sort by Latest scan/i }));
    await waitFor(() => {
      const imageCalls = mock.mock.calls
        .map(([options]) => new URL((options as { url: string }).url, 'http://localhost'))
        .filter((url) => url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1/images'));
      expect(imageCalls.some((url) => url.searchParams.get('sort') === 'lastScanAt' && url.searchParams.get('order') === 'desc')).toBe(true);
    });

    fireEvent.click(screen.getByRole('button', { name: /Sort by Latest scan/i }));
    await waitFor(() => {
      const imageCalls = mock.mock.calls
        .map(([options]) => new URL((options as { url: string }).url, 'http://localhost'))
        .filter((url) => url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1/images'));
      expect(imageCalls.some((url) => url.searchParams.get('sort') === 'lastScanAt' && url.searchParams.get('order') === 'asc')).toBe(true);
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

  test('CVE detail links packages and workload namespaces', async () => {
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
      if (url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1/packages')) {
        return {
          data: {
            meta: makeMeta(),
            total: 1,
            limit: 50,
            offset: 0,
            items: [
              {
                package: { id: 'pkg_1', name: 'openssl', installedVersion: '1.0', packageType: 'deb', purl: 'pkg:deb/debian/openssl@1.0' },
                affectedImages: 1,
                affectedWorkloads: 1,
                fixes: { available: 1, unavailable: 0, unknown: 0 },
                severity: 'High',
              },
            ],
          },
        };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves/ADV-1/workloads')) {
        return { data: makeWorkloadPage() };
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
    fireEvent.click(screen.getByRole('tab', { name: 'Packages' }));
    const packageLink = await screen.findByRole('link', { name: /openssl/i });
    expect(packageLink).toHaveAttribute(
      'href',
      expect.stringContaining('/vulnerabilities/packages/pkg_1?namespace=shop')
    );

    fireEvent.click(screen.getByRole('tab', { name: 'Workloads' }));
    const namespaceLink = await screen.findByRole('link', { name: 'shop' });
    expect(namespaceLink).toHaveAttribute(
      'href',
      expect.stringContaining('/vulnerabilities/namespaces/shop?namespace=shop')
    );
  });

  test('Package detail opens a dedicated page with linked entity tabs', async () => {
    const packageDetail = {
      meta: makeMeta(),
      data: {
        package: {
          id: 'pkg_1',
          name: 'openssl',
          installedVersion: '1.0',
          packageType: 'deb',
          purl: 'pkg:deb/debian/openssl@1.0',
        },
        counts: makeVulnSummaryResponse().data.counts,
        lastScanAt: '2026-12-22T11:45:00Z',
      },
    };
    const finding = {
      id: 'finding-1',
      imageId: 'img-1',
      advisoryId: 'ADV-1',
      advisoryLabel: 'CVE-2024-0001',
      package: packageDetail.data.package,
      severity: 'High',
      cvss: null,
      fixable: true,
      fixState: 'fixed',
      fixedVersions: ['1.0.1'],
      locationCount: 1,
      affectedWorkloads: 1,
      conflictingEvidence: false,
      versionsTruncated: false,
      lastScanAt: '2026-12-22T11:45:00Z',
    };
    const exposure = {
      id: 'exp-1',
      workload: makeWorkloadPage().items[0].target,
      containerId: 'c-1',
      containerName: 'app',
      findingId: 'finding-1',
      imageId: 'img-1',
      advisoryId: 'ADV-1',
      packageId: 'pkg_1',
      severity: 'High',
      inUse: true,
      lastScanAt: '2026-12-22T11:45:00Z',
    };
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/packages/pkg_1')) {
        return { data: packageDetail };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves')) {
        return { data: makeAdvisoryPage() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/images')) {
        return { data: makeImagePage() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/workloads')) {
        return { data: makeWorkloadPage() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/findings')) {
        return { data: { meta: makeMeta(), total: 1, limit: 50, offset: 0, items: [finding] } };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/exposures')) {
        return { data: { meta: makeMeta(), total: 1, limit: 50, offset: 0, items: [exposure] } };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/vulnerabilities/packages/pkg_1?namespace=shop']}>
        <Routes>
          <Route path="/vulnerabilities/packages/:id" element={<PackageDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: 'openssl 1.0' })).toBeInTheDocument();
    const packageBreadcrumbs = screen.getByRole('navigation', { name: 'Breadcrumbs' });
    expect(packageBreadcrumbs).toHaveTextContent('Vulnerabilities');
    expect(packageBreadcrumbs).toHaveTextContent('Packages');
    expect(packageBreadcrumbs).toHaveTextContent('openssl 1.0');
    expect(await screen.findByText('pkg:deb/debian/openssl@1.0')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'CVEs' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Workloads' }));
    const workloadLink = await screen.findByRole('link', { name: /frontend/i });
    expect(workloadLink).toHaveAttribute('href', expect.stringContaining('/vulnerabilities/workloads/wl-1?namespace=shop'));
    const namespaceLink = await screen.findByRole('link', { name: 'shop' });
    expect(namespaceLink).toHaveAttribute('href', expect.stringContaining('/vulnerabilities/namespaces/shop?namespace=shop'));

    fireEvent.click(screen.getByRole('tab', { name: 'Exposures' }));
    const advisoryLink = await screen.findByRole('link', { name: 'ADV-1' });
    expect(advisoryLink).toHaveAttribute('href', expect.stringContaining('/vulnerabilities/cves/ADV-1?namespace=shop'));
    const imageLink = await screen.findByRole('link', { name: /img-1/i });
    expect(imageLink).toHaveAttribute('href', expect.stringContaining('/vulnerabilities/images/img-1?namespace=shop'));
  });

  test('Image detail includes its Images breadcrumb trail', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/images/img-1')) {
        return {
          data: {
            meta: makeMeta(),
            data: {
              ...makeImagePage().items[0],
              platform: 'linux/amd64',
              digestType: 'sha256',
              scanId: null,
              previewTruncated: false,
            },
          },
        };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/vulnerabilities/images/img-1?namespace=shop']}>
        <Routes>
          <Route path="/vulnerabilities/images/:id" element={<ImageDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: /sha256:/i })).toBeInTheDocument();
    const breadcrumbs = screen.getByRole('navigation', { name: 'Breadcrumbs' });
    expect(breadcrumbs).toHaveTextContent('Images');
    expect(within(breadcrumbs).getByRole('link', { name: 'Images' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/vulnerabilities?namespace=shop&tab=images'
    );
  });
});
