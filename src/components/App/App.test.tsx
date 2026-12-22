import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { AppRootProps, PluginType } from '@grafana/data';
import { render, screen, waitFor } from '@testing-library/react';
import { apiClient } from '../../api/client';
import { installFetchMock } from '../../testUtils/mockFetch';
import {
  makeChoicePage,
  makeComplianceSummaryResponse,
  makeMeta,
  makeVulnSummaryResponse,
} from '../../testUtils/fixtures';
import App from './App';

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

describe('Components/App', () => {
  let props: AppRootProps;

  beforeEach(() => {
    jest.resetAllMocks();
    apiClient.clearCache();
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse() };
      }
      return { data: makeChoicePage([]) };
    });

    props = {
      basename: 'a/apoorva64-kubescape-app',
      meta: {
        id: 'apoorva64-kubescape-app',
        name: 'Kubescape Security',
        type: PluginType.app,
        enabled: true,
        jsonData: {},
      },
      query: {},
      path: '',
      onNavChanged: jest.fn(),
    } as unknown as AppRootProps;
  });

  test('renders the overview page by default with vulnerability and compliance stats', async () => {
    render(
      <MemoryRouter initialEntries={['/']}>
        <App {...props} />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByTestId('meta-header')).toBeInTheDocument();
    });
    expect(screen.queryByRole('heading', { name: /Kubescape Security .* Overview/i })).not.toBeInTheDocument();
    expect(await screen.findByText('Newest scan')).toBeInTheDocument();
    expect(await screen.findByText(/Unique advisories/i)).toBeInTheDocument();
    expect((await screen.findAllByText(/Observed compliance/i)).length).toBeGreaterThanOrEqual(1);
  });

  test('routes to the separate vulnerabilities page', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves')) {
        return {
          data: {
            meta: makeMeta(),
            total: 0,
            limit: 50,
            offset: 0,
            items: [],
          },
        };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/vulnerabilities']}>
        <App {...props} />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByRole('tab', { name: 'CVEs' })).toBeInTheDocument();
    });
    expect(screen.queryByRole('tab', { name: 'Overview' })).not.toBeInTheDocument();
    expect(screen.queryByText(/Newest scan/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Kubescape Security .* Vulnerabilities/i)).not.toBeInTheDocument();
  });

  test('routes to the compliance page', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return {
          data: {
            meta: makeMeta({ domain: 'compliance', revision: 'comp-1', catalogRevision: 'rev-cat' }),
            data: {
              clusterName: 'demo',
              selectedFramework: null,
              score: null,
              failedBySeverity: null,
              observedResources: 0,
              resourcesWithEvaluations: 0,
              unmappedControlCount: 0,
              evidence: { ready: 0, pending: 0, withheld: 0, unavailable: 0, disabled: 0 },
            },
          },
        };
      }
      if (url.pathname.endsWith('/v1/compliance/frameworks')) {
        return {
          data: {
            meta: makeMeta({ domain: 'compliance', revision: 'comp-1' }),
            total: 0,
            limit: 50,
            offset: 0,
            items: [],
          },
        };
      }
      if (url.pathname.endsWith('/v1/compliance/controls')) {
        return {
          data: {
            meta: makeMeta({ domain: 'compliance', revision: 'comp-1' }),
            total: 0,
            limit: 50,
            offset: 0,
            items: [],
          },
        };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/compliance']}>
        <App {...props} />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Score population uses namespaces/i)).toBeInTheDocument();
    });
    expect((await screen.findAllByText(/All observed controls/i)).length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText(/Newest scan/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Kubescape Security .* Compliance/i)).not.toBeInTheDocument();
  });
});
