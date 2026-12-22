import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  makeChoicePage,
  makeComplianceSummaryResponse,
  makeVulnSummary,
  makeVulnSummaryResponse,
} from '../testUtils/fixtures';
import { installFetchMock } from '../testUtils/mockFetch';
import OverviewPage from './OverviewPage';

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

class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}

(globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = ResizeObserverStub;

describe('OverviewPage', () => {
  beforeEach(() => {
    jest.resetAllMocks();
    apiClient.clearCache();
  });

  test('shows vulnerability and compliance statistics separately from domain pages', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse(makeVulnSummary()) };
      }
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse() };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/overview']}>
        <OverviewPage />
      </MemoryRouter>
    );

    expect(await screen.findByTestId('meta-header')).toBeInTheDocument();
    expect(screen.queryByText(/Kubescape Security .* Overview/i)).not.toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: 'Vulnerabilities' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Compliance' })).toBeInTheDocument();
    expect(await screen.findByText(/Unique advisories/i)).toBeInTheDocument();
    expect((await screen.findAllByText(/Observed compliance/i)).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText(/Open vulnerabilities/i)).toBeInTheDocument();
    expect(screen.getByText(/Open compliance/i)).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getAllByRole('link', { name: 'Overview' }).length).toBeGreaterThanOrEqual(1);
    });
  });

  test('shows null vulnerability counts as unavailable rather than zero', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return {
          data: makeVulnSummaryResponse(
            makeVulnSummary({
              counts: null,
              severityChoices: null,
              coverage: {
                basis: 'observed-container-records',
                observed: 0,
                analyzed: 0,
                pending: 0,
                unsupported: 0,
                failed: 0,
                unresolved: 0,
                coveragePercent: null,
              },
            })
          ),
        };
      }
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse() };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/overview']}>
        <OverviewPage />
      </MemoryRouter>
    );

    expect((await screen.findAllByText('No measured reports')).length).toBeGreaterThanOrEqual(4);
    expect(screen.getByText(/No observed container records\. Coverage is not measured\./i)).toBeInTheDocument();
  });
});
