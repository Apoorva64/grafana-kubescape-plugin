import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  makeChoicePage,
  makeComplianceSummary,
  makeComplianceSummaryResponse,
  makeControlPage,
  makeEvaluationPage,
  makeFramework,
  makeFrameworkPage,
  makeMeta,
  makeScore,
} from '../testUtils/fixtures';
import { installFetchMock, MockFetchOptions } from '../testUtils/mockFetch';
import CompliancePage from './CompliancePage';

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

const complianceMeta = () => makeMeta({ domain: 'compliance', revision: 'comp-1', catalogRevision: '87c3605d' });

function renderPage(initialEntry = '/compliance') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <CompliancePage />
    </MemoryRouter>
  );
}

function parsedCalls(mock: jest.Mock): Array<{ options: MockFetchOptions; url: URL }> {
  return mock.mock.calls.map(([options]) => ({
    options: options as MockFetchOptions,
    url: new URL((options as MockFetchOptions).url, 'http://localhost'),
  }));
}

class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}

(globalThis as unknown as { ResizeObserver: unknown }).ResizeObserver = ResizeObserverStub;

describe('CompliancePage', () => {
  beforeEach(() => {
    jest.resetAllMocks();
    apiClient.clearCache();
  });

  test('renders "No evaluated controls" rather than zero when observed score is null', async () => {
    const noScore = makeScore({
      observedScore: null,
      fullyPassedPercent: null,
      evaluatedControls: 0,
      fullyPassedControls: 0,
      failedControls: 0,
      failedEvaluations: 0,
      failedResources: 0,
      observedControls: 0,
      noDataControls: 26,
      unscoredControls: 26,
      controlCoveragePercent: null,
    });

    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return {
          data: makeComplianceSummaryResponse(
            makeComplianceSummary({
              score: noScore,
              failedBySeverity: null,
              observedResources: 0,
              resourcesWithEvaluations: 0,
              evidence: { ready: 0, pending: 0, withheld: 0, unavailable: 0, disabled: 0 },
            }),
            complianceMeta()
          ),
        };
      }
      if (url.pathname.endsWith('/v1/compliance/frameworks')) {
        return {
          data: makeFrameworkPage(complianceMeta(), [
            makeFramework({ id: 'nsaframework', name: 'NSA', score: noScore }),
          ]),
        };
      }
      if (url.pathname.endsWith('/v1/compliance/controls')) {
        return { data: makeControlPage(complianceMeta(), []) };
      }
      return { data: makeChoicePage([]) };
    });

    renderPage();

    const noEvaluated = await screen.findAllByText('No evaluated controls');
    expect(noEvaluated.length).toBeGreaterThanOrEqual(2);
    expect((await screen.findAllByText(/All observed controls/i)).length).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText('0%')).not.toBeInTheDocument();
    expect(screen.getByText(/No measured failed evaluations/i)).toBeInTheDocument();
  });

  test('applies search only to table requests and does not change the score population', async () => {
    let summaryCalls = 0;
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        summaryCalls += 1;
        return { data: makeComplianceSummaryResponse(makeComplianceSummary(), complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/frameworks')) {
        return { data: makeFrameworkPage(complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/controls')) {
        return {
          data: {
            meta: complianceMeta(),
            total: 1,
            limit: 50,
            offset: 0,
            items: url.searchParams.get('search') ? [] : makeControlPage().items,
          },
        };
      }
      return { data: makeChoicePage([]) };
    });

    renderPage('/compliance?tab=controls');
    expect(await screen.findByText('Privileged container')).toBeInTheDocument();
    expect(summaryCalls).toBe(1);

    const searchInput = screen.getByLabelText('Table search');
    fireEvent.change(searchInput, { target: { value: 'privileged' } });

    await waitFor(
      () => {
        const call = parsedCalls(mock)
          .map((entry) => entry.url)
          .find(
            (url) => url.pathname.endsWith('/v1/compliance/controls') && url.searchParams.get('search') === 'privileged'
          );
        expect(call).toBeDefined();
        expect(call?.searchParams.get('revision')).toBe('comp-1');
      },
      { timeout: 2000 }
    );
    // Table-only filters must not re-request the scoped summary score.
    expect(summaryCalls).toBe(1);
  });

  test('links evaluations to a dedicated evidence page without fetching evidence on the list', async () => {
    const evaluation = {
      ...makeEvaluationPage(complianceMeta()).items[0],
      evidenceState: 'withheld' as const,
    };
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse(makeComplianceSummary(), complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/frameworks')) {
        return { data: makeFrameworkPage(complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/evaluations')) {
        return { data: makeEvaluationPage(complianceMeta(), [evaluation]) };
      }
      if (url.pathname.includes('/evidence')) {
        return { data: { meta: complianceMeta(), total: 0, limit: 50, offset: 0, items: [] } };
      }
      return { data: makeChoicePage([]) };
    });

    renderPage('/compliance?tab=evaluations');
    await screen.findByText('C-0057');

    const evidenceLink = screen.getByRole('link', { name: /View evidence for eval-1/i });
    expect(evidenceLink).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/evaluations/eval-1'
    );
    const evidenceCalls = parsedCalls(mock).filter((entry) => entry.url.pathname.includes('/evidence'));
    expect(evidenceCalls.length).toBe(0);
  });

  test('links controls and resources to dedicated detail pages with the selected scope', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse(makeComplianceSummary(), complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/frameworks')) {
        return { data: makeFrameworkPage(complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/controls')) {
        return { data: makeControlPage(complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/resources')) {
        return {
          data: {
            meta: complianceMeta(),
            total: 1,
            limit: 50,
            offset: 0,
            items: [
              {
                id: 'res-1',
                target: {
                  id: 'res-1',
                  kind: 'Deployment',
                  namespace: 'shop',
                  name: 'frontend',
                  apiGroup: 'apps',
                  apiVersion: 'v1',
                },
                status: 'failed',
                controls: { passed: 8, failed: 2, skipped: 0, excepted: 0, other: 0, total: 10 },
                failedBySeverity: { critical: 0, high: 2, medium: 0, low: 0, negligible: 0, unknown: 0 },
                observedPassPercent: 80,
                lastScanAt: '2026-12-22T11:45:00Z',
                evidenceState: 'ready',
              },
            ],
          },
        };
      }
      return { data: makeChoicePage([]) };
    });

    renderPage('/compliance?tab=controls&namespace=shop&framework=nsaframework');
    expect(await screen.findByRole('link', { name: 'C-0057' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/controls/C-0057?namespace=shop&framework=nsaframework'
    );

    fireEvent.click(screen.getByRole('tab', { name: 'Resources' }));
    expect(await screen.findByRole('link', { name: 'frontend' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/resources/res-1?namespace=shop&framework=nsaframework'
    );
  });
});
