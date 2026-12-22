import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  makeAdvisoryPage,
  makeChoicePage,
  makeMeta,
  makeVulnSummary,
  makeVulnSummaryResponse,
} from '../testUtils/fixtures';
import { apiErrorReply, installFetchMock, MockFetchOptions } from '../testUtils/mockFetch';
import VulnerabilitiesPage from './VulnerabilitiesPage';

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

function renderPage(initialEntry = '/vulnerabilities') {
  return render(
    <MemoryRouter initialEntries={[initialEntry]}>
      <VulnerabilitiesPage />
    </MemoryRouter>
  );
}

function parsedCalls(mock: jest.Mock): Array<{ options: MockFetchOptions; url: URL }> {
  return mock.mock.calls.map(([options]) => ({
    options: options as MockFetchOptions,
    url: new URL((options as MockFetchOptions).url, 'http://localhost'),
  }));
}

describe('VulnerabilitiesPage', () => {
  beforeEach(() => {
    jest.resetAllMocks();
    apiClient.clearCache();
  });

  test('shows explanatory no measured reports and em dash coverage for null counts/coverage', async () => {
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
      return { data: makeChoicePage([]) };
    });

    renderPage();

    expect((await screen.findAllByText('No measured reports')).length).toBeGreaterThanOrEqual(4);
    expect(screen.getByText(/No observed container records\. Coverage is not measured\./i)).toBeInTheDocument();

    const criticalChip = screen.getByRole('button', { name: /Critical/i });
    expect(criticalChip).toHaveTextContent('—');
    expect(criticalChip).not.toHaveTextContent(/Critical0/);

    const progress = screen.getByRole('progressbar', { name: /container observations analyzed/i });
    expect(progress).not.toHaveAttribute('aria-valuenow');
    expect(progress).toHaveAttribute('aria-valuetext', expect.stringContaining('No observed container records'));
  });

  test('toggles severity chips and requests summary with the existing revision', async () => {
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      return { data: makeChoicePage([]) };
    });

    renderPage();
    await screen.findAllByText('Unique advisories');
    const criticalChip = screen.getByRole('button', { name: /Critical/i });
    expect(criticalChip).toHaveAttribute('aria-pressed', 'false');

    fireEvent.click(criticalChip);

    await waitFor(() => {
      expect(screen.getByRole('button', { name: /Critical/i })).toHaveAttribute('aria-pressed', 'true');
    });

    await waitFor(() => {
      const summaryCalls = parsedCalls(mock).filter((call) =>
        call.url.pathname.endsWith('/v1/vulnerabilities/summary')
      );
      expect(summaryCalls.length).toBeGreaterThanOrEqual(2);
      const filtered = summaryCalls.find((call) => call.url.searchParams.getAll('severity').includes('Critical'));
      expect(filtered).toBeDefined();
      expect(filtered?.url.searchParams.get('revision')).toBe('rev-1');
    });
  });

  test('rebootstraps once on 409 revision_changed, resets pagination, and retries the dependent request', async () => {
    let summaryCalls = 0;
    let advisoryCalls = 0;
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        summaryCalls += 1;
        const revision = summaryCalls === 1 ? 'rev-old' : 'rev-new';
        return { data: makeVulnSummaryResponse(makeVulnSummary(), makeMeta({ revision })) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves')) {
        advisoryCalls += 1;
        if (url.searchParams.get('revision') === 'rev-old') {
          return apiErrorReply(409, 'revision_changed', 'Results changed.');
        }
        return { data: makeAdvisoryPage(makeMeta({ revision: 'rev-new' })) };
      }
      return { data: makeChoicePage([]) };
    });

    renderPage('/vulnerabilities?tab=advisories&offset=50');

    expect(await screen.findByText('ADV-1')).toBeInTheDocument();

    expect(summaryCalls).toBe(2);
    expect(advisoryCalls).toBe(2);
    const advisoryUrls = parsedCalls(mock)
      .map((call) => call.url)
      .filter((url) => url.pathname.endsWith('/v1/vulnerabilities/cves'));
    expect(advisoryUrls[0].searchParams.get('revision')).toBe('rev-old');
    expect(advisoryUrls[0].searchParams.get('offset')).toBe('50');
    expect(advisoryUrls[1].searchParams.get('revision')).toBe('rev-new');
    expect(advisoryUrls[1].searchParams.get('offset')).not.toBe('50');
  });

  test('stops automatic retries after a second revision conflict', async () => {
    let summaryCalls = 0;
    let advisoryCalls = 0;
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        summaryCalls += 1;
        const revision = summaryCalls === 1 ? 'rev-old' : 'rev-new';
        return { data: makeVulnSummaryResponse(makeVulnSummary(), makeMeta({ revision })) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/cves')) {
        advisoryCalls += 1;
        return apiErrorReply(409, 'revision_changed', 'Results changed.');
      }
      return { data: makeChoicePage([]) };
    });

    renderPage('/vulnerabilities?tab=advisories');

    expect(await screen.findByText('Results changed. Reload this view.')).toBeInTheDocument();
    expect(summaryCalls).toBe(2);
    expect(advisoryCalls).toBe(2);
  });

  test('shows diagnostics empty state and does not send finding-only filters', async () => {
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/filters')) {
        return { data: makeChoicePage([]) };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/summary')) {
        return { data: makeVulnSummaryResponse() };
      }
      if (url.pathname.endsWith('/v1/vulnerabilities/diagnostics')) {
        return { data: { meta: makeMeta(), total: 0, limit: 50, offset: 0, items: [] } };
      }
      return { data: makeChoicePage([]) };
    });

    renderPage('/vulnerabilities?tab=diagnostics&severity=Critical&fixable=true&inUse=unknown');

    expect(await screen.findByText('No diagnostics observed')).toBeInTheDocument();
    const diagnosticUrl = parsedCalls(mock)
      .map((call) => call.url)
      .find((url) => url.pathname.endsWith('/v1/vulnerabilities/diagnostics'));
    expect(diagnosticUrl).toBeDefined();
    expect(diagnosticUrl?.searchParams.has('severity')).toBe(false);
    expect(diagnosticUrl?.searchParams.has('fixable')).toBe(false);
    expect(diagnosticUrl?.searchParams.has('inUse')).toBe(false);
    expect(diagnosticUrl?.searchParams.get('revision')).toBe('rev-1');
  });
});
