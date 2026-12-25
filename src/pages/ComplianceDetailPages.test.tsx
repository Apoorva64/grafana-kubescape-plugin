import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { apiClient } from '../api/client';
import {
  makeChoicePage,
  makeComplianceSummary,
  makeComplianceSummaryResponse,
  makeControlPage,
  makeEvaluation,
  makeEvaluationPage,
  makeMeta,
} from '../testUtils/fixtures';
import { installFetchMock, MockFetchOptions } from '../testUtils/mockFetch';
import ControlDetailPage from './ControlDetailPage';
import EvaluationDetailPage from './EvaluationDetailPage';
import ResourceDetailPage from './ResourceDetailPage';
import ComplianceNamespaceDetailPage from './ComplianceNamespaceDetailPage';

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

const complianceMeta = () => makeMeta({ domain: 'compliance', revision: 'comp-1', catalogRevision: '87c3605d' });

function parsedCalls(mock: jest.Mock): Array<{ options: MockFetchOptions; url: URL }> {
  return mock.mock.calls.map(([options]) => ({
    options: options as MockFetchOptions,
    url: new URL((options as MockFetchOptions).url, 'http://localhost'),
  }));
}

function resourceDetail() {
  return {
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
    relatedTargets: [
      {
        id: 'res-2',
        kind: 'Service',
        namespace: 'shop',
        name: 'frontend-svc',
        apiGroup: null,
        apiVersion: 'v1',
      },
    ],
    previewTruncated: false,
  };
}

describe('Compliance detail pages', () => {
  beforeEach(() => {
    jest.resetAllMocks();
    apiClient.clearCache();
  });

  test('Control detail opens a dedicated page with an inverse evaluations view', async () => {
    const control = makeControlPage(complianceMeta()).items[0];
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse(makeComplianceSummary(), complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/controls/C-0057')) {
        return {
          data: {
            meta: complianceMeta(),
            data: {
              ...control,
              description: 'Requires privileged container flag prohibition.',
              nameSource: 'catalog',
              references: ['https://kubernetes.io/docs/'],
            },
          },
        };
      }
      if (url.pathname.endsWith('/v1/compliance/evaluations')) {
        return { data: makeEvaluationPage(complianceMeta()) };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/compliance/controls/C-0057?namespace=shop&framework=nsaframework']}>
        <Routes>
          <Route path="/compliance/controls/:id" element={<ControlDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: 'Privileged container' })).toBeInTheDocument();
    expect(await screen.findByText('Requires privileged container flag prohibition.')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Overview' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: 'Evaluations' }));
    const resourceLink = await screen.findByRole('link', { name: /Deployment shop\/frontend/ });
    expect(resourceLink).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/resources/res-1?namespace=shop&framework=nsaframework'
    );
    expect(screen.getByRole('link', { name: 'View evidence' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/evaluations/eval-1?namespace=shop&framework=nsaframework'
    );
    const evaluationUrl = parsedCalls(mock)
      .map((call) => call.url)
      .find((url) => url.pathname.endsWith('/v1/compliance/evaluations'));
    expect(evaluationUrl?.searchParams.get('controlId')).toBe('C-0057');
    expect(evaluationUrl?.searchParams.get('revision')).toBe('comp-1');
  });

  test('Resource detail opens a dedicated page with related targets and inverse evaluations', async () => {
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse(makeComplianceSummary(), complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/resources/res-1')) {
        return { data: { meta: complianceMeta(), data: resourceDetail() } };
      }
      if (url.pathname.endsWith('/v1/compliance/evaluations')) {
        return { data: makeEvaluationPage(complianceMeta()) };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/compliance/resources/res-1?namespace=shop']}>
        <Routes>
          <Route path="/compliance/resources/:id" element={<ResourceDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: 'Deployment shop/frontend' })).toBeInTheDocument();
    const breadcrumbs = screen.getByRole('navigation', { name: 'Breadcrumbs' });
    expect(breadcrumbs).toHaveTextContent('Compliance');
    expect(breadcrumbs).toHaveTextContent('Resources');
    expect(breadcrumbs).toHaveTextContent('Deployment shop/frontend');
    expect(within(breadcrumbs).getByRole('link', { name: 'Compliance' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance?namespace=shop'
    );
    expect(within(breadcrumbs).getByRole('link', { name: 'Resources' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance?namespace=shop&tab=resources'
    );
    expect(screen.getByRole('link', { name: 'shop' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/namespaces/shop?namespace=shop'
    );
    expect(await screen.findByRole('link', { name: 'Service shop/frontend-svc' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/resources/res-2?namespace=shop'
    );

    fireEvent.click(screen.getByRole('tab', { name: 'Evaluations' }));
    expect(await screen.findByRole('link', { name: 'C-0057' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/controls/C-0057?namespace=shop'
    );
    const evaluationUrl = parsedCalls(mock)
      .map((call) => call.url)
      .find((url) => url.pathname.endsWith('/v1/compliance/evaluations'));
    expect(evaluationUrl?.searchParams.get('resourceId')).toBe('res-1');
  });

  test('Evaluation detail shows withheld evidence state plus catalog guidance', async () => {
    const evaluation = makeEvaluation({ evidenceState: 'withheld' });
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse(makeComplianceSummary(), complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/evaluations')) {
        return { data: makeEvaluationPage(complianceMeta(), [evaluation]) };
      }
      if (url.pathname.includes('/evidence')) {
        return {
          data: {
            meta: complianceMeta(),
            total: 2,
            limit: 50,
            offset: 0,
            items: [
              {
                id: 'ev-withheld',
                evaluationId: 'eval-1',
                ruleName: null,
                failedPath: null,
                fixPath: null,
                guidance: null,
                source: 'scan',
                withheld: true,
              },
              {
                id: 'ev-guidance',
                evaluationId: 'eval-1',
                ruleName: null,
                failedPath: null,
                fixPath: null,
                guidance: 'Reviewed catalog guidance.',
                source: 'catalog',
                withheld: false,
              },
            ],
          },
        };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/compliance/evaluations/eval-1?namespace=shop&framework=nsaframework']}>
        <Routes>
          <Route path="/compliance/evaluations/:id" element={<EvaluationDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: 'Evaluation C-0057' })).toBeInTheDocument();
    expect(await screen.findByText('Details withheld')).toBeInTheDocument();
    expect(await screen.findByText('Reviewed catalog guidance.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'C-0057' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/controls/C-0057?namespace=shop&framework=nsaframework'
    );
    expect(screen.getByRole('link', { name: 'Deployment shop/frontend' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance/resources/res-1?namespace=shop&framework=nsaframework'
    );
    const evidenceCalls = parsedCalls(mock).filter((call) => call.url.pathname.includes('/evidence'));
    expect(evidenceCalls.length).toBe(1);
  });

  test('Evaluation detail renders sanitized evidence rows for ready evaluations', async () => {
    const evaluation = makeEvaluation({ evidenceState: 'ready' });
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse(makeComplianceSummary(), complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/evaluations')) {
        return { data: makeEvaluationPage(complianceMeta(), [evaluation]) };
      }
      if (url.pathname.endsWith('/v1/compliance/evaluations/eval-1/evidence')) {
        return {
          data: {
            meta: complianceMeta(),
            total: 1,
            limit: 50,
            offset: 0,
            items: [
              {
                id: 'ev-1',
                evaluationId: 'eval-1',
                ruleName: 'Run as non-root',
                failedPath: 'spec.securityContext.runAsNonRoot',
                fixPath: 'spec.securityContext.runAsNonRoot=true',
                guidance: 'Set runAsNonRoot to true.',
                source: 'catalog',
                withheld: false,
              },
            ],
          },
        };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/compliance/evaluations/eval-1?namespace=shop']}>
        <Routes>
          <Route path="/compliance/evaluations/:id" element={<EvaluationDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByText('Run as non-root')).toBeInTheDocument();
    expect(screen.getByText('Set runAsNonRoot to true.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy remediation' })).toBeInTheDocument();
    const evidenceUrl = parsedCalls(mock)
      .map((call) => call.url)
      .find((url) => url.pathname.endsWith('/v1/compliance/evaluations/eval-1/evidence'));
    expect(evidenceUrl?.searchParams.get('revision')).toBe('comp-1');
    expect(evidenceUrl?.searchParams.get('namespace')).toBe('shop');
  });

  test('Compliance namespace detail stays in compliance and shows breadcrumbs and tabs', async () => {
    const mock = installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/v1/compliance/summary')) {
        return { data: makeComplianceSummaryResponse(makeComplianceSummary(), complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/controls')) {
        return { data: makeControlPage(complianceMeta()) };
      }
      if (url.pathname.endsWith('/v1/compliance/resources')) {
        return { data: { meta: complianceMeta(), total: 0, limit: 50, offset: 0, items: [] } };
      }
      if (url.pathname.endsWith('/v1/compliance/evaluations')) {
        return { data: makeEvaluationPage(complianceMeta()) };
      }
      return { data: makeChoicePage([]) };
    });

    render(
      <MemoryRouter initialEntries={['/compliance/namespaces/shop?namespace=shop']}>
        <Routes>
          <Route path="/compliance/namespaces/:name" element={<ComplianceNamespaceDetailPage />} />
        </Routes>
      </MemoryRouter>
    );

    expect(await screen.findByRole('heading', { name: 'Namespace shop' })).toBeInTheDocument();
    const breadcrumb = screen.getByRole('navigation', { name: 'Breadcrumbs' });
    expect(breadcrumb).toHaveTextContent('Compliance');
    expect(breadcrumb).toHaveTextContent('Namespaces');
    expect(breadcrumb).toHaveTextContent('Namespace shop');
    expect(within(breadcrumb).getByRole('link', { name: 'Compliance' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance?namespace=shop'
    );
    expect(within(breadcrumb).getByRole('link', { name: 'Namespaces' })).toHaveAttribute(
      'href',
      '/a/apoorva64-kubescape-app/compliance?namespace=shop'
    );
    expect(screen.getByRole('tab', { name: 'Controls' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'Controls' }));
    const controlLink = await screen.findByRole('link', { name: 'C-0057' });
    expect(controlLink).toHaveAttribute(
      'href',
      expect.stringContaining('/a/apoorva64-kubescape-app/compliance/controls/C-0057?namespace=shop')
    );
    const controlCall = parsedCalls(mock)
      .map((call) => call.url)
      .find((url) => url.pathname.endsWith('/v1/compliance/controls'));
    expect(controlCall?.searchParams.get('namespace')).toBe('shop');

    fireEvent.click(screen.getByRole('button', { name: /Sort by Control/i }));
    await waitFor(() => {
      const sortedCall = parsedCalls(mock)
        .map((call) => call.url)
        .find((url) => url.pathname.endsWith('/v1/compliance/controls') && url.searchParams.get('sort') === 'name');
      expect(sortedCall?.searchParams.get('order')).toBe('asc');
    });
  });
});
