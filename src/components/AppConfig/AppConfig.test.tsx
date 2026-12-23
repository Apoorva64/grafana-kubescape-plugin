import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { PluginType } from '@grafana/data';
import { apiClient } from '../../api/client';
import { apiErrorReply, installFetchMock } from '../../testUtils/mockFetch';
import AppConfig, { AppConfigProps } from './AppConfig';
import { testIds } from '../testIds';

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

describe('Components/AppConfig', () => {
  let props: AppConfigProps;

  beforeEach(() => {
    jest.resetAllMocks();
    apiClient.clearCache();
    props = {
      plugin: {
        meta: {
          id: 'apoorva64-kubescape-app',
          name: 'Kubescape Security',
          type: PluginType.app,
          enabled: true,
          pinned: false,
          jsonData: {},
        },
      },
      query: {},
    } as unknown as AppConfigProps;
  });

  test('renders only the cluster display name setting and read-only profile information', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/status')) {
        return apiErrorReply(403, 'forbidden', 'operator only');
      }
      return { data: {} };
    });

    render(<AppConfig {...props} />);

    expect(screen.getByLabelText(/cluster display name/i)).toBeInTheDocument();
    expect(screen.getByTestId(testIds.appConfig.clusterName)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /save settings/i })).toBeInTheDocument();
    expect(screen.queryByLabelText(/api key/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/api url/i)).not.toBeInTheDocument();
    expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument();
    expect(screen.getByText(/profile configuration is stored in grafana jsonData/i)).toBeInTheDocument();

    await waitFor(() => {
      expect(screen.getByText(/operator status is not available for this account/i)).toBeInTheDocument();
    });
  });

  test('shows unsaved edits and saves only jsonData.clusterName', async () => {
    const fetchMock = installFetchMock((options, url) => {
      if (url.pathname.endsWith('/status')) {
        return apiErrorReply(403, 'forbidden', 'operator only');
      }
      if (options.method === 'POST' && url.pathname.endsWith('/settings')) {
        return { data: {} };
      }
      return { data: {} };
    });
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    render(<AppConfig {...props} />);
    await waitFor(() => expect(screen.getByText(/operator status is not available/i)).toBeInTheDocument());

    const input = screen.getByTestId(testIds.appConfig.clusterName);
    fireEvent.change(input, { target: { value: '  production-cluster  ' } });
    expect(screen.getByText('Unsaved edits')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /save settings/i }));

    await waitFor(() => {
      const postCall = fetchMock.mock.calls.find(([options]) => (options as { method?: string }).method === 'POST');
      expect(postCall).toBeDefined();
      expect((postCall?.[0] as { data?: unknown }).data).toEqual({
        enabled: true,
        pinned: false,
        jsonData: { clusterName: 'production-cluster' },
      });
    });
    consoleError.mockRestore();
  });

  test('preserves existing jsonData profile configuration when saving the display name', async () => {
    props.plugin.meta.jsonData = {
      clusterName: 'Old Cluster',
      profile: {
        profileId: 'security-lab',
        connectionMode: 'in-cluster',
        evidenceMode: 'disabled',
      },
    };
    const fetchMock = installFetchMock((options, url) => {
      if (url.pathname.endsWith('/status')) {
        return apiErrorReply(403, 'forbidden', 'operator only');
      }
      if (options.method === 'POST' && url.pathname.endsWith('/settings')) {
        return { data: {} };
      }
      return { data: {} };
    });
    const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);

    render(<AppConfig {...props} />);
    await waitFor(() => expect(screen.getByText(/operator status is not available/i)).toBeInTheDocument());

    fireEvent.change(screen.getByTestId(testIds.appConfig.clusterName), { target: { value: 'New Cluster' } });
    fireEvent.click(screen.getByRole('button', { name: /save settings/i }));

    await waitFor(() => {
      const postCall = fetchMock.mock.calls.find(([options]) => (options as { method?: string }).method === 'POST');
      expect((postCall?.[0] as { data?: unknown }).data).toEqual({
        enabled: true,
        pinned: false,
        jsonData: {
          clusterName: 'New Cluster',
          profile: {
            profileId: 'security-lab',
            connectionMode: 'in-cluster',
            evidenceMode: 'disabled',
          },
        },
      });
    });
    consoleError.mockRestore();
  });

  test('displays operator status details when available without credential material', async () => {
    installFetchMock((_options, url) => {
      if (url.pathname.endsWith('/status')) {
        return {
          data: {
            generatedAt: '2026-12-22T12:00:05Z',
            replicaId: 'plugin-r1',
            profileId: 'profile-demo',
            clusterName: 'demo',
            connectionMode: 'in-cluster',
            operatorNamespace: 'kubescape',
            kubernetesVersion: 'v1.31.0',
            reachable: true,
            checkedAt: '2026-12-22T11:59:00Z',
            sources: [
              {
                resource: 'vulnerabilitymanifests',
                available: true,
                required: true,
                versionMode: 'verified',
                lastInventoryAt: '2026-12-22T11:58:00Z',
                pending: 0,
                errorCode: null,
              },
            ],
            domains: [],
          },
        };
      }
      return { data: {} };
    });

    render(<AppConfig {...props} />);

    await waitFor(() => {
      expect(screen.getByText('profile-demo')).toBeInTheDocument();
    });
    expect(screen.getByText('in-cluster')).toBeInTheDocument();
    expect(screen.getByText('vulnerabilitymanifests')).toBeInTheDocument();
    expect(screen.queryByText(/\/etc\//i)).not.toBeInTheDocument();
    expect(document.querySelector('input[type="password"]')).toBeNull();
    expect(screen.queryByText(/apiKey|secret-value/i)).not.toBeInTheDocument();
  });
});
