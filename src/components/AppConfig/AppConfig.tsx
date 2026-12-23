import React, { ChangeEvent, useEffect, useState } from 'react';
import { lastValueFrom } from 'rxjs';
import { css } from '@emotion/css';
import { AppPluginMeta, GrafanaTheme2, PluginConfigPageProps, PluginMeta } from '@grafana/data';
import { getBackendSrv } from '@grafana/runtime';
import { Alert, Button, Field, FieldSet, Input, Spinner, useStyles2 } from '@grafana/ui';
import { ApiError, apiClient, isAbortError } from '../../api/client';
import { Status } from '../../api/types';
import { formatDateTime } from '../../utils/format';
import { testIds } from '../testIds';

export type AppPluginSettings = {
  clusterName?: string;
  profile?: Record<string, unknown>;
  [key: string]: unknown;
};

export interface AppConfigProps extends PluginConfigPageProps<AppPluginMeta<AppPluginSettings>> {}

const AppConfig = ({ plugin }: AppConfigProps) => {
  const styles = useStyles2(getStyles);
  const { enabled, pinned, jsonData } = plugin.meta;
  const savedClusterName = jsonData?.clusterName || '';
  const [clusterName, setClusterName] = useState(savedClusterName);
  const [operatorStatus, setOperatorStatus] = useState<Status | null>(null);
  const [statusLoading, setStatusLoading] = useState(true);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    apiClient
      .getStatus({ signal: controller.signal })
      .then((status) => {
        if (!active) {
          return;
        }
        setOperatorStatus(status);
        setStatusLoading(false);
      })
      .catch((error) => {
        if (!active || isAbortError(error)) {
          return;
        }
        const apiError = error instanceof ApiError ? error : null;
        if (apiError && (apiError.status === 403 || apiError.code === 'forbidden')) {
          setStatusMessage(
            'Operator status is not available for this account. The read-only profile remains configured by the deployment operator.'
          );
        } else {
          setStatusMessage(
            'Operator status is temporarily unavailable. The saved cluster display name can still be edited.'
          );
        }
        setStatusLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, []);

  const trimmedName = clusterName.trim();
  const isDirty = clusterName !== savedClusterName;
  const tooLong = trimmedName.length > 80;

  const onChange = (event: ChangeEvent<HTMLInputElement>) => {
    setSaveError(null);
    setClusterName(event.target.value.slice(0, 80));
  };

  const onSubmit = (event?: React.SyntheticEvent) => {
    event?.preventDefault();
    if (tooLong) {
      setSaveError('Cluster display name must be 80 characters or fewer.');
      return;
    }
    setSaveError(null);
    updatePluginAndReload(plugin.meta.id, {
      enabled,
      pinned,
      jsonData: {
        ...(jsonData || {}),
        clusterName: trimmedName,
      },
    });
  };

  return (
    <div className={styles.container}>
      <form onSubmit={onSubmit}>
        <FieldSet label="Display settings">
          <Field
            label="Cluster display name"
            description="Optional plain-text display label up to 80 characters. Leave blank to fall back to the configured cluster ID. This does not change cluster identity."
          >
            <Input
              width={60}
              name="clusterName"
              id="config-cluster-name"
              data-testid={testIds.appConfig.clusterName}
              value={clusterName}
              maxLength={80}
              placeholder="e.g. production-cluster"
              onChange={onChange}
              invalid={tooLong}
            />
          </Field>
          <div className={styles.counter} aria-live="polite">
            {clusterName.length}/80 characters
          </div>
          <div className={styles.actions}>
            <Button type="submit" data-testid={testIds.appConfig.submit} disabled={tooLong} aria-label="Save settings">
              Save settings
            </Button>
            <span className={isDirty ? styles.unsaved : styles.saved} role="status">
              {isDirty ? 'Unsaved edits' : 'No unsaved edits'}
            </span>
          </div>
          {saveError ? (
            <Alert severity="error" title="Invalid display name">
              {saveError}
            </Alert>
          ) : null}
          <div className={styles.effective}>
            Saved display name: <strong>{savedClusterName || 'Using configured cluster ID fallback'}</strong>
          </div>
        </FieldSet>
      </form>

      <FieldSet label="Profile configuration">
        <Alert severity="info" title="Profile configuration is stored in Grafana jsonData">
          Connection mode, Kubernetes access, namespace ceilings, bindings, sync and limits are read from the app&apos;s
          jsonData profile. This page updates only the plain-text cluster display name and preserves all existing
          profile settings. No API key, password, kubeconfig upload or credential field is accepted here.
        </Alert>

        {statusLoading ? (
          <div className={styles.statusLoading} role="status">
            <Spinner size="sm" /> Loading operator status…
          </div>
        ) : null}
        {statusMessage ? <div className={styles.statusMessage}>{statusMessage}</div> : null}

        {operatorStatus ? (
          <div className={styles.statusBlock}>
            <dl className={styles.facts}>
              <div>
                <dt>Profile ID</dt>
                <dd>{operatorStatus.profileId}</dd>
              </div>
              <div>
                <dt>Connection mode</dt>
                <dd>{operatorStatus.connectionMode}</dd>
              </div>
              <div>
                <dt>Operator namespace</dt>
                <dd>{operatorStatus.operatorNamespace}</dd>
              </div>
              <div>
                <dt>Display name</dt>
                <dd>{operatorStatus.clusterName}</dd>
              </div>
              <div>
                <dt>Kubernetes version</dt>
                <dd>{operatorStatus.kubernetesVersion ?? 'Not reported'}</dd>
              </div>
              <div>
                <dt>Reachable</dt>
                <dd>{operatorStatus.reachable === null ? 'Not checked' : operatorStatus.reachable ? 'Yes' : 'No'}</dd>
              </div>
              <div>
                <dt>Last checked</dt>
                <dd>{formatDateTime(operatorStatus.checkedAt)}</dd>
              </div>
              <div>
                <dt>Replica</dt>
                <dd>{operatorStatus.replicaId}</dd>
              </div>
            </dl>

            {operatorStatus.sources.length > 0 ? (
              <div className={styles.tableWrapper}>
                <table className={styles.table}>
                  <caption>Discovered resource capabilities and sync state</caption>
                  <thead>
                    <tr>
                      <th scope="col">Resource</th>
                      <th scope="col">Available</th>
                      <th scope="col">Required</th>
                      <th scope="col">Version mode</th>
                      <th scope="col">Pending</th>
                      <th scope="col">Last inventory</th>
                      <th scope="col">Error code</th>
                    </tr>
                  </thead>
                  <tbody>
                    {operatorStatus.sources.map((source) => (
                      <tr key={source.resource}>
                        <th scope="row">{source.resource}</th>
                        <td>{source.available ? 'Yes' : 'No'}</td>
                        <td>{source.required ? 'Yes' : 'No'}</td>
                        <td>{source.versionMode}</td>
                        <td>{source.pending}</td>
                        <td>{formatDateTime(source.lastInventoryAt)}</td>
                        <td>{source.errorCode ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : null}
          </div>
        ) : null}
      </FieldSet>
    </div>
  );
};

export default AppConfig;

const getStyles = (theme: GrafanaTheme2) => ({
  container: css`
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(2)};
    max-width: 1000px;
  `,
  counter: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    margin-top: ${theme.spacing(0.5)};
  `,
  actions: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(1)};
    margin-top: ${theme.spacing(1.5)};
  `,
  unsaved: css`
    color: ${theme.colors.warning.text};
    font-size: ${theme.typography.bodySmall.fontSize};
    font-weight: ${theme.typography.fontWeightMedium};
  `,
  saved: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  effective: css`
    margin-top: ${theme.spacing(1.5)};
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  statusLoading: css`
    display: flex;
    align-items: center;
    gap: ${theme.spacing(1)};
    margin-top: ${theme.spacing(1.5)};
    color: ${theme.colors.text.secondary};
  `,
  statusMessage: css`
    margin-top: ${theme.spacing(1.5)};
    color: ${theme.colors.text.secondary};
  `,
  statusBlock: css`
    margin-top: ${theme.spacing(2)};
    display: flex;
    flex-direction: column;
    gap: ${theme.spacing(2)};
  `,
  facts: css`
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: ${theme.spacing(1.5)};
    margin: 0;

    dt {
      color: ${theme.colors.text.secondary};
      font-size: ${theme.typography.bodySmall.fontSize};
    }

    dd {
      margin: ${theme.spacing(0.25)} 0 0;
      overflow-wrap: anywhere;
    }
  `,
  tableWrapper: css`
    overflow-x: auto;
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
  `,
  table: css`
    width: 100%;
    border-collapse: collapse;
    font-size: ${theme.typography.bodySmall.fontSize};

    caption {
      text-align: left;
      padding: ${theme.spacing(1)};
      color: ${theme.colors.text.secondary};
    }

    th,
    td {
      padding: ${theme.spacing(1)};
      border-bottom: 1px solid ${theme.colors.border.weak};
      text-align: left;
    }
  `,
});

const updatePluginAndReload = async (pluginId: string, data: Partial<PluginMeta<AppPluginSettings>>) => {
  try {
    await updatePlugin(pluginId, data);
    window.location.reload();
  } catch (e) {
    console.error('Error while updating the plugin', e);
  }
};

const updatePlugin = async (pluginId: string, data: Partial<PluginMeta>) => {
  const response = await getBackendSrv().fetch({
    url: `/api/plugins/${pluginId}/settings`,
    method: 'POST',
    data,
  });

  return lastValueFrom(response);
};
