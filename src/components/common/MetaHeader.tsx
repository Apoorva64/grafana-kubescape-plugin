import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { Badge, useStyles2 } from '@grafana/ui';
import { Meta } from '../../api/types';
import { formatDateTime } from '../../utils/format';

type Props = {
  meta?: Meta | null;
  clusterName?: string | null;
  selectedNamespaces: string[];
  selectedKinds?: string[];
  title?: string;
  catalogRevision?: string | null;
};

function scanAgeLabel(scanAge: Meta['scanAge']): string {
  switch (scanAge) {
    case 'current':
      return 'Freshness: current scans';
    case 'old':
      return 'Freshness: old scans';
    case 'mixed':
      return 'Freshness: mixed scan ages';
    case 'unknown':
    default:
      return 'Freshness: unknown';
  }
}

export function MetaHeader({ meta, clusterName, selectedNamespaces, selectedKinds, title, catalogRevision }: Props) {
  const styles = useStyles2(getStyles);
  const namespaceLabel = selectedNamespaces.length === 0 ? 'All authorized namespaces' : selectedNamespaces.join(', ');
  const kindLabel = selectedKinds && selectedKinds.length > 0 ? selectedKinds.join(', ') : 'All kinds';
  const effectiveCatalogRevision = catalogRevision ?? meta?.catalogRevision ?? null;

  return (
    <header className={styles.header} data-testid="meta-header">
      <div className={styles.titleRow}>
        <div>
          <h1 className={styles.title}>{title || clusterName || 'Kubescape Security'}</h1>
          <div className={styles.scope} title={`Namespaces: ${namespaceLabel}; Kinds: ${kindLabel}`}>
            <span>Cluster: {clusterName || 'Unnamed cluster'}</span>
            <span aria-hidden="true"> · </span>
            <span>Namespaces: {namespaceLabel}</span>
            <span aria-hidden="true"> · </span>
            <span>Kinds: {kindLabel}</span>
          </div>
        </div>
        {meta ? (
          <div className={styles.badges}>
            <Badge
              text={scanAgeLabel(meta.scanAge)}
              color={
                meta.scanAge === 'current'
                  ? 'green'
                  : meta.scanAge === 'old'
                    ? 'red'
                    : meta.scanAge === 'mixed'
                      ? 'orange'
                      : 'darkgrey'
              }
            />
            <Badge text={`State: ${meta.state}`} color={meta.state === 'ready' ? 'green' : 'orange'} />
          </div>
        ) : null}
      </div>

      {meta ? (
        <dl className={styles.metaGrid}>
          <div className={styles.metaItem}>
            <dt>Newest scan</dt>
            <dd title={meta.lastScanAt ?? 'No verified scan time'}>
              {meta.lastScanAt ? formatDateTime(meta.lastScanAt) : 'No verified scan time'}
            </dd>
          </div>
          <div className={styles.metaItem}>
            <dt>Oldest scan</dt>
            <dd title={meta.oldestScanAt ?? 'No verified scan time'}>
              {meta.oldestScanAt ? formatDateTime(meta.oldestScanAt) : 'No verified scan time'}
            </dd>
          </div>
          <div className={styles.metaItem}>
            <dt>Unknown scan times</dt>
            <dd>{meta.unknownScanTimes}</dd>
          </div>
          <div className={styles.metaItem}>
            <dt>Last successful sync</dt>
            <dd title={meta.lastSyncAt ?? 'No successful sync recorded'}>
              {meta.lastSyncAt ? formatDateTime(meta.lastSyncAt) : 'No successful sync recorded'}
            </dd>
          </div>
          <div className={styles.metaItem}>
            <dt>Generated at</dt>
            <dd title={meta.generatedAt}>{formatDateTime(meta.generatedAt)}</dd>
          </div>
          {effectiveCatalogRevision ? (
            <div className={styles.metaItem}>
              <dt>Catalog revision</dt>
              <dd className={styles.mono}>{effectiveCatalogRevision}</dd>
            </div>
          ) : null}
        </dl>
      ) : null}
    </header>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  header: css`
    margin-bottom: ${theme.spacing(2)};
  `,
  titleRow: css`
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: flex-start;
    gap: ${theme.spacing(1)};
  `,
  title: css`
    margin: 0;
    font-size: ${theme.typography.h3.fontSize};
    line-height: ${theme.typography.h3.lineHeight};
  `,
  scope: css`
    color: ${theme.colors.text.secondary};
    font-size: ${theme.typography.bodySmall.fontSize};
    margin-top: ${theme.spacing(0.5)};
    word-break: break-word;
  `,
  badges: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(1)};
    align-items: center;
  `,
  metaGrid: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(1, 3)};
    margin: ${theme.spacing(1.5)} 0 0;
    padding: ${theme.spacing(1.5)};
    border: 1px solid ${theme.colors.border.weak};
    border-radius: ${theme.shape.radius.default};
    background: ${theme.colors.background.secondary};
  `,
  metaItem: css`
    margin: 0;
    min-width: 130px;

    dt {
      color: ${theme.colors.text.secondary};
      font-size: ${theme.typography.bodySmall.fontSize};
    }

    dd {
      margin: ${theme.spacing(0.25)} 0 0;
      font-size: ${theme.typography.body.fontSize};
    }
  `,
  mono: css`
    font-family: ${theme.typography.fontFamilyMonospace};
    font-size: ${theme.typography.bodySmall.fontSize};
    word-break: break-all;
  `,
});
