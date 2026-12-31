import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2 } from '@grafana/ui';
import { ROUTES } from '../../constants';
import { prefixRoute } from '../../utils/utils.routing';

type Props = {
  current: 'overview' | 'vulnerabilities' | 'compliance' | 'system';
};

export function AppNav({ current }: Props) {
  const styles = useStyles2(getStyles);
  return (
    <nav className={styles.nav} aria-label="Kubescape Security pages">
      <a
        href={prefixRoute(ROUTES.Overview)}
        className={`${styles.link} ${current === 'overview' ? styles.active : ''}`}
        aria-current={current === 'overview' ? 'page' : undefined}
      >
        Overview
      </a>
      <a
        href={prefixRoute(ROUTES.Vulnerabilities)}
        className={`${styles.link} ${current === 'vulnerabilities' ? styles.active : ''}`}
        aria-current={current === 'vulnerabilities' ? 'page' : undefined}
      >
        Vulnerabilities
      </a>
      <a
        href={prefixRoute(ROUTES.Compliance)}
        className={`${styles.link} ${current === 'compliance' ? styles.active : ''}`}
        aria-current={current === 'compliance' ? 'page' : undefined}
      >
        Compliance
      </a>
      <a
        href={prefixRoute(ROUTES.System)}
        className={`${styles.link} ${current === 'system' ? styles.active : ''}`}
        aria-current={current === 'system' ? 'page' : undefined}
      >
        System
      </a>
    </nav>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  nav: css`
    display: flex;
    flex-wrap: wrap;
    gap: ${theme.spacing(0.5)};
    border-bottom: 1px solid ${theme.colors.border.weak};
    margin-bottom: ${theme.spacing(2)};
  `,
  link: css`
    padding: ${theme.spacing(1, 1.5)};
    color: ${theme.colors.text.secondary};
    text-decoration: none;
    border-bottom: 2px solid transparent;
    font-weight: ${theme.typography.fontWeightMedium};
    font-size: ${theme.typography.bodySmall.fontSize};

    &:hover {
      color: ${theme.colors.text.primary};
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: -2px;
    }
  `,
  active: css`
    color: ${theme.colors.text.primary};
    border-bottom-color: ${theme.colors.primary.main};
  `,
});
