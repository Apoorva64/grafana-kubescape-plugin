import React from 'react';
import { css } from '@emotion/css';
import { GrafanaTheme2 } from '@grafana/data';
import { useStyles2 } from '@grafana/ui';

export type BreadcrumbItem = {
  label: React.ReactNode;
  href?: string;
};

export function Breadcrumbs({ items }: { items: BreadcrumbItem[] }) {
  const styles = useStyles2(getStyles);
  if (items.length === 0) {
    return null;
  }
  return (
    <nav className={styles.nav} aria-label="Breadcrumb">
      <ol className={styles.list}>
        {items.map((item, index) => {
          const current = index === items.length - 1;
          const key = typeof item.label === 'string' ? item.label : String(index);
          return (
            <li key={`${key}-${index}`} className={styles.item}>
              {current || !item.href ? (
                <span className={current ? styles.current : styles.label} aria-current={current ? 'page' : undefined}>
                  {item.label}
                </span>
              ) : (
                <a className={styles.link} href={item.href}>
                  {item.label}
                </a>
              )}
              {current ? null : (
                <span className={styles.separator} aria-hidden="true">
                  /
                </span>
              )}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

const getStyles = (theme: GrafanaTheme2) => ({
  nav: css`
    margin-bottom: ${theme.spacing(1)};
  `,
  list: css`
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: ${theme.spacing(0.5)};
    margin: 0;
    padding: 0;
    list-style: none;
    font-size: ${theme.typography.bodySmall.fontSize};
  `,
  item: css`
    display: inline-flex;
    align-items: center;
    gap: ${theme.spacing(0.5)};
    min-width: 0;
  `,
  link: css`
    color: ${theme.colors.primary.text};
    text-decoration: none;

    &:hover {
      text-decoration: underline;
    }

    &:focus-visible {
      outline: 2px solid ${theme.colors.primary.main};
      outline-offset: 2px;
    }
  `,
  label: css`
    color: ${theme.colors.text.secondary};
  `,
  current: css`
    color: ${theme.colors.text.primary};
    font-weight: ${theme.typography.fontWeightMedium};
    overflow-wrap: anywhere;
  `,
  separator: css`
    color: ${theme.colors.text.disabled};
  `,
});
