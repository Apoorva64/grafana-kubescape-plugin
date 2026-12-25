import React from 'react';
import { type NavModelItem } from '@grafana/data';
import { type PluginPageProps } from '@grafana/runtime';

/**
 * Minimal stand-in for Grafana's PluginPage in unit tests. It serializes the
 * pageNav parent chain so tests can assert the breadcrumb trail that Grafana's
 * top bar receives in the real application.
 */
export function TestPluginPage({ pageNav, children }: PluginPageProps) {
  const items: NavModelItem[] = [];
  for (let node = pageNav; node; node = node.parentItem) {
    items.unshift(node);
  }
  return (
    <div>
      {items.length > 0 ? (
        <nav aria-label="Breadcrumbs">
          {items.map((item, index) =>
            item.url ? (
              <a key={`${item.text}-${index}`} href={item.url}>
                {item.text}
              </a>
            ) : (
              <span key={`${item.text}-${index}`}>{item.text}</span>
            )
          )}
        </nav>
      ) : null}
      {children}
    </div>
  );
}
