import { type NavModelItem } from '@grafana/data';

export type PageNavItem = {
  label: string;
  href?: string;
};

/**
 * Builds a Grafana `NavModelItem` trail for `PluginPage.pageNav`.
 * Grafana prepends the plugin section navigation (Kubescape Security) and
 * renders the resulting chain in its built-in top-bar breadcrumbs.
 */
export function buildPageNav(leaf: string, trail: PageNavItem[] = []): NavModelItem {
  let parent: NavModelItem | undefined;
  for (const item of trail) {
    parent = {
      text: item.label,
      url: item.href,
      parentItem: parent,
    };
  }
  return {
    text: leaf,
    parentItem: parent,
  };
}
