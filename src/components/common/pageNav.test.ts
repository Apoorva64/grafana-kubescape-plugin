import { buildPageNav } from './pageNav';

describe('buildPageNav', () => {
  test('builds a parent chain in root-to-leaf order for Grafana breadcrumbs', () => {
    const pageNav = buildPageNav('Privileged container', [
      { label: 'Compliance', href: '/a/plugin/compliance?namespace=shop' },
      { label: 'Controls', href: '/a/plugin/compliance?namespace=shop&tab=controls' },
    ]);

    expect(pageNav.text).toBe('Privileged container');
    expect(pageNav.url).toBeUndefined();
    expect(pageNav.parentItem).toMatchObject({
      text: 'Controls',
      url: '/a/plugin/compliance?namespace=shop&tab=controls',
    });
    expect(pageNav.parentItem?.parentItem).toMatchObject({
      text: 'Compliance',
      url: '/a/plugin/compliance?namespace=shop',
    });
    expect(pageNav.parentItem?.parentItem?.parentItem).toBeUndefined();
  });

  test('supports a single leaf without parents', () => {
    expect(buildPageNav('Overview')).toEqual({ text: 'Overview', parentItem: undefined });
  });
});
