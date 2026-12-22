import { test, expect } from './fixtures';
import { ROUTES } from '../src/constants';

test.describe('navigating app', () => {
  test('overview renders by default and navigates to the separate domain pages', async ({ gotoPage, page }) => {
    await gotoPage(`/${ROUTES.Overview}`);

    await expect(page.getByTestId('meta-header')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Vulnerabilities', exact: true })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Compliance', exact: true })).toBeVisible();
    await expect(page.getByText(/Kubescape Security\s+—\s+Overview/i)).toHaveCount(0);

    const nav = page.getByRole('navigation', { name: 'Kubescape Security pages' });
    await nav.getByRole('link', { name: 'Vulnerabilities', exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`/${ROUTES.Vulnerabilities}$`));
    await expect(page.getByRole('tab', { name: 'CVEs', exact: true })).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Overview', exact: true })).toHaveCount(0);

    await nav.getByRole('link', { name: 'Compliance', exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`/${ROUTES.Compliance}$`));
    await expect(page.getByRole('tab', { name: 'Controls', exact: true })).toBeVisible();
  });

  test('vulnerability tabs update the URL without reloading the page layout', async ({ gotoPage, page }) => {
    await gotoPage(`/${ROUTES.Vulnerabilities}`);
    await expect(page.getByRole('tab', { name: 'CVEs', exact: true })).toBeVisible();

    await page.getByRole('tab', { name: 'Workloads', exact: true }).click();
    await expect(page).toHaveURL(/tab=workloads/);
    await expect(page.getByRole('tab', { name: 'Workloads', exact: true })).toHaveAttribute(
      'aria-selected',
      'true'
    );

    await page.getByRole('tab', { name: 'Images', exact: true }).click();
    await expect(page).toHaveURL(/tab=images/);
    await expect(page.getByRole('tab', { name: 'Images', exact: true })).toHaveAttribute('aria-selected', 'true');
  });

  test('compliance page renders tabs and table-only filters from navigation', async ({ gotoPage, page }) => {
    await gotoPage(`/${ROUTES.Vulnerabilities}`);
    const nav = page.getByRole('navigation', { name: 'Kubescape Security pages' });
    await nav.getByRole('link', { name: 'Compliance', exact: true }).click();

    await expect(page).toHaveURL(new RegExp(`/${ROUTES.Compliance}$`));
    await expect(page.getByRole('tab', { name: 'Controls', exact: true })).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Resources', exact: true })).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Evaluations', exact: true })).toBeVisible();
    await expect(page.getByText(/Score population uses namespaces/i)).toBeVisible();

    await page.getByRole('tab', { name: 'Evaluations', exact: true }).click();
    await expect(page).toHaveURL(/tab=evaluations/);
    await expect(page.getByRole('tab', { name: 'Evaluations', exact: true })).toHaveAttribute(
      'aria-selected',
      'true'
    );
  });
});
