import { test, expect } from './fixtures';
import { ROUTES } from '../src/constants';

test.describe('navigating app', () => {
  test('vulnerabilities page renders and is the default surface', async ({ gotoPage, page }) => {
    await gotoPage(`/${ROUTES.Overview}`);
    await expect(page.getByRole('heading', { name: /Kubescape Security .* Overview/i })).toBeVisible();
    await expect(page.getByRole('heading', { name: /Vulnerabilities/i })).toBeVisible();
    await expect(page.getByRole('heading', { name: /Compliance/i })).toBeVisible();
    await page.getByRole('link', { name: 'Vulnerabilities' }).click();
    await expect(page.getByRole('heading', { name: /Kubescape Security .* Vulnerabilities/i })).toBeVisible();
    await expect(page.getByRole('tab', { name: 'CVEs & advisories' })).toBeVisible();
  });

  test('compliance page renders from navigation', async ({ gotoPage, page }) => {
    await gotoPage(`/${ROUTES.Vulnerabilities}`);
    await page.getByRole('link', { name: 'Compliance' }).click();
    await expect(page.getByRole('heading', { name: /Kubescape Security .* Compliance/i })).toBeVisible();
    await expect(page.getByText('All observed controls')).toBeVisible();
  });
});
