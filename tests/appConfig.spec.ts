import { test, expect } from './fixtures';

test('should be possible to save the cluster display name', async ({ appConfigPage, page }) => {
  const nameInput = page.getByLabel(/Cluster display name/i);
  await expect(nameInput).toBeVisible();
  await nameInput.fill('demo-cluster');

  const saveResponse = appConfigPage.waitForSettingsResponse();
  await page.getByRole('button', { name: /Save settings/i }).click();
  await expect(saveResponse).toBeOK();

  // Credential or API key settings must not be offered on this page.
  await expect(page.getByLabel(/API Key/i)).toHaveCount(0);
  await expect(page.getByLabel(/API Url/i)).toHaveCount(0);
});
