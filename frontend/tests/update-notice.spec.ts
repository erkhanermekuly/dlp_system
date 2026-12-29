import { expect, test } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

test('console update identifies the build, can be dismissed, and reloads the current section', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'События');
  const heading = page.getByRole('heading', { level: 1, name: 'События' });
  await expect(heading).toBeVisible();
  const section = page.url();

  let newerBuild = 'BuildX1234';
  await page.route(
    (url) => url.pathname === '/',
    (route) => route.request().isNavigationRequest() || !newerBuild
      ? route.continue()
      : route.fulfill({
          contentType: 'text/html',
          body: `<!doctype html><script type="module" crossorigin src="/assets/index-${newerBuild}.js"></script>`,
        }),
  );
  const checkForUpdates = async () => {
    const response = page.waitForResponse((reply) => new URL(reply.url()).pathname === '/' && reply.request().resourceType() === 'fetch');
    await page.evaluate(() => window.dispatchEvent(new Event('focus')));
    await response;
  };

  const notice = page.getByRole('dialog', { name: 'Консоль обновлена' });
  const captureNotice = async (name: string) => {
    await expect(notice).toHaveCSS('opacity', '1');
    await capture(page, name);
  };
  await checkForUpdates();
  await expect(notice).toBeVisible();
  await expect(notice.getByText('BuildX1234', { exact: true })).toBeVisible();
  await expect(notice.getByRole('button', { name: 'Закрыть', exact: true })).toBeVisible();
  await expect(page.getByText('Консоль на сервере обновлена.', { exact: true })).toHaveCount(0);
  await captureNotice('console-update');

  await page.keyboard.press('Escape');
  await expect(notice).toBeHidden();
  await checkForUpdates();
  await expect(notice).toBeHidden();
  await page.getByRole('button', { name: 'Светлая тема', exact: true }).click();
  await page.getByRole('button', { name: 'Обновление консоли', exact: true }).click();
  await expect(notice).toBeVisible();
  await captureNotice('console-update-light');
  await notice.getByRole('button', { name: 'Позже', exact: true }).click();
  await expect(notice).toBeHidden();
  await page.getByRole('button', { name: 'Тёмная тема', exact: true }).click();

  await page.setViewportSize({ width: 390, height: 844 });
  newerBuild = 'BuildY5678';
  await checkForUpdates();
  await expect(notice.getByText('BuildY5678', { exact: true })).toBeVisible();
  await expect(notice).toBeInViewport({ ratio: 0.99 });
  await captureNotice('console-update-narrow');

  newerBuild = '';
  const reload = page.waitForResponse((reply) => new URL(reply.url()).pathname === '/' && reply.request().isNavigationRequest());
  await notice.getByRole('button', { name: 'Обновить страницу', exact: true }).click();
  expect((await reload).ok()).toBe(true);
  await expect(page).toHaveURL(section);
  await expect(heading).toBeVisible();
  await expect(notice).toHaveCount(0);
  expect(errors).toEqual([]);
});
