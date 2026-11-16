import { expect, test } from '@playwright/test';
import { capture, expectNoHorizontalScroll, open, signIn, watchErrors } from './helpers';

// Live control. The demo computers have no running agent: their heartbeats look fresh but no live channel is
// open, so the viewing says the agent is connecting. The pictures themselves are covered by the contract tests and
// by the check with the real agent.

test('live control: switching a computer on opens its screen, the switch and the stop button end it', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Контроль');
  const row = page.locator('tbody tr').filter({ hasText: 'DEMO-PC-003' });
  await expect(row).toBeVisible();
  const toggle = row.getByRole('switch', { name: 'Контроль DEMO-PC-003' });
  await expect(toggle).not.toBeChecked();
  await capture(page, 'control-list');

  // Switching on asks for the reason, then the viewing starts at once.
  await toggle.click();
  const dialog = page.getByRole('dialog', { name: 'Контроль компьютера DEMO-PC-003' });
  await dialog.getByLabel('Основание').fill('Проверка сообщения о передаче ведомости');
  await dialog.getByRole('button', { name: 'Включить и смотреть' }).click();
  await expect(dialog).toBeHidden();
  await expect(toggle).toBeChecked();
  const screen = page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' });
  await expect(screen.getByRole('heading', { name: /DEMO-PC-003/ })).toBeVisible();
  // No agent runs behind the demo computer: after the wait the viewer says what is going on instead of hanging.
  await expect(screen.getByText('Агент на связи, канал показа экрана подключается…').first()).toBeVisible({ timeout: 20_000 });
  await capture(page, 'control-viewing');
  await expectNoHorizontalScroll(page);

  await screen.getByRole('button', { name: 'Остановить' }).click();
  await expect(screen).toBeHidden();

  // Watching again takes the reason given before; switching off ends the control.
  await row.getByRole('button', { name: 'Смотреть' }).click();
  const again = page.getByRole('dialog', { name: 'Смотреть экран DEMO-PC-003' });
  await expect(again.getByLabel('Основание')).toHaveValue('Проверка сообщения о передаче ведомости');
  await again.getByRole('button', { name: 'Смотреть', exact: true }).click();
  await expect(page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' })).toBeVisible();
  await toggle.click();
  await expect(toggle).not.toBeChecked();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'снят с контроля' })).toBeVisible();
  await expect(page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' })).toBeHidden();

  // Every step is in the audit log.
  await open(page, 'Журнал аудита');
  await expect(page.getByText('Контроль: начат просмотр экрана').first()).toBeVisible();
  await expect(page.getByText('Контроль: компьютер снят с контроля').first()).toBeVisible();
  expect(errors).toEqual([]);
});

test('live control: the row says why a computer cannot be watched, a newer console asks for a reload', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Контроль');
  const row = (hostname: string) => page.locator('tbody tr').filter({ hasText: hostname });
  // The demo has an outdated agent, agents without the live view, computers off line and two that can show their screen.
  await expect(row('DEMO-PC-019')).toContainText('агент 0.0.9 не умеет показывать экран — нужен 0.7.0 или новее');
  await expect(row('DEMO-PC-022')).toContainText('не на связи с');
  await expect(row('DEMO-PC-003')).toContainText('агент на связи, канал показа экрана подключается');
  await capture(page, 'control-reasons');

  // The search also takes the address the row shows; a search that finds nothing says so and is reset in one click.
  const search = page.getByRole('searchbox', { name: 'Поиск' });
  await search.fill('192.0.2.12');
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await expect(row('DEMO-PC-003')).toBeVisible();
  await search.fill('нет-такого-компьютера');
  await expect(page.getByText('Ничего не найдено по «нет-такого-компьютера»')).toBeVisible();
  await page.getByRole('button', { name: 'Сбросить поиск' }).click();
  await expect(row('DEMO-PC-001')).toBeVisible();

  // The server now serves another build of the console: the open page offers to reload instead of hiding new sections.
  await page.route(
    (url) => url.pathname === '/',
    (route) => route.fulfill({ contentType: 'text/html', body: '<!doctype html><script type="module" crossorigin src="/assets/index-newer.js"></script>' }),
  );
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await expect(page.getByText('Консоль на сервере обновлена.')).toBeVisible();
  expect(errors).toEqual([]);
});

test('live control: a computer with an old agent opens a viewing that says what to do, not an error', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Контроль');
  const row = page.locator('tbody tr').filter({ hasText: 'DEMO-PC-001' });
  await row.getByRole('switch', { name: 'Контроль DEMO-PC-001' }).click();
  const dialog = page.getByRole('dialog', { name: 'Контроль компьютера DEMO-PC-001' });
  await dialog.getByLabel('Основание').fill('Проверка работы контроля на старом агенте');
  await dialog.getByRole('button', { name: 'Включить и смотреть' }).click();
  await expect(dialog).toBeHidden();
  const screen = page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' });
  await expect(screen.getByText('Агент 0.5.0 не умеет показывать экран')).toBeVisible({ timeout: 20_000 });
  await expect(screen.getByText(/Запустите на компьютере агент 0\.7\.0 или новее/)).toBeVisible();
  await expect(page.locator('.ant-notification-notice-error')).toHaveCount(0);
  await screen.getByRole('button', { name: 'Остановить' }).click();
  await row.getByRole('switch', { name: 'Контроль DEMO-PC-001' }).click();
  expect(errors).toEqual([]);
});

test('a section whose code is gone after a server update asks for a reload instead of blanking the console', async ({ page }) => {
  await signIn(page);
  // The files of the build this page was opened with are gone from the server.
  await page.route('**/assets/control-*.js', (route) => route.fulfill({ status: 404, contentType: 'application/json', body: '{"detail":"Not Found"}' }));
  await page.getByRole('navigation', { name: 'Разделы консоли' }).getByRole('button', { name: 'Контроль', exact: true }).click();
  await expect(page.getByText('Этот раздел не загрузился: обновите страницу.')).toBeVisible();
  // The rest of the console still works.
  await open(page, 'Инциденты');
});
