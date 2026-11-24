import { expect, test, type Locator, type Page } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

const toast = (page: Page, text: string): Locator => page.locator('.ant-notification-notice').filter({ hasText: text });
const panel = (page: Page, title: string): Locator => page.locator('section.dlp-panel').filter({ has: page.getByText(title, { exact: true }) });

/**
 * What the person at a computer sees of the protection, set in «Устройства → Уведомления и водяной знак»: the
 * window about a refusal in Russian and Kazakh with its preview, and the watermark over the screen with its preview.
 * The scenario puts both back as they were.
 */
test('look: the window about a refusal and the screen watermark are set with a preview', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const notice = await (await page.request.get('/api/v1/settings/user-notice')).json();
  const mark = await (await page.request.get('/api/v1/settings/watermark')).json();
  const suffix = Date.now().toString(36);

  await open(page, 'Устройства');
  await page.getByRole('tab', { name: 'Уведомления и водяной знак' }).click();

  // The window: the title in both languages shows in the preview as the extension draws it.
  const window = panel(page, 'Окно о запрете');
  await window.getByLabel('Заголовок (русский)').fill('Отправка запрещена ' + suffix);
  await window.getByLabel('Предупреждение (казахский)').fill('Оқиға тіркелді, нөмірі ' + suffix);
  await expect(window.getByText('Отправка запрещена ' + suffix + ' · ' + notice.title_kk)).toBeVisible();
  await expect(window.locator('p').filter({ hasText: 'Оқиға тіркелді, нөмірі ' + suffix })).toBeVisible();
  await window.getByLabel('Сколько секунд показывать').fill('1');
  await window.getByRole('button', { name: 'Сохранить' }).click();
  await expect(toast(page, 'Значение вне допустимых границ')).toBeVisible();
  await window.getByLabel('Сколько секунд показывать').fill('20');
  await window.getByRole('button', { name: 'Сохранить' }).click();
  await expect(toast(page, 'Текст окна сохранён')).toBeVisible();
  const saved = await (await page.request.get('/api/v1/settings/user-notice')).json();
  expect([saved.title_ru, saved.warning_kk, saved.seconds]).toEqual(['Отправка запрещена ' + suffix, 'Оқиға тіркелді, нөмірі ' + suffix, 20]);

  // The watermark: switched on, its text with the person and the computer filled in the preview.
  const watermark = panel(page, 'Водяной знак на экране');
  await watermark.getByText('Показывать водяной знак').click();
  await watermark.getByLabel('Текст').fill('{user} · {computer} · ' + suffix);
  await expect(watermark.getByText('KAZTBU\\aigerim · BUH-01 · ' + suffix).first()).toBeVisible();
  await watermark.getByLabel('Непрозрачность, %').fill('15');
  await watermark.getByLabel('Угол наклона, °').fill('45');
  await watermark.getByRole('button', { name: 'Сохранить' }).click();
  await expect(toast(page, 'Водяной знак включён')).toBeVisible();
  await capture(page, 'look-settings');
  const shown = await (await page.request.get('/api/v1/settings/watermark')).json();
  expect([shown.enabled, shown.text, shown.opacity, shown.angle]).toEqual([true, '{user} · {computer} · ' + suffix, 15, 45]);

  // Both are put back.
  expect((await page.request.put('/api/v1/settings/user-notice', { data: notice })).ok()).toBe(true);
  expect((await page.request.put('/api/v1/settings/watermark', { data: mark })).ok()).toBe(true);
  expect(errors).toEqual([]);
});
