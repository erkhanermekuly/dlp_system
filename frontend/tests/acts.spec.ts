import { expect, test, type Locator, type Page } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

const toast = (page: Page, text: string): Locator => page.locator('.ant-notification-notice').filter({ hasText: text });

/**
 * The official act of an incident: made from the incident card, listed in «Акты об инцидентах» with its registration
 * number, downloaded as PDF and recognised as authentic by its file; a changed file is not. The requisites are set on
 * the tab «Реквизиты акта»; without a mail service the journal says so and leads to «Почтовые сервисы».
 */
test('acts: an incident gets its official act, the journal lists it and checks a file for authenticity', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const saved = await (await page.request.get('/api/v1/settings/incident-documents')).json();

  // No mail service is connected on the fixture: the journal says so and leads to the section where one is connected.
  await open(page, 'Акты об инцидентах');
  await page.getByRole('button', { name: 'Подключить почту' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Почтовые сервисы' })).toBeVisible();
  // Requisites printed on the acts.
  await open(page, 'Акты об инцидентах');
  await page.getByRole('tab', { name: 'Реквизиты акта' }).click();
  await expect(page.getByText('Почта, через которую уходят акты, и их получатели задаются в разделе «Почтовые сервисы».')).toBeVisible();
  await page.getByLabel('Специалист по ИБ').fill('Ахметова Д. К.');
  await page.getByLabel('Директор ЦИТ').fill('Сериков А. Б.');
  await page.locator('section.dlp-panel').filter({ hasText: 'Что печатается в акте' }).getByRole('button', { name: 'Сохранить' }).click();
  await expect(toast(page, 'Настройки актов сохранены')).toBeVisible();
  await capture(page, 'acts-settings');

  // An act from the incident card.
  await open(page, 'Инциденты');
  await page.locator('tbody tr').first().click();
  const card = page.getByRole('dialog');
  await card.getByRole('button', { name: 'Акт об инциденте…' }).click();
  const acts = page.getByRole('dialog', { name: 'Акт об инциденте' });
  await acts.getByText('Сразу отправить на почту специалистам ИБ').click();
  await acts.getByRole('button', { name: 'Сформировать новый акт' }).click();
  await expect(toast(page, 'Сформирован акт № DLP-А-')).toBeVisible();
  await expect(acts.getByText(/^№ DLP-А-\d{4}\/\d{6}$/).first()).toBeVisible();

  // The journal: the act, its incident, «mail is not set up».
  await page.goto('/#/acts');
  await expect(page.getByRole('heading', { level: 1, name: 'Акты об инцидентах' })).toBeVisible();
  await expect(page.getByText('Почта не настроена').first()).toBeVisible();
  const row = page.locator('tbody tr').first();
  await expect(row).toContainText(/№ DLP-А-\d{4}\/\d{6}/);
  await capture(page, 'acts-journal');
  const listed = (await (await page.request.get('/api/v1/incident-documents')).json()).items[0];
  const pdf = await (await page.request.get(`/api/v1/incident-documents/${listed.id}/file`)).body();
  expect(pdf.subarray(0, 4).toString()).toBe('%PDF');

  // Authentic, and a changed copy is not.
  await page.getByRole('button', { name: 'Проверить подлинность' }).click();
  const verify = page.getByRole('dialog', { name: 'Проверить подлинность акта' });
  await verify.locator('input[type=file]').setInputFiles({ name: 'act.pdf', mimeType: 'application/pdf', buffer: pdf });
  await verify.getByRole('button', { name: 'Проверить' }).click();
  await expect(verify.getByText('Акт подлинный')).toBeVisible();
  await expect(verify).toContainText(listed.number);
  await verify.locator('input[type=file]').setInputFiles({ name: 'act.pdf', mimeType: 'application/pdf', buffer: Buffer.concat([pdf, Buffer.from('\n%x')]) });
  await verify.getByRole('button', { name: 'Проверить' }).click();
  await expect(verify.getByText('Акт не найден в журнале')).toBeVisible();

  expect((await page.request.put('/api/v1/settings/incident-documents', { data: saved })).ok()).toBe(true);
  expect(errors).toEqual([]);
});
