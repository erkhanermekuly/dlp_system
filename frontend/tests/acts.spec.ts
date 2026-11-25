import { expect, test, type Locator, type Page } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

const toast = (page: Page, text: string): Locator => page.locator('.ant-notification-notice').filter({ hasText: text });

/**
 * The official act of an incident: made from the incident card, listed in «Акты об инцидентах» with its registration
 * number, downloaded as PDF and recognised as authentic by its file; a changed file is not. The requisites and the mail
 * server are set on the tab «Почта и реквизиты»; without a mail server the journal says so.
 */
test('acts: an incident gets its official act, the journal lists it and checks a file for authenticity', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const saved = await (await page.request.get('/api/v1/settings/incident-documents')).json();

  // The security officer sets up their own mail: the server follows the address; here it is pointed at a port nobody
  // listens on, so that no letter of the check ever reaches a real mail server.
  // An address kept without its server (as an earlier save could leave it) shows the server of its domain at once.
  expect((await page.request.put('/api/v1/settings/mail-server', { data: { host: '', port: 587, from: 'ib.officer@kaztbu.edu.kz', starttls: true, recipients: [], minimum_severity: 'high' } })).ok()).toBe(true);
  await open(page, 'Акты об инцидентах');
  await page.getByRole('button', { name: 'Настроить почту' }).click();
  const mail = page.locator('section.dlp-panel').filter({ hasText: 'Почта специалиста ИБ' });
  await expect(mail.getByLabel('Ваша почта')).toHaveValue('ib.officer@kaztbu.edu.kz');
  await expect(mail.getByText('Почтовый сервер: mail.kaztbu.edu.kz, порт 587')).toBeVisible();
  await mail.getByLabel('Ваша почта').fill('ib.officer@kaztbu.edu.kz');
  await expect(mail.getByText('Почтовый сервер: mail.kaztbu.edu.kz, порт 587')).toBeVisible();
  await mail.getByLabel('Пароль от почты').fill('Officer-Mail-1');
  await mail.getByRole('button', { name: 'Изменить сервер' }).click();
  await mail.getByLabel('Сервер (SMTP)').fill('127.0.0.1');
  await mail.getByLabel('Порт').fill('1');
  await mail.getByRole('button', { name: 'Сохранить и отправить проверочное письмо себе' }).click();
  await expect(mail.getByText('Письмо не отправлено')).toBeVisible();
  await expect(mail).toContainText('не отвечает');
  const stored = await (await page.request.get('/api/v1/settings/mail-server')).json();
  expect([stored.from, stored.username, stored.recipients, stored.password_set]).toEqual(['ib.officer@kaztbu.edu.kz', 'ib.officer@kaztbu.edu.kz', ['ib.officer@kaztbu.edu.kz'], true]);
  await capture(page, 'acts-mail');
  // Requisites printed on the acts.
  await page.getByLabel('Специалист по ИБ').fill('Ахметова Д. К.');
  await page.getByLabel('Директор ЦИТ').fill('Сериков А. Б.');
  await page.locator('section.dlp-panel').filter({ hasText: 'Что печатается в акте' }).getByRole('button', { name: 'Сохранить' }).click();
  await expect(toast(page, 'Настройки актов сохранены')).toBeVisible();
  // No mail server from here on: the acts of the scenarios below are only registered.
  expect((await page.request.put('/api/v1/settings/mail-server', { data: { host: '', port: 587, from: '', starttls: true, recipients: [], minimum_severity: 'high', clear_password: true } })).ok()).toBe(true);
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
