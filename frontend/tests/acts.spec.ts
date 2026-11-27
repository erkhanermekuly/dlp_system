import { expect, test, type Locator, type Page } from '@playwright/test';
import { capture, choose, open, signIn, watchErrors } from './helpers';

const toast = (page: Page, text: string): Locator => page.locator('.ant-notification-notice').filter({ hasText: text });

/**
 * The official act of an incident: made from the incident card, listed in «Акты об инцидентах» with its registration
 * number, downloaded as PDF and recognised as authentic by its file; a changed file is not. The requisites of every
 * document are set on the tab «Реквизиты документов»; without a mail service the journal says so and leads to
 * «Почтовые сервисы». The journal itself is handed out as an official document — an extract with a registration
 * number — which appears among the issued documents and is recognised by its file too. Every incident is a line of
 * the journal of events and incidents: its card tells the number of the line and takes the code of the review, and the
 * journal of the year is handed out on the form of the university.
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
  await page.getByRole('tab', { name: 'Реквизиты документов' }).click();
  await expect(page.getByText('Почта, через которую уходят акты, и их получатели задаются в разделе «Почтовые сервисы».')).toBeVisible();
  await page.getByLabel('Специалист по ИБ').fill('Ахметова Д. К.');
  await page.getByLabel('Директор ЦИТ').fill('Сериков А. Б.');
  await page.getByLabel('Приказ Ректора о Положении о применении DLP-системы: номер').fill('214-ОД');
  await page.getByLabel('Журнал учёта событий и инцидентов: индекс дела по номенклатуре').fill('05-17');
  await page.locator('section.dlp-panel').filter({ hasText: 'Что печатается в шапке' }).getByRole('button', { name: 'Сохранить' }).click();
  await expect(toast(page, 'Настройки актов сохранены')).toBeVisible();
  await capture(page, 'acts-settings');

  // An act from the incident card.
  await open(page, 'Инциденты');
  await page.locator('tbody tr').first().click();
  const card = page.getByRole('dialog');
  // The incident is a line of the journal of events and incidents; the officer tells the code of its review, and
  // with «И» — an incident, the information went out — the notification of the authorised body.
  await expect(card.getByText(/Запись № \d+ журнала учёта событий и инцидентов за \d{4} год\./)).toBeVisible();
  await choose(card.getByLabel('Код итога рассмотрения'), 'И — инцидент: информация передана третьим лицам');
  await card.getByLabel('Уведомление уполномоченного органа: дата').fill('2026-11-27');
  await card.getByLabel('Исходящий номер уведомления').fill('01-15/342');
  await card.getByRole('button', { name: 'Записать в журнал' }).click();
  await expect(toast(page, 'Код итога записан в журнал')).toBeVisible();
  await capture(page, 'incident-journal-line');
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
  const verify = page.getByRole('dialog', { name: 'Проверить подлинность документа' });
  await verify.locator('input[type=file]').setInputFiles({ name: 'act.pdf', mimeType: 'application/pdf', buffer: pdf });
  await verify.getByRole('button', { name: 'Проверить' }).click();
  await expect(verify.getByText('Акт подлинный')).toBeVisible();
  await expect(verify).toContainText(listed.number);
  await verify.locator('input[type=file]').setInputFiles({ name: 'act.pdf', mimeType: 'application/pdf', buffer: Buffer.concat([pdf, Buffer.from('\n%x')]) });
  await verify.getByRole('button', { name: 'Проверить' }).click();
  await expect(verify.getByText('Документ не найден в журналах')).toBeVisible();
  await verify.getByRole('button', { name: 'Отмена' }).click();

  // The journal as an official document: an extract with a registration number, listed among the issued documents
  // and recognised by its file.
  const link = page.getByRole('link', { name: 'Журнал (PDF)' });
  const extract = await page.request.get((await link.getAttribute('href')) ?? '');
  expect(extract.headers()['content-type']).toBe('application/pdf');
  const journal = await extract.body();
  expect(journal.subarray(0, 4).toString()).toBe('%PDF');
  await page.getByRole('tab', { name: 'Выданные документы' }).click();
  const issued = page.getByRole('table', { name: 'Выданные документы' }).locator('tbody tr').first();
  await expect(issued).toContainText(/№ DLP-Ж-\d{4}\/\d{6}/);
  await expect(issued).toContainText('Выписка из журнала регистрации актов');
  await capture(page, 'acts-issued');
  await page.getByRole('button', { name: 'Проверить подлинность' }).click();
  await verify.locator('input[type=file]').setInputFiles({ name: 'journal.pdf', mimeType: 'application/pdf', buffer: journal });
  await verify.getByRole('button', { name: 'Проверить' }).click();
  await expect(verify.getByText('Документ подлинный')).toBeVisible();
  await expect(verify).toContainText('Выписка из журнала регистрации актов № DLP-Ж-');

  await verify.getByRole('button', { name: 'Отмена' }).click();

  // The journal of events and incidents of the year, on the form of the university: a registered document too.
  await page.getByRole('tab', { name: 'Журнал актов' }).click();
  const yearly = await page.request.get((await page.getByRole('link', { name: 'Журнал учёта (PDF)' }).getAttribute('href')) ?? '');
  expect(yearly.headers()['content-type']).toBe('application/pdf');
  expect((await yearly.body()).subarray(0, 4).toString()).toBe('%PDF');
  await page.getByRole('tab', { name: 'Выданные документы' }).click();
  await expect(page.getByRole('table', { name: 'Выданные документы' }).locator('tbody tr').first()).toContainText('Журнал учёта событий и инцидентов DLP-системы за');

  expect((await page.request.put('/api/v1/settings/incident-documents', { data: saved })).ok()).toBe(true);
  expect(errors).toEqual([]);
});
