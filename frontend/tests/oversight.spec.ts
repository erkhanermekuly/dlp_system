import { expect, test } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

test('oversight: emergency account, quarterly report, database access, breach notice, evidence reason, event search', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString();

  // PV-06: who is told, and an account marked emergency
  await open(page, 'Надзор за администраторами');
  await page.getByRole('tab', { name: 'Аварийная учётная запись' }).click();
  await page.getByLabel('Руководитель ИБ').fill('Руководитель ИБ ' + suffix);
  await page.getByLabel('Почта руководителя ИБ').fill('ib-head@kaztbu.edu.kz');
  await page.getByLabel('Почта аудитора').fill('auditor@kaztbu.edu.kz');
  await page.getByRole('button', { name: 'Сохранить', exact: true }).click();
  await expect(page.getByText('Получатели сохранены')).toBeVisible();

  await open(page, 'Пользователи и роли');
  await page.getByRole('button', { name: 'Добавить пользователя' }).click();
  const create = page.getByRole('dialog');
  const username = 'reserve-' + suffix;
  await create.getByLabel('Имя').fill('Резервный вход ' + suffix);
  await create.getByLabel('Логин').fill(username);
  await create.getByLabel('Пароль').fill('Browser-Synthetic-Password-123!');
  await create.getByRole('button', { name: 'Создать пользователя' }).click();
  const row = page.locator('tbody tr').filter({ hasText: username });
  await row.getByRole('button', { name: 'Сделать аварийной' }).click();
  const mark = page.getByRole('dialog');
  await expect(mark.getByText('сразу сообщается руководителю ИБ')).toBeVisible();
  await mark.getByLabel('Основание').fill('Вход при недоступном Keycloak');
  await mark.getByRole('button', { name: 'Сделать аварийной' }).click();
  await expect(row).toContainText('Аварийная');
  await capture(page, 'users-emergency');

  // PV-05: the report of the quarter, with its downloads
  await open(page, 'Надзор за администраторами');
  await page.getByRole('tab', { name: 'Привилегированные роли' }).click();
  await expect(page.getByRole('heading', { name: 'Учётные записи консоли' })).toBeVisible();
  // The accounts come first on the page; the changes of the quarter below name the account too.
  await expect(page.locator('tbody tr').filter({ hasText: username }).first()).toContainText('аварийная');
  const pdfLink = await page.getByRole('link', { name: 'PDF' }).getAttribute('href');
  const pdf = await page.request.get(pdfLink!);
  expect(pdf.headers()['content-type']).toBe('application/pdf');
  expect((await pdf.body()).subarray(0, 5).toString()).toBe('%PDF-');
  await capture(page, 'oversight-roles');

  // PV-03: the local SQLite database says why nothing is watched
  await page.getByRole('tab', { name: 'Обращения к базе' }).click();
  await expect(page.getByText('Локальная база SQLite')).toBeVisible();

  // UI-03: search of events by user, policy and file hash
  await open(page, 'События');
  await expect(page.getByLabel('Политика')).toBeVisible();
  await page.getByRole('searchbox', { name: 'Хеш файла' }).fill('9f86d081884c7d65');
  await expect(page.getByText('Событий нет')).toBeVisible();
  await page.getByRole('searchbox', { name: 'Хеш файла' }).fill('');
  await page.getByRole('searchbox', { name: 'Пользователь' }).fill('nobody-' + suffix);
  await expect(page.getByText('Событий нет')).toBeVisible();
  await page.getByRole('searchbox', { name: 'Пользователь' }).fill('');

  // IN-08: the information for the authorised body, and AC-04: evidence opens with a reason
  await open(page, 'Инциденты');
  await page.locator('tbody tr').first().click();
  const incident = page.getByRole('dialog');
  await incident.getByRole('button', { name: 'Сведения для уполномоченного органа…' }).click();
  const notice = page.getByRole('dialog', { name: 'Сведения для уведомления уполномоченного органа' });
  await expect(notice.getByRole('heading', { name: 'Что произошло' })).toBeVisible();
  await notice.getByLabel('Принятые меры').fill('Носитель изъят, доступ отозван ' + suffix);
  await notice.getByRole('button', { name: 'Сохранить сведения' }).click();
  await expect(page.getByText('Сведения сохранены')).toBeVisible();
  const noticePdf = await page.request.get((await notice.getByRole('link', { name: 'Скачать PDF' }).getAttribute('href'))!);
  expect(noticePdf.headers()['content-type']).toBe('application/pdf');
  await capture(page, 'breach-notice');
  await notice.getByRole('button', { name: 'Закрыть' }).click();

  await incident.locator('input[type=file]').setInputFiles({ name: 'evidence.txt', mimeType: 'text/plain', buffer: Buffer.from('SYNTHETIC EVIDENCE ' + suffix) });
  await incident.getByRole('button', { name: 'Добавить доказательство' }).click();
  await expect(page.getByText('Доказательство добавлено и зашифровано')).toBeVisible();
  await incident.getByRole('button', { name: 'Скачать…' }).last().click();
  const reason = page.getByRole('dialog', { name: 'Основание просмотра доказательства' });
  await expect(reason.getByRole('button', { name: 'Скачать' })).toBeDisabled();
  await reason.getByLabel('Основание').fill('Проверка по инциденту ' + suffix);
  const download = page.waitForEvent('download');
  await reason.getByRole('button', { name: 'Скачать' }).click();
  expect((await download).suggestedFilename()).toBe('evidence.txt');
  await incident.getByRole('button', { name: 'Закрыть' }).click();

  // Everything above is in the audit log, in plain words
  await open(page, 'Журнал аудита');
  await expect(page.getByText('Учётная запись назначена аварийной', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('Скачано доказательство', { exact: true }).first()).toBeVisible();
  const audit = await (await page.request.get('/api/v1/audit-log', { params: { q: 'evidence.downloaded' } })).json();
  expect(audit[0].details.reason).toBe('Проверка по инциденту ' + suffix);

  expect(errors).toEqual([]);
});

test('policies: test on a set of control documents and the check before publication', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString();
  await open(page, 'Политики');
  await page.getByRole('button', { name: 'Создать политику' }).click();
  const editor = page.getByRole('dialog');
  await editor.getByLabel('Название').fill('Набор документов ' + suffix);
  await editor.getByLabel('Дата начала действия').waitFor();
  // PL-06: the rule of the form on a set of documents (any file of the USB channel matches)
  await editor.getByLabel('Документы').setInputFiles([
    { name: 'one.txt', mimeType: 'text/plain', buffer: Buffer.from('first synthetic document') },
    { name: 'two.txt', mimeType: 'text/plain', buffer: Buffer.from('second synthetic document') },
  ]);
  await expect(editor.getByText('Выбрано файлов: 2')).toBeVisible();
  await editor.getByRole('button', { name: 'Проверить на наборе' }).click();
  await expect(editor.getByText(/Совпало \d из 2/)).toBeVisible();
  await expect(editor.getByText('one.txt', { exact: false })).toBeVisible();
  await capture(page, 'policy-corpus-test');
  // PL-05: the same rule a second time cannot be published
  await editor.getByRole('button', { name: 'Сохранить черновик' }).click();
  await expect(page.getByRole('dialog').getByText('черновик v1')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Опубликовать', exact: true }).click();
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('Набор документов ' + suffix);
  await expect(page.locator('tbody tr').first()).toContainText('действует v1');
  await page.getByRole('button', { name: 'Создать политику' }).click();
  const twin = page.getByRole('dialog');
  await twin.getByLabel('Название').fill('Повтор ' + suffix);
  await twin.getByRole('button', { name: 'Сохранить черновик' }).click();
  await expect(page.getByRole('dialog').getByText('черновик v1')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Опубликовать', exact: true }).click();
  const check = page.getByRole('dialog', { name: 'Публикация невозможна' });
  await expect(check.getByText('Повторяет действующую политику', { exact: false })).toBeVisible();
  await expect(check.getByRole('button', { name: 'Опубликовать всё равно' })).toHaveCount(0);
  await capture(page, 'policy-check');
  await check.getByRole('button', { name: 'Отмена' }).click();
  expect(errors).toEqual([]);
});

test('integrations: a token of an external system is issued once, works with its rights and is revoked', async ({ page, playwright }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const system = 'Service Desk ' + Date.now();
  await open(page, 'Интеграции');
  await page.getByRole('button', { name: 'Выдать токен' }).click();
  const issue = page.getByRole('dialog', { name: 'Токен API для внешней системы' });
  await issue.getByLabel('Система').fill(system);
  await issue.getByRole('button', { name: 'Выдать' }).click();
  const shown = page.getByRole('dialog', { name: 'Токен выдан' });
  const token = (await shown.locator('.dlp-mono').first().innerText()).trim();
  expect(token).toMatch(/^dlpapi_/);
  await capture(page, 'api-token');
  await shown.getByRole('button', { name: 'Отмена' }).click();
  // The external system reads events with the token, without a session.
  const outside = await playwright.request.newContext({ baseURL: page.url().replace(/#.*$/, '') });
  expect((await outside.get('/api/v1/events', { headers: { Authorization: 'Bearer ' + token } })).status()).toBe(200);
  expect((await outside.get('/api/v1/users', { headers: { Authorization: 'Bearer ' + token } })).status()).toBe(403);
  const row = page.locator('tbody tr').filter({ hasText: system });
  await row.getByRole('button', { name: 'Отозвать' }).click();
  await expect(row).toContainText('Отозван');
  expect((await outside.get('/api/v1/events', { headers: { Authorization: 'Bearer ' + token } })).status()).toBe(401);
  await outside.dispose();
  expect(errors).toEqual([]);
});
