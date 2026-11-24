import { expect, test } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

/**
 * The DLP of the mail server (ТЗ 2.1, EM-01 … EM-03, PL-04) in the console: a mail server is connected and gets its
 * token, a rule for mail holds a letter, the officer opens the held letter with a reason and lets it go, and the
 * checked letters show what was decided. The request of the mail server is made as the rspamd module makes it.
 */
test('mail: a mail server is connected, a held letter is opened with a reason and let go', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString(36);
  const word = 'смета-' + suffix;
  const server = 'mail-' + suffix + '.kaztbu.edu.kz';

  await open(page, 'Почта');
  await page.getByRole('tab', { name: 'Почтовые серверы' }).click();
  await page.getByRole('button', { name: 'Подключить почтовый сервер' }).first().click();
  const dialog = page.getByRole('dialog', { name: 'Подключить почтовый сервер' });
  await dialog.locator('input[name=name]').fill(server);
  await dialog.getByText('Блокировать и задерживать письма сразу').click();
  await dialog.getByRole('button', { name: 'Подключить' }).click();
  const issued = page.getByRole('dialog', { name: 'Токен почтового сервера ' + server });
  await expect(issued).toBeVisible();
  const token = (await issued.getByText(/^dlpmail_/).textContent())?.trim() ?? '';
  expect(token).toMatch(/^dlpmail_/);
  await capture(page, 'mail-token');
  await issued.getByRole('button', { name: 'Отмена' }).click();
  await expect(page.locator('tbody tr').filter({ hasText: server })).toContainText('Блокирует и задерживает');

  // A rule that holds letters about one estimate until the officer decides.
  const created = await page.request.post('/api/v1/policies', {
    data: { name: 'Сметы во внешних письмах ' + suffix, channel: 'email', condition: 'keyword', value: word, mode: 'approval', inspect_content: true, severity: 'medium', department: '' },
  });
  expect(created.status()).toBe(201);
  const policy = await created.json();
  expect((await page.request.post(`/api/v1/policies/${policy.id}/review`, { data: { version: policy.version, comment: 'Проверено в браузерном сценарии' } })).ok()).toBe(true);
  expect((await page.request.post(`/api/v1/policies/${policy.id}/status`, { data: { status: 'active' } })).ok()).toBe(true);

  // The mail server asks about a letter.
  const subject = 'Смета ' + word;
  const letter =
    `From: Aigerim <aigerim@kaztbu.edu.kz>\r\nTo: partner@gmail.com\r\nSubject: =?utf-8?B?${Buffer.from(subject).toString('base64')}?=\r\nMessage-ID: <${suffix}@kaztbu.edu.kz>\r\n` +
    'MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nСмета проекта на 2027 год во вложении.\r\n';
  const checked = await page.request.post('/api/v1/mail-gateway/check', {
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'message/rfc822', 'X-DLP-Mail-From': 'aigerim@kaztbu.edu.kz', 'X-DLP-Mail-User': 'aigerim@kaztbu.edu.kz', 'X-DLP-Mail-Rcpt': 'partner@gmail.com', 'X-DLP-Gateway-Version': 'browser-test' },
    data: Buffer.from(letter),
  });
  expect(checked.ok()).toBe(true);
  const answer = await checked.json();
  expect(answer.action).toBe('hold');

  // The officer sees it, opens it with a reason and lets it go.
  await page.getByRole('tab', { name: 'Задержанные письма' }).click();
  const row = page.locator('tbody tr').filter({ hasText: subject });
  await expect(row).toBeVisible();
  await expect(row).toContainText('aigerim@kaztbu.edu.kz');
  await expect(row).toContainText('Сметы во внешних письмах ' + suffix);
  await row.getByText(subject).click();
  const sheet = page.locator('.ant-drawer').filter({ hasText: answer.held });
  await expect(sheet).toBeVisible();
  await sheet.getByRole('button', { name: 'Открыть письмо' }).click();
  const reason = page.getByRole('dialog', { name: 'Открыть письмо ' + answer.held });
  await reason.getByRole('button', { name: 'Открыть', exact: true }).click();
  const content = page.getByRole('dialog', { name: 'Письмо ' + answer.held });
  await expect(content).toContainText('Смета проекта на 2027 год во вложении.');
  await capture(page, 'mail-held-letter');
  await content.getByRole('button', { name: 'Отмена' }).click();
  await sheet.getByRole('button', { name: 'Выпустить' }).click();
  const decision = page.getByRole('dialog', { name: 'Выпустить письмо ' + answer.held });
  await decision.locator('textarea[name=reason]').fill('Смета согласована с проректором');
  await decision.getByRole('button', { name: 'Выпустить' }).click();
  await expect(page.getByText('Письмо выпущено: оно уходит получателям')).toBeVisible();
  await expect(page.locator('tbody tr').filter({ hasText: subject })).toHaveCount(0);

  const audit = await (await page.request.get('/api/v1/audit-log?limit=50')).json();
  const actions = ((audit.items ?? audit) as Array<{ action: string }>).map((record) => record.action);
  expect(actions).toContain('mail.held_viewed');
  expect(actions).toContain('mail.released');

  // The checked letters say what was decided.
  await page.getByRole('tab', { name: 'Проверенные письма' }).click();
  const checkedRow = page.locator('tbody tr').filter({ hasText: subject });
  await expect(checkedRow).toContainText('Задержано');
  await expect(checkedRow).toContainText('partner@gmail.com');

  // The rules for mail list the policy and offer the ready-made ones.
  await page.getByRole('tab', { name: 'Правила почты' }).click();
  await expect(page.locator('tbody tr').filter({ hasText: 'Сметы во внешних письмах ' + suffix })).toContainText('задерживает до решения');
  await expect(page.getByText('ИИН в письмах: блокировка')).toBeVisible();
  await capture(page, 'mail-rules');

  // The rule ends with the scenario: no letter of another one is held by it.
  expect((await page.request.post(`/api/v1/policies/${policy.id}/status`, { data: { status: 'archived' } })).ok()).toBe(true);
  expect(errors).toEqual([]);
});
