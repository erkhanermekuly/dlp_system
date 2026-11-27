import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

/**
 * PL-04 for the browser in the console: the requests of people for what a rule held, the decision with a reason and a
 * term, and what the agent is told. The file runs late (zw): it registers a computer, and other scenarios assert exact
 * lists of devices.
 */
test('sending approvals: a request is approved for a term or rejected with a reason, and an approval can be taken back', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString().slice(-6);
  const hostname = 'APPROVAL-' + suffix;
  const notice = (text: string) => page.locator('.ant-notification-notice').filter({ hasText: text });

  // A synthetic agent: two people asked for what a rule held in their browser.
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Согласование ' + suffix } });
  expect(token.ok()).toBe(true);
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname, agent_version: '0.9.10' } });
  expect(enrollment.ok()).toBe(true);
  const agent = { Authorization: 'Bearer ' + (await enrollment.json()).agent_token };
  const hash = (letter: string) => letter.repeat(64);
  const asked = (name: string, sha256: string, kind: string, site: string, why: string) => ({
    event_id: randomUUID(),
    event_type: 'web.approval_requested',
    occurred_at: new Date().toISOString(),
    username: 'LAB\\student',
    details: { kind, name, domain: site, how: kind === 'file' ? 'picker' : 'message', sha256, size: 20480, reference: 'DLP-' + suffix + 'AB', classifications: [{ id: 'kz_iin', count: 3 }], inspection_status: 'inspected', justification: why },
  });
  const sent = await page.request.post('/api/v1/agents/events:batch', {
    headers: agent,
    data: { events: [asked('список группы.xlsx', hash('a'), 'file', 'web.whatsapp.com', 'Список нужен деканату до конца дня'), asked('Сообщение', hash('b'), 'text', 'chatgpt.com', 'Проверяю формат номера')] },
  });
  expect(sent.ok()).toBe(true);

  await open(page, 'Согласования', 'Согласования отправки');
  const requests = page.getByRole('table', { name: 'Запросы на отправку' });
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(hostname);
  await expect(requests.locator('tbody tr')).toHaveCount(2);
  const file = requests.locator('tbody tr').filter({ hasText: 'список группы.xlsx' });
  await expect(file).toContainText('на web.whatsapp.com');
  await expect(file).toContainText('ИИН (12 цифр с контрольным разрядом) × 3');
  await expect(file).toContainText('Список нужен деканату до конца дня');
  await expect(file).toContainText('Ждёт решения');
  await capture(page, 'approvals');

  // Approved for a term, with a reason.
  await file.getByRole('button', { name: 'Разрешить…' }).click();
  const approve = page.getByRole('dialog', { name: 'Разрешить отправку' });
  await expect(approve.getByText('web.whatsapp.com', { exact: true })).toBeVisible();
  await approve.getByLabel('Основание').fill('Согласовано с деканом, разовая отправка');
  await expect(approve).toHaveCSS('opacity', '1');
  await capture(page, 'approvals-decision');
  await approve.getByRole('button', { name: 'Разрешить', exact: true }).click();
  await expect(notice('Разрешено')).toBeVisible();
  await expect(requests.locator('tbody tr')).toHaveCount(1);
  // The agent of that computer is told with its policies.
  const policy = await (await page.request.get('/api/v1/agents/policy', { headers: agent })).json();
  expect(policy.web_approvals).toHaveLength(1);
  expect(policy.web_approvals[0].sha256).toBe(hash('a'));

  // Rejected, with a reason the person will read.
  const text = requests.locator('tbody tr').filter({ hasText: 'Текст · Сообщение' });
  await text.getByRole('button', { name: 'Отклонить…' }).click();
  const reject = page.getByRole('dialog', { name: 'Отклонить запрос' });
  await reject.getByLabel('Причина отказа').fill('Персональные данные в ИИ-сервисы не передаются');
  await reject.getByRole('button', { name: 'Отклонить', exact: true }).click();
  await expect(notice('Запрос отклонён')).toBeVisible();
  await expect(requests.locator('tbody tr')).toHaveCount(0);

  const views = page.getByRole('group', { name: 'Вид запросов' });
  await views.getByRole('button', { name: /Отклонены/ }).click();
  await expect(requests.locator('tbody tr')).toHaveCount(1);
  await expect(text).toContainText('Персональные данные в ИИ-сервисы не передаются');
  // An approval is taken back before its term ends: the agent is no longer told of it.
  await views.getByRole('button', { name: /Разрешены/ }).click();
  await expect(requests.locator('tbody tr')).toHaveCount(1);
  await expect(file).toContainText('Разрешено');
  await file.getByRole('button', { name: 'Отозвать' }).click();
  await expect(notice('Разрешение отозвано')).toBeVisible();
  await expect(requests.locator('tbody tr')).toHaveCount(0);
  const after = await (await page.request.get('/api/v1/agents/policy', { headers: agent })).json();
  expect(after.web_approvals ?? []).toHaveLength(0);

  // Every decision is in the audit log, in words.
  await open(page, 'Журнал аудита');
  for (const action of ['Отправка через браузер разрешена', 'В отправке через браузер отказано', 'Разрешение на отправку через браузер отозвано']) {
    await expect(page.getByText(action).first()).toBeVisible();
  }

  expect(errors).toEqual([]);
});
