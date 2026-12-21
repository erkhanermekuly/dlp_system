import { createHash, randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { capture, expectContentFits, signIn, watchErrors } from './helpers';

test('file history: event link, observed destinations, local file lookup and no match', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'История файлов' } });
  const hostname = 'HISTORY-' + randomUUID().slice(0, 6);
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname } });
  expect(enrollment.ok()).toBe(true);
  const headers = { Authorization: 'Bearer ' + (await enrollment.json()).agent_token };
  const buffer = Buffer.from('Synthetic example ' + randomUUID());
  const hash = createHash('sha256').update(buffer).digest('hex');
  const events = [
    { event_type: 'file.inspected', details: { path: 'D:\\Список.xlsx' } },
    { event_type: 'app.file_transfer', details: { path: 'D:\\Копия.xlsx', program: 'telegram.exe', basis: 'opened' } },
    { event_type: 'web.upload', details: { filename: 'Копия.xlsx', domain: 'outside.example' } },
  ].map((event, n) => ({
    event_id: randomUUID(), event_type: event.event_type, username: 'LAB\\history',
    occurred_at: new Date(Date.now() - (3 - n) * 60000).toISOString(), details: { ...event.details, sha256: hash },
  }));
  const sent = await page.request.post('/api/v1/agents/events:batch', { headers, data: { events } });
  expect(sent.ok()).toBe(true);
  await page.goto('/#/events?hash=' + hash);
  const list = page.getByRole('table', { name: 'События' });
  await expect(list.locator('tbody tr')).toHaveCount(3);
  await list.locator('tbody tr').first().click();
  await page.getByRole('link', { name: 'Открыть историю файла' }).click();
  const rows = page.getByRole('table', { name: 'Хронология файла' }).locator('tbody tr');
  await expect(rows).toHaveCount(3);
  await expect(rows.first()).toContainText('Список.xlsx');
  await expect(rows.nth(1)).toContainText('Приложение открыло файл');
  await expect(rows.nth(1)).toContainText('telegram.exe');
  await expect(rows.last()).toContainText('Попытка отправки через браузер');
  await expect(rows.last()).toContainText('outside.example');
  await expect(rows.last()).toContainText(hostname);
  await expectContentFits(page);
  await capture(page, 'file-history');
  await rows.nth(1).click();
  await expect(page.getByRole('dialog')).toContainText('Копия.xlsx');
  await expect(page.getByRole('link', { name: 'Открыть историю файла' })).toHaveCount(0);
  await page.keyboard.press('Escape');
  const input = page.getByLabel('SHA-256 файла');
  await input.fill(hash.slice(0, 8));
  const find = page.getByRole('button', { name: 'Найти', exact: true });
  await expect(find).toBeDisabled();
  // Approvals and quarantine share this server, so the missing digest must be unique.
  await input.fill(createHash('sha256').update(randomUUID()).digest('hex'));
  await find.click();
  await expect(page.getByText('Событий с этим SHA-256 нет')).toBeVisible();
  const requests: string[] = [];
  page.on('request', (request) => requests.push(request.method() + ' ' + request.url() + ' ' + request.postData()));
  await page.locator('input[type=file]').setInputFiles({ name: 'private-sample.txt', mimeType: 'text/plain', buffer });
  await expect(input).toHaveValue(hash);
  await expect(rows).toHaveCount(3);
  expect(requests.some((r) => r.includes('/api/v1/file-history?hash=' + hash))).toBe(true);
  expect(requests.some((r) => r.includes(buffer.toString()) || r.includes('private-sample.txt'))).toBe(false);
  await page.setViewportSize({ width: 400, height: 850 });
  await expectContentFits(page);
  expect(errors).toEqual([]);
});
