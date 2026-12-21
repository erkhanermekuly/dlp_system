import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { capture, expectContentFits, open, signIn, watchErrors } from './helpers';

test('behavior: baseline, cross-channel signal, account drill-down and event dates', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = randomUUID().slice(0, 8);
  const username = 'ueba-' + suffix;
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'UEBA ' + suffix } });
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname: 'UEBA-' + suffix, agent_version: '0.9.23' } });
  expect(enrollment.ok()).toBe(true);
  const headers = { Authorization: 'Bearer ' + (await enrollment.json()).agent_token };
  const clock = Date.now();
  const events = [14, 13, 12, 11, 10, 3, 2, 1].flatMap((day) => Array.from({ length: day > 7 ? 2 : 4 }, () => ({
    event_id: randomUUID(), username, occurred_at: new Date(clock - day * 86400000).toISOString(),
    event_type: day === 2 ? 'web.upload' : 'file.cloud_write', details: { filename: 'example.xlsx' },
  })));
  const batch = await page.request.post('/api/v1/agents/events:batch', { headers, data: { events } });
  expect(batch.ok()).toBe(true);
  await open(page, 'Анализ поведения');
  const signals = page.getByRole('group', { name: 'Сигналы' });
  await signals.getByRole('button', { name: /Постепенная выгрузка/ }).click();
  const row = page.getByRole('table', { name: 'Активность сотрудников' }).locator('tbody tr').filter({ hasText: username });
  await expect(row).toContainText('Постепенная выгрузка');
  await expect(row).toContainText('Аномалия');
  await expectContentFits(page);
  await capture(page, 'behavior');
  await row.click();
  const sheet = page.getByRole('dialog');
  await expect(sheet).toContainText('За неделю учтено 12 при пороге 12');
  await expect(sheet).toContainText('Сравнение с предыдущими 28 днями');
  await expect(sheet).toContainText('Браузер × 4');
  await capture(page, 'behavior-profile');
  const eventsRequest = page.waitForRequest((request) => new URL(request.url()).pathname === '/api/v1/events');
  await sheet.getByRole('button', { name: 'События за период' }).click();
  const params = new URL((await eventsRequest).url()).searchParams;
  expect(params.get('username')).toBe(username);
  expect(params.get('since')).toBeTruthy();
  expect(params.get('until')).toBeTruthy();
  await page.goto('/#/behavior?q=' + username);
  await expect(row).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  await expectContentFits(page);
  expect(errors).toEqual([]);
});
