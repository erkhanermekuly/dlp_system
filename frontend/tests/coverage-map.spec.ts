import { expect, test } from '@playwright/test';
import { capture, choose, expectContentFits, open, signIn, watchErrors } from './helpers';

test('coverage map shows the browser that missed an extension confirmation', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const hostname = 'UI-MAP-' + Date.now();
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'UI coverage map' } });
  expect(token.ok()).toBe(true);
  const enrolled = await page.request.post('/api/v1/agents/enroll', {
    data: { token: (await token.json()).token, hostname, agent_version: '0.9.23', os: 'Windows 11' },
  });
  expect(enrolled.ok()).toBe(true);
  const identity = await enrolled.json();
  try {
    const heartbeat = await page.request.post('/api/v1/agents/heartbeat', {
      headers: { Authorization: 'Bearer ' + identity.agent_token },
      data: {
        agent_version: '0.9.23', capabilities: ['web.upload'],
        browser_extensions: [
          { browser: 'chrome.exe', status: 'active', version: '0.5.8', last_seen_at: new Date().toISOString() },
          { browser: 'msedge.exe', status: 'missing' },
        ],
      },
    });
    expect(heartbeat.ok()).toBe(true);
    await open(page, 'Покрытие защиты');
    await page.getByLabel('Поиск по карте покрытия').fill(hostname);
    const map = page.getByRole('table', { name: 'Карта покрытия по компьютерам' });
    const row = map.getByRole('row').filter({ hasText: hostname });
    await expect(row).toBeVisible();
    await expectContentFits(page);
    await capture(page, 'coverage-map');
    await choose(page.getByLabel('Канал на карте'), 'Веб и облака');
    await choose(page.getByLabel('Состояние покрытия'), 'Частичное покрытие');
    await expect(row).toContainText('Есть браузеры без подтверждения расширения');
    await row.click();
    const browsers = page.getByRole('table', { name: 'Расширения в запущенных браузерах' });
    await expect(browsers.getByRole('row').filter({ hasText: 'Google Chrome' })).toContainText('На связи');
    await expect(browsers).toContainText('0.5.8');
    await expect(browsers.getByRole('row').filter({ hasText: 'Microsoft Edge' })).toContainText('Нет ответа');
    await capture(page, 'coverage-map-detail');
    await page.keyboard.press('Escape');
    await choose(page.getByLabel('Состояние покрытия'), 'Контроль подтверждён');
    await expect(page.getByText('Компьютеры не найдены', { exact: true })).toBeVisible();
    expect(errors).toEqual([]);
  } finally {
    await page.request.post('/api/v1/endpoints/' + identity.endpoint_id + '/unregister', { data: { reason: 'End of synthetic coverage test' } });
  }
});
