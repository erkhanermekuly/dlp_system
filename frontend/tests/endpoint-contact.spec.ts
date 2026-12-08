import { expect, test } from '@playwright/test';
import { expectContentFits, open, signIn, watchErrors } from './helpers';

test('devices show registration, last agent contact and its freshness independently', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const response = await page.request.get('/api/v1/endpoints');
  expect(response.ok()).toBe(true);
  const devices: Array<{ id: string; hostname: string }> = await response.json();
  const recent = new Date().toISOString();
  const old = new Date(Date.now() - 9 * 86_400_000).toISOString();
  const examples = [
    { hostname: 'DEMO-PC-001', registered: true, status: 'active', agent_contact_state: 'online', agent_last_contact_at: recent, label: 'На связи' },
    { hostname: 'DEMO-PC-002', registered: false, status: 'unregistered', agent_contact_state: 'online', agent_last_contact_at: recent, label: 'Был на связи недавно' },
    { hostname: 'DEMO-PC-003', registered: false, status: 'unregistered', agent_contact_state: 'rejected', agent_last_contact_at: recent, label: 'Недавний запрос отклонён' },
    { hostname: 'DEMO-PC-004', registered: false, status: 'unregistered', agent_contact_state: 'offline', agent_last_contact_at: old, label: 'Нет недавней связи' },
    { hostname: 'DEMO-PC-005', registered: false, status: 'unregistered', agent_contact_state: 'stopped', agent_last_contact_at: old, label: 'Сообщено об остановке' },
    { hostname: 'DEMO-PC-006', registered: false, status: 'unregistered', agent_contact_state: 'unknown', agent_last_contact_at: null, label: 'Нет данных о связи' },
  ];
  const records = examples.map(({ label: _label, ...fields }) => {
    const found = devices.find((device) => device.hostname === fields.hostname);
    expect(found).toBeDefined();
    return { ...found!, ...fields, enabled: true, last_seen: old, agent_version: '0.9.8' };
  });

  let refreshFails = false;
  await page.route((url) => url.pathname === '/api/v1/endpoints', (route) => (
    refreshFails ? route.abort() : route.fulfill({ json: records })
  ));
  const revoked = records[3];
  await page.route(`**/api/v1/endpoints/${revoked.id}`, async (route) => {
    const detail = await route.fetch();
    await route.fulfill({
      response: detail,
      json: { ...(await detail.json()), ...revoked, agent_reachable: false, agent_diagnostics: undefined },
    });
  });

  await open(page, 'Устройства');
  const table = page.getByRole('table', { name: 'Устройства' });
  await expect(table.getByRole('columnheader', { name: 'Регистрация', exact: true })).toBeVisible();
  await expect(table.getByRole('columnheader', { name: 'Агент', exact: true })).toBeVisible();
  await expect(table.getByRole('columnheader', { name: 'Последний контакт агента', exact: true })).toBeVisible();
  for (const example of examples) {
    const row = table.getByRole('row').filter({ hasText: example.hostname });
    await expect(row.getByText(example.registered ? 'Зарегистрирован' : 'Не зарегистрирован', { exact: true })).toBeVisible();
    await expect(row.getByText(example.label, { exact: true })).toBeVisible();
    if (example.agent_last_contact_at) {
      await expect(row.locator('time')).toHaveAttribute('datetime', example.agent_last_contact_at);
    } else {
      await expect(row.locator('time')).toHaveCount(0);
    }
  }

  const historical = table.getByRole('row').filter({ hasText: revoked.hostname });
  await expect(historical.getByTitle('Последняя известная версия агента')).toHaveText('v0.9.8');
  await historical.click();
  const details = page.getByRole('dialog', { name: revoked.hostname });
  await expect(details.getByText('Не зарегистрирован', { exact: true })).toBeVisible();
  await expect(details.getByText('Нет недавней связи', { exact: true })).toBeVisible();
  await expect(details.getByText('Последняя известная версия агента')).toBeVisible();
  await expect(details.getByText('Последний контакт агента')).toBeVisible();
  await expect(details.getByRole('heading', { name: 'Диагностика связи', exact: true })).toHaveCount(0);
  await details.getByRole('button', { name: 'Закрыть', exact: true }).click();

  await page.setViewportSize({ width: 420, height: 900 });
  await expect(historical.getByText('Нет недавней связи', { exact: true })).toBeVisible();
  await expectContentFits(page);
  refreshFails = true;
  await page.getByRole('button', { name: 'Обновить', exact: true }).click();
  const previouslyOnline = table.getByRole('row').filter({ hasText: examples[0].hostname });
  await expect(previouslyOnline.getByText('Данные о связи недоступны', { exact: true })).toBeVisible();
  await expect(previouslyOnline.getByText('На связи', { exact: true })).toHaveCount(0);
  await expect(previouslyOnline.locator('time')).toHaveAttribute('datetime', recent);
  expect(errors).toEqual([]);
});

test('a Windows device card distinguishes recent contact from a stale report and offers a local check', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const response = await page.request.get('/api/v1/endpoints');
  expect(response.ok()).toBe(true);
  const devices: Array<{ id: string; hostname: string }> = await response.json();
  const device = devices.find(({ hostname }) => hostname === 'DEMO-PC-001')!;
  expect(device).toBeDefined();

  const now = Date.now();
  const hour = 60 * 60 * 1_000;
  const contact = new Date(now).toISOString();
  const heartbeat = new Date(now - 21 * hour).toISOString();
  const rejected = new Date(now - 3 * hour).toISOString();
  await page.route(`**/api/v1/endpoints/${device.id}`, async (route) => {
    const result = await route.fetch();
    await route.fulfill({
      response: result,
      json: {
        ...await result.json(),
        registered: true,
        enabled: true,
        os: 'Microsoft Windows NT 10.0.22631.0',
        status: 'offline',
        last_seen: heartbeat,
        agent_reachable: false,
        agent_contact_state: 'online',
        agent_last_contact_at: contact,
        agent_diagnostics: {
          heartbeat_state: 'stale',
          last_heartbeat_at: heartbeat,
          last_rejected_at: rejected,
          timeout_seconds: 180,
        },
      },
    });
  });

  await open(page, 'Устройства');
  await page.getByRole('table', { name: 'Устройства' }).getByRole('row').filter({ hasText: device.hostname }).click();
  const card = page.getByRole('dialog', { name: device.hostname });
  await expect(card.getByText('На связи', { exact: true })).toBeVisible();
  await expect(card.getByRole('heading', { name: 'Диагностика связи', exact: true })).toBeVisible();
  const diagnosticValue = (label: string) => card.getByText(label, { exact: true }).locator('..').locator('dd');
  await expect(diagnosticValue('Последний контакт агента').locator('time')).toHaveAttribute('datetime', contact);
  await expect(diagnosticValue('Последний принятый отчёт агента').locator('time')).toHaveAttribute('datetime', heartbeat);
  await expect(diagnosticValue('Последний отказ в доступе').locator('time')).toHaveAttribute('datetime', rejected);
  await expect(diagnosticValue('Свежесть отчёта')).toHaveText('Отчёт устарел');
  await expect(diagnosticValue('Порог устаревания отчёта')).toHaveText('180 с');
  await expect(card.getByText('Сервер недавно получил запрос агента. Свежий отчёт о состоянии пока не поступил.', { exact: true })).toBeVisible();
  await expect(card.getByText('Проверка на компьютере', { exact: true })).toBeVisible();
  const command = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\\agent-status.ps1';
  await expect(card.getByText(command, { exact: true })).toBeVisible();
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(page.url()).origin });
  await card.getByRole('button', { name: 'Скопировать команду', exact: true }).click();
  await expect(card.getByRole('button', { name: 'Скопировано', exact: true })).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(command);
  expect(errors).toEqual([]);
});

test('the device card queues and cancels removal for an information security operator', async ({ page }) => {
  await signIn(page);
  const response = await page.request.get('/api/v1/endpoints');
  expect(response.ok()).toBe(true);
  const devices: Array<{ id: string; hostname: string }> = await response.json();
  const device = devices.find(({ hostname }) => hostname === 'DEMO-PC-001')!;
  expect(device).toBeDefined();

  let operator = false;
  let until = '';
  const requests: unknown[] = [];
  await page.route('**/api/v1/auth/me', async (route) => {
    const result = await route.fetch();
    const profile = await result.json();
    const permissions = (profile.permissions as string[]).filter((permission) => permission !== 'agent_uninstall');
    if (operator) permissions.push('agent_uninstall');
    await route.fulfill({ response: result, json: { ...profile, permissions } });
  });
  await page.route(`**/api/v1/endpoints/${device.id}`, async (route) => {
    const result = await route.fetch();
    await route.fulfill({
      response: result,
      json: {
        ...await result.json(),
        registered: true,
        enabled: true,
        capabilities: ['selfprotect.console_uninstall'],
        uninstall_allowed_until: until,
      },
    });
  });
  await page.route(`**/api/v1/endpoints/${device.id}/allow-uninstall`, async (route) => {
    const command = route.request().postDataJSON();
    requests.push(command);
    until = command.minutes ? new Date(Date.now() + 3_600_000).toISOString() : '';
    await route.fulfill({ json: { uninstall_allowed_until: until } });
  });

  await page.reload();
  await open(page, 'Устройства');
  const row = page.getByRole('table', { name: 'Устройства' }).getByRole('row').filter({ hasText: device.hostname });
  await row.click();
  const card = page.getByRole('dialog', { name: device.hostname });
  const remove = card.getByRole('button', { name: 'Удалить агент…', exact: true });
  await expect(card.getByRole('button', { name: 'Отозвать регистрацию' })).toBeVisible();
  await expect(remove).toHaveCount(0);

  operator = true;
  await page.reload();
  await row.click();
  await expect(remove).toBeVisible();
  await remove.click();
  const request = page.getByRole('dialog', { name: 'Удаление агента на ' + device.hostname });
  await request.getByLabel('Основание').fill('   Плановое списание   ');
  await request.getByRole('button', { name: 'Отправить команду удаления' }).click();
  await expect(card.getByText(/ожидает связи с агентом до/)).toBeVisible();

  await card.getByRole('button', { name: 'Отменить удаление агента' }).click();
  const cancel = page.getByRole('dialog', { name: 'Отменить удаление агента на ' + device.hostname });
  await cancel.getByLabel('Основание').fill('Списание отложено');
  await cancel.getByRole('button', { name: 'Подтвердить отмену' }).click();
  await expect(card.getByText('запросов нет', { exact: true })).toBeVisible();
  expect(requests).toEqual([{ minutes: 60, reason: 'Плановое списание' }, { minutes: 0, reason: 'Списание отложено' }]);
});
