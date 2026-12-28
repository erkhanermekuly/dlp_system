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

test('one click removes the agent of any computer, also of a revoked one', async ({ page }) => {
  await signIn(page);
  const errors = watchErrors(page);
  // A computer of its own: the order is real and the server delivers it to the agent.
  const hostname = 'REMOVE-' + Date.now().toString(36).toUpperCase();
  const token = await (await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Удаление агента', group: 'Общая' } })).json();
  const identity = await (await page.request.post('/api/v1/agents/enroll', { data: { token: token.token, hostname, os: 'Microsoft Windows NT 10.0.26100.0', agent_version: '0.9.16' } })).json();
  const headers = { Authorization: 'Bearer ' + identity.agent_token };
  const beat = async (agent_version: string) => {
    const response = await page.request.post('/api/v1/agents/heartbeat', { headers, data: { username: 'STAND\\user', agent_version, capabilities: ['selfprotect.console_uninstall'] } });
    expect(response.ok()).toBe(true);
  };
  const told = async () => (await (await page.request.get('/api/v1/agents/policy', { headers })).json()).protection.remove_pending as boolean;
  await beat('0.9.25');

  await open(page, 'Устройства');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(hostname);
  const rows = page.getByRole('table', { name: 'Устройства' }).locator('tbody tr');
  await expect(rows).toHaveCount(1);
  await rows.first().click();
  const card = page.getByRole('dialog', { name: hostname });
  const remove = card.getByRole('button', { name: 'Удалить агент', exact: true });

  // One click and no form; until the agent takes the order it can be called off.
  await remove.click();
  await expect(card.getByText('Команда на удаление отправлена', { exact: true })).toBeVisible();
  await expect(remove).toHaveCount(0);
  await expect(rows.first().getByText('Ждёт удаления', { exact: true })).toBeVisible();
  expect(await told()).toBe(true);
  await card.getByRole('button', { name: 'Отменить удаление', exact: true }).click();
  await expect(remove).toBeVisible();
  expect(await told()).toBe(false);

  // Revoked without the removal, the console says that the agent is still there — in the list as well.
  await card.getByRole('button', { name: 'Отозвать регистрацию' }).click();
  const revoke = page.getByRole('dialog').filter({ hasText: 'Сервер перестанет принимать агента' });
  await expect(revoke.getByRole('checkbox', { name: 'Удалить агент с компьютера' })).toBeChecked();
  await revoke.getByRole('checkbox', { name: 'Удалить агент с компьютера' }).uncheck();
  await expect(revoke).toContainText('Отзыв регистрации не выключает агент');
  await revoke.getByLabel('Основание').fill('Сценарий удаления агента');
  await revoke.getByRole('button', { name: 'Отозвать регистрацию' }).click();
  await expect(card.getByText('Регистрация отозвана, но агент на компьютере не выключен', { exact: true })).toBeVisible();
  await expect(rows.first().getByText('агент не удалён', { exact: true })).toBeVisible();
  expect((await page.request.get('/api/v1/agents/policy', { headers })).status()).toBe(401);

  // The same click still works, and the agent takes the order.
  await remove.click();
  await expect(card.getByText('Команда на удаление отправлена', { exact: true })).toBeVisible();
  expect(await told()).toBe(true);
  expect((await page.request.post('/api/v1/agents/uninstall/claim', { headers, data: {} })).ok()).toBe(true);
  await card.getByRole('button', { name: 'Закрыть', exact: true }).click();
  await page.getByRole('button', { name: 'Обновить', exact: true }).click();
  await expect(rows.first().getByText('Удаляется', { exact: true })).toBeVisible();
  await rows.first().click();
  await expect(card.getByText('Агент удаляется', { exact: true })).toBeVisible();
  await expect(remove).toHaveCount(0);
  expect(errors).toEqual([]);
});

test('revoking a computer takes its agent along, and an old agent is told to be updated first', async ({ page }) => {
  await signIn(page);
  const hostname = 'REVOKE-' + Date.now().toString(36).toUpperCase();
  const token = await (await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Удаление агента', group: 'Общая' } })).json();
  const identity = await (await page.request.post('/api/v1/agents/enroll', { data: { token: token.token, hostname, os: 'Microsoft Windows NT 10.0.26100.0', agent_version: '0.9.16' } })).json();
  await open(page, 'Устройства');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(hostname);
  const rows = page.getByRole('table', { name: 'Устройства' }).locator('tbody tr');
  await expect(rows).toHaveCount(1);
  await rows.first().click();
  const card = page.getByRole('dialog', { name: hostname });
  await card.getByRole('button', { name: 'Отозвать регистрацию' }).click();
  const revoke = page.getByRole('dialog').filter({ hasText: 'Сервер перестанет принимать агента' });
  await revoke.getByLabel('Основание').fill('Компьютер списан');
  await revoke.getByRole('button', { name: 'Отозвать регистрацию' }).click();
  await expect(card.getByText('Сначала агент обновится, затем удалится', { exact: true })).toBeVisible();
  await expect(rows.first().getByText('Удаление после обновления', { exact: true })).toBeVisible();
  const device = await (await page.request.get('/api/v1/endpoints/' + identity.endpoint_id)).json();
  expect(device.registered).toBe(false);
  expect(device.removal_state).toBe('needs_update');
});

test('an account without the right to remove agents sees no button for it', async ({ page }) => {
  await signIn(page);
  await page.route('**/api/v1/auth/me', async (route) => {
    const result = await route.fetch();
    const profile = await result.json();
    const permissions = (profile.permissions as string[]).filter((permission) => permission !== 'agent_uninstall');
    await route.fulfill({ response: result, json: { ...profile, permissions } });
  });
  await page.reload();
  await open(page, 'Устройства');
  await page.getByRole('table', { name: 'Устройства' }).getByRole('row').filter({ hasText: 'DEMO-PC-001' }).click();
  const card = page.getByRole('dialog', { name: 'DEMO-PC-001' });
  await expect(card.getByRole('button', { name: 'Отозвать регистрацию' })).toBeVisible();
  await expect(card.getByRole('button', { name: 'Удалить агент', exact: true })).toHaveCount(0);
});
