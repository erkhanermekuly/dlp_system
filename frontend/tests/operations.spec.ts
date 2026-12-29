import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { capture, choose, expectContentFits, open, signIn, watchErrors } from './helpers';

test('operations: alert handling, coverage report, notifications, reports, evidence and registration', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString();
  const hostname = 'UI-ERROR-' + suffix;

  // A synthetic agent reports a queue overflow
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Synthetic browser monitor' } });
  expect(token.ok()).toBe(true);
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname, agent_version: '0.2.0' } });
  expect(enrollment.ok()).toBe(true);
  const identity = await enrollment.json();
  const sent = await page.request.post('/api/v1/agents/events:batch', {
    headers: { Authorization: 'Bearer ' + identity.agent_token },
    data: {
      events: [
        { event_id: randomUUID(), event_type: 'agent.queue_overflow', occurred_at: new Date().toISOString(), details: { dropped_total: 42, synthetic: true } },
        { event_id: randomUUID(), event_type: 'agent.tamper.integrity', occurred_at: new Date().toISOString(), details: { synthetic: true } },
        { event_id: randomUUID(), event_type: 'web.visit', occurred_at: new Date().toISOString(), details: { url: 'https://example.invalid/', synthetic: true } },
        // The person at the synthetic computer asks for access to a medium the agent took away.
        {
          event_id: randomUUID(),
          event_type: 'usb.access_requested',
          occurred_at: new Date().toISOString(),
          details: { path: 'E:\\', device_type: 'removable_storage', removable: true, serial: 'UI-STICK-' + suffix, model: 'Synthetic UDisk', transport: 'usb', enforcement_status: 'audit' },
        },
      ],
    },
  });
  expect(sent.ok()).toBe(true);

  // Operational alert: check now, open, acknowledge
  await open(page, 'Оперативные тревоги');
  await choose(page.getByLabel('Тип тревоги'), 'Ошибка агента');
  await page.getByRole('button', { name: 'Проверить сейчас' }).click();
  const alertRow = page.locator('tbody tr').filter({ hasText: hostname });
  await expect(alertRow).toBeVisible();
  await alertRow.click();
  const alert = page.getByRole('dialog');
  await alert.getByLabel('Комментарий к тревоге').fill('Синтетическая проверка переполнения очереди');
  await alert.getByRole('button', { name: 'Принять в работу' }).click();
  await expect(alertRow).toContainText('Принята в работу');
  await page.getByRole('tab', { name: 'Пороги и сроки' }).click();
  const monitorConfig = await page.request.get('/api/v1/operations/monitor-config');
  expect(monitorConfig.ok()).toBe(true);
  await expect(page.getByLabel('Нет связи с агентом, секунд')).toHaveValue(String((await monitorConfig.json()).offline_seconds));
  await page.getByRole('tab', { name: 'Резервные копии' }).click();
  await expect(page.getByRole('heading', { name: 'Результаты резервирования' })).toBeVisible();
  await capture(page, 'alerts');

  // Coverage snapshot: download and verify
  await open(page, 'Покрытие защиты');
  await expect(page.getByRole('heading', { name: 'Каналы контроля' })).toBeVisible();
  const downloading = page.waitForEvent('download');
  await page.getByRole('link', { name: 'Скачать проверяемый отчёт' }).click();
  const report = readFileSync((await (await downloading).path())!);
  expect(JSON.parse(report.toString()).report.schema).toBe('university-dlp.readiness.v1');
  await page.getByLabel('Файл отчёта JSON').setInputFiles({ name: 'readiness.json', mimeType: 'application/json', buffer: report });
  await page.getByRole('button', { name: 'Проверить целостность' }).click();
  await expect(page.getByText('Целостность отчёта подтверждена. Снимок может быть устаревшим.', { exact: true })).toBeVisible();

  // Reports of the specification
  await open(page, 'Отчёты');
  for (const title of ['События по периодам', 'Инциденты по критичности', 'Нарушения по подразделениям', 'Часто срабатывающие политики', 'Устройства без связи', 'Устаревшие версии агентов', 'Доставка политик', 'Результаты расследований']) {
    await expect(page.getByRole('heading', { name: title })).toBeVisible();
  }
  await capture(page, 'reports');

  // Evidence on an incident: upload, hold, download
  await open(page, 'Инциденты');
  await page.locator('tbody tr').first().click();
  const incident = page.getByRole('dialog');
  await expect(incident.getByRole('heading', { name: 'Защищённые доказательства' })).toBeVisible();
  const filename = 'browser-evidence-' + suffix + '.txt';
  await incident.getByLabel('Файл доказательства').setInputFiles({ name: filename, mimeType: 'text/plain', buffer: Buffer.from('Synthetic evidence only') });
  await incident.getByRole('button', { name: 'Добавить доказательство' }).click();
  await expect(incident.getByText(filename, { exact: true })).toBeVisible();
  await incident.getByRole('checkbox', { name: 'Запрет автоудаления' }).last().check();
  // AC-04: evidence opens with a reason, asked in a dialog
  await incident.getByRole('button', { name: 'Скачать…' }).last().click();
  const reason = page.getByRole('dialog', { name: 'Основание просмотра доказательства' });
  await reason.getByLabel('Основание').fill('Проверка доказательства браузерным сценарием');
  const evidence = page.waitForEvent('download');
  await reason.getByRole('button', { name: 'Скачать' }).click();
  expect((await evidence).suggestedFilename()).toBe(filename);
  await incident.getByRole('button', { name: 'Закрыть' }).click();

  // Notifications centre
  await open(page, 'Уведомления');
  await expect(page.getByRole('heading', { level: 1, name: 'Уведомления', exact: true })).toBeVisible();
  const inbox = page.getByRole('region', { name: 'Центр уведомлений' });
  const request = inbox.getByRole('listitem').filter({ hasText: hostname });
  const warning = inbox.getByRole('listitem').filter({ hasText: 'Самозащита агента: изменены файлы агента' });
  await expect(request.getByRole('button', { name: 'Открыть запрос' })).toBeVisible();
  await expect(request.getByRole('button', { name: 'Отметить прочитанным' })).toHaveCount(0);
  await expect(warning.getByRole('button', { name: 'Открыть инцидент' })).toBeVisible();
  await expect(page.getByRole('button', { name: /^Непрочитанные уведомления:/ })).toBeVisible({ timeout: 16_000 });
  const toastButtons = page.locator('.ant-notification-notice-close');
  await toastButtons.evaluateAll((buttons) => buttons.forEach((button) => (button as HTMLButtonElement).click()));
  await expect(toastButtons).toHaveCount(0);
  await page.mouse.move(0, 0);
  await capture(page, 'notifications-desktop');
  await page.getByRole('button', { name: 'Светлая тема', exact: true }).click();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
  await page.mouse.move(0, 0);
  await capture(page, 'notifications-light');
  await page.getByRole('button', { name: 'Тёмная тема', exact: true }).click();
  const desktop = page.viewportSize()!;
  await page.setViewportSize({ width: 390, height: 844 });
  await page.mouse.move(0, 0);
  await expectContentFits(page);
  await capture(page, 'notifications-phone');
  await page.setViewportSize(desktop);

  await warning.getByRole('button', { name: 'Открыть инцидент' }).click();
  await expect(page.getByRole('dialog').getByRole('heading', { name: /^INC-\w+ · Самозащита агента: изменены файлы агента$/ })).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Закрыть', exact: true }).click();
  await inbox.getByRole('button', { name: /^Новые/ }).click();
  await warning.getByRole('button', { name: 'Отметить прочитанным' }).click();
  await expect(warning).toHaveCount(0);
  await expect(request).toBeVisible();
  await inbox.getByRole('button', { name: /^Все/ }).click();
  await expect(warning.getByText('Прочитано', { exact: true })).toBeVisible();
  await request.getByRole('button', { name: 'Открыть запрос' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Съёмные носители', exact: true })).toBeVisible();

  // The bell: the request for a medium leads to where it is decided, and asks nothing of the notifications
  await open(page, 'Уведомления');
  await page.locator('.dlp-bell button').click();
  const asked = page.locator('.dlp-flyout').getByRole('button', { name: new RegExp('Запрошен доступ к съёмному носителю: компьютер ' + hostname) });
  await expect(asked).toBeVisible();
  await expect(page.locator('.dlp-flyout-row').filter({ hasText: hostname }).getByRole('button', { name: 'Отметить прочитанным' })).toHaveCount(0);
  await asked.click();
  await expect(page.getByRole('heading', { level: 1, name: 'Съёмные носители', exact: true })).toBeVisible();
  await expect(page.locator('.ant-notification-notice-error')).toHaveCount(0);

  // Registration of the synthetic computer is revoked from its card
  await open(page, 'Устройства');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(hostname);
  // The search asks the server: the row is clicked when the list holds that computer alone.
  const deviceRows = page.getByRole('table', { name: 'Устройства' }).locator('tbody tr');
  const device = deviceRows.first();
  await expect(deviceRows).toHaveCount(1);
  await expect(device.getByText('На связи', { exact: true })).toBeVisible();
  await device.click();
  await page.getByRole('dialog').getByRole('button', { name: 'Отозвать регистрацию' }).click();
  const revoke = page.getByRole('dialog').filter({ hasText: 'Сервер перестанет принимать агента' });
  await revoke.getByRole('checkbox', { name: 'Удалить агент с компьютера' }).uncheck();
  await expect(revoke).toContainText('Отзыв регистрации не выключает агент');
  await revoke.getByLabel('Основание').fill('Браузерный сценарий: синтетический компьютер');
  await revoke.getByRole('button', { name: 'Отозвать регистрацию' }).click();
  await expect(device).toContainText('Не зарегистрирован');
  const registration = device.getByText('Не зарегистрирован', { exact: true });
  expect(await registration.evaluate(el => {
    const range = document.createRange();
    range.selectNodeContents(el.lastChild!);
    return range.getClientRects().length;
  })).toBe(1);
  await expect(device.getByText('Был на связи недавно', { exact: true })).toBeVisible();
  // The card of the revoked computer says what goes on with the agent left installed there.
  const deviceCard = page.getByRole('dialog', { name: hostname });
  await expect(deviceCard.getByText('Регистрация отозвана, но агент на компьютере не выключен')).toBeVisible();
  const heartbeat = await page.request.post('/api/v1/agents/heartbeat', { headers: { Authorization: 'Bearer ' + identity.agent_token }, data: {} });
  expect(heartbeat.status()).toBe(401);
  const contact = await page.request.get('/api/v1/endpoints/' + identity.endpoint_id);
  expect(contact.ok()).toBe(true);
  const { agent_contact_state, agent_last_contact_at } = await contact.json();
  expect(agent_contact_state).toBe('rejected');
  await deviceCard.getByRole('button', { name: 'Закрыть', exact: true }).click();
  await page.getByRole('button', { name: 'Обновить', exact: true }).click();
  await expect(device.getByText('Недавний запрос отклонён', { exact: true })).toBeVisible();
  await expect(device.locator('time')).toHaveAttribute('datetime', agent_last_contact_at);

  expect(errors).toEqual([]);
});

test('protection alert explains the missing check and opens the affected device', async ({ page }) => {
  await signIn(page);
  const hostname = 'UI-PROTECTION-' + Date.now();
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Synthetic protection check' } });
  expect(token.ok()).toBe(true);
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname, agent_version: '0.2.0' } });
  expect(enrollment.ok()).toBe(true);
  const { endpoint_id } = await enrollment.json();

  const kind = 'endpoint_protection_degraded';
  const lastConfirmed = '2026-12-06T12:00:00Z';
  const missingSince = '2026-12-07T12:00:00Z';
  const lastCheck = '2026-12-07T12:02:00Z';
  await page.route((url) => url.pathname === '/api/v1/operations/alerts' && url.searchParams.get('kind') === kind, (route) => route.fulfill({
    json: {
      items: [{
        id: randomUUID(), kind, endpoint_id, title: 'Server title', severity: 'high', status: 'open',
        first_seen: missingSince, last_seen: lastCheck, episodes: 1, history: [],
        details: { hostname, protection_check: 'defender_realtime', missing_since: missingSince, last_confirmed_at: lastConfirmed },
      }],
      total: 1,
      last_check: lastCheck,
    },
  }));

  await open(page, 'Оперативные тревоги');
  await choose(page.getByLabel('Тип тревоги'), 'Пропало подтверждение защиты');
  const alertRow = page.locator('tbody tr').filter({ hasText: hostname });
  const title = `Защита Microsoft Defender в реальном времени · ${hostname}`;
  await expect(alertRow).toContainText(title);
  await alertRow.click();

  const alert = page.getByRole('dialog', { name: title });
  await expect(alert.getByText('Пропало подтверждение защиты', { exact: true })).toBeVisible();
  await expect(alert.getByText('Нет подтверждения с', { exact: true })).toBeVisible();
  await expect(alert.getByText('Последнее подтверждение защиты', { exact: true })).toBeVisible();
  await alert.getByRole('button', { name: 'Открыть карточку устройства' }).click();
  await expect(page.getByRole('dialog', { name: hostname })).toBeVisible();
});

test('a quarantine storage alert shows the effective capacity and opens the affected device', async ({ page }) => {
  await signIn(page);
  const hostname = 'UI-QUARANTINE-' + Date.now();
  const version = '0.9.21';
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Synthetic quarantine storage check' } });
  expect(token.ok()).toBe(true);
  const enrollment = await page.request.post('/api/v1/agents/enroll', {
    data: { token: (await token.json()).token, hostname, agent_version: version, os: 'Windows 11' },
  });
  expect(enrollment.ok()).toBe(true);
  const identity = await enrollment.json();
  try {
    const mib = 1024 * 1024;
    const heartbeat = await page.request.post('/api/v1/agents/heartbeat', {
      headers: { Authorization: 'Bearer ' + identity.agent_token },
      data: {
        agent_version: version,
        quarantine_storage: { used_bytes: 3584 * mib, quota_bytes: 4096 * mib, disk_free_bytes: 2048 * mib, disk_reserve_bytes: 64 * mib },
      },
    });
    expect(heartbeat.ok()).toBe(true);

    await open(page, 'Оперативные тревоги');
    const label = 'Мало места для карантина';
    const title = `${label} · ${hostname}`;
    await choose(page.getByLabel('Тип тревоги'), label);
    await page.getByRole('button', { name: 'Проверить сейчас', exact: true }).click();
    const alertRow = page.getByRole('row').filter({ hasText: title });
    await expect(alertRow).toContainText('Высокий');
    await alertRow.click();

    const alert = page.getByRole('dialog', { name: title });
    await expect(alert.getByText('Свободно для карантина', { exact: true })).toBeVisible();
    await expect(alert.getByText('512.0 МиБ', { exact: true })).toBeVisible();
    await expect(alert.getByText('3584.0 МиБ / 4096.0 МиБ', { exact: true })).toBeVisible();
    await expect(alert.getByText('2048.0 МиБ', { exact: true })).toBeVisible();
    await expect(alert.getByText('64.0 МиБ', { exact: true })).toBeVisible();
    await expect(alert.getByText('Лимит карантина', { exact: true })).toBeVisible();
    await expect(alert.getByText('Последний отчёт агента', { exact: true })).toBeVisible();
    await expect(alert.getByText('Основание', { exact: true })).toHaveCount(0);
    await alert.getByRole('button', { name: 'Открыть карточку устройства' }).click();
    await expect(page.getByRole('dialog', { name: hostname })).toBeVisible();
  } finally {
    const removed = await page.request.post(`/api/v1/endpoints/${identity.endpoint_id}/unregister`, { data: { reason: 'Synthetic browser check completed' } });
    expect(removed.ok()).toBe(true);
  }
});
