import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { capture, choose, open, signIn, watchErrors } from './helpers';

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
  await expect(page.getByRole('heading', { name: 'Центр уведомлений' })).toBeVisible();

  // The bell: the request for a medium leads to where it is decided, and asks nothing of the notifications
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
  // The confirmation says that the agent on the computer is not removed by it.
  await expect(revoke).toContainText('Сам агент на компьютере не удаляется');
  await revoke.getByLabel('Основание').fill('Браузерный сценарий: синтетический компьютер');
  await revoke.getByRole('button', { name: 'Отозвать регистрацию' }).click();
  await expect(device).toContainText('Не зарегистрирован');
  await expect(device.getByText('Был на связи недавно', { exact: true })).toBeVisible();
  // The card of the revoked computer says what goes on with the agent left installed there.
  const deviceCard = page.getByRole('dialog', { name: hostname });
  await expect(deviceCard.getByText('Регистрация отозвана: сервер не принимает этот агент')).toBeVisible();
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
