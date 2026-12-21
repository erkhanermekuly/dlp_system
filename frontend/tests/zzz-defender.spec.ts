import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { open, signIn } from './helpers';

test('Defender events distinguish detection, quarantine, removal and failed remediation', async ({ page }) => {
  await signIn(page);
  const hostname = 'DEFENDER-TEST-' + randomUUID().slice(0, 8);
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Synthetic Defender fixture' } });
  expect(token.ok()).toBe(true);
  const registration = await page.request.post('/api/v1/agents/enroll', {
    data: { token: (await token.json()).token, hostname, os: 'Windows 11', agent_version: '0.9.18' },
  });
  expect(registration.status()).toBe(201);
  const headers = { Authorization: 'Bearer ' + (await registration.json()).agent_token };
  const heartbeat = await page.request.post('/api/v1/agents/heartbeat', {
    headers,
    data: { agent_version: '0.9.18', os: 'Windows 11', capabilities: ['defender.events', 'defender.events_live'] },
  });
  expect(heartbeat.ok()).toBe(true);

  const detectionId = randomUUID();
  const threatName = 'Ransom:Win32/ConsoleFixture';
  const reported = await page.request.post('/api/v1/agents/events:batch', {
    headers,
    data: {
      events: [
        { windows_event_id: 1116 },
        { windows_event_id: 1117, action_id: 2, error_code: '0x00000000' },
        { windows_event_id: 1117, action_id: 3, error_code: '0x00000000' },
        { windows_event_id: 1118, action_id: 2, error_code: '0x80508023' },
      ].map((details) => ({
        event_id: randomUUID(),
        event_type: 'defender.threat',
        occurred_at: new Date().toISOString(),
        details: { ...details, detection_id: detectionId, threat_id: '999999', threat_name: threatName, category: 'Ransomware', severity_id: 5 },
      })),
    },
  });
  expect(reported.ok()).toBe(true);

  await open(page, 'События');
  await page.getByRole('group', { name: 'Канал' }).getByRole('button', { name: 'Microsoft Defender', exact: true }).click();
  const events = page.getByRole('table', { name: 'События' });
  await expect(events.locator('tbody tr')).toHaveCount(4);
  for (const state of ['Угроза обнаружена', 'Угроза помещена в карантин', 'Угроза удалена', 'Не удалось устранить угрозу']) {
    await expect(events.getByText(state, { exact: true })).toBeVisible();
  }
  await events.getByRole('row').filter({ hasText: 'Не удалось устранить угрозу' }).click();
  const event = page.getByRole('dialog');
  await expect(event.getByText(threatName, { exact: true })).toBeVisible();
  await expect(event.getByText('Программа-вымогатель', { exact: true })).toBeVisible();
  await expect(event.getByText(detectionId, { exact: true })).toBeVisible();
  await expect(event.getByText('0x80508023', { exact: true })).toBeVisible();
  await expect(event.getByText('Сработавшие политики', { exact: true })).toHaveCount(0);
  await event.getByRole('button', { name: 'Закрыть' }).click();

  await open(page, 'Инциденты');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(threatName);
  await page.getByRole('table', { name: 'Инциденты' }).getByRole('row').filter({ hasText: threatName }).click();
  const incident = page.getByRole('dialog');
  await expect(incident.getByText('Угроза удалена', { exact: true })).toBeVisible();
  await expect(incident.getByText('Не удалось устранить угрозу', { exact: true })).toBeVisible();
  await incident.getByRole('button', { name: 'Закрыть' }).click();

  await open(page, 'Устройства');
  await page.getByPlaceholder('Имя компьютера').fill(hostname);
  await page.getByRole('table', { name: 'Устройства' }).getByRole('row').filter({ hasText: hostname }).click();
  const device = page.getByRole('dialog');
  await expect(device.getByText('Журнал Microsoft Defender', { exact: true })).toBeVisible();
  await expect(device.getByText('Доступен', { exact: true })).toBeVisible();
  await expect(device.getByText('Не подтверждена', { exact: true })).toBeVisible();
});

test('Suspected ransomware and a Defender folder write block have distinct results', async ({ page }) => {
  await signIn(page);
  const hostname = 'RANSOM-FIXTURE-' + randomUUID().slice(0, 8);
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Synthetic security fixture' } });
  expect(token.ok()).toBe(true);
  const registration = await page.request.post('/api/v1/agents/enroll', {
    data: { token: (await token.json()).token, hostname, os: 'Windows 11', agent_version: '0.9.19' },
  });
  expect(registration.status()).toBe(201);
  const headers = { Authorization: 'Bearer ' + (await registration.json()).agent_token };
  const capabilities = ['defender.events', 'defender.events_live', 'defender.cfa_block', 'ransomware.behavior', 'ransomware.behavior_live'];
  const heartbeat = await page.request.post('/api/v1/agents/heartbeat', {
    headers,
    data: { agent_version: '0.9.19', os: 'Windows 11', capabilities },
  });
  expect(heartbeat.ok()).toBe(true);

  const processName = 'console-observation-fixture.exe';
  const reported = await page.request.post('/api/v1/agents/events:batch', {
    headers,
    data: {
      events: [
        {
          event_type: 'ransomware.suspected',
          details: { episode_id: randomUUID(), process: processName, affected_files: 24, affected_folders: 4, renamed_files: 18, rewritten_files: 6, observation_seconds: 22 },
        },
        { event_type: 'defender.folder_access', details: { process: processName, windows_event_id: 1123 } },
      ].map((event) => ({ ...event, event_id: randomUUID(), occurred_at: new Date().toISOString() })),
    },
  });
  expect(reported.ok()).toBe(true);

  await open(page, 'События');
  const channels = page.getByRole('group', { name: 'Канал' });
  const events = page.getByRole('table', { name: 'События' });
  const row = events.getByRole('row').filter({ hasText: hostname });
  await channels.getByRole('button', { name: 'Подозрение на шифрование', exact: true }).click();
  // Until the filtered list arrives, the table still shows both events of this computer.
  await expect(row).toHaveCount(1);
  await expect(row.getByText('Возможный шифровальщик', { exact: true })).toBeVisible();
  await row.click();
  const sheet = page.getByRole('dialog');
  await expect(sheet.getByText('Затронуто файлов', { exact: true })).toBeVisible();
  await expect(sheet.getByText('Перезаписано файлов', { exact: true })).toBeVisible();
  await expect(sheet.getByText('Сработавшие политики', { exact: true })).toHaveCount(0);
  await sheet.getByRole('button', { name: 'Закрыть' }).click();

  await channels.getByRole('button', { name: 'Microsoft Defender', exact: true }).click();
  await expect(row.getByText('Запись в папку заблокирована', { exact: true })).toBeVisible();
  await expect(row).toHaveCount(1);
  await row.click();
  await expect(sheet.getByText('Код события Windows', { exact: true })).toBeVisible();
  await expect(sheet.getByText('1123', { exact: true })).toBeVisible();
  await sheet.getByRole('button', { name: 'Закрыть' }).click();

  await open(page, 'Инциденты');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('Признаки массового шифрования');
  await page.getByRole('table', { name: 'Инциденты' }).getByRole('row').filter({ hasText: hostname }).click();
  await expect(sheet.getByText('Возможный шифровальщик', { exact: true })).toBeVisible();
  await expect(sheet.getByText('Запись в папку заблокирована', { exact: true })).toHaveCount(0);
});
