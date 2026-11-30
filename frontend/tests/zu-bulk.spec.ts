import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

/**
 * Mass export (owner, 30.11.2026: «ещё должна быть массовая выгрузка. И кто сделал его. Данные не должны уйти»): the
 * officer sets how many files within how many minutes are one and on which channels; an export a synthetic agent tells
 * of is listed with the person who did it, the computer, where the files went and what was done, and leads to its
 * incident. The file runs late (zu): it registers a computer, and other scenarios assert exact lists of devices.
 */
test('mass export: the rule is set, an export is listed with the person who did it and leads to its incident', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString().slice(-6);
  const hostname = 'BULK-' + suffix;
  const person = 'KAZTBU\\aigerim.' + suffix;

  await open(page, 'Массовая выгрузка');
  await expect(page.getByText('Файлов: 20 за 10 мин — выгрузка останавливается. Каналы: Съёмный носитель, Браузер.')).toBeVisible();

  // The rule: fifteen files, the folders of cloud drives counted too.
  await page.getByRole('tab', { name: 'Правило' }).click();
  await page.getByLabel('Файлов, не меньше').fill('15');
  await page.getByLabel('Папки облачных дисков на компьютере: OneDrive, Google Диск, Яндекс Диск, Dropbox').check();
  await page.getByRole('button', { name: 'Сохранить правило' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Правило сохранено' })).toBeVisible();
  const rule = await (await page.request.get('/api/v1/settings/bulk-export')).json();
  expect([rule.files, rule.channels]).toEqual([15, ['usb', 'web', 'cloud']]);
  await capture(page, 'bulk-rule');

  // A synthetic agent stopped an export to a flash drive: twenty-one files, all taken back.
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Выгрузка ' + suffix } });
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname, agent_version: '0.9.11' } });
  expect(enrollment.ok()).toBe(true);
  const agent = { Authorization: 'Bearer ' + (await enrollment.json()).agent_token };
  expect((await page.request.post('/api/v1/agents/heartbeat', { headers: agent, data: { username: person, capabilities: ['usb.audit', 'file.quarantine', 'bulk.export'] } })).ok()).toBe(true);
  const names = Array.from({ length: 21 }, (_, n) => `ведомость-${n}.xlsx`);
  const now = new Date().toISOString();
  const exported = {
    event_id: randomUUID(),
    event_type: 'bulk.export',
    occurred_at: now,
    username: person,
    details: { channel: 'usb', files: 21, limit: 15, minutes: 10, action: 'block', names, size: 21 * 20480, place: 'STICK-' + suffix + ' Kingston', serial: 'STICK-' + suffix,
      removable: true, first_at: now, last_at: now, taken_back: 21, enforcement_status: 'blocked', enforcement_mechanism: 'agent.bulk' },
  };
  const sent = await page.request.post('/api/v1/agents/events:batch', { headers: agent, data: { events: [exported] } });
  expect(sent.ok()).toBe(true);

  await page.getByRole('tab', { name: 'Обнаруженные' }).click();
  const list = page.getByRole('table', { name: 'Массовые выгрузки' });
  const row = list.locator('tbody tr').filter({ hasText: hostname });
  await expect(row).toContainText(person);
  await expect(row).toContainText('Съёмный носитель');
  await expect(row).toContainText('STICK-' + suffix);
  await expect(row).toContainText('Остановлена');
  await expect(row).toContainText('в карантине: 21');
  await capture(page, 'bulk-found');

  // The card names every file; the incident is the person's, opened from the list.
  await row.click();
  const card = page.getByRole('dialog', { name: 'Массовая выгрузка на съёмный носитель: 21 файл за 10 мин' });
  await expect(card.getByText('ведомость-20.xlsx')).toBeVisible();
  await expect(card.getByText('21 за 10 мин (порог — 15)')).toBeVisible();
  await card.getByRole('link', { name: /^INC-/ }).click();
  const incident = page.getByRole('dialog').filter({ hasText: 'Массовая выгрузка на съёмный носитель' });
  await expect(incident.getByText('Критический').first()).toBeVisible();
  await expect(incident.getByText(person.split('\\')[1].toLowerCase()).first()).toBeVisible();
  await expect(incident.getByText('Заблокировано').first()).toBeVisible();
  await capture(page, 'bulk-incident');
  await incident.getByRole('button', { name: 'Закрыть' }).click();

  // The change of the rule is in the audit log.
  await page.request.put('/api/v1/settings/bulk-export', { data: { ...rule, files: 20, channels: ['usb', 'web'] } });
  await open(page, 'Журнал аудита');
  await expect(page.getByText('Изменено правило массовой выгрузки').first()).toBeVisible();
  expect(errors).toEqual([]);
});
