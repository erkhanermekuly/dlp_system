import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

/**
 * The quarantine of the agents in «Съёмные носители»: a file taken off a medium is listed, the officer decides with a
 * reason to give it back, the decision waits for the agent and the list says what the agent did. The file runs late
 * (zx): it registers a computer, and other scenarios assert exact lists of devices.
 */
test('quarantine: a file taken off a medium is given back by a decision with a reason, and the list follows the agent', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString().slice(-6);
  const hostname = 'QUARANTINE-' + suffix;
  const notice = (text: string) => page.locator('.ant-notification-notice').filter({ hasText: text });

  // A synthetic agent that can give files back took two files off a medium.
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Карантин ' + suffix } });
  expect(token.ok()).toBe(true);
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname, agent_version: '0.9.10' } });
  expect(enrollment.ok()).toBe(true);
  const agent = { Authorization: 'Bearer ' + (await enrollment.json()).agent_token };
  const beat = await page.request.post('/api/v1/agents/heartbeat', { headers: agent, data: { username: 'LAB\\student', capabilities: ['usb.audit', 'file.quarantine', 'file.quarantine.release'] } });
  expect(beat.ok()).toBe(true);
  const [first, second] = [randomUUID().replaceAll('-', ''), randomUUID().replaceAll('-', '')];
  const taken = (id: string, name: string) => ({
    event_id: randomUUID(),
    event_type: 'file.inspected',
    occurred_at: new Date().toISOString(),
    username: 'LAB\\student',
    details: { path: 'E:\\' + name, size: 20480, sha256: 'a'.repeat(64), removable: true, serial: 'STICK-' + suffix, enforcement_status: 'quarantined', enforcement_mechanism: 'agent.removable.quarantine', quarantine_id: id },
  });
  const sent = await page.request.post('/api/v1/agents/events:batch', { headers: agent, data: { events: [taken(first, 'список группы.xlsx'), taken(second, 'ведомость.docx')] } });
  expect(sent.ok()).toBe(true);

  await open(page, 'Съёмные носители');
  await page.getByRole('tab', { name: 'Карантин' }).click();
  const files = page.getByRole('table', { name: 'Файлы в карантине' });
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(hostname);
  await expect(files.locator('tbody tr')).toHaveCount(2);
  const row = files.locator('tbody tr').filter({ hasText: 'список группы.xlsx' });
  await expect(row).toContainText(hostname);
  await expect(row).toContainText('STICK-' + suffix);
  await expect(row).toContainText('В карантине');
  await capture(page, 'quarantine');

  // The decision: the dialog names the file and needs a reason.
  await row.getByRole('button', { name: 'Вернуть файл…' }).click();
  const dialog = page.getByRole('dialog', { name: 'Вернуть файл на носитель' });
  await expect(dialog.getByText('E:\\список группы.xlsx', { exact: true })).toBeVisible();
  await dialog.getByLabel('Основание').fill('Ложное срабатывание: учебный список без персональных данных');
  // The dialog has grown to its place: the picture is taken of the dialog, not of its appearing.
  await expect(dialog).toHaveCSS('opacity', '1');
  await capture(page, 'quarantine-release');
  await dialog.getByRole('button', { name: 'Вернуть файл' }).click();
  await expect(notice('Решение принято')).toBeVisible();
  await expect(row).toHaveCount(0); // it left the view «В карантине»

  // It waits for the agent, and may be taken back meanwhile.
  const views = page.getByRole('group', { name: 'Вид карантина' });
  await views.getByRole('button', { name: /Ждут агента/ }).click();
  await expect(files.locator('tbody tr')).toHaveCount(1);
  await expect(row).toContainText('Возврат ждёт агента');
  await expect(row).toContainText('Ложное срабатывание: учебный список');
  await expect(row.getByRole('button', { name: 'Отменить возврат' })).toBeVisible();

  // The agent takes the decision with its policies, puts the file back and says so.
  const policy = await (await page.request.get('/api/v1/agents/policy', { headers: agent })).json();
  expect(policy.quarantine_releases).toHaveLength(1);
  expect(policy.quarantine_releases[0].quarantine_id).toBe(first);
  const answered = await page.request.post('/api/v1/agents/events:batch', {
    headers: agent,
    data: {
      events: [
        {
          event_id: randomUUID(),
          event_type: 'file.quarantine_released',
          occurred_at: new Date().toISOString(),
          details: { request_id: policy.quarantine_releases[0].id, quarantine_id: first, path: 'E:\\список группы.xlsx', enforcement_status: 'restored', enforcement_mechanism: 'agent.removable.quarantine' },
        },
      ],
    },
  });
  expect(answered.ok()).toBe(true);
  await views.getByRole('button', { name: /Возвращены/ }).click();
  await expect(files.locator('tbody tr')).toHaveCount(1);
  await expect(row).toContainText('Возвращён на носитель');
  await views.getByRole('button', { name: /^\d* ?В карантине/ }).click();
  await expect(files.locator('tbody tr')).toHaveCount(1);
  await expect(files.locator('tbody tr').first()).toContainText('ведомость.docx');

  // The decision and what the agent did are in the audit log, in words.
  await open(page, 'Журнал аудита');
  await expect(page.getByText('Файл возвращён из карантина на носитель').first()).toBeVisible();
  await expect(page.getByText('Решено вернуть файл из карантина').first()).toBeVisible();

  expect(errors).toEqual([]);
});
