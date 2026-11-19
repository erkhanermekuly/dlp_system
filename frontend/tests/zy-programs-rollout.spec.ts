import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { capture, choose, expectChosen, open, signIn, watchErrors } from './helpers';

/**
 * Programs and desktop messengers, tokens for mass installation and the registry status «Агент удалён или
 * остановлен». The file runs late (zy): it registers a computer and publishes a policy, and the other scenarios
 * assert exact lists of devices, policies and alerts.
 */
test('programs and messengers, a deployment token and a stopped agent', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString().slice(-6);
  const department = 'Приёмная ' + suffix;
  const group = 'Пилот ' + suffix;
  const hostname = 'GPO-' + suffix;
  const notice = (text: string) => page.locator('.ant-notification-notice').filter({ hasText: text });

  // The overview counts the computer whose agent was removed apart from those that are merely off, and leads to it
  await page.getByRole('button', { name: /Агент удалён или остановлен/ }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Устройства', exact: true })).toBeVisible();
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await expect(page.locator('tbody tr').first()).toContainText('DEMO-PC-024');
  await expect(page.locator('tbody tr').first()).toContainText('Агент удалён или остановлен');
  await page.locator('tbody tr').first().click();
  const stopped = page.getByRole('dialog');
  await expect(stopped.getByText('Агент остановлен или удалён с разрешения', { exact: true })).toBeVisible();
  await expect(stopped.getByText(/· удаление агента$/)).toBeVisible();
  await capture(page, 'device-agent-stopped');
  await stopped.getByRole('button', { name: 'Закрыть' }).click();
  await page.getByRole('group', { name: 'Статус устройства' }).getByRole('button', { name: /^Все/ }).click();

  // A deployment token: fifty computers within two days; it is shown once
  await page.getByRole('button', { name: 'Подключить устройство' }).click();
  const enroll = page.getByRole('dialog', { name: 'Подключить устройство' });
  await enroll.getByLabel('Подразделение').fill(department);
  await enroll.getByLabel('Группа устройств').fill(group);
  await choose(enroll.getByLabel('Вид токена'), 'Для раскатки через групповую политику');
  await enroll.getByLabel('Сколько компьютеров').fill('50');
  await enroll.getByLabel('Срок действия, часов').fill('48');
  await capture(page, 'deployment-token');
  await enroll.getByRole('button', { name: 'Создать токен регистрации' }).click();
  const issued = page.getByRole('dialog', { name: 'Токен регистрации' });
  await expect(issued.getByText(/Токен регистрирует до 50 компьютеров/)).toBeVisible();
  const token = (await issued.locator('.dlp-secret').innerText()).trim();
  await issued.getByRole('button', { name: 'Отмена' }).click();
  // A station of the rollout registers with it, without anybody at it
  const registration = await page.request.post('/api/v1/agents/enroll', { data: { token, hostname, agent_version: '0.9.0' } });
  expect(registration.status()).toBe(201);
  const agent = { Authorization: 'Bearer ' + (await registration.json()).agent_token };
  await page.getByRole('button', { name: 'Подключить устройство' }).click();
  const tokenRow = enroll.locator('.dlp-actions').filter({ hasText: department });
  await expect(tokenRow).toContainText(group);
  await expect(tokenRow).toContainText('для раскатки: осталось 49 из 50');
  await enroll.getByRole('button', { name: 'Отмена' }).click();

  // A policy of the channel «Программы и мессенджеры»: a messenger of the list and another program by its file
  await open(page, 'Политики');
  await page.getByRole('button', { name: 'Создать политику' }).click();
  const editor = page.getByRole('dialog');
  const policyName = 'Мессенджеры ' + suffix;
  await editor.getByLabel('Название').fill(policyName);
  await choose(editor.getByLabel('Канал'), 'Программы и мессенджеры');
  await expectChosen(editor.getByLabel('Условие'), 'Программы из списка');
  const programs = editor.getByLabel('Программы', { exact: true });
  await choose(programs, 'Telegram');
  await programs.fill('AnyDesk.exe');
  await programs.press('Enter');
  await editor.getByLabel('Название').click();
  await choose(editor.getByLabel('Режим'), 'Block — запрет (носители: карантин; браузер: расширение; программы: закрытие; USB: после испытания)');
  await editor.getByLabel('Подразделение').fill(department);
  await expect(editor.getByText(/Block для программ/)).toBeVisible();
  await editor.getByRole('button', { name: 'Тестировать' }).click();
  await expect(editor.getByText('Правило сработало', { exact: true })).toBeVisible();
  await capture(page, 'policy-programs');
  await editor.getByRole('button', { name: 'Сохранить черновик' }).click();
  await expect(page.getByRole('dialog').getByText('черновик v1')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Подтвердить проверку этой версии' }).click();
  await expect(notice('Версия согласована')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Опубликовать', exact: true }).click();
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(policyName);
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await expect(page.locator('tbody tr').first()).toContainText('Программы и мессенджеры');
  await expect(page.locator('tbody tr').first()).toContainText('BLOCK');
  await expect(page.locator('tbody tr').first()).toContainText('действует v1');
  const policy = ((await (await page.request.get('/api/v1/policies')).json()) as Array<{ id: string; name: string; value: string }>).find((item) => item.name === policyName)!;
  expect(policy.value).toBe('telegram,anydesk.exe');

  // The agent of the station closes Telegram and says so: the event and its incident tell it in plain words
  const launch = await page.request.post('/api/v1/agents/events:batch', {
    headers: agent,
    data: {
      events: [
        {
          event_id: randomUUID(),
          event_type: 'app.launch_blocked',
          occurred_at: new Date().toISOString(),
          username: 'LAB\\student',
          details: {
            application: 'telegram',
            program: 'Telegram.exe',
            path: 'C:\\Users\\student\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe',
            product: 'Telegram Desktop',
            company: 'Telegram FZ-LLC',
            pid: 4321,
            enforcement_status: 'terminated',
            enforcement_mechanism: 'agent.process.terminate',
            blocked_by: [{ policy_id: policy.id, version: 1 }],
          },
        },
      ],
    },
  });
  expect(launch.ok()).toBe(true);
  await open(page, 'События');
  await page.getByRole('group', { name: 'Канал' }).getByRole('button', { name: 'Программы' }).click();
  const event = page.locator('tbody tr').first();
  await expect(event).toContainText('Запуск программы заблокирован');
  await expect(event).toContainText('Telegram');
  await expect(event).toContainText('Заблокировано');
  await event.click();
  const details = page.getByRole('dialog');
  await expect(details.getByText('Программа закрыта', { exact: true })).toBeVisible();
  await expect(details.getByText('Telegram FZ-LLC', { exact: true })).toBeVisible();
  await capture(page, 'event-program-blocked');
  await details.getByRole('button', { name: 'Закрыть' }).click();
  await open(page, 'Инциденты');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(policyName);
  await page.locator('tbody tr').first().click();
  await expect(page.getByRole('dialog').getByText(/Что сделал агент: Программа закрыта/)).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Закрыть' }).click();

  // The ready-made ban on desktop messengers is not part of the set: it is added on request, as a draft
  await open(page, 'Политики');
  await page.getByRole('button', { name: 'Готовые политики' }).click();
  const ready = page.getByRole('dialog', { name: 'Готовые политики' });
  await expect(ready.getByText('Дополнительная', { exact: true })).toBeVisible();
  await ready.getByRole('button', { name: 'Добавить черновиком' }).click();
  await expect(notice('Добавлена черновиком')).toBeVisible();
  await expect(ready.getByRole('button', { name: 'Добавить черновиком' })).toHaveCount(0);
  await ready.getByRole('button', { name: 'Закрыть' }).first().click();
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('Запрет настольных мессенджеров');
  await expect(page.locator('tbody tr').first()).toContainText('черновик v1');

  // The station is in the registry; the token is revoked when the rollout is over
  await open(page, 'Устройства');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(hostname);
  await expect(page.locator('tbody tr').first()).toContainText(hostname);
  await page.getByRole('button', { name: 'Подключить устройство' }).click();
  await tokenRow.getByRole('button', { name: 'Отозвать' }).click();
  await expect(notice('Токен отозван')).toBeVisible();
  await expect(tokenRow).toHaveCount(0);
  const late = await page.request.post('/api/v1/agents/enroll', { data: { token, hostname: hostname + '-LATE' } });
  expect(late.status()).toBe(401);

  expect(errors).toEqual([]);
});
