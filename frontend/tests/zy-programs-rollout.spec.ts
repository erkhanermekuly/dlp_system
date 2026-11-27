import { randomUUID } from 'node:crypto';
import { expect, test } from '@playwright/test';
import { capture, choose, expectChosen, open, signIn, signedRelease, watchErrors } from './helpers';

/**
 * Programs and desktop messengers, tokens for mass installation, the rollout of agent updates by stages and the
 * registry status «Агент удалён или остановлен». The file runs late (zy): it registers a computer, publishes a
 * policy and uploads a release, and the other scenarios assert exact lists of devices, policies and alerts.
 */
test('programs and messengers, a deployment token, a staged rollout that stops itself, and a stopped agent', async ({ page }) => {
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
  const computers = page.getByRole('table', { name: 'Устройства' });
  await expect(computers.locator('tbody tr')).toHaveCount(1);
  await expect(computers.locator('tbody tr').first()).toContainText('DEMO-PC-024');
  await expect(computers.locator('tbody tr').first()).toContainText('Агент удалён или остановлен');
  await computers.locator('tbody tr').first().click();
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
  // What was added and has no agent yet is on the page at once: where it will belong, how many computers the token
  // still registers
  const waiting = page.locator('section.dlp-panel').filter({ hasText: 'Ждут установки агента' });
  const tokenRow = waiting.locator('tbody tr').filter({ hasText: department });
  await expect(tokenRow).toContainText(group);
  await expect(tokenRow).toContainText('Ждёт установки агента');
  await expect(tokenRow).toContainText('для раскатки: осталось 50 из 50');
  await capture(page, 'devices-waiting');
  // A station of the rollout registers with it, without anybody at it
  const registration = await page.request.post('/api/v1/agents/enroll', { data: { token, hostname, agent_version: '0.9.0' } });
  expect(registration.status()).toBe(201);
  const agent = { Authorization: 'Bearer ' + (await registration.json()).agent_token };
  await page.getByRole('button', { name: 'Обновить' }).click();
  await expect(tokenRow).toContainText('для раскатки: осталось 49 из 50');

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
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await page.locator('tbody tr').first().click();
  await expect(page.getByRole('dialog').getByText(/Что сделал агент: Программа закрыта/)).toBeVisible();
  // IN-06: marked as a false positive, the incident offers an exception in its rule, made a draft of the rule
  const card = page.getByRole('dialog');
  await choose(card.getByLabel('Статус'), 'Ложное срабатывание');
  await card.getByLabel('Комментарий').fill('Служебная переписка, утечки нет');
  await card.getByRole('button', { name: 'Сохранить запись' }).click();
  const exception = page.getByRole('dialog', { name: 'Исключение в правило «' + policyName + '»' });
  await expect(exception.getByLabel('Исключение')).toBeVisible();
  await exception.getByLabel('Исключение').fill('Telegram.exe');
  await exception.getByRole('button', { name: 'Создать черновик правила' }).click();
  await expect(notice('Создан черновик v2 правила с исключением')).toBeVisible();
  await expect(card.getByText(/Предложено исключение «Telegram.exe»/)).toBeVisible();
  await capture(page, 'false-positive-exception');
  await card.getByRole('button', { name: 'Закрыть' }).click();

  // The ready-made ban on desktop messengers is not part of the set: it is added on request, as a draft
  await open(page, 'Политики');
  await page.getByRole('button', { name: 'Готовые политики' }).click();
  const ready = page.getByRole('dialog', { name: 'Готовые политики' });
  const messengers = ready.getByRole('group', { name: 'Запрет настольных мессенджеров' });
  await expect(messengers.getByText('Дополнительная', { exact: true })).toBeVisible();
  // The ban on browsers the extension does not manage (WB-06) is offered the same way.
  await expect(ready.getByRole('group', { name: 'Запрет браузеров без расширения DLP' }).getByText('Дополнительная', { exact: true })).toBeVisible();
  await messengers.getByRole('button', { name: 'Добавить черновиком' }).click();
  await expect(notice('Добавлена черновиком')).toBeVisible();
  await expect(messengers.getByRole('button', { name: 'Добавить черновиком' })).toHaveCount(0);
  await ready.getByRole('button', { name: 'Закрыть' }).first().click();
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('Запрет настольных мессенджеров');
  await expect(page.locator('tbody tr').first()).toContainText('черновик v1');

  // A signed release goes to the pilot group first, and the rollout stops when the update fails there
  await open(page, 'Устройства');
  await page.getByRole('tab', { name: 'Обновления агента' }).click();
  const version = `9.${Number(suffix.slice(0, 3))}.${Number(suffix.slice(3))}`;
  const release = signedRelease(version);
  await page.getByLabel('Подписанный пакет: EXE или CAB').setInputFiles({ name: release.name, mimeType: 'application/octet-stream', buffer: release.package });
  await page.getByLabel('Манифест JSON').fill(release.manifest);
  await page.getByLabel('Подпись ECDSA, Base64').fill(release.signature);
  await page.getByRole('button', { name: 'Проверить и сохранить' }).click();
  await expect(notice('Релиз проверен и сохранён')).toBeVisible();
  // Versions and releases share the tab: the row is the one of the table of releases.
  const releases = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Подписанные релизы агента' }) });
  const row = releases.locator('tbody tr').filter({ hasText: 'v' + version });
  await expect(row).toContainText('Все компьютеры');
  await row.getByRole('button', { name: 'Область и порог…' }).click();
  const rollout = page.getByRole('dialog', { name: 'Раскатка релиза v' + version });
  await choose(rollout.getByLabel('Группы устройств этапа'), group);
  // A list of several choices stays open after a choice; a click on the title of the dialog closes it.
  await rollout.getByText('Раскатка релиза v' + version, { exact: true }).click();
  await expect(page.locator('.ant-select-dropdown:not(.ant-select-dropdown-hidden)')).toHaveCount(0);
  await rollout.getByLabel('Порог остановки, компьютеров').fill('1');
  await rollout.getByRole('button', { name: 'Сохранить' }).click();
  await expect(row).toContainText(group);
  await expect(row).toContainText('в области 1 · установлено 0 · сбой 0 · откат 0');
  await row.getByRole('button', { name: 'Начать выдачу' }).click();
  await expect(row).toContainText('Выдаётся');
  const offer = await (await page.request.get('/api/v1/agents/update', { headers: agent })).json();
  expect(offer.update.manifest_json).toContain(version);
  // The new version does not start on the station: its agent restores the previous one and reports it
  const said = 'Служба не запустилась, возвращена версия 0.9.0';
  expect((await page.request.post('/api/v1/agents/update-status', { headers: agent, data: { version, status: 'rolled_back', message: said } })).ok()).toBe(true);
  await page.getByRole('button', { name: 'Обновить' }).click();
  await expect(row).toContainText('Остановлена сервером');
  await expect(row).toContainText('в области 1 · установлено 0 · сбой 0 · откат 1');
  await capture(page, 'release-paused');
  await row.getByRole('button', { name: 'Область и порог…' }).click();
  await expect(rollout.getByText(hostname, { exact: true })).toBeVisible();
  await expect(rollout.getByText(new RegExp('новая версия не запустилась, возвращена прежняя.*' + said))).toBeVisible();
  await rollout.getByRole('button', { name: 'Отмена' }).click();
  // The officer is alarmed the way the other operational conditions alarm, and resumes the rollout
  expect((await page.request.post('/api/v1/operations/check')).ok()).toBe(true);
  await open(page, 'Оперативные тревоги');
  await choose(page.getByLabel('Тип тревоги'), 'Раскатка обновления остановлена');
  await expect(page.getByText('Раскатка обновления агента остановлена: версия ' + version, { exact: true })).toBeVisible();
  await open(page, 'Устройства');
  await page.getByRole('tab', { name: 'Обновления агента' }).click();
  await row.getByRole('button', { name: 'Возобновить выдачу' }).click();
  await expect(row).toContainText('Выдаётся');
  await expect(row).toContainText('откат 0');
  await row.getByRole('button', { name: 'Остановить выдачу' }).click();
  await expect(row).toContainText('Остановлена');

  // The card of the station says what became of the update; the token is revoked when the rollout is over
  await open(page, 'Устройства');
  await page.getByRole('tab', { name: 'Компьютеры' }).click();
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(hostname);
  await expect(computers.locator('tbody tr')).toHaveCount(1);
  await computers.locator('tbody tr').first().click();
  await expect(page.getByRole('dialog').getByText(new RegExp(version.replaceAll('.', '\\.') + ': новая версия не запустилась, возвращена прежняя'))).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Закрыть' }).click();
  await tokenRow.getByRole('button', { name: 'Отозвать' }).click();
  await expect(notice('Токен отозван')).toBeVisible();
  await expect(tokenRow).toHaveCount(0);
  const late = await page.request.post('/api/v1/agents/enroll', { data: { token, hostname: hostname + '-LATE' } });
  expect(late.status()).toBe(401);

  expect(errors).toEqual([]);
});
