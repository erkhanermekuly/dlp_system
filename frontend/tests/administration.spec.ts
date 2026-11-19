import { expect, test } from '@playwright/test';
import { capture, choose, chooseNth, expectNoHorizontalScroll, open, signIn, watchErrors } from './helpers';

test('administration: users with the one role, directories, media, integrations, agent, retention, diagnostics', async ({ page, request }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString();

  // A user: there is one role, the administrator (the information security officer); a change of access ends the sessions
  await open(page, 'Пользователи и роли');
  await page.getByRole('button', { name: 'Добавить пользователя' }).click();
  const create = page.getByRole('dialog');
  const username = 'ui-' + suffix;
  const staffPassword = 'Browser-Synthetic-Password-123!';
  await create.getByLabel('Имя').fill('Сотрудник ' + suffix);
  await create.getByLabel('Логин').fill(username);
  await create.getByLabel('Пароль').fill(staffPassword);
  await expect(create.getByText('Других ролей в системе нет')).toBeVisible();
  await expect(create.getByLabel('Основная роль')).toHaveCount(0);
  await create.getByRole('button', { name: 'Создать пользователя' }).click();
  const row = page.locator('tbody tr').filter({ hasText: username });
  await expect(row).toContainText('Администратор');
  await capture(page, 'users');

  await row.getByRole('button', { name: 'Изменить доступ' }).click();
  const access = page.getByRole('dialog');
  await access.getByLabel('Подразделение').fill('Отдел ИБ');
  await access.getByLabel('Основание изменения').fill('Проверка изменения ответственности в браузере');
  await access.getByRole('button', { name: 'Изменить права и отозвать сессии' }).click();
  await expect(row).toContainText('Отдел ИБ');
  const login = await request.post('/api/v1/auth/login', { data: { username, password: staffPassword } });
  expect(login.ok()).toBe(true);
  expect((await login.json()).roles).toEqual(['admin']);
  expect((await request.get('/api/v1/events')).status()).toBe(200);

  await page.getByRole('tab', { name: 'Роли и права' }).click();
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await expect(page.locator('tbody tr').first()).toContainText('Чтение журнала аудита');

  // Directories
  await open(page, 'Подразделения и группы');
  const groupName = 'Лаборатория-' + suffix;
  await page.getByLabel('Новая группа').fill(groupName);
  await page.getByRole('button', { name: 'Добавить группу' }).click();
  await expect(page.getByRole('cell', { name: groupName })).toBeVisible();

  // Removable media. Access on one computer comes first: a medium is opened without a request and closed again
  await open(page, 'Съёмные носители');
  await expect(page.getByRole('heading', { name: 'Запросы с компьютеров' })).toBeVisible();
  await page.getByRole('button', { name: 'Открыть без запроса' }).click();
  const grant = page.getByRole('dialog', { name: 'Открыть носитель на компьютере' });
  const opened = 'UI-STICK-' + suffix;
  await grant.getByLabel('Серийный номер носителя').fill(opened);
  await chooseNth(grant.getByLabel('Компьютер'), 0);
  await grant.getByLabel('Для чего открывается').fill('Синтетический доступ браузерного сценария');
  await grant.getByRole('button', { name: 'Открыть доступ' }).click();
  const openedRow = page.locator('tbody tr').filter({ hasText: opened });
  await expect(openedRow).toContainText('Открыт');
  await capture(page, 'media-access');
  await openedRow.getByRole('button', { name: 'Закрыть доступ' }).click();
  await expect(openedRow).toContainText('Закрыт досрочно');

  // The trusted list: trust, revoke, the other tabs open
  await page.getByRole('tab', { name: 'Доверенные' }).click();
  await page.getByRole('button', { name: 'Добавить разрешение' }).click();
  const trust = page.getByRole('dialog');
  const serial = 'UI-USB-' + suffix;
  await trust.getByLabel('Серийный номер').fill(serial);
  await trust.getByLabel('Название носителя').fill('Браузерный тест USB');
  await trust.getByLabel('Группа устройств').fill(groupName);
  const future = new Date(Date.now() + 86_400_000);
  future.setMinutes(future.getMinutes() - future.getTimezoneOffset());
  await trust.getByLabel('Разрешён до').fill(future.toISOString().slice(0, 16));
  await trust.getByLabel('Основание').fill('Синтетическое разрешение браузерного сценария');
  await trust.getByRole('button', { name: 'Сохранить разрешение' }).click();
  const medium = page.locator('tbody tr').filter({ hasText: serial });
  await expect(medium).toContainText('группа ' + groupName);
  await medium.getByRole('button', { name: 'Отозвать' }).click();
  await expect(medium).toContainText('Отозван');
  await page.getByRole('tab', { name: 'Обнаруженные' }).click();
  await expect(page.getByRole('heading', { name: 'Обнаруженные съёмные носители' })).toBeVisible();
  await page.getByRole('tab', { name: 'Согласования' }).click();
  await expect(page.getByRole('heading', { name: 'Запросы временного разрешения' })).toBeVisible();

  // Integration token is shown once
  await open(page, 'Интеграции');
  await page.getByRole('button', { name: 'Подключить источник' }).click();
  const source = page.getByRole('dialog');
  await source.getByLabel('Название').fill('UI proxy ' + suffix);
  await choose(source.getByLabel('Канал'), 'Веб / прокси');
  await chooseNth(source.getByLabel('Устройство, от имени которого принимаются события'), 1);
  await source.getByRole('button', { name: 'Выдать токен' }).click();
  await expect(page.getByRole('dialog').locator('code')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Отмена' }).click();
  await expect(page.locator('tbody tr').filter({ hasText: 'UI proxy ' + suffix })).toContainText('Включён');

  // A recipient outside: a SIEM over syslog (UDP to the discard port of this machine), checked and removed
  await page.getByRole('button', { name: 'Добавить получателя' }).click();
  const recipient = page.getByRole('dialog', { name: 'Новый получатель' });
  await recipient.getByLabel('Название').fill('SIEM ' + suffix);
  await recipient.getByLabel('Адрес').fill('127.0.0.1:9');
  await choose(recipient.getByLabel('Протокол'), 'UDP');
  await recipient.getByRole('checkbox', { name: 'Журнал аудита' }).check();
  await capture(page, 'outbound-new');
  await recipient.getByRole('button', { name: 'Добавить' }).click();
  const siem = page.locator('tbody tr').filter({ hasText: 'SIEM ' + suffix });
  await expect(siem).toContainText('127.0.0.1:9 · UDP · CEF');
  await siem.getByRole('button', { name: 'Проверить связь' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Проверочное сообщение доставлено' })).toBeVisible();
  await siem.getByRole('button', { name: 'Удалить' }).click();
  await expect(siem).toHaveCount(0);

  // The university directory: saved, the password never comes back, an unreachable controller is reported
  await open(page, 'Каталог (AD/LDAP)');
  await page.getByLabel('Адрес контроллера').fill('ldaps://127.0.0.1:1');
  await page.getByLabel('Служебная учётная запись').fill('svc.dlp@kaztbu.local');
  await page.getByLabel('Пароль служебной учётной записи').fill('Browser-Bind-Password-1!');
  await page.getByLabel('База поиска').fill('DC=kaztbu,DC=local');
  await page.getByLabel('Группа администраторов DLP').fill('CN=DLP-Admins,CN=Users,DC=kaztbu,DC=local');
  await page.getByRole('button', { name: 'Сохранить' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Настройки каталога сохранены' })).toBeVisible();
  await expect(page.getByText('Сохранён; оставьте пустым, чтобы не менять')).toBeVisible();
  await expect(page.getByLabel('Пароль служебной учётной записи')).toHaveValue('');
  await expect(page.getByRole('button', { name: 'Сверить сейчас' })).toBeDisabled();
  await page.getByRole('button', { name: 'Проверить подключение' }).click();
  await expect(page.locator('.ant-notification-notice-error')).toBeVisible({ timeout: 30_000 });
  await capture(page, 'directory');

  // Agent versions and enforcement tests
  await open(page, 'Агент');
  await expect(page.locator('tbody tr').filter({ hasText: 'Целевая' })).toHaveCount(1);
  await expect(page.locator('tbody tr').filter({ hasText: 'v0.0.9' })).toContainText('Устарела');
  await page.getByRole('tab', { name: 'Испытания Block' }).click();
  await expect(page.getByLabel('Механизм')).toBeVisible();
  await capture(page, 'agent-tests');

  // Retention and diagnostics
  await open(page, 'Хранение данных');
  await expect(page.getByRole('heading', { name: 'Кандидаты на удаление' })).toBeVisible();
  await page.getByRole('button', { name: 'Удалить просроченные записи…' }).click();
  await expect(page.getByRole('dialog').getByLabel('Подтверждение')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Отмена' }).click();
  await open(page, 'Диагностика');
  await expect(page.getByText('Подписи проверены', { exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Почтовые предупреждения' })).toBeVisible();
  await capture(page, 'diagnostics');

  // Own account
  await page.getByRole('button', { name: /^Учётная запись/ }).click();
  await page.getByRole('menuitem', { name: 'Профиль и безопасность' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Профиль и безопасность' })).toBeVisible();
  await expect(page.getByText('Текущая сессия', { exact: true })).toBeVisible();

  expect(errors).toEqual([]);
});

test('retention: the screen recordings of all three kinds are shown with their periods, the period of live recordings is changed there', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Хранение данных');
  const recordings = page.locator('.dlp-panel').filter({ has: page.getByRole('heading', { name: 'Записи экрана' }) });
  const kind = (title: string) => recordings.locator('tbody tr').filter({ hasText: title });
  await expect(kind('Записи трансляций')).toContainText('180 дн. от начала записи');
  await expect(kind('Особый контроль')).toContainText('30 дн. после снятия контроля');
  await expect(kind('Сеансы на серверах')).toContainText('после окончания сеанса');
  await expect(kind('Сеансы на серверах')).toContainText('«Сеансы на серверах» → «Настройки»');
  // The demo has a recorded viewing of DEMO-PC-005 and recordings of special control.
  await expect(kind('Записи трансляций').locator('td').nth(1)).not.toHaveText('0');
  await expect(kind('Особый контроль').locator('td').nth(1)).not.toHaveText('0');
  await capture(page, 'retention-recordings');
  await expectNoHorizontalScroll(page);

  // The period of live recordings is set here; the page of live control says the new one.
  const period = page.getByLabel('Записи трансляций («Контроль»), дней');
  await period.fill('200');
  await page.getByRole('button', { name: 'Сохранить сроки' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Сроки хранения сохранены' })).toBeVisible();
  await expect(kind('Записи трансляций')).toContainText('200 дн. от начала записи');
  // «Смотреть» opens the recordings themselves: the tab «Записи» of «Контроль», where each one is played.
  await kind('Записи трансляций').getByRole('button', { name: 'Смотреть' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Контроль', exact: true })).toBeVisible();
  await expect(page.getByRole('tab', { name: 'Записи' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByText(/дней от начала записи, затем удаляются автоматически/)).toContainText('200');
  const demo = page.locator('tbody tr').filter({ hasText: 'DEMO-PC-005' });
  await demo.first().getByRole('button', { name: 'Смотреть' }).click();
  await expect(page.getByRole('dialog').filter({ hasText: 'Запись экрана DEMO-PC-005' })).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Закрыть' }).click();

  // The recordings of special control are under each order (all orders, also the ended ones, are listed).
  await open(page, 'Хранение данных');
  await kind('Особый контроль').getByRole('button', { name: 'Смотреть' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Особый контроль', exact: true })).toBeVisible();
  await expect(page.getByRole('group', { name: 'Вид реестра' }).getByRole('button', { name: /^Все/ })).toHaveAttribute('aria-pressed', 'true');
  await open(page, 'Хранение данных');
  await kind('Сеансы на серверах').getByRole('button', { name: 'Смотреть' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Сеансы на серверах', exact: true })).toBeVisible();

  // Back to the period of the demo.
  await open(page, 'Хранение данных');
  await page.getByLabel('Записи трансляций («Контроль»), дней').fill('180');
  await page.getByRole('button', { name: 'Сохранить сроки' }).click();
  await expect(kind('Записи трансляций')).toContainText('180 дн. от начала записи');
  expect(errors).toEqual([]);
});
