import { expect, test } from '@playwright/test';
import { capture, choose, chooseNth, open, signIn, watchErrors } from './helpers';

test('administration: users with the one role, privileged accounts, external systems, media, agent tabs, the domain, audit integrity, retention', async ({ page, request }) => {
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
  // How strong the password looks is shown under the field (ASVS 2.1.8)
  await expect(create.getByText('Надёжный', { exact: true })).toBeVisible();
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
  const future = new Date(Date.now() + 86_400_000);
  future.setMinutes(future.getMinutes() - future.getTimezoneOffset());
  await trust.getByLabel('Разрешён до').fill(future.toISOString().slice(0, 16));
  await trust.getByLabel('Основание').fill('Синтетическое разрешение браузерного сценария');
  await trust.getByRole('button', { name: 'Сохранить разрешение' }).click();
  const medium = page.locator('tbody tr').filter({ hasText: serial });
  await expect(medium).toContainText('все подразделения');
  await medium.getByRole('button', { name: 'Отозвать' }).click();
  await expect(medium).toContainText('Отозван');
  await page.getByRole('tab', { name: 'Обнаруженные' }).click();
  await expect(page.getByRole('heading', { name: 'Обнаруженные съёмные носители' })).toBeVisible();
  await page.getByRole('tab', { name: 'Согласования' }).click();
  await expect(page.getByRole('heading', { name: 'Запросы временного разрешения' })).toBeVisible();

  // Privileged accounts (PV-01): entered by hand, removed with a reason
  await open(page, 'Пользователи и роли');
  await page.getByRole('tab', { name: 'Привилегированные' }).click();
  await page.getByRole('button', { name: 'Добавить учётную запись' }).click();
  const privileged = page.getByRole('dialog');
  await privileged.getByLabel('Учётная запись').fill(String.raw`KAZTBU\pv.` + suffix);
  await privileged.getByLabel('Кто это').fill('Администратор БД');
  await privileged.getByRole('button', { name: 'Добавить' }).click();
  const pvRow = page.locator('tbody tr').filter({ hasText: 'pv.' + suffix });
  await expect(pvRow).toContainText('внесена вручную');
  await capture(page, 'privileged');
  await pvRow.getByRole('button', { name: 'Исключить' }).click();
  await page.getByRole('dialog').getByLabel('Основание').fill('Проверка браузерного сценария');
  await page.getByRole('dialog').getByRole('button', { name: 'Исключить' }).click();
  await expect(pvRow).toHaveCount(0);

  // External systems: a log source whose token is shown once, a SIEM recipient checked and removed, API tokens
  await page.getByRole('tab', { name: 'Внешние системы' }).click();
  await page.getByRole('button', { name: 'Подключить источник' }).click();
  const source = page.getByRole('dialog');
  await source.getByLabel('Название').fill('UI proxy ' + suffix);
  await choose(source.getByLabel('Канал'), 'Веб / прокси');
  await chooseNth(source.getByLabel('Устройство, от имени которого принимаются события'), 1);
  await source.getByRole('button', { name: 'Выдать токен' }).click();
  await expect(page.getByRole('dialog').locator('code')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Отмена' }).click();
  await expect(page.locator('tbody tr').filter({ hasText: 'UI proxy ' + suffix })).toContainText('Включён');
  await page.getByRole('button', { name: 'Добавить получателя' }).click();
  const recipient = page.getByRole('dialog', { name: 'Новый получатель' });
  await recipient.getByLabel('Название').fill('SIEM ' + suffix);
  await recipient.getByLabel('Адрес').fill('127.0.0.1:9');
  await choose(recipient.getByLabel('Протокол'), 'UDP');
  await recipient.getByRole('checkbox', { name: 'Журнал аудита' }).check();
  await recipient.getByRole('button', { name: 'Добавить' }).click();
  const siem = page.locator('tbody tr').filter({ hasText: 'SIEM ' + suffix });
  await expect(siem).toContainText('127.0.0.1:9 · UDP · CEF');
  await siem.getByRole('button', { name: 'Проверить связь' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Проверочное сообщение доставлено' })).toBeVisible();
  await siem.getByRole('button', { name: 'Удалить' }).click();
  await expect(siem).toHaveCount(0);
  await expect(page.getByRole('heading', { name: 'Токены API внешних систем' })).toBeVisible();
  await capture(page, 'external-systems');

  // The agent on «Устройства»: versions and releases, USB enforcement tests, the uninstall password and mTLS
  await open(page, 'Устройства');
  await page.getByRole('tab', { name: 'Обновления агента' }).click();
  await expect(page.locator('tbody tr').filter({ hasText: 'Целевая' })).toHaveCount(1);
  await expect(page.locator('tbody tr').filter({ hasText: 'v0.0.9' })).toContainText('Устарела');
  await expect(page.getByRole('heading', { name: 'Подписанные релизы агента' })).toBeVisible();
  await page.getByRole('tab', { name: 'Испытания запрета USB' }).click();
  await expect(page.getByLabel('Механизм')).toBeVisible();
  await capture(page, 'agent-tests');
  await page.getByRole('tab', { name: 'Настройки агента' }).click();
  await expect(page.getByRole('heading', { name: 'Самозащита агента' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Взаимная проверка сертификатов (mTLS)' })).toBeVisible();
  // LC-05: without a licence the university's installation is not limited
  await page.getByRole('tab', { name: 'Лицензия' }).click();
  await expect(page.getByText(/Лицензия не установлена: число агентов и срок не ограничены/)).toBeVisible();
  await expect(page.getByText(/Ключ проверки лицензий не задан/)).toBeVisible();

  // The domain (DR-04, PV-01): saved, the password never comes back, an unreachable controller is reported; no domain login
  await page.getByRole('tab', { name: 'Каталог AD' }).click();
  await expect(page.getByLabel('Группа администраторов DLP')).toHaveCount(0);
  await page.getByLabel('Адрес контроллера').fill('ldaps://127.0.0.1:1');
  await page.getByLabel('Служебная учётная запись').fill('svc.dlp@kaztbu.local');
  await page.getByLabel('Пароль служебной учётной записи').fill('Browser-Bind-Password-1!');
  await page.getByLabel('База поиска').fill('DC=kaztbu,DC=local');
  await page.getByRole('button', { name: 'Сохранить' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Настройки каталога сохранены' })).toBeVisible();
  await expect(page.getByText('Сохранён; оставьте пустым, чтобы не менять')).toBeVisible();
  await expect(page.getByLabel('Пароль служебной учётной записи')).toHaveValue('');
  await page.getByRole('button', { name: 'Проверить подключение' }).click();
  await expect(page.locator('.ant-notification-notice-error')).toBeVisible({ timeout: 30_000 });
  await capture(page, 'directory');

  // The audit log: the chain is checked, a checkpoint is kept, the quarterly report on privileged roles (PV-05)
  await open(page, 'Журнал аудита');
  await page.getByRole('tab', { name: 'Целостность' }).click();
  await expect(page.getByText('Подписи проверены', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Скачать контрольную точку' })).toBeVisible();
  await page.getByRole('tab', { name: 'Отчёт о привилегированных ролях' }).click();
  await expect(page.getByRole('heading', { name: 'Отчёт о привилегированных ролях' })).toBeVisible();
  await page.getByRole('tab', { name: 'Обращения к базе' }).click();
  await expect(page.getByRole('heading', { name: 'Прямые обращения к базе в обход системы' })).toBeVisible();
  await page.getByRole('tab', { name: 'Аварийная учётная запись' }).click();
  await expect(page.getByRole('heading', { name: 'Кому сообщать' })).toBeVisible();
  await capture(page, 'audit-integrity');

  // Retention: the periods of the pilot by ТЗ 8.2 and the periods of the screen recordings
  await open(page, 'Хранение данных');
  await expect(page.getByRole('heading', { name: 'Кандидаты на удаление' })).toBeVisible();
  await expect(page.getByLabel('События, дней')).toHaveValue('365');
  await expect(page.getByLabel('Доказательства закрытых инцидентов, дней')).toHaveValue('90');
  await expect(page.getByLabel('Записи трансляций («Контроль»), дней')).toHaveValue('180');
  await expect(page.getByLabel('Записи особого контроля, дней')).toHaveValue('30');
  // DT-05: the processing of a person's data is restricted at their request, then the restriction is lifted
  await page.getByRole('button', { name: 'Ограничить обработку…' }).click();
  const restrict = page.getByRole('dialog');
  await restrict.getByLabel('Учётная запись человека').fill('dt.' + suffix);
  await restrict.getByLabel('Основание').fill('Заявление браузерного сценария');
  await restrict.getByRole('button', { name: 'Ограничить' }).click();
  const restricted = page.locator('tbody tr').filter({ hasText: 'dt.' + suffix });
  await expect(restricted).toContainText('действует');
  await restricted.getByRole('button', { name: 'Снять' }).click();
  await page.getByRole('dialog').getByLabel('Основание').fill('Заявление отозвано');
  await page.getByRole('dialog').getByRole('button', { name: 'Снять' }).click();
  await expect(restricted).toContainText('снято');
  await page.getByRole('button', { name: 'Удалить просроченные записи…' }).click();
  await expect(page.getByRole('dialog').getByLabel('Подтверждение')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Отмена' }).click();
  await capture(page, 'retention');

  // The screen recording sections are back (24.11.2026); the other sections the owner removed are gone from the menu,
  // and their addresses lead to the overview
  const menu = page.getByRole('navigation', { name: 'Разделы консоли' });
  for (const back of ['Контроль', 'Сеансы на серверах', 'Особый контроль']) await expect(menu.getByText(back, { exact: true })).toHaveCount(1);
  for (const removed of ['Подразделения и группы', 'Агент', 'Каталог (AD/LDAP)', 'Единый вход (Keycloak)', 'Интеграции', 'Диагностика', 'Надзор за администраторами'])
    await expect(menu.getByText(removed, { exact: true })).toHaveCount(0);
  for (const address of ['directories', 'agent', 'directory', 'sso', 'integrations', 'diagnostics', 'oversight']) {
    await page.goto('/#/' + address);
    await expect(page.getByRole('heading', { level: 1, name: 'Обзор', exact: true })).toBeVisible();
  }

  // Own account
  await page.getByRole('button', { name: /^Учётная запись/ }).click();
  await page.getByRole('menuitem', { name: 'Профиль и безопасность' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Профиль и безопасность' })).toBeVisible();
  await expect(page.getByText('Текущая сессия', { exact: true })).toBeVisible();

  expect(errors).toEqual([]);
});
