import { expect, test } from '@playwright/test';
import { capture, chooseNth, open, signIn, watchErrors } from './helpers';

test('administration: users with the one role, media, retention, the administration menu has only its own sections', async ({ page, request }) => {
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

  // Retention: events, evidence and notifications only, nothing about screen recordings
  await open(page, 'Хранение данных');
  await expect(page.getByRole('heading', { name: 'Кандидаты на удаление' })).toBeVisible();
  await expect(page.getByLabel('События, дней')).toBeVisible();
  await expect(page.getByRole('main')).not.toContainText(/экран|видео|трансляц/i);
  await page.getByRole('button', { name: 'Удалить просроченные записи…' }).click();
  await expect(page.getByRole('dialog').getByLabel('Подтверждение')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Отмена' }).click();
  await capture(page, 'retention');

  // The sections the owner removed are gone from the menu, and their addresses lead to the overview
  const menu = page.getByRole('navigation', { name: 'Разделы консоли' });
  for (const removed of ['Контроль', 'Сеансы на серверах', 'Особый контроль', 'Подразделения и группы', 'Агент', 'Каталог (AD/LDAP)', 'Единый вход (Keycloak)', 'Интеграции', 'Диагностика', 'Надзор за администраторами'])
    await expect(menu.getByText(removed, { exact: true })).toHaveCount(0);
  for (const address of ['control', 'watch', 'servers', 'directories', 'agent', 'directory', 'sso', 'integrations', 'diagnostics', 'oversight']) {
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
