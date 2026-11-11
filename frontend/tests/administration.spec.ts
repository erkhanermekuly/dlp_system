import { expect, test } from '@playwright/test';
import { capture, choose, chooseNth, open, signIn, watchErrors } from './helpers';

test('administration: users with several roles, directories, media, integrations, agent, retention, diagnostics', async ({ page, request }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const suffix = Date.now().toString();

  // A user with two roles, then a change of access that ends the sessions
  await open(page, 'Пользователи и роли');
  await page.getByRole('button', { name: 'Добавить пользователя' }).click();
  const create = page.getByRole('dialog');
  const username = 'ui-' + suffix;
  const staffPassword = 'Browser-Synthetic-Password-123!';
  await create.getByLabel('Имя').fill('Сотрудник ' + suffix);
  await create.getByLabel('Логин').fill(username);
  await create.getByLabel('Пароль').fill(staffPassword);
  await choose(create.getByLabel('Основная роль'), 'Аналитик ИБ');
  await create.getByRole('checkbox', { name: 'Аудитор' }).check();
  await create.getByRole('button', { name: 'Создать пользователя' }).click();
  const row = page.locator('tbody tr').filter({ hasText: username });
  await expect(row).toContainText('Аналитик ИБ');
  await expect(row).toContainText('также: Аудитор');
  await capture(page, 'users');

  await row.getByRole('button', { name: 'Изменить доступ' }).click();
  const access = page.getByRole('dialog');
  await choose(access.getByLabel('Основная роль'), 'Руководитель подразделения');
  await access.getByLabel('Подразделение').fill('Бухгалтерия');
  await access.getByRole('checkbox', { name: 'Аудитор' }).uncheck();
  await access.getByLabel('Основание изменения').fill('Проверка изменения ответственности в браузере');
  await access.getByRole('button', { name: 'Изменить права и отозвать сессии' }).click();
  await expect(row).toContainText('Руководитель подразделения');
  const login = await request.post('/api/v1/auth/login', { data: { username, password: staffPassword } });
  expect(login.ok()).toBe(true);
  expect((await login.json()).roles).toEqual(['manager']);
  expect((await request.get('/api/v1/events')).status()).toBe(403);
  expect((await (await request.get('/api/v1/reports/summary')).json()).endpoints).toBe(5);

  await page.getByRole('tab', { name: 'Роли и права' }).click();
  await expect(page.locator('tbody tr').filter({ hasText: 'Аудитор' })).toContainText('Чтение журнала аудита');

  // Directories
  await open(page, 'Подразделения и группы');
  const groupName = 'Лаборатория-' + suffix;
  await page.getByLabel('Новая группа').fill(groupName);
  await page.getByRole('button', { name: 'Добавить группу' }).click();
  await expect(page.getByRole('cell', { name: groupName })).toBeVisible();

  // Removable media: trust, revoke, the other tabs open
  await open(page, 'Съёмные носители');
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
