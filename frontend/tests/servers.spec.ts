import { expect, test } from '@playwright/test';
import { capture, expectNoHorizontalScroll, open, showSection, signIn, watchErrors } from './helpers';

// The demo fixture has two made-up protected servers (DEMO-SRV-AD01 on Windows, DEMO-SRV-DB01 on Linux), an RDP
// session with drawn pictures (SES-DEMO0001), an SSH session with made-up terminal output (SES-DEMO0002) and an
// interrupted console session (SES-DEMO0003) and an SSH login that went past the recorder (SES-DEMO0004). The officers ib.aigerim and ib.daniyar have the administrator's password.

test('sessions on servers: who logged in, RDP pictures and SSH replay open only with a reason', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page, 'ib.aigerim');
  await open(page, 'Сеансы на серверах');
  const views = page.getByRole('group', { name: 'Вид списка сеансов' });
  await expect(views.getByRole('button', { name: /Все входы/ })).toContainText('4');
  await expect(views.getByRole('button', { name: /Запись прервана/ })).toContainText('1');
  await capture(page, 'servers-sessions');

  // RDP: pictures on a scale of time after the reason is stated
  await page.locator('tbody tr').filter({ hasText: 'a.serikov' }).click();
  const card = page.getByRole('dialog');
  await expect(card.getByText('IT-PC-07 · 10.10.4.27')).toBeVisible();
  await card.getByRole('tab', { name: 'Запись экрана' }).click();
  await expect(card.getByText('Просмотр записи фиксируется')).toBeVisible();
  await expect(card.getByRole('img', { name: /Снимок экрана/ })).toHaveCount(0);
  await card.getByLabel('Основание просмотра').fill('Проверка изменений в Active Directory по заявке руководителя');
  await card.getByRole('button', { name: 'Открыть запись' }).click();
  const viewer = card.getByRole('group', { name: 'Просмотр записей экрана' });
  const picture = viewer.getByRole('img', { name: /Снимок экрана/ });
  await expect(picture).toBeVisible();
  await expect.poll(() => picture.evaluate((image: HTMLImageElement) => image.naturalWidth)).toBe(1280);
  await expect(viewer.getByText('Снимок 1 из 60')).toBeVisible();
  await viewer.getByRole('list', { name: 'Журнал программ и окон' }).getByRole('button', { name: /PowerShell/ }).click();
  await expect(viewer.getByText('powershell.exe', { exact: false }).first()).toBeVisible();
  await capture(page, 'servers-rdp');
  await card.getByRole('button', { name: 'Закрыть' }).click();

  // SSH: the terminal is replayed; nothing typed is in the recording, only what the terminal showed
  await page.locator('tbody tr').filter({ hasText: 'dbadmin' }).click();
  await card.getByRole('tab', { name: 'Запись терминала' }).click();
  await card.getByLabel('Основание просмотра').fill('Проверка выгрузки базы данных приёмной комиссии');
  await card.getByRole('button', { name: 'Открыть запись' }).click();
  const screen = card.getByRole('img', { name: /Запись терминала/ });
  await expect(screen).toBeVisible();
  await card.getByRole('button', { name: 'Показать всё' }).click();
  await expect(screen).toContainText('pg_dump admissions_demo');
  await expect(screen).toContainText('Welcome to Ubuntu');
  await card.getByRole('button', { name: 'В начало' }).click();
  await expect(screen).not.toContainText('pg_dump');
  await card.getByRole('button', { name: 'Скорость: ×1' }).click();
  await card.getByRole('button', { name: 'Воспроизвести' }).click();
  await expect(screen).toContainText('uptime', { timeout: 10_000 });
  await capture(page, 'servers-ssh');
  await card.getByRole('tab', { name: 'Журнал просмотров' }).click();
  await expect(card.getByText('Проверка выгрузки базы данных приёмной комиссии')).toBeVisible();
  await card.getByRole('button', { name: 'Закрыть' }).click();

  // The interrupted recording says so
  await views.getByRole('button', { name: /Запись прервана/ }).click();
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await page.locator('tbody tr').first().click();
  await expect(card.getByText('Сервер перестал сообщать о сеансе')).toBeVisible();
  await card.getByRole('button', { name: 'Закрыть' }).click();

  // A login that went past the recorder is set apart and explained
  await views.getByRole('button', { name: /Мимо записи/ }).click();
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await expect(page.locator('tbody tr').first()).toContainText('не велась');
  await page.locator('tbody tr').first().click();
  await expect(card.getByText('регистратор сеанса не запустился')).toBeVisible();
  await capture(page, 'servers-unrecorded');
  await card.getByRole('button', { name: 'Закрыть' }).click();

  // Servers, accounts and rules
  await page.getByRole('tab', { name: 'Серверы' }).click();
  await expect(page.locator('tbody tr').filter({ hasText: 'DEMO-SRV-AD01' })).toContainText('Экран (агент Windows)');
  await expect(page.locator('tbody tr').filter({ hasText: 'DEMO-SRV-DB01' })).toContainText('Терминал SSH');
  await page.getByRole('tab', { name: 'Учётные записи' }).click();
  await page.getByRole('button', { name: 'Добавить учётную запись' }).click();
  const dialog = page.getByRole('dialog', { name: 'Привилегированная учётная запись' });
  await dialog.getByLabel('Учётная запись').fill('ib.aigerim');
  await dialog.getByRole('button', { name: 'Добавить' }).click();
  await expect(page.locator('tbody tr').filter({ hasText: 'ib.aigerim' })).toContainText('своя учётная запись');
  await page.getByRole('tab', { name: 'Настройки' }).click();
  await expect(page.getByLabel('Записывать входы на защищаемые серверы')).toBeChecked();
  await expect(page.getByText('Дата утверждения')).toHaveCount(0);
  await capture(page, 'servers-rules');

  // On a phone the tabs that do not fit go into the «…» menu: the list is opened first, then the window narrowed.
  await page.getByRole('tab', { name: 'Сеансы' }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expectNoHorizontalScroll(page);
  expect(errors).toEqual([]);
});

test('one role: the bootstrap administrator also sees sessions on servers', async ({ page }) => {
  await signIn(page);
  await showSection(page, 'Сеансы на серверах');
  await expect(page.getByRole('navigation', { name: 'Разделы консоли' }).getByRole('button', { name: 'Сеансы на серверах', exact: true })).toBeVisible();
  await page.goto('/#/servers');
  await expect(page.getByRole('group', { name: 'Вид списка сеансов' })).toBeVisible();
});
