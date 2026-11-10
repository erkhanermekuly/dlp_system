import { createHmac } from 'node:crypto';
import { expect, test, type Locator, type Page } from '@playwright/test';
import { adminPassword, capture, open, signIn, watchErrors } from './helpers';

/** A toast with this text. The same text is repeated in a live region for screen readers, hence the class. */
const toast = (page: Page, text: string): Locator => page.locator('.fui-ToastTitle').filter({ hasText: text });

/** RFC 6238 code for a base32 key, the way an authenticator app computes it. */
function totp(secret: string, at = Date.now()): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const char of secret.replace(/=+$/, '').toUpperCase()) bits += alphabet.indexOf(char).toString(2).padStart(5, '0');
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const digest = createHmac('sha1', key).update(counter).digest();
  const offset = digest[digest.length - 1] & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

test('account: a locked account is told what to do, then password change and MFA setup with a QR code', async ({ page, request }) => {
  const errors = watchErrors(page);
  const username = 'locked-' + Date.now();
  const temporary = 'Temporary-Browser-Password-1!';
  const chosen = 'Chosen-Browser-Password-2!';

  // An administrator creates the account and issues a temporary password: the next sign-in must change it.
  expect((await request.post('/api/v1/auth/login', { data: { username: 'admin', password: adminPassword } })).ok()).toBe(true);
  expect((await request.post('/api/v1/users', { data: { username, name: 'Сотрудник с временным паролем', password: 'Initial-Browser-Password-0!', role: 'analyst' } })).status()).toBe(201);
  const created = ((await (await request.get('/api/v1/users')).json()) as Array<{ id: string; username: string }>).find((user) => user.username === username)!;
  expect((await request.post(`/api/v1/users/${created.id}/reset-password`, { data: { new_password: temporary } })).ok()).toBe(true);

  // Locked: the profile says what to do, the sections carry a padlock, a click explains instead of doing nothing
  await signIn(page, username, temporary);
  await expect(page.getByRole('heading', { level: 1, name: 'Профиль и безопасность', exact: true })).toBeVisible();
  await expect(page.getByText('Смените временный пароль.', { exact: true })).toBeVisible();
  await expect(page).toHaveURL(/#\/account$/);
  const navigation = page.getByRole('navigation', { name: 'Разделы консоли' });
  await navigation.getByRole('button', { name: 'Инциденты — закрыто' }).click();
  await expect(toast(page, 'Разделы консоли откроются после смены временного пароля.')).toBeVisible();
  await expect(page.getByRole('heading', { level: 1, name: 'Профиль и безопасность', exact: true })).toBeVisible();
  await expect(page).toHaveURL(/#\/account$/);
  await capture(page, 'account-locked');

  // Changing the password ends the session; the new password opens the sections
  await page.getByLabel('Текущий пароль').fill(temporary);
  await page.getByLabel('Новый пароль').fill(chosen);
  await page.getByRole('button', { name: 'Сменить пароль и завершить сессии' }).click();
  await expect(page.getByRole('button', { name: 'Войти в систему' })).toBeVisible();
  await signIn(page, username, chosen);
  await open(page, 'Инциденты');

  // MFA: QR code and the key for manual entry; the code from the "authenticator" turns it on
  await page.getByRole('button', { name: /^Учётная запись/ }).click();
  await page.getByRole('menuitem', { name: 'Профиль и безопасность' }).click();
  await page.getByRole('button', { name: 'Настроить MFA' }).click();
  const setup = page.getByRole('dialog');
  await expect(setup.getByRole('img', { name: 'QR-код для приложения-аутентификатора' })).toBeVisible();
  const secret = (await setup.locator('code').innerText()).trim();
  expect(secret).toMatch(/^[A-Z2-7]{16,}$/);
  await capture(page, 'mfa-setup');
  // Do not compute a code in the last seconds of its 30-second window: it could expire on the way to the server.
  const elapsed = Date.now() % 30_000;
  if (elapsed > 26_000) await page.waitForTimeout(30_000 - elapsed + 300);
  await setup.getByLabel('Код из приложения').fill(totp(secret));
  await setup.getByRole('button', { name: 'Включить MFA' }).click();
  await expect(toast(page, 'Двухфакторная аутентификация включена')).toBeVisible();
  await expect(page.getByText('Включена', { exact: true })).toBeVisible();
  await expect(page.getByText(/Резервных кодов нет/)).toBeVisible();

  expect(errors).toEqual([]);
});

test('account: the console says so when the server is an older release', async ({ page }) => {
  await page.route('**/api/v1/health', (route) => route.fulfill({ json: { status: 'ok', version: '0.3.0' } }));
  await signIn(page);
  await expect(page.getByText('Сервер не обновлён.', { exact: true })).toBeVisible();
  await expect(page.getByText(/сервер отвечает как версия 0\.3\.0/)).toBeVisible();
});
