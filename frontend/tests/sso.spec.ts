import { expect, test } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

/**
 * Single sign-on through a real Keycloak (ТЗ 2.1, AC-01). Runs when DLP_TEST_OIDC_ISSUER names the test realm of the
 * Keycloak stand (deployment/keycloak/stand-realm.py): client university-dlp, people kc.aliya (in dlp-admins)
 * and kc.student (in no group), password Stand-User-Pass-1!.
 */
const issuer = process.env.DLP_TEST_OIDC_ISSUER ?? '';
const standPassword = 'Stand-User-Pass-1!';

test.skip(!issuer, 'no test identity provider (DLP_TEST_OIDC_ISSUER)');

test('single sign-on: set up, sign in through Keycloak, refused outside the group, leave both', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);

  // The administrator sets single sign-on up
  await open(page, 'Единый вход (Keycloak)');
  await expect(page.getByText('/api/v1/auth/sso/callback')).toBeVisible();
  await page.getByLabel('Издатель (Issuer)').fill(issuer);
  await page.getByLabel('Идентификатор клиента').fill('university-dlp');
  await page.getByLabel('Секрет клиента').fill('Stand-Client-Secret-1');
  await page.getByLabel('Значение для допуска').fill('dlp-admins');
  await page.getByRole('checkbox', { name: 'Единый вход включён' }).check();
  await page.getByRole('button', { name: 'Сохранить' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Настройки единого входа сохранены' })).toBeVisible();
  await page.getByRole('button', { name: 'Проверить подключение' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Keycloak отвечает' })).toBeVisible();
  await capture(page, 'sso-settings');

  // Leave; the sign-in page now offers Keycloak
  await page.getByRole('button', { name: /^Учётная запись/ }).click();
  await page.getByRole('menuitem', { name: 'Выйти' }).click();
  const button = page.getByRole('link', { name: 'Войти через Keycloak' });
  await expect(button).toBeVisible();
  await capture(page, 'sso-login');

  // Someone outside the group of administrators is turned back with the reason
  await button.click();
  await page.locator('#username').fill('kc.student');
  await page.locator('#password').fill(standPassword);
  await page.locator('#kc-login').click();
  await expect(page.getByText('Ваша учётная запись не входит в группу администраторов DLP.')).toBeVisible();
  expect(page.url()).not.toContain('sso_error');
  // Keycloak remembers kc.student now; leave its session through the logout endpoint before the next person
  await page.goto(issuer + '/protocol/openid-connect/logout');
  await page.getByRole('button', { name: /Logout|Выйти/ }).click();

  // An administrator signs in through Keycloak and lands in the console
  await page.goto('/');
  await page.getByRole('link', { name: 'Войти через Keycloak' }).click();
  await page.locator('#username').fill('kc.aliya');
  await page.locator('#password').fill(standPassword);
  await page.locator('#kc-login').click();
  await expect(page.getByRole('heading', { level: 1, name: 'Обзор' })).toBeVisible();
  await page.getByRole('button', { name: /^Учётная запись/ }).click();
  await page.getByRole('menuitem', { name: 'Профиль и безопасность' }).click();
  await expect(page.getByText('kc.aliya').first()).toBeVisible();
  await capture(page, 'sso-signed-in');

  // Leaving the console leaves Keycloak too: the next sign-in asks for the password again
  await page.getByRole('button', { name: /^Учётная запись/ }).click();
  await page.getByRole('menuitem', { name: 'Выйти' }).click();
  await expect(page.getByRole('link', { name: 'Войти через Keycloak' })).toBeVisible();
  await page.getByRole('link', { name: 'Войти через Keycloak' }).click();
  await expect(page.locator('#kc-login')).toBeVisible();

  // The administrator sees where the account came from, and switches single sign-on off again
  await page.goto('/');
  await signIn(page);
  await open(page, 'Пользователи и роли');
  const row = page.locator('tbody tr').filter({ hasText: 'kc.aliya' });
  await expect(row).toContainText('единый вход');
  await expect(row.getByRole('button', { name: 'Сбросить пароль' })).toHaveCount(0);
  await open(page, 'Единый вход (Keycloak)');
  await page.getByRole('checkbox', { name: 'Единый вход включён' }).uncheck();
  await page.getByRole('button', { name: 'Сохранить' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Настройки единого входа сохранены' })).toBeVisible();

  expect(errors).toEqual([]);
});
