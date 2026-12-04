import { expect, test } from '@playwright/test';
import { capture, open, signIn, watchErrors } from './helpers';

/**
 * Ready-made policies: one button switches the recommended set on. The file runs last (zz): the set applies to
 * every device of the fixture, and the other scenarios assert exact lists of policies and incidents.
 */
test('ready-made policies: the set is switched on with one button and becomes ordinary policies', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Политики');
  await page.getByRole('button', { name: 'Готовые политики' }).click();
  const dialog = page.getByRole('dialog', { name: 'Готовые политики' });
  await expect(dialog.getByText('ИИН на съёмном носителе: блокировка')).toBeVisible();
  for (const name of [
    'ИИН в буфере обмена: блокировка',
    'Удостоверения личности и паспорта в буфере обмена: блокировка',
    'Банковские счета в буфере обмена: блокировка',
    'Номера платёжных карт в буфере обмена: блокировка',
    'Телефоны РК в буфере обмена: блокировка',
  ]) {
    await expect(dialog.getByText(name, { exact: true })).toBeVisible();
  }
  await expect(dialog.getByText('Не включена').first()).toBeVisible();
  await capture(page, 'ready-policies');
  await dialog.getByRole('button', { name: /Включить недостающие/ }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Включено политик' })).toBeVisible();
  await expect(dialog.getByText('Не включена')).toHaveCount(0);
  await expect(dialog.getByRole('button', { name: /Включить недостающие/ })).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Закрыть' }).first().click();

  // The blocking policy is in the list, in force, and says what it does
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('ИИН на съёмном носителе');
  const row = page.locator('tbody tr').first();
  await expect(row).toContainText('действует v1');
  await expect(row).toContainText('BLOCK');
  await row.click();
  await expect(page.getByRole('dialog').getByText('Block для файлов действует на съёмных носителях')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Закрыть', exact: true }).click();

  await page.getByRole('searchbox', { name: 'Поиск' }).fill('Банковские счета в буфере обмена');
  await expect(row).toContainText('Банковские счета в буфере обмена: блокировка');
  await expect(row).toContainText('Все устройства');
  await expect(row).toContainText('действует v1');
  await expect(row).toContainText('BLOCK');
  await row.click();
  const clipboardPolicy = page.getByRole('dialog');
  await expect(clipboardPolicy.getByText('Агент Windows версии 0.9.12 и новее проверяет текст после копирования', { exact: false })).toBeVisible();
  await expect(clipboardPolicy.getByText('Режим Block требует явный список испытанных устройств.', { exact: true })).toHaveCount(0);

  expect(errors).toEqual([]);
});
