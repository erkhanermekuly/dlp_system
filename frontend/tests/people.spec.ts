import { expect, test } from '@playwright/test';
import { capture, expectContentFits, open, signIn, watchErrors } from './helpers';

test('people: accounts ranked by risk, the card shows what the level is made of and leads to the incident and the events', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Сотрудники');
  const people = page.getByRole('table', { name: 'Сотрудники' });
  await expect(people.locator('tbody tr').first()).toContainText('demo.user');
  const levels = page.getByRole('group', { name: 'Уровень риска' });
  await expect(levels.getByRole('button', { name: /Все/ })).toHaveAttribute('aria-pressed', 'true');
  await capture(page, 'people');

  // The person of the demonstration who is under special control and has an incident of their own.
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('demo.user3');
  await expect(people.locator('tbody tr')).toHaveCount(1);
  const row = people.locator('tbody tr').first();
  await expect(row).toContainText('demo.user3');
  await expect(row).toContainText('DEMO-PC-003');
  await expect(row).toContainText(/Баллов: \d+/);
  await row.click();
  const card = page.getByRole('dialog');
  await expect(card.getByRole('heading', { name: 'demo.user3', exact: true })).toBeVisible();
  await expect(card.getByText('Под особым контролем', { exact: true })).toBeVisible();
  // Every number of the level is on the card: the matches by severity, the incidents, the total.
  await expect(card.getByRole('heading', { name: 'Из чего сложился уровень' })).toBeVisible();
  await expect(card.getByText('Открытые инциденты', { exact: true })).toBeVisible();
  await expect(card.getByText('Итого', { exact: true })).toBeVisible();
  await expect(card.getByText(/Уровни: низкий — от 1, средний — от 20, высокий — от 60, критический — от 120 баллов\./)).toBeVisible();
  await expect(card.getByText(/DEMO-OK000001/)).toBeVisible();
  await capture(page, 'people-card');

  // From the card to the incident of the person…
  await card.getByRole('button', { name: 'Открыть инцидент' }).first().click();
  await expect(page.getByRole('heading', { level: 1, name: 'Инциденты', exact: true })).toBeVisible();
  await expect(page.getByRole('dialog').getByRole('heading', { name: /DEMO-/ })).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Закрыть' }).click();

  // …and to the events of the person: the list opens filtered by the account.
  await open(page, 'Сотрудники');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('demo.user3');
  await expect(people.locator('tbody tr')).toHaveCount(1);
  await people.locator('tbody tr').first().click();
  await page.getByRole('dialog').getByRole('button', { name: 'События сотрудника' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'События', exact: true })).toBeVisible();
  await expect(page.getByRole('searchbox', { name: 'Пользователь' })).toHaveValue('demo.user3');
  await expect(page.locator('tbody tr').first()).toContainText('DEMO-PC-003');

  // A level of the list: the card of the level is pressed and the list holds that level only, or says nobody is there.
  await open(page, 'Сотрудники');
  await levels.getByRole('button', { name: /Критический/ }).click();
  await expect(levels.getByRole('button', { name: /Критический/ })).toHaveAttribute('aria-pressed', 'true');
  await expect(page.getByText(/Показаны|На этом уровне никого нет/).first()).toBeVisible();
  await expectContentFits(page);

  expect(errors).toEqual([]);
});
