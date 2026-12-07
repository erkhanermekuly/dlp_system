import { expect, test } from '@playwright/test';
import { capture, choose, expectChosen, expectContentFits, open, signIn, watchErrors } from './helpers';

test('navigation: search, links that carry filters, moving between records, navigation rail', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);

  // Ctrl+K finds a device and opens its card on the devices page
  await page.keyboard.press('Control+k');
  const search = page.getByRole('combobox', { name: 'Поиск и команды' });
  await search.fill('DEMO-PC-001');
  await expect(page.getByRole('option', { name: /DEMO-PC-001/ })).toBeVisible();
  await capture(page, 'search');
  await search.press('Enter');
  const device = page.getByRole('dialog');
  await expect(device.getByText('Windows 11 Enterprise (DEMO)', { exact: true })).toBeVisible();
  await device.getByRole('button', { name: 'Закрыть' }).click();
  // The link has been used up: a reload must not open the card again
  expect(page.url()).not.toContain('?');

  // A headline number on the overview leads to exactly those records
  await open(page, 'Обзор');
  await expect(page.getByRole('heading', { name: 'Требует внимания' })).toBeVisible();
  await page.getByRole('button', { name: /Открытые критические инциденты/ }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Инциденты', exact: true })).toBeVisible();
  await expectChosen(page.getByLabel('Критичность'), 'Критический');
  await expect(page.locator('tbody tr').first()).toContainText('Критический');
  await choose(page.getByLabel('Критичность'), 'Любая критичность');

  // Quick views of a list, then the next record straight from the card. The rows of the view before stay on screen
  // until the list of the chosen one arrives: the first row is clicked when it is the first of that list.
  const views = page.getByRole('group', { name: 'Вид списка' });
  const everything = page.waitForResponse((reply) => {
    const asked = new URL(reply.url());
    return asked.pathname === '/api/v1/incidents' && asked.searchParams.get('view') === 'all' && !asked.searchParams.has('severity');
  });
  await views.getByRole('button', { name: /Все/ }).click();
  await expect(views.getByRole('button', { name: /Все/ })).toHaveAttribute('aria-pressed', 'true');
  const { items } = (await (await everything).json()) as { items: Array<{ number: string }> };
  await expect(page.locator('tbody tr')).toHaveCount(items.length);
  await expect(page.locator('tbody tr').first()).toContainText(items[0].number);
  await page.locator('tbody tr').first().click();
  const incident = page.getByRole('dialog');
  await expect(incident.getByText(/^1 из \d+$/)).toBeVisible();
  await expect(incident.getByRole('button', { name: 'Предыдущая запись' })).toBeDisabled();
  await page.keyboard.press('j');
  await expect(incident.getByText(/^2 из \d+$/)).toBeVisible();
  // The card of the next record has loaded before the step back.
  await expect(incident.getByRole('heading', { name: 'История расследования' })).toBeVisible();
  await incident.getByRole('button', { name: 'Предыдущая запись' }).click();
  await expect(incident.getByText(/^1 из \d+$/)).toBeVisible();
  await incident.getByRole('button', { name: 'Закрыть' }).click();

  // Older preferences must not hide sections at laptop width or in the phone menu.
  await page.evaluate(() => {
    window.localStorage.setItem('dlp-nav', 'rail');
    window.localStorage.setItem('dlp-nav-groups', 'Расследование|Защита');
  });
  await page.setViewportSize({ width: 1024, height: 768 });
  await page.reload();
  const sections = page.getByRole('navigation', { name: 'Разделы консоли' });
  await expect(sections.getByRole('button', { name: 'Инциденты', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: /^(Свернуть|Развернуть) навигацию$/ })).toHaveCount(0);
  await expectContentFits(page);
  await page.getByRole('navigation', { name: 'Группы разделов' }).getByRole('button', { name: 'Защита', exact: true }).click();
  await expect(sections.getByRole('button', { name: 'Устройства', exact: true })).toBeVisible();

  await page.setViewportSize({ width: 390, height: 844 });
  await page.getByRole('button', { name: 'Открыть навигацию' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByRole('group', { name: 'Расследование' }).getByRole('button', { name: 'Контроль', exact: true })).toBeVisible();
  await expect(drawer.getByRole('group', { name: 'Защита' }).getByRole('button', { name: 'Устройства', exact: true })).toBeVisible();

  expect(errors).toEqual([]);
});
