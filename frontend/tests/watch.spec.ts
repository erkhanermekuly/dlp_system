import { expect, test } from '@playwright/test';
import { capture, choose, expectNoHorizontalScroll, open, showSection, signIn, watchErrors } from './helpers';

// The demo fixture has two administrators besides admin (the administrator's password), an order in force with a
// drawn recording (OK-DEMO0001), an order placed before orders took effect at once and still waiting for a decision
// (OK-DEMO0002), and a finished one. There is one role: the administrator, who is the information security officer.

test('special control: the administrator places and decides, recordings open only with a reason', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page, 'ib.aigerim');
  await showSection(page, 'Особый контроль');
  const navigation = page.getByRole('navigation', { name: 'Разделы консоли' });
  // An order waits for a decision: the navigation says so.
  await expect(navigation.getByRole('button', { name: 'Особый контроль', exact: true })).toContainText('1');
  await open(page, 'Особый контроль');
  const views = page.getByRole('group', { name: 'Вид реестра' });
  await expect(views.getByRole('button', { name: /Текущие/ })).toContainText('2');
  await capture(page, 'watch-register');

  // The decision on the waiting order
  await views.getByRole('button', { name: /Ждут решения/ }).click();
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await page.locator('tbody tr').first().click();
  const card = page.getByRole('dialog');
  await expect(card.getByText('Нужно ваше решение')).toBeVisible();
  await card.getByRole('button', { name: 'Утвердить' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'основание решения' })).toBeVisible();
  await card.getByLabel('Основание решения').fill('Заявление об увольнении подтверждено отделом кадров');
  await capture(page, 'watch-decision');
  await card.getByRole('button', { name: 'Утвердить' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Постановка утверждена' })).toBeVisible();
  await expect(card.locator('.dlp-tone').filter({ hasText: 'Действует' })).toBeVisible();
  await card.getByRole('button', { name: 'Закрыть' }).click();
  await expect(navigation.getByRole('button', { name: 'Особый контроль', exact: true })).not.toContainText('1');

  // Recordings: nothing is shown before the reason is stated
  await views.getByRole('button', { name: /Текущие/ }).click();
  await page.locator('tbody tr').filter({ hasText: 'OK-DEMO0001' }).click();
  await card.getByRole('tab', { name: 'Записи экрана' }).click();
  await expect(card.getByText('Просмотр записей экрана фиксируется')).toBeVisible();
  await expect(card.getByRole('img', { name: /Снимок экрана/ })).toHaveCount(0);
  await card.getByLabel('Основание просмотра').fill('Проверка обстоятельств подключения носителя по инциденту');
  await card.getByRole('button', { name: 'Открыть записи' }).click();
  const viewer = card.getByRole('group', { name: 'Просмотр записей экрана' });
  const picture = viewer.getByRole('img', { name: /Снимок экрана/ });
  await expect(picture).toBeVisible();
  await expect.poll(() => picture.evaluate((image: HTMLImageElement) => image.naturalWidth)).toBe(1280);
  await expect(viewer.getByText('Снимок 1 из 96')).toBeVisible();
  // An incident on the scale leads to the picture of its moment
  const scale = viewer.getByRole('slider', { name: 'Положение в записи' });
  await viewer.getByRole('list', { name: 'События и инциденты за период' }).getByRole('button', { name: /Инцидент DEMO-OK000001/ }).click();
  await expect(scale).toHaveValue('40');
  await expect(viewer.getByText('подключение носителя')).toBeVisible();
  await viewer.getByRole('button', { name: 'Следующий снимок' }).click();
  await expect(scale).toHaveValue('41');
  await capture(page, 'watch-recording');
  await viewer.getByRole('button', { name: 'Воспроизвести' }).click();
  await expect.poll(async () => Number(await scale.inputValue()), { timeout: 10_000 }).toBeGreaterThan(43);
  await viewer.getByRole('button', { name: 'Пауза', exact: true }).click();
  // Who looked and why
  await card.getByRole('tab', { name: 'Журнал просмотров' }).click();
  await expect(card.getByText('Проверка обстоятельств подключения носителя по инциденту')).toBeVisible();
  await expect(card.locator('tbody tr').filter({ hasText: 'ib.aigerim' })).toHaveCount(1);
  await card.getByRole('button', { name: 'Закрыть' }).click();

  // A new order: reason and term, and it is in force at once
  await page.getByRole('button', { name: 'Поставить под контроль' }).click();
  const dialog = page.getByRole('dialog', { name: 'Постановка под особый контроль' });
  await dialog.getByLabel('Учётная запись Windows').fill('demo.user5');
  await choose(dialog.getByLabel('Компьютер'), 'DEMO-PC-005 · demo.user5');
  await dialog.getByLabel('Обоснование').fill('Служебная проверка по обращению руководителя подразделения');
  await capture(page, 'watch-place');
  await dialog.getByRole('button', { name: 'Ввести в действие' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'введена в действие' })).toBeVisible();
  await expect(card.locator('.dlp-tone').filter({ hasText: 'Действует' })).toBeVisible();
  await expect(card.getByRole('button', { name: 'Утвердить' })).toHaveCount(0);
  await card.getByRole('button', { name: 'Закрыть' }).click();

  // The settings: what is never recorded; no document is asked for
  await page.getByRole('tab', { name: 'Настройки' }).click();
  await expect(page.getByLabel('Программы, которые не записываются')).toHaveValue(/keepass\.exe/);
  await expect(page.getByText('Дата утверждения')).toHaveCount(0);
  await capture(page, 'watch-rules');

  // The device card says that the computer is under special control
  await open(page, 'Устройства');
  await page.locator('tbody tr').filter({ hasText: 'DEMO-PC-003' }).click();
  await expect(page.getByRole('dialog').getByRole('link', { name: /Особый контроль до/ })).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Закрыть' }).click();

  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/#/watch');
  await expect(page.getByRole('heading', { level: 1, name: 'Особый контроль' })).toBeVisible();
  await expectNoHorizontalScroll(page);
  expect(errors).toEqual([]);
});

test('one role: the bootstrap administrator also works with special control and sees its audit', async ({ page }) => {
  await signIn(page);
  await showSection(page, 'Особый контроль');
  await expect(page.getByRole('navigation', { name: 'Разделы консоли' }).getByRole('button', { name: 'Особый контроль', exact: true })).toBeVisible();
  await page.goto('/#/watch');
  await expect(page.getByRole('heading', { level: 1, name: 'Особый контроль' })).toBeVisible();
  await page.goto('/#/audit');
  await expect(page.getByRole('heading', { level: 1, name: 'Журнал аудита' })).toBeVisible();
  await expect(page.getByText(/Особый контроль/).first()).toBeVisible();
});
