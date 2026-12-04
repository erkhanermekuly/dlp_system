import { expect, test } from '@playwright/test';
import { choose, open, signIn } from './helpers';

test('policy simulation discards an older verdict after the event is edited', async ({ page }) => {
  await signIn(page);
  await open(page, 'Политики');
  await page.getByRole('button', { name: 'Создать политику' }).click();
  const editor = page.getByRole('dialog');
  await editor.getByLabel('Название').fill('Тест политики буфера обмена');
  await choose(editor.getByLabel('Канал', { exact: true }), 'Буфер обмена');
  await choose(editor.getByLabel('Классификатор'), 'ИИН (12 цифр с контрольным разрядом)');

  let releaseFirst = () => {};
  const held = new Promise<void>((resolve) => { releaseFirst = resolve; });
  let reportFirst = (_matched: boolean) => {};
  const firstVerdict = new Promise<boolean>((resolve) => { reportFirst = resolve; });
  const simulationPath = '**/api/v1/policies/test';
  await page.route(simulationPath, async (route) => {
    const first = route.request().postDataJSON().details.classifications.length > 0;
    const response = await route.fetch();
    if (first) {
      reportFirst((await response.json()).matched);
      await held;
    }
    await route.fulfill({ response });
  });

  const testRule = editor.getByRole('button', { name: 'Тестировать', exact: true });
  const sample = editor.getByLabel('Метаданные тестового события · JSON');
  const matches = editor.getByText('Правило сработало', { exact: true });
  const noMatches = editor.getByText('Совпадений нет', { exact: true });
  await testRule.click();
  try {
    expect(await firstVerdict).toBe(true);
    const canceled = page.waitForEvent('requestfailed', (request) => request.url().endsWith('/api/v1/policies/test')).then(() => true);
    const delivered = page.waitForEvent('requestfinished', (request) => request.url().endsWith('/api/v1/policies/test') && request.postDataJSON().details.classifications.length > 0).then(() => false);
    const outdated = Promise.race([canceled, delivered]);

    await sample.fill('{"inspection_status":"inspected","classifications":[]}');
    await testRule.click();
    await expect(noMatches).toBeVisible();
    releaseFirst();
    expect(await outdated).toBe(true);
    await expect(matches).toHaveCount(0);
    await expect(noMatches).toBeVisible();
    await expect(page.locator('.ant-notification-notice-error')).toHaveCount(0);

    await choose(editor.getByLabel('Классификатор'), 'Банковский счёт KZ IBAN');
    await expect(noMatches).toHaveCount(0);
  } finally {
    releaseFirst();
  }

  await page.unroute(simulationPath);
  await page.clock.install();
  await page.route(simulationPath, () => {});
  const pending = page.waitForRequest(simulationPath);
  await testRule.click();
  await pending;
  await expect(testRule).toBeDisabled();
  await page.clock.fastForward(30_001);
  await expect(page.locator('.ant-notification-notice-error')).toContainText('Не удалось выполнить запрос');
  await expect(testRule).toBeEnabled();
  await page.unroute(simulationPath);
  await testRule.click();
  await expect(noMatches).toBeVisible();
});
