import { expect, test } from '@playwright/test';
import { expectContentFits, open, signIn, watchErrors } from './helpers';

test('assistant analyses all incidents and opens a focused analysis from the source card', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const incidents = await page.request.get('/api/v1/incidents?view=all&limit=1');
  expect(incidents.ok()).toBeTruthy();
  const { total } = await incidents.json();

  await open(page, 'ИИ-ассистент');
  await expect(page.getByRole('heading', { name: 'Все доступные инциденты' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Спросить', exact: true })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Что видно по компьютерам, политикам и мониторингу?', exact: true })).toBeVisible();

  const projectReply = page.waitForResponse('**/api/v1/assistant/analyze');
  await page.getByRole('button', { name: 'Какие инциденты проверить в первую очередь?' }).click();
  const project = await projectReply;
  expect(project.ok()).toBeTruthy();
  expect(project.request().postDataJSON()).toEqual({ question: 'Какие инциденты проверить в первую очередь?', language: 'ru', focus: 'priority' });
  const { mode, coverage, sources } = await project.json();
  expect(coverage.incidents).toBe(total);
  await expect(page.getByRole('heading', { name: 'Результат анализа' })).toBeVisible();
  await expect(page.getByText(mode === 'ai' ? 'Ответ ИИ-модели' : 'Локальный анализ по правилам')).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Карточки инцидентов' })).toBeVisible();

  const source = sources[0];
  expect(source).toBeDefined();
  await page.getByRole('link', { name: source.number, exact: true }).click();
  const incidentCard = page.getByRole('dialog');
  await incidentCard.getByRole('button', { name: 'Разобрать с ассистентом' }).click();
  await expect(page.getByRole('heading', { name: `Инцидент ${source.number}`, exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Какие каналы видны в связанных событиях?', exact: true })).toBeVisible();

  const focusedReply = page.waitForResponse('**/api/v1/assistant/analyze');
  const question = 'Что известно об этом инциденте?';
  await page.getByLabel('Вопрос ассистенту').fill(question);
  await page.getByRole('button', { name: 'Спросить', exact: true }).click();
  const focused = await focusedReply;
  expect(focused.ok()).toBeTruthy();
  expect(focused.request().postDataJSON()).toEqual({ question, language: 'ru', incident_id: source.id });
  await expect(page.getByRole('link', { name: source.number, exact: true })).toBeVisible();
  await page.setViewportSize({ width: 760, height: 900 });
  await expectContentFits(page);

  await page.getByRole('link', { name: 'Перейти к обзору DLP' }).click();
  await expect(page.getByRole('heading', { name: 'Все доступные инциденты' })).toBeVisible();
  expect(errors).toEqual([]);
});

test('assistant checks the model on demand and lets the operator retry', async ({ page }) => {
  const errors = watchErrors(page);
  const provider = { model: 'qwen3-8', provider: 'remote' };
  const connectionChecks: { method: string; body: string | null }[] = [];
  await page.route('**/api/v1/assistant/status', (route) => route.fulfill({ json: { ...provider, model_status: 'configured' } }));
  await page.route('**/api/v1/assistant/test', (route) => {
    const request = route.request();
    connectionChecks.push({ method: request.method(), body: request.postData() });
    const modelStatus = connectionChecks.length === 1 ? 'unavailable' : 'ready';
    return route.fulfill({ json: { ...provider, model_status: modelStatus } });
  });

  await signIn(page);
  await open(page, 'ИИ-ассистент');
  await expect(page.getByRole('heading', { name: 'Подключение ИИ-модели' })).toBeVisible();
  await expect(page.getByText(`Внешняя модель · ${provider.model}`, { exact: true })).toBeVisible();
  await expect(page.getByText('Проверка отправляет тестовый запрос без данных DLP.', { exact: true })).toBeVisible();
  await expect(page.getByText('При анализе внешний провайдер получает вопрос и сводку DLP.', { exact: true })).toBeVisible();
  await expect(page.getByText('Подключение ещё не проверено', { exact: true })).toBeVisible();
  expect(connectionChecks).toEqual([]);

  const checkConnection = page.getByRole('button', { name: 'Проверить подключение', exact: true });
  await checkConnection.click();
  await expect(page.getByText('ИИ-модель временно недоступна.', { exact: true })).toBeVisible();
  await checkConnection.click();
  await expect(page.getByText('Подключение работает', { exact: true })).toBeVisible();
  expect(connectionChecks).toEqual([{ method: 'POST', body: null }, { method: 'POST', body: null }]);
  expect(errors).toEqual([]);
});
