import { expect, test } from '@playwright/test';
import { choose, expectContentFits, open, signIn, watchErrors } from './helpers';

test('assistant analyses all incidents and opens a focused analysis from the source card', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const incidents = await page.request.get('/api/v1/incidents?view=all&limit=1');
  expect(incidents.ok()).toBeTruthy();
  const { total, counts } = await incidents.json();

  await open(page, 'ИИ-ассистент');
  await expect(page.getByRole('heading', { name: 'Все доступные инциденты' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Спросить', exact: true })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Что видно по компьютерам, политикам и мониторингу?', exact: true })).toBeVisible();

  const projectReply = page.waitForResponse('**/api/v1/assistant/analyze');
  await page.getByRole('button', { name: 'Какие инциденты проверить в первую очередь?' }).click();
  const project = await projectReply;
  expect(project.ok()).toBeTruthy();
  expect(project.request().postDataJSON()).toEqual({ question: 'Какие инциденты проверить в первую очередь?', language: 'ru', focus: 'priority' });
  const { mode, coverage, project: facts, sources } = await project.json();
  expect(coverage.incidents).toBe(total);
  expect(facts).toMatchObject({ open_incidents: counts.open, unassigned_incidents: counts.unassigned });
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
  const detail = await page.request.get('/api/v1/incidents/' + source.id);
  expect(detail.ok()).toBeTruthy();
  const { number, severity, status, events_total } = await detail.json();
  const { incident } = await focused.json();
  expect(incident).toMatchObject({ number, severity, status, event_count: events_total });
  expect(Object.keys(incident.channels).length).toBeGreaterThan(0);
  await expect(page.getByRole('heading', { name: 'Факты из базы DLP', exact: true })).toBeVisible();
  const linkedEvents = page.getByText('Связанные события', { exact: true });
  await expect(linkedEvents).toBeVisible();
  await expect(linkedEvents.locator('..')).toContainText(String(events_total));
  await expect(page.getByText('Каналы связанных событий', { exact: true })).toBeVisible();
  await expect(page.getByRole('link', { name: source.number, exact: true })).toBeVisible();
  await page.setViewportSize({ width: 760, height: 900 });
  await expectContentFits(page);

  await page.getByRole('link', { name: 'Перейти к обзору DLP' }).click();
  await expect(page.getByRole('heading', { name: 'Все доступные инциденты' })).toBeVisible();
  expect(errors).toEqual([]);
});

test('assistant applies the incident period in rules mode and preserves the last result after cancellation', async ({ page }) => {
  const errors = watchErrors(page);
  const queryPath = '**/api/v1/assistant/query';
  await page.route('**/api/v1/assistant/status', (route) => route.fulfill({
    json: { model: 'qwen3-8', provider: 'remote', model_status: 'configured' },
  }));
  await signIn(page);
  await open(page, 'ИИ-ассистент');
  await choose(page.getByRole('combobox', { name: 'Способ анализа', exact: true }), 'Только правила DLP');
  await choose(page.getByRole('combobox', { name: 'Период инцидентов', exact: true }), 'Последние 7 дней');
  await expect(page.getByText('При анализе внешний провайдер получает вопрос и сводку DLP.', { exact: true })).toHaveCount(0);

  const question = 'Каково текущее состояние DLP?';
  await expect(page.getByLabel('Вопрос ассистенту')).toHaveCount(0);
  const submit = page.getByRole('button', { name: 'Сформировать сводку', exact: true });
  const [response] = await Promise.all([page.waitForResponse(queryPath), submit.click()]);
  expect(response.ok()).toBeTruthy();
  expect(response.request().postDataJSON()).toEqual({ question, language: 'ru', focus: 'overview', days: 7, use_model: false });
  const now = Date.now();
  const incidents = await page.request.get('/api/v1/incidents?view=all&limit=1', {
    params: { since: new Date(now - 7 * 24 * 60 * 60 * 1000).toISOString(), until: new Date(now).toISOString() },
  });
  expect(incidents.ok()).toBeTruthy();
  const { total } = await incidents.json();
  const rules = await response.json();
  expect(rules).toMatchObject({ mode: 'local', model_status: 'skipped', coverage: { incidents: total } });
  await expect(page.getByText('Локальный анализ по правилам', { exact: true })).toBeVisible();
  await expect(page.getByText('Подключение ещё не проверено', { exact: true })).toBeVisible();
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(page.url()).origin });
  await page.getByRole('button', { name: 'Скопировать ответ', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Скопировано', exact: true })).toBeVisible();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied.replace(/\r\n/g, '\n')).toBe(rules.answer);
  await page.setViewportSize({ width: 760, height: 900 });
  await expectContentFits(page);

  await page.route(queryPath, () => {});
  const nextQuestion = 'Как менялось число инцидентов?';
  const [pending] = await Promise.all([
    page.waitForRequest(queryPath),
    page.getByRole('button', { name: nextQuestion, exact: true }).click(),
  ]);
  const aborted = page.waitForEvent('requestfailed', (request) => request === pending);
  await page.getByRole('button', { name: 'Отменить запрос', exact: true }).click();
  expect((await aborted).failure()?.errorText).toContain('ERR_ABORTED');
  await expect(page.getByText('Запрос отменён', { exact: true })).toBeVisible();
  const result = page.locator('section').filter({ has: page.getByRole('heading', { name: 'Результат анализа', exact: true }) });
  await expect(result.getByText(question, { exact: true })).toBeVisible();
  await expect(result.getByText(nextQuestion, { exact: true })).toHaveCount(0);
  await expect(submit).toBeEnabled();
  await page.unroute(queryPath);
  const [retried] = await Promise.all([
    page.waitForResponse(queryPath),
    page.getByRole('button', { name: nextQuestion, exact: true }).click(),
  ]);
  expect(retried.ok()).toBeTruthy();
  await expect(result.getByText(nextQuestion, { exact: true })).toBeVisible();
  await expect(page.getByText('Запрос отменён', { exact: true })).toHaveCount(0);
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

  const testPath = '**/api/v1/assistant/test';
  await page.unroute(testPath);
  await page.route(testPath, () => {});
  const [pending] = await Promise.all([page.waitForRequest(testPath), checkConnection.click()]);
  const aborted = page.waitForEvent('requestfailed', (request) => request === pending);
  await page.getByRole('button', { name: 'Отменить запрос', exact: true }).click();
  expect((await aborted).failure()?.errorText).toContain('ERR_ABORTED');
  await expect(page.getByText('Запрос отменён', { exact: true })).toBeVisible();
  await expect(page.getByText('Подключение работает', { exact: true })).toBeVisible();
  await expect(checkConnection).toBeEnabled();
  await page.unroute(testPath);
  expect(errors).toEqual([]);
});
