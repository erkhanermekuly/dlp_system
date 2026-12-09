import { readFileSync } from 'node:fs';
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

test('a download policy is simulated with a browser download event', async ({ page }) => {
  await signIn(page);
  await open(page, 'Политики');
  await page.getByRole('button', { name: 'Создать политику' }).click();
  const editor = page.getByRole('dialog');
  await editor.getByLabel('Название').fill('Тест политики скачивания');
  await choose(editor.getByLabel('Канал', { exact: true }), 'Загрузки браузера');
  await choose(editor.getByLabel('Классификатор'), 'ИИН (12 цифр с контрольным разрядом)');
  await choose(editor.getByLabel('Режим'), 'Block — карантин и предупреждение');

  const simulate = editor.getByRole('button', { name: 'Тестировать', exact: true });
  const simulated = page.waitForRequest('**/api/v1/policies/test');
  await simulate.click();
  expect((await simulated).postDataJSON()).toMatchObject({
    event_type: 'file.download',
    policy: { channel: 'download', mode: 'block', value: 'kz_iin' },
  });
  await expect(editor.getByText('Правило сработало', { exact: true })).toBeVisible();
  await editor.getByLabel('Метаданные тестового события · JSON').fill('{"filename":"clean.txt","inspection_status":"inspected","classifications":[]}');
  await simulate.click();
  await expect(editor.getByText('Совпадений нет', { exact: true })).toBeVisible();
});

test('a labelled document set compares a draft with the active publication', async ({ page }) => {
  await signIn(page);
  const rule = { name: 'Проверка качества на наборе', channel: 'file', condition: 'keyword', value: 'published-marker', mode: 'alert', severity: 'medium', inspect_content: true };
  const created = await page.request.post('/api/v1/policies', { data: rule });
  expect(created.ok()).toBe(true);
  const { id, version } = await created.json();
  const status = `/api/v1/policies/${id}/status`;
  try {
    expect((await page.request.post(status, { data: { status: 'active' } })).ok()).toBe(true);
    expect((await page.request.put(`/api/v1/policies/${id}?expected_version=${version}`, { data: { ...rule, value: 'draft-marker' } })).ok()).toBe(true);

    await open(page, 'Политики');
    await page.getByText(rule.name, { exact: true }).click();
    const editor = page.getByRole('dialog');
    const csvButton = editor.getByRole('button', { name: 'Скачать CSV', exact: true });
    await expect(csvButton).toHaveCount(0);
    const privateText = 'synthetic text only present in the uploaded document';
    const documents = [
      { name: '=1+1,документ.txt', body: `draft-marker ${privateText}` },
      { name: 'missed.txt', body: 'published-marker' },
      { name: 'false-alarm.txt', body: 'draft-marker' },
      { name: 'clean.txt', body: 'ordinary document' },
    ];
    await editor.locator('input[type=file][name=files]').setInputFiles(documents.map(({ name, body }) => ({ name, mimeType: 'text/plain', buffer: Buffer.from(body) })));
    const expectations = documents.map(({ name }, index) => editor.getByLabel(`Ожидаемый результат для файла ${index + 1}: ${name}`, { exact: true }));
    for (const [index, field] of expectations.entries()) {
      await choose(field, index < 2 ? 'Ожидается совпадение' : 'Ожидается отсутствие совпадения');
    }
    await editor.getByRole('checkbox', { name: /missed\.txt/ }).check();

    const [answer] = await Promise.all([
      page.waitForResponse('**/api/v1/policies/corpus-test'),
      editor.getByRole('button', { name: 'Проверить на наборе', exact: true }).click(),
    ]);
    expect(answer.ok()).toBe(true);
    expect(await answer.json()).toMatchObject({
      quality: { true_positives: 1, false_negatives: 1, false_positives: 1, true_negatives: 1, recall_percent: 50, false_positive_percent: 50 },
      scan_quality: { total: 1, unread: 1, read_percent: 0 },
      comparison: { version, gained_matches: 2, lost_matches: 1 },
    });
    await expect(editor.getByText('Качество правила', { exact: true })).toBeVisible();
    await expect(editor.getByText(`Действующая версия ${version}`, { exact: true })).toBeVisible();
    await expect(editor.getByText('Чтение сканов', { exact: true })).toBeVisible();

    const [download] = await Promise.all([page.waitForEvent('download'), csvButton.click()]);
    expect(download.suggestedFilename()).toMatch(/^dlp-policy-corpus-.+\.csv$/);
    const contents = readFileSync((await download.path())!);
    expect(contents.subarray(0, 3)).toEqual(Buffer.from([0xef, 0xbb, 0xbf]));
    const csv = contents.subarray(3).toString('utf8');
    const lines = csv.split('\r\n');
    expect(lines[0]).toBe('Раздел,Показатель,Значение,Номер,Документ,Ожидаемый результат,Правило из формы,Действующее правило,Чтение документа,Причина,Скан,OCR,Классификаторы');
    expect(lines.every((line) => !line.includes('\n'))).toBe(true);
    expect(lines).toContainEqual(expect.stringContaining(`Сводка,Политика,${rule.name},`));
    expect(lines).toContainEqual(expect.stringMatching(/^Сводка,Время проверки,\d{4}-\d{2}-\d{2}T[\d:.]+Z,/));
    expect(lines).toContainEqual(expect.stringContaining('Качество правила,Верные совпадения,1,'));
    expect(lines).toContainEqual(expect.stringContaining(`Действующая версия ${version},Исчезнувшие совпадения,1,`));
    expect(lines).toContainEqual(expect.stringContaining('Чтение сканов,Отмечено сканов,1,'));
    expect(lines).toContainEqual(expect.stringContaining(`,1,"'=1+1,документ.txt",Ожидается совпадение,Совпадение,Пропуск,Прочитан,`));
    expect(lines).toContainEqual(expect.stringContaining(',3,false-alarm.txt,Ожидается отсутствие совпадения,Ложное срабатывание,Нет совпадения,Прочитан,'));
    expect(csv).not.toContain(privateText);
    expect(csv).not.toContain('draft-marker');
    expect(csv).not.toContain('published-marker');

    await choose(expectations[0], 'Без разметки');
    await expect(editor.getByText('Качество правила', { exact: true })).toHaveCount(0);
    await expect(csvButton).toHaveCount(0);
  } finally {
    expect((await page.request.post(status, { data: { status: 'archived' } })).ok()).toBe(true);
  }
});
