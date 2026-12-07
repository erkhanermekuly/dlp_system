import { expect, test } from '@playwright/test';
import { capture, expectNoHorizontalScroll, open, showSection, signIn, watchErrors } from './helpers';

// Live control. The demo computers have no running agent: their heartbeats look fresh but no live channel is
// open, so the viewing says the agent is connecting. The pictures themselves are covered by the contract tests and
// by the check with the real agent.

test('live control: a newly connected agent keeps recording when the browser closes', async ({ page, browser, baseURL, request }) => {
  await signIn(page);
  const hostname = 'UI-CONTROL-' + Date.now();
  // Keep the demo computers out of this list while exercising the real enrollment and live control APIs.
  await page.route((url) => url.pathname === '/api/v1/control', async (route) => {
    const response = await route.fetch();
    const overview = await response.json();
    await route.fulfill({ response, json: { ...overview, endpoints: overview.endpoints.filter((endpoint: { hostname: string }) => endpoint.hostname === hostname) } });
  });
  await open(page, 'Контроль');
  await expect(page.getByText('Компьютеров нет')).toBeVisible();
  await page.getByRole('button', { name: 'Подключить устройство' }).click();
  await expect(page.getByRole('dialog', { name: 'Подключить устройство' })).toBeVisible();
  await page.goto('/#/control');
  await expect(page.getByText('Компьютеров нет')).toBeVisible();

  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Synthetic live control' } });
  expect(token.ok()).toBe(true);
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname, agent_version: '0.9.11' } });
  expect(enrollment.ok()).toBe(true);
  const { agent_token: agentToken } = await enrollment.json();
  const headers = { Authorization: 'Bearer ' + agentToken };
  expect((await page.request.post('/api/v1/agents/heartbeat', { headers, data: { username: 'test-user', capabilities: ['live.screen'] } })).ok()).toBe(true);
  expect((await page.request.get('/api/v1/agents/live?wait=0', { headers })).ok()).toBe(true);
  const row = page.locator('tbody tr').filter({ hasText: hostname });
  await expect(row).toBeVisible({ timeout: 20_000 });
  await row.getByRole('switch', { name: 'Контроль ' + hostname }).click();
  const dialog = page.getByRole('dialog', { name: 'Контроль компьютера ' + hostname });
  await dialog.getByLabel('Основание').fill('Проверка записи на новом тестовом устройстве');
  await dialog.getByRole('button', { name: 'Включить и смотреть' }).click();
  await page.getByRole('button', { name: 'Записать видео', exact: true }).click();
  await expect(row.getByText('Ожидает начала записи')).toBeVisible();

  const original = await (await page.request.get('/api/v1/control')).json();
  const view = original.recording_views.find((entry: { hostname: string }) => entry.hostname === hostname);
  expect(view?.recording?.id).toBeTruthy();
  const storageState = await page.context().storageState();
  const jpeg = await page.screenshot({ type: 'jpeg' });
  await page.context().close();

  // This picture reaches the server without any browser context viewing the screen.
  expect((await request.post('/api/v1/agents/live-frame', {
    headers,
    multipart: {
      state: 'streaming', captured_at: new Date().toISOString(), width: '1440', height: '1000', monitors: '1',
      frame: { name: 'frame.jpg', mimeType: 'image/jpeg', buffer: jpeg },
    },
  })).ok()).toBe(true);

  const reopened = await browser.newContext({ baseURL, storageState });
  try {
    const tab = await reopened.newPage();
    await tab.goto('/#/control');
    await expect(tab.getByText('Запись продолжается после закрытия браузера.', { exact: false })).toBeVisible();
    const resumedRow = tab.locator('tbody tr').filter({ hasText: hostname });
    await expect(resumedRow.getByText('Идёт запись экрана')).toBeVisible();
    await tab.getByRole('button', { name: 'Остановить запись', exact: true }).click();
    await expect(tab.getByRole('button', { name: 'Записать видео', exact: true })).toBeVisible();

    // The same recording contains the picture captured while the browser was closed.
    const recording = await (await tab.request.get(`/api/v1/control/recordings/${view.recording.id}`)).json();
    expect(recording.recording.recording).toBe(false);
    expect(recording.frames).toHaveLength(1);
    const toggle = resumedRow.getByRole('switch', { name: 'Контроль ' + hostname });
    await toggle.click();
    await expect(toggle).not.toBeChecked();
  } finally {
    await reopened.close();
  }
});

test('live control: switching a computer on opens its screen, the switch and the stop button end it', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Контроль');
  const row = page.locator('tbody tr').filter({ hasText: 'DEMO-PC-003' });
  await expect(row).toBeVisible();
  const toggle = row.getByRole('switch', { name: 'Контроль DEMO-PC-003' });
  await expect(toggle).not.toBeChecked();
  await capture(page, 'control-list');

  // Switching on asks for the reason, then the viewing starts at once.
  await toggle.click();
  const dialog = page.getByRole('dialog', { name: 'Контроль компьютера DEMO-PC-003' });
  await dialog.getByLabel('Основание').fill('Проверка сообщения о передаче ведомости');
  await dialog.getByRole('button', { name: 'Включить и смотреть' }).click();
  await expect(dialog).toBeHidden();
  await expect(toggle).toBeChecked();
  const screen = page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' });
  await expect(screen.getByRole('heading', { name: /DEMO-PC-003/ })).toBeVisible();
  // No agent runs behind the demo computer: after the wait the viewer says what is going on instead of hanging.
  await expect(screen.getByText('Агент на связи, канал показа экрана подключается…').first()).toBeVisible({ timeout: 20_000 });
  await capture(page, 'control-viewing');
  await expectNoHorizontalScroll(page);

  await screen.getByRole('button', { name: 'Остановить', exact: true }).click();
  await expect(screen).toBeHidden();

  // Watching again takes the reason given before; switching off ends the control.
  await row.getByRole('button', { name: 'Смотреть' }).click();
  const again = page.getByRole('dialog', { name: 'Смотреть экран DEMO-PC-003' });
  await expect(again.getByLabel('Основание')).toHaveValue('Проверка сообщения о передаче ведомости');
  await again.getByRole('button', { name: 'Смотреть', exact: true }).click();
  await expect(page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' })).toBeVisible();
  await toggle.click();
  await expect(toggle).not.toBeChecked();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'снят с контроля' })).toBeVisible();
  await expect(page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' })).toBeHidden();

  // Every step is in the audit log.
  await open(page, 'Журнал аудита');
  await expect(page.getByText('Контроль: начат просмотр экрана').first()).toBeVisible();
  await expect(page.getByText('Контроль: компьютер снят с контроля').first()).toBeVisible();
  expect(errors).toEqual([]);
});

test('live control: the row says why a computer cannot be watched, a newer console asks for a reload', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Контроль');
  const row = (hostname: string) => page.locator('tbody tr').filter({ hasText: hostname });
  // The demo has an outdated agent, agents without the live view, computers off line and two that can show their screen.
  await expect(row('DEMO-PC-019')).toContainText('агент 0.0.9 не умеет показывать экран — нужен 0.7.0 или новее');
  await expect(row('DEMO-PC-022')).toContainText('не на связи с');
  await expect(row('DEMO-PC-003')).toContainText('агент на связи, канал показа экрана подключается');
  await capture(page, 'control-reasons');

  // The search also takes the address the row shows; a search that finds nothing says so and is reset in one click.
  const search = page.getByRole('searchbox', { name: 'Поиск' });
  await search.fill('192.0.2.12');
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await expect(row('DEMO-PC-003')).toBeVisible();
  await search.fill('нет-такого-компьютера');
  await expect(page.getByText('Ничего не найдено по «нет-такого-компьютера»')).toBeVisible();
  await page.getByRole('button', { name: 'Сбросить поиск' }).click();
  await expect(row('DEMO-PC-001')).toBeVisible();

  // The server now serves another build of the console: the open page offers to reload instead of hiding new sections.
  await page.route(
    (url) => url.pathname === '/',
    (route) => route.fulfill({ contentType: 'text/html', body: '<!doctype html><script type="module" crossorigin src="/assets/index-newer.js"></script>' }),
  );
  await page.evaluate(() => window.dispatchEvent(new Event('focus')));
  await expect(page.getByText('Консоль на сервере обновлена.')).toBeVisible();
  expect(errors).toEqual([]);
});

test('live control: a computer with an old agent opens a viewing that says what to do, not an error', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  const hostname = 'UI-LEGACY-CONTROL-' + Date.now();
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Synthetic legacy agent' } });
  expect(token.ok()).toBe(true);
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname, agent_version: '0.5.0' } });
  expect(enrollment.ok()).toBe(true);

  await open(page, 'Контроль');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(hostname);
  const row = page.locator('tbody tr').filter({ hasText: hostname });
  const toggle = row.getByRole('switch', { name: 'Контроль ' + hostname });
  await toggle.click();
  const dialog = page.getByRole('dialog', { name: 'Контроль компьютера ' + hostname });
  await dialog.getByLabel('Основание').fill('Проверка работы контроля на старом агенте');
  await dialog.getByRole('button', { name: 'Включить и смотреть' }).click();
  await expect(dialog).toBeHidden();
  const screen = page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' });
  await expect(screen.getByText('Агент 0.5.0 не умеет показывать экран')).toBeVisible({ timeout: 20_000 });
  await expect(screen.getByText(/Запустите на компьютере агент 0\.7\.0 или новее/)).toBeVisible();
  await expect(page.locator('.ant-notification-notice-error')).toHaveCount(0);
  await screen.getByRole('button', { name: 'Остановить', exact: true }).click();
  await toggle.click();
  expect(errors).toEqual([]);
});

test('live control: «Записать видео» records the viewing while it goes on, the recordings are kept under «Записи»', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Контроль');
  const row = page.locator('tbody tr').filter({ hasText: 'DEMO-PC-003' });
  await row.getByRole('switch', { name: 'Контроль DEMO-PC-003' }).click();
  const dialog = page.getByRole('dialog', { name: 'Контроль компьютера DEMO-PC-003' });
  await dialog.getByLabel('Основание').fill('Проверка записи трансляции экрана');
  await dialog.getByRole('button', { name: 'Включить и смотреть' }).click();
  await expect(dialog).toBeHidden();
  const screen = page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' });
  await expect(screen.getByText('Пока запись не включена, кадры не сохраняются', { exact: false })).toBeVisible();

  // The recording starts without stopping the viewing; the badge counts its length.
  await screen.getByRole('button', { name: 'Записать видео' }).click();
  await expect(screen.locator('.dlp-recording')).toContainText(/Запись \d+:\d\d/);
  await expect(screen.getByText(/идёт с записью: показанное сохраняется на сервере и хранится 180 дней/)).toBeVisible();
  await expect(screen.getByText('Агент на связи, канал показа экрана подключается…').first()).toBeVisible({ timeout: 20_000 });
  await expect(screen.locator('.dlp-recording')).toContainText(/Запись 0:0[1-9]/);
  await capture(page, 'control-recording');
  await expectNoHorizontalScroll(page);

  // Stopping the recording keeps the viewing; stopping the viewing ends the recording too.
  await screen.getByRole('button', { name: 'Остановить запись' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Запись сохранена' })).toBeVisible();
  await expect(screen.locator('.dlp-recording')).toBeHidden();
  await expect(screen.getByRole('button', { name: 'Записать видео' })).toBeVisible();
  await screen.getByRole('button', { name: 'Записать видео' }).click();
  await expect(screen.getByRole('button', { name: 'Остановить запись' })).toBeVisible();
  await screen.getByRole('button', { name: 'Остановить', exact: true }).click();
  await expect(screen).toBeHidden();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Просмотр остановлен, запись сохранена' })).toBeVisible();

  // Both recordings are listed; one without pictures (no agent runs behind the demo computer) says so.
  await page.getByRole('tab', { name: 'Записи' }).click();
  const recordings = page.locator('tbody tr').filter({ hasText: 'DEMO-PC-003' });
  await expect(recordings).toHaveCount(2);
  await expect(recordings.first()).toContainText('Проверка записи трансляции экрана');
  await expect(recordings.first()).toContainText('запись остановлена');
  await recordings.first().getByRole('button', { name: 'Смотреть' }).click();
  const sheet = page.getByRole('dialog').filter({ hasText: 'Запись экрана DEMO-PC-003' });
  await expect(sheet.getByText('В записи нет кадров')).toBeVisible();
  await sheet.getByRole('button', { name: 'Закрыть' }).click();
  await expect(sheet).toBeHidden();

  // The control is switched off again; every step is in the audit log.
  await page.getByRole('tab', { name: 'Компьютеры' }).click();
  await row.getByRole('switch', { name: 'Контроль DEMO-PC-003' }).click();
  await expect(row.getByRole('switch', { name: 'Контроль DEMO-PC-003' })).not.toBeChecked();
  await open(page, 'Журнал аудита');
  await expect(page.getByText('Контроль: начата запись экрана').first()).toBeVisible();
  await expect(page.getByText('Контроль: запись экрана завершена').first()).toBeVisible();
  await expect(page.getByText('Контроль: открыта запись экрана').first()).toBeVisible();
  expect(errors).toEqual([]);
});

test('live control: a recording goes on while the officer is on other pages and is stopped on return', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Контроль');
  const row = page.locator('tbody tr').filter({ hasText: 'DEMO-PC-003' });
  await row.getByRole('switch', { name: 'Контроль DEMO-PC-003' }).click();
  const dialog = page.getByRole('dialog', { name: 'Контроль компьютера DEMO-PC-003' });
  await dialog.getByLabel('Основание').fill('Проверка записи при переходе на другие страницы');
  await dialog.getByRole('button', { name: 'Включить и смотреть' }).click();
  await expect(dialog).toBeHidden();
  const screen = page.locator('.dlp-panel').filter({ hasText: 'Трансляция в реальном времени' });
  let releaseStart = () => {};
  const held = new Promise<void>((resolve) => { releaseStart = resolve; });
  await page.route('**/api/v1/control/views/*/recording', async (route) => {
    if (route.request().method() !== 'POST') return route.continue();
    const response = await route.fetch();
    await held;
    await route.fulfill({ response });
  });
  try {
    await screen.getByRole('button', { name: 'Записать видео' }).click();
    await expect.poll(async () => {
      const overview = await (await page.request.get('/api/v1/control')).json();
      return overview.recording_views.some((view: { hostname: string }) => view.hostname === 'DEMO-PC-003');
    }).toBe(true);
    // Both closing the tab and leaving through the console can happen before the start response arrives.
    await page.evaluate(() => window.dispatchEvent(new Event('pagehide')));
    await open(page, 'Инциденты');
  } finally {
    releaseStart();
  }
  await expect(screen).toBeHidden();
  await open(page, 'Контроль');
  // Back on the page the recording is shown again at once, with the button to stop it.
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Запись экрана DEMO-PC-003 продолжается' })).toBeVisible();
  await expect(screen.getByRole('heading', { name: /DEMO-PC-003/ })).toBeVisible();
  await expect(screen.getByText(/Запись продолжается после закрытия браузера/)).toBeVisible();
  await expect(screen.locator('.dlp-recording')).toContainText(/Запись \d+:\d\d/);
  await capture(page, 'control-recording-resumed');
  await screen.getByRole('button', { name: 'Остановить запись' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Запись сохранена' })).toBeVisible();
  await expect(screen.locator('.dlp-recording')).toBeHidden();
  await screen.getByRole('button', { name: 'Остановить', exact: true }).click();
  await expect(screen).toBeHidden();

  // The recording was stopped by the officer, not ended by the page that was left.
  await page.getByRole('tab', { name: 'Записи' }).click();
  const recorded = page.locator('tbody tr').filter({ hasText: 'Проверка записи при переходе на другие страницы' });
  await expect(recorded).toHaveCount(1);
  await expect(recorded).toContainText('запись остановлена');
  await page.getByRole('tab', { name: 'Компьютеры' }).click();
  await row.getByRole('switch', { name: 'Контроль DEMO-PC-003' }).click();
  await expect(row.getByRole('switch', { name: 'Контроль DEMO-PC-003' })).not.toBeChecked();
  expect(errors).toEqual([]);
});

test('live control: a recording plays on the clock it was recorded on, a locked screen is a moment of its own', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Контроль');
  await page.getByRole('tab', { name: 'Записи' }).click();
  // The demo keeps a recording of drawn pictures made three days ago: 180 days from its start are not over.
  const recording = page.locator('tbody tr').filter({ hasText: 'DEMO-PC-005' });
  await expect(recording).toContainText('ib.aigerim');
  await expect(recording).toContainText(/ещё 17[78] дн\./);
  await expect(page.getByText('Записи хранятся 180 дней от начала записи, затем удаляются автоматически.', { exact: false })).toBeVisible();
  await recording.getByRole('button', { name: 'Смотреть' }).click();

  const sheet = page.getByRole('dialog').filter({ hasText: 'Запись экрана DEMO-PC-005' });
  const picture = sheet.locator('img[alt^="Экран DEMO-PC-005"]');
  await expect(picture).toBeVisible();
  await expect.poll(() => picture.evaluate((image: HTMLImageElement) => image.complete && image.naturalWidth)).toBe(1280);
  await expect(sheet.getByText('Кадр 1 из 36')).toBeVisible();
  await expect(sheet.getByText('ДЕМО Отчёт кафедры.docx — Word', { exact: false })).toBeVisible();

  // One step forward, then the film runs by itself.
  await sheet.getByRole('button', { name: 'Следующий кадр' }).click();
  await expect(sheet.getByText('Кадр 2 из 36')).toBeVisible();
  await sheet.getByRole('button', { name: 'Скорость: ×1' }).click();
  await sheet.getByRole('button', { name: 'Скорость: ×2' }).click();
  await sheet.getByRole('button', { name: 'Воспроизвести' }).click();
  await expect(sheet.getByText(/Кадр ([4-9]|[1-3]\d) из 36/)).toBeVisible({ timeout: 15_000 });
  await sheet.getByRole('button', { name: 'Пауза' }).click();

  // The moment the screen was locked has no picture, and says what was there.
  await sheet.getByRole('slider', { name: 'Положение в записи' }).fill('305');
  await expect(sheet.getByText('Экран был заблокирован')).toBeVisible();
  await expect(sheet.getByText('Кадр 21 из 36')).toBeVisible();
  await capture(page, 'control-recording-locked');
  await sheet.getByRole('group', { name: 'Просмотр записи экрана' }).press('ArrowRight');
  await expect(sheet.getByText('Кадр 22 из 36')).toBeVisible();
  await expect(picture).toBeVisible();
  await expect(sheet.getByText('ДЕМО Ведомость.xlsx — Excel', { exact: false })).toBeVisible();
  await capture(page, 'control-recording-player');
  await sheet.getByRole('button', { name: 'Закрыть' }).click();
  await expect(sheet).toBeHidden();

  await open(page, 'Журнал аудита');
  await expect(page.getByText('Контроль: открыта запись экрана').first()).toBeVisible();
  expect(errors).toEqual([]);
});

test('a section whose code is gone after a server update asks for a reload instead of blanking the console', async ({ page }) => {
  await signIn(page);
  // The files of the build this page was opened with are gone from the server.
  await page.route('**/assets/control-*.js', (route) => route.fulfill({ status: 404, contentType: 'application/json', body: '{"detail":"Not Found"}' }));
  await showSection(page, 'Контроль');
  await page.getByRole('navigation', { name: 'Разделы консоли' }).getByRole('button', { name: 'Контроль', exact: true }).click();
  await expect(page.getByText('Этот раздел не загрузился: обновите страницу.')).toBeVisible();
  // The rest of the console still works.
  await open(page, 'Инциденты');
});
