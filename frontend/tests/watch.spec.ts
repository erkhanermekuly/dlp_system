import { expect, test } from '@playwright/test';
import { randomUUID } from 'node:crypto';
import { capture, choose, chooseNth, expectNoHorizontalScroll, open, showSection, signIn, watchErrors } from './helpers';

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
  await page.getByPlaceholder('Имя компьютера').fill('DEMO-PC-003');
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

test('one-day computer recording shows agent-reported status and hourly snapshots in the archive', async ({ page }) => {
  await signIn(page);
  const hostname = 'UI-RECORDING-' + Date.now();
  const token = await page.request.post('/api/v1/enrollment-tokens', { data: { department: 'Synthetic recording' } });
  expect(token.ok()).toBe(true);
  const enrollment = await page.request.post('/api/v1/agents/enroll', { data: { token: (await token.json()).token, hostname, agent_version: '0.9.11' } });
  expect(enrollment.ok()).toBe(true);
  const { agent_token: agentToken, endpoint_id: endpointId } = await enrollment.json();
  const headers = { Authorization: 'Bearer ' + agentToken };
  const agent = { username: 'test-user', capabilities: ['watch.screen'] };
  expect((await page.request.post('/api/v1/agents/heartbeat', { headers, data: agent })).ok()).toBe(true);

  await open(page, 'Устройства');
  await page.getByPlaceholder('Имя компьютера').fill(hostname);
  const row = page.getByRole('row').filter({ hasText: hostname });
  await row.click();
  const card = page.getByRole('dialog', { name: hostname });
  await card.getByRole('button', { name: 'Особый контроль…' }).click();
  const form = page.getByRole('dialog', { name: 'Постановка под особый контроль' });
  await expect(form.getByLabel('Учётная запись Windows')).toHaveValue('');
  await choose(form.getByLabel('Запись экрана'), 'Непрерывная видеозапись');
  await expect(form.getByLabel('Срок, дней')).toHaveValue('1');
  await form.getByRole('checkbox', { name: 'Сохранять отдельный снимок каждый час' }).check();
  await form.getByLabel('Обоснование').fill('Служебная проверка на тестовом компьютере');
  const created = page.waitForResponse((response) => response.url().endsWith('/api/v1/watch/orders') && response.request().method() === 'POST');
  await form.getByRole('button', { name: 'Ввести в действие' }).click();
  const response = await created;
  expect(response.status()).toBe(201);
  expect(response.request().postDataJSON()).toMatchObject({ days: 1, hourly_snapshots: true, interval_seconds: 1, endpoint_id: endpointId, username: '' });
  const order = await response.json();
  expect(Date.parse(order.expires_at) - Date.parse(order.starts_at)).toBe(86_400_000);

  await expect(row.getByText('Ожидает начала записи')).toBeVisible();
  await expect(card.getByText('Ожидает начала записи')).toBeVisible();
  await expect(card.getByText(/агент пока не подтвердил поддержку часовых снимков/i)).toBeVisible();
  const heartbeat = await page.request.post('/api/v1/agents/heartbeat', {
    headers,
    data: { ...agent, capabilities: [...agent.capabilities, 'watch.hourly'], watch_recordings: [{ order_id: order.id, username: agent.username, status: 'recording' }] },
  });
  expect(heartbeat.ok()).toBe(true);
  await expect(row.getByText('Идёт запись экрана')).toBeVisible({ timeout: 20_000 });
  await expect(card.getByText('Последний отчёт о записи')).toBeVisible({ timeout: 20_000 });
  await expect(card.getByText(/агент пока не подтвердил поддержку часовых снимков/i)).toHaveCount(0);

  const jpeg = await page.screenshot({ type: 'jpeg' });
  const uploaded = await page.request.post('/api/v1/agents/recordings', {
    headers,
    multipart: {
      order_id: order.id,
      frame_id: randomUUID(),
      captured_at: new Date().toISOString(),
      trigger: 'hourly',
      monitor: '0',
      monitors: '1',
      username: agent.username,
      width: '1440',
      height: '1000',
      frame: { name: 'capture.jpg', mimeType: 'image/jpeg', buffer: jpeg },
    },
  });
  expect(uploaded.ok()).toBe(true);
  await card.getByRole('link', { name: /Особый контроль до/ }).click();
  const orderCard = page.getByRole('dialog');
  await expect(orderCard.getByText('Часовые снимки')).toBeVisible();
  await orderCard.getByRole('tab', { name: 'Записи экрана' }).click();
  await orderCard.getByLabel('Основание просмотра').fill('Проверка сохранённого ежечасного кадра');
  await orderCard.getByRole('button', { name: 'Открыть записи' }).click();
  const viewer = orderCard.getByRole('group', { name: 'Просмотр записей экрана' });
  const filtered = page.waitForResponse((response) => response.url().includes('/timeline?') && new URL(response.url()).searchParams.get('trigger') === 'hourly');
  await viewer.getByRole('checkbox', { name: 'Только часовые снимки' }).check();
  expect((await filtered).ok()).toBe(true);
  await expect(viewer.getByRole('img', { name: /Снимок экрана/ })).toBeVisible();
  await expect(viewer.getByText(/часовой снимок/)).toBeVisible();
  await chooseNth(viewer.getByRole('combobox', { name: 'Период записи' }), 1);
  await expect(viewer.getByRole('combobox', { name: 'Час записи' })).toBeVisible();
});
