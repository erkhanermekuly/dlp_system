import { expect, test } from '@playwright/test';
import { capture, choose, expectContentFits, expectNoHorizontalScroll, expectPageNotCovered, open, showSection, signIn, watchErrors } from './helpers';

test('console: overview, devices, policy lifecycle, incident action and narrow layout', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);

  // Overview; console and server are the same release, so there is no "server not updated" warning
  await expect(page.getByRole('heading', { level: 1, name: 'Обзор', exact: true })).toBeVisible();
  await expect(page.getByText('Сервер не обновлён.', { exact: true })).toHaveCount(0);
  // The overview after the owner's picture (26.11.2026): headline numbers, attention, severity, days and channels
  await expect(page.getByRole('heading', { name: 'Динамика событий' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Требует внимания' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Критичность', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Каналы контроля' })).toBeVisible();
  await expect(page.getByRole('button', { name: /Открытые инциденты/ })).toBeVisible();
  // The period is chosen with one click and every number follows it
  const period = page.getByRole('group', { name: 'Период' });
  await period.getByRole('button', { name: '30 дней' }).click();
  await expect(period.getByRole('button', { name: '30 дней' })).toHaveAttribute('aria-pressed', 'true');
  const days = async (count: number) => ((await (await page.request.get(`/api/v1/reports/summary?days=${count}`)).json()).trend as unknown[]).length;
  await expect(page.locator('.dlp-days-col')).toHaveCount(await days(30));
  await period.getByRole('button', { name: '7 дней' }).click();
  await expect(page.locator('.dlp-days-col')).toHaveCount(await days(7));
  // The badge of the incidents is the number of open incidents the server counts, not that of one page of the list
  const openIncidents = Number((await (await page.request.get('/api/v1/incidents?view=open&limit=1')).json()).total);
  // The rail counts them on the icon of their group, as Teams counts what is new.
  const railCount = page.getByRole('navigation', { name: 'Группы разделов' }).getByRole('button', { name: 'Расследование', exact: true }).locator('.dlp-rail-count');
  if (openIncidents > 0) await expect(railCount).toHaveText(openIncidents > 99 ? '99+' : String(openIncidents));
  else await expect(railCount).toHaveCount(0);
  await capture(page, 'overview');
  await showSection(page, 'Инциденты');
  const badge = page.getByRole('navigation', { name: 'Разделы консоли' }).getByRole('button', { name: 'Инциденты', exact: true }).locator('.dlp-nav-count');
  if (openIncidents > 0) await expect(badge).toHaveText(String(openIncidents));
  else await expect(badge).toHaveCount(0);
  await open(page, 'Обзор');

  // A tooltip appears over the page and leaves the page visible
  await page.getByRole('button', { name: 'Светлая тема' }).hover();
  await expect(page.getByRole('tooltip', { name: 'Светлая тема' })).toBeVisible();
  await expectPageNotCovered(page);

  // Devices: search, filters, card with history
  await open(page, 'Устройства');
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('DEMO-PC-001');
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await page.locator('tbody tr').first().click();
  const device = page.getByRole('dialog');
  await expect(device.getByText('Windows 11 Enterprise (DEMO)', { exact: true })).toBeVisible();
  await expect(device.getByRole('heading', { name: 'История изменений статуса' })).toBeVisible();
  await expect(device.getByRole('heading', { name: /История событий/ })).toBeVisible();
  await expectPageNotCovered(page);
  await capture(page, 'device-card');
  await device.getByRole('button', { name: 'Закрыть' }).click();
  await page.getByRole('searchbox', { name: 'Поиск' }).fill('');
  await choose(page.getByLabel('Группа устройств'), 'Пилотная группа');
  await expect(page.locator('tbody tr')).toHaveCount(6);
  await choose(page.getByLabel('Подразделение'), 'Бухгалтерия');
  await expect(page.locator('tbody tr')).toHaveCount(2);
  await capture(page, 'devices-filtered');

  // Policies: create, test, save, publish, archive
  await open(page, 'Политики');
  await page.getByRole('button', { name: 'Создать политику' }).click();
  const editor = page.getByRole('dialog');
  const policyName = 'UI test ' + Date.now();
  await editor.getByLabel('Название').fill(policyName);
  // PL-02: the rule is limited to people of groups of the directory. Typed key by key, as a person types: the comma
  // and the space inside a name of a group stay where they were typed.
  await editor.getByLabel('Группы пользователей AD').pressSequentially('KAZTBU\\Отдел кадров, Деканат');
  await expect(editor.getByLabel('Группы пользователей AD')).toHaveValue('KAZTBU\\Отдел кадров, Деканат');
  await editor.getByLabel('Исключения').pressSequentially('temp, backup');
  await expect(editor.getByLabel('Исключения')).toHaveValue('temp, backup');
  await editor.getByLabel('Исключения').fill('');
  await editor.getByLabel('Дата начала действия').waitFor();
  await editor.getByRole('button', { name: 'Тестировать' }).click();
  await expect(editor.getByText('Правило сработало', { exact: true })).toBeVisible();
  await capture(page, 'policy-editor');
  await editor.getByRole('button', { name: 'Сохранить черновик' }).click();
  // A saved policy is a draft; its card stays open with the button that puts it in force
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'нажмите «Опубликовать»' })).toBeVisible();
  await expect(page.getByRole('dialog').getByText('черновик v1')).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Опубликовать', exact: true }).click();
  await page.getByRole('searchbox', { name: 'Поиск' }).fill(policyName);
  await expect(page.locator('tbody tr')).toHaveCount(1);
  await expect(page.locator('tbody tr').first()).toContainText('действует v1');
  await expect(page.locator('tbody tr').first()).toContainText('группы AD: KAZTBU\\Отдел кадров, Деканат');
  await page.locator('tbody tr').first().click();
  await page.getByRole('dialog').getByRole('button', { name: 'В архив' }).click();
  await page.getByRole('button', { name: 'Перенести в архив' }).click();
  await expect(page.locator('tbody tr').first()).toContainText('В архиве');

  // Manual document check never calls an unsupported format safe (the type is told by the bytes, not by the name)
  await page.getByRole('button', { name: 'Проверить документ' }).click();
  await page.getByRole('dialog').locator('input[type=file]').setInputFiles({ name: 'unsupported.zip', mimeType: 'application/zip', buffer: Buffer.from([0, 1, 2, 255, 115, 121, 110]) });
  await page.getByRole('button', { name: 'Проверить содержимое' }).click();
  await expect(page.getByText('Содержимое не проверено', { exact: true })).toBeVisible();
  await page.getByRole('dialog').getByRole('button', { name: 'Отмена' }).click();

  // Incident: add an investigation step
  await open(page, 'Инциденты');
  await page.locator('tbody tr').first().click();
  const incident = page.getByRole('dialog');
  await expect(incident.getByRole('heading', { name: 'История расследования' })).toBeVisible();
  await choose(incident.getByLabel('Статус'), 'В расследовании');
  const comment = 'Проверено в браузерном сценарии ' + Date.now();
  await incident.getByLabel('Комментарий').fill(comment);
  await incident.getByRole('button', { name: 'Сохранить запись' }).click();
  await expect(incident.getByText(comment, { exact: true })).toBeVisible();
  await capture(page, 'incident-card');
  await incident.getByRole('button', { name: 'Закрыть' }).click();

  // The action is in the audit log, in plain words
  await open(page, 'Журнал аудита');
  await expect(page.getByText('Действие по инциденту', { exact: true }).first()).toBeVisible();

  // The console starts dark; the light scheme and a phone-width viewport
  await page.getByRole('button', { name: 'Светлая тема' }).click();
  await open(page, 'Обзор');
  await expect(page.getByRole('heading', { name: 'Динамика событий' })).toBeVisible();
  await capture(page, 'overview-light');
  await page.getByRole('button', { name: 'Тёмная тема' }).click();
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(page.getByRole('heading', { level: 1, name: 'Обзор', exact: true })).toBeVisible();
  await expectNoHorizontalScroll(page);
  await expectContentFits(page);
  await capture(page, 'overview-phone');
  await page.getByRole('button', { name: 'Открыть навигацию' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Отчёты', exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Отчёты', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Результаты расследований' })).toBeVisible();
  await expectNoHorizontalScroll(page);
  await expectContentFits(page);
  await capture(page, 'reports-phone');

  expect(errors).toEqual([]);
});

test('USB protocol status becomes unknown when the list cannot be refreshed', async ({ page }) => {
  await signIn(page);
  await page.clock.install();
  const protocols = [
    { id: 'current', state: 'current_protocol' },
    { id: 'expired', state: 'expired' },
  ].map((protocol) => ({
    ...protocol, endpoint_id: 'test-device', mechanism: 'windows.removable_storage.deny_write',
    os: 'Windows', agent_version: '0.9.11', tester: 'Испытатель', notes: 'Синтетический протокол',
    tested_at: '2026-11-01T00:00:00Z', expires_at: '2026-12-01T00:00:00Z',
  }));
  let unavailable = false;
  await page.route('**/api/v1/enforcement-tests', async (route) => {
    if (unavailable) await route.fulfill({ status: 503, json: { detail: 'Ошибка обновления протоколов' } });
    else await route.fulfill({ json: protocols });
  });

  await page.goto('/#/endpoints?tab=tests');
  const list = page.getByRole('table', { name: 'Протоколы испытаний' });
  await expect(list.getByText('Условия протокола совпадают')).toBeVisible();
  await expect(list.getByText('Срок протокола истёк')).toBeVisible();

  unavailable = true;
  await page.clock.fastForward(61_000);
  const error = page.getByRole('alert').filter({ hasText: 'Ошибка обновления протоколов' });
  await expect(error).toBeVisible();
  await expect(list.getByText('Состояние неизвестно')).toHaveCount(protocols.length);

  unavailable = false;
  await error.getByRole('button', { name: 'Повторить' }).click();
  await expect(error).toHaveCount(0);
  await expect(list.getByText('Условия протокола совпадают')).toBeVisible();
});

test('an older light preference opens incidents in the new dark workspace', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('dlp-theme', 'light'));
  await signIn(page);
  await open(page, 'Инциденты');
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
  for (const selector of ['.dlp-top', '.dlp-pane', '.dlp-main', '.dlp-view', '.dlp-panel', '.dlp-table th']) {
    const rgb = await page.locator(selector).first().evaluate(el => getComputedStyle(el).backgroundColor);
    expect(rgb).toMatch(/^rgb\(\d{1,2}, \d{1,2}, \d{1,2}\)$/);
  }
  await expect(page.locator('.scene-summary .scene-incident')).toBeVisible();
  await capture(page, 'incidents-dark');
  await open(page, 'Политики');
  await expect(page.locator('.scene-summary .scene-policy')).toBeVisible();
  await capture(page, 'policies-art');
  await open(page, 'События');
  const art = await page.locator('.dlp-page-head').evaluate(el => getComputedStyle(el, '::after').backgroundImage);
  expect(art).toContain('events-');
  await capture(page, 'events-art');
  await page.getByRole('button', { name: 'Светлая тема', exact: true }).click();
  await page.reload();
  await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
});
