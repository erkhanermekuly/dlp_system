import { expect, test } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { choose, open, signIn } from './helpers';

test('report exports use the displayed period and file PDFs in the register', async ({ page }) => {
  await signIn(page);
  await open(page, 'Отчёты');
  const report = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname === '/api/v1/reports/operational' && url.searchParams.get('days') === '7';
  });
  await choose(page.getByLabel('Период', { exact: true }), 'Последние 7 дней');
  const { since, until } = await (await report).json();
  expect(Date.parse(since)).not.toBeNaN();
  expect(Date.parse(until)).not.toBeNaN();
  await expect(page.getByText(/^Период отчёта:/)).toBeVisible();

  const plot = page.locator('.glass-plot');
  await expect(plot.locator('.glass-column')).toHaveCount(7);
  await plot.getByRole('button', { name: 'Каналы контроля' }).click();
  await expect(page.locator('.glass-shares h2')).toHaveText('Доля событий');
  await expect(page.locator('.report-file button')).toHaveCount(3);
  const exports = page.getByRole('button', { name: 'Экспорт', exact: true });
  const eventsRequest = page.waitForRequest(/\/api\/v1\/reports\/events\.csv\?/);
  const events = page.waitForEvent('download');
  await exports.click();
  await page.getByRole('menuitem', { name: 'События', exact: true }).click();
  const eventsUrl = new URL((await eventsRequest).url());
  expect(eventsUrl.searchParams.get('since')).toBe(since);
  expect(eventsUrl.searchParams.get('until')).toBe(until);
  expect((await events).suggestedFilename()).toBe('events.csv');

  const pdfRequest = page.waitForRequest(/\/api\/v1\/reports\/operational\.pdf\?/);
  const pdf = page.waitForEvent('download');
  await exports.click();
  await page.getByRole('menuitem', { name: 'Отчёт о работе системы', exact: true }).click();
  const pdfUrl = new URL((await pdfRequest).url());
  expect(pdfUrl.searchParams.get('days')).toBe('7');
  expect(pdfUrl.searchParams.get('since')).toBe(since);
  expect(pdfUrl.searchParams.get('until')).toBe(until);
  const downloaded = await pdf;
  expect(downloaded.suggestedFilename()).toMatch(/^Отчёт о работе DLP-системы .+\.pdf$/);
  expect(readFileSync((await downloaded.path())!).subarray(0, 4).toString()).toBe('%PDF');
  await expect(page.getByRole('heading', { level: 1, name: 'Отчёты' })).toBeVisible();

  await page.getByRole('button', { name: 'Выданные документы', exact: true }).click();
  const register = page.getByRole('table', { name: 'Выданные документы' });
  await expect(register.getByText('Отчёт о работе DLP-системы за 7 дн.', { exact: true }).first()).toBeVisible();
});

test('an unavailable report or failed download leaves the usable report sections open', async ({ page }) => {
  await signIn(page);
  await page.route(/\/api\/v1\/reports\/operational\?/, (route) => route.fulfill({ status: 503, json: { detail: 'Тестовая ошибка отчёта' } }));
  await open(page, 'Отчёты');
  await expect(page.getByRole('alert').filter({ hasText: 'Тестовая ошибка отчёта' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'События по периодам' })).toBeVisible();

  await page.route(/\/api\/v1\/reports\/events\.csv\?/, (route) => route.fulfill({ status: 503, json: { detail: 'Тестовая ошибка выгрузки' } }));
  await page.getByRole('button', { name: 'Экспорт', exact: true }).click();
  await page.getByRole('menuitem', { name: 'События', exact: true }).click();
  await expect(page.getByRole('alert').filter({ hasText: 'Тестовая ошибка выгрузки' })).toBeVisible();
  await expect(page.getByRole('heading', { level: 1, name: 'Отчёты' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'События по периодам' })).toBeVisible();
});

test('charts and export controls recover from a hung report or download', async ({ page }) => {
  await signIn(page);
  await page.clock.install();
  const operational = /\/api\/v1\/reports\/operational\?/;
  await page.route(operational, () => {});
  const waitingForReport = page.waitForRequest(operational);
  await open(page, 'Отчёты');
  await waitingForReport;
  await expect(page.getByRole('heading', { name: 'События по периодам' })).toBeVisible();
  await page.clock.fastForward(30_001);
  const reportError = page.getByRole('alert').filter({ hasText: 'Не удалось загрузить отчёт' });
  await expect(reportError).toBeVisible();
  await page.unroute(operational);
  await reportError.getByRole('button', { name: 'Повторить' }).click();
  await expect(page.getByRole('heading', { name: 'Устройства без связи' })).toBeVisible();

  const csv = /\/api\/v1\/reports\/events\.csv\?/;
  await page.route(csv, () => {});
  const waitingForDownload = page.waitForRequest(csv);
  const exportButton = page.getByRole('button', { name: 'Экспорт', exact: true });
  await exportButton.click();
  await page.getByRole('menuitem', { name: 'События', exact: true }).click();
  await waitingForDownload;
  await page.clock.fastForward(120_001);
  await expect(page.getByRole('alert').filter({ hasText: 'Не удалось скачать отчёт' })).toBeVisible();
  await expect(exportButton).toBeEnabled();
});

test('dashboard links retain the displayed period in event and incident lists and exports', async ({ page }) => {
  await signIn(page);
  const summaryFor = (days: string) => page.waitForResponse((response) => {
    const url = new URL(response.url());
    return url.pathname === '/api/v1/reports/summary' && url.searchParams.get('days') === days;
  });
  const dashboardPeriod = page.getByRole('group', { name: 'Период' });
  for (const entry of [
    { days: '1', period: 'Сегодня', tile: 'События', list: 'events', title: 'События' },
    { days: '30', period: '30 дней', tile: 'Новые инциденты', list: 'incidents', title: 'Инциденты' },
  ]) {
    const summary = summaryFor(entry.days);
    await dashboardPeriod.getByRole('button', { name: entry.period, exact: true }).click();
    const { since, until } = await (await summary).json();
    const list = page.waitForRequest((request) => new URL(request.url()).pathname === '/api/v1/' + entry.list);
    await page.locator('button.dlp-stat').filter({ has: page.getByText(entry.tile, { exact: true }) }).click();
    const listQuery = new URL((await list).url()).searchParams;
    expect(listQuery.get('since')).toBe(since);
    expect(listQuery.get('until')).toBe(until);
    await expect(page.getByRole('heading', { level: 1, name: entry.title })).toBeVisible();
    await expect(page.getByLabel('Период с')).not.toHaveValue('');
    await expect(page.getByLabel('Период по')).not.toHaveValue('');

    const csv = page.waitForRequest((request) => new URL(request.url()).pathname === '/api/v1/reports/' + entry.list + '.csv');
    const downloaded = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Экспорт', exact: true }).click();
    await page.getByRole('menuitem', { name: 'Таблица CSV' }).click();
    const exportQuery = new URL((await csv).url()).searchParams;
    expect(exportQuery.get('since')).toBe(since);
    expect(exportQuery.get('until')).toBe(until);
    await downloaded;
    await open(page, 'Обзор');
  }
});
