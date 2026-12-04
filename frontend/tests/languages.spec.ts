import { expect, test } from '@playwright/test';
import { capture, open, showSection, signIn, watchErrors } from './helpers';
import { readFileSync } from 'node:fs';

const kk = JSON.parse(readFileSync(new URL('../src/locales/kk.json', import.meta.url), 'utf8'));
const en = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8'));

/**
 * The console in Russian, Kazakh and English (ТЗ 2.1, UI-06), and the sections of reference documents and exports
 * (CI-06, CI-07) and of the search for data at rest (DS-01 … DS-03).
 */
test('three languages: the choice is remembered and the console speaks it, messages of the server too', async ({ page }) => {
  const errors = watchErrors(page);
  const dictionaries = new Set<string>();
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname;
    const bundled = /^\/assets\/(kk|en|locales)-[^/]+\.js$/.exec(path);
    const source = /^\/src\/locales\/(kk|en)\.json$/.exec(path);
    const dictionary = bundled?.[1] ?? source?.[1];
    if (dictionary) dictionaries.add(dictionary);
  });
  await signIn(page);
  expect([...dictionaries]).toEqual([]);
  for (const [code, table, label] of [
    ['kk', kk as Record<string, string>, 'Қазақша'],
    ['en', en as Record<string, string>, 'English'],
  ] as const) {
    dictionaries.clear();
    await page.getByRole('button', { name: /^(Язык|Тіл|Language)/ }).click();
    await page.getByRole('menuitem', { name: label }).click();
    await page.waitForLoadState('load');
    await expect(page.getByRole('navigation', { name: table['Группы разделов'] })).toBeVisible();
    await expect(page.locator('html')).toHaveAttribute('lang', code);
    expect([...dictionaries]).toEqual([code]);
    await showSection(page, table['Политики'], { rail: table['Группы разделов'], pane: table['Разделы консоли'] });
    await page.getByRole('navigation', { name: table['Разделы консоли'] }).getByRole('button', { name: table['Политики'], exact: true }).click();
    await expect(page.getByRole('heading', { level: 1, name: table['Политики'], exact: true })).toBeVisible();
    await capture(page, 'language-' + code);
  }
  // Back to Russian for the scenarios that follow.
  dictionaries.clear();
  await page.getByRole('button', { name: /^(Язык|Тіл|Language)/ }).click();
  await page.getByRole('menuitem', { name: 'Русский' }).click();
  await expect(page.getByRole('navigation', { name: 'Группы разделов' })).toBeVisible();
  expect([...dictionaries]).toEqual([]);
  expect(errors).toEqual([]);
});

test('reference documents, exports and data at rest have their sections', async ({ page }) => {
  const errors = watchErrors(page);
  await signIn(page);
  await open(page, 'Эталоны и выгрузки');
  await expect(page.getByText('Эталонных документов нет')).toBeVisible();
  await page.getByRole('button', { name: 'Выгрузка EDM' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.locator('input[type=file]').setInputFiles({
    name: 'студенты.csv',
    mimeType: 'text/csv',
    buffer: Buffer.from('ИИН;Фамилия;Телефон\n900515300018;Иванов;+77011234567\n880101400025;Петрова;\n'),
  });
  await expect(dialog.getByText('Строк: 2')).toBeVisible();
  await dialog.locator('input[name=name]').fill('Студенты (сценарий)');
  await dialog.getByRole('button', { name: 'Загрузить хеши' }).click();
  await expect(page.locator('.ant-notification-notice').filter({ hasText: 'Выгрузка загружена' })).toBeVisible();
  await expect(page.getByText('Студенты (сценарий)')).toBeVisible();
  await capture(page, 'content-sets');

  await open(page, 'Данные в покое');
  await page.getByRole('button', { name: 'Задание поиска' }).click();
  const task = page.getByRole('dialog');
  await task.locator('input[name=name]').fill('Диски (сценарий)');
  await task.getByRole('button', { name: 'Создать задание' }).click();
  await expect(page.locator('tbody').getByText('Диски (сценарий)')).toBeVisible();
  await capture(page, 'discovery');
  expect(errors).toEqual([]);
});
