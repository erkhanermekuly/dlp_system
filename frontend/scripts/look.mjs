// Takes pictures of the console's pages at a given size of the window, to look the design over, and names what
// sticks out of the cells of its tables.
//
//   node tests/fixture-server.mjs            (in another terminal; DLP_FIXTURE_PORT picks the port)
//   node scripts/look.mjs <folder> [width] [height] [scale] [light|dark] [sign-in]
//
// It takes the sign-in page, signs in to the fixture server as its administrator and opens every section of the
// navigation with every tab, the navigation folded to a rail, a card, a form and the palette of commands. With
// «sign-in» as the last word it stops at the sign-in page. Never point it at a working installation.
import { chromium } from '@playwright/test';
import { mkdirSync } from 'node:fs';

const [folder, width = '1510', height = '830', scale = '1.25', scheme = 'light', only = ''] = process.argv.slice(2);
if (!folder) throw new Error('Where to put the pictures?');
// Port 8001 is where a local installation usually runs: without a named stand this would sign in to a working one.
if (!process.env.DLP_UI_URL && !process.env.DLP_FIXTURE_PORT) throw new Error('Which stand? Set DLP_UI_URL or DLP_FIXTURE_PORT.');
const address = process.env.DLP_UI_URL ?? `http://127.0.0.1:${process.env.DLP_FIXTURE_PORT ?? '8001'}`;
const password = process.env.DLP_UI_PASSWORD ?? 'Browser-Fixture-Password-123!';
mkdirSync(folder, { recursive: true });

// Scroll bars are a part of the look: the browser of the scenarios hides them unless told otherwise.
const browser = await chromium.launch({ ignoreDefaultArgs: ['--hide-scrollbars'] });
const context = await browser.newContext({
  viewport: { width: Number(width), height: Number(height) },
  deviceScaleFactor: Number(scale),
  locale: 'ru-RU',
});
const page = await context.newPage();
let pictures = 0;
const shot = async (name) => {
  await page.screenshot({ path: `${folder}/${name}.png`, animations: 'disabled' });
  pictures += 1;
};
const word = (name) => name.replace(/[^\p{L}\p{N}]+/gu, '-');

/** What sticks out of a cell of a table: a button wider than its column, a line that does not wrap. */
const sticking = () =>
  page.evaluate(() => [
    // A table wider than its panel: its last columns are reached only by scrolling sideways.
    ...[...document.querySelectorAll('.dlp-table-wrap')]
      .filter((wrap) => wrap.scrollWidth > wrap.clientWidth + 1)
      .map((wrap) => `${wrap.querySelector('table')?.getAttribute('aria-label') ?? 'a table'}: wider than its panel by ${wrap.scrollWidth - wrap.clientWidth} px`),
    ...[...document.querySelectorAll('.dlp-table td')].flatMap((cell) => {
      const box = cell.getBoundingClientRect();
      const out = [...cell.querySelectorAll('button, a, span, b')].find((inner) => {
        const own = inner.getBoundingClientRect();
        return own.width > 0 && (own.right > box.right + 1 || own.left < box.left - 1);
      });
      if (!out) return [];
      const table = cell.closest('table')?.getAttribute('aria-label') ?? 'a table';
      return [`${table} / ${cell.dataset.label || 'the column without a title'}: ${(out.textContent ?? '').trim().slice(0, 40)}`];
    }),
  ]);
const faults = new Set();

await page.goto(address);
await page.evaluate((name) => localStorage.setItem('dlp-theme', name), scheme);
await page.reload();
await page.locator('input[name=username]').waitFor();
await shot('00-sign-in');
await page.getByRole('button', { name: 'Забыли пароль?' }).click();
await page.getByRole('dialog').waitFor();
await page.waitForTimeout(400);
await shot('00-sign-in--forgot');
await page.getByRole('dialog').getByRole('button', { name: 'Понятно' }).click();
if (only === 'sign-in') {
  await browser.close();
  console.log(`${pictures} pictures in ${folder}`);
  process.exit(0);
}
await page.locator('input[name=username]').fill('admin');
await page.locator('input[name=password]').fill(password);
await page.getByRole('button', { name: 'Войти', exact: true }).click();
// The rail holds the groups; the pane beside it, the sections of the chosen group (a group of one section has none).
const rail = page.getByRole('navigation', { name: 'Группы разделов' });
await rail.waitFor();
const navigation = page.getByRole('navigation', { name: 'Разделы консоли' });
const groups = await rail.locator('.dlp-rail-item').evaluateAll((items) => items.map((item) => item.getAttribute('aria-label')));
const visits = [];
for (const group of groups) {
  await rail.getByRole('button', { name: group, exact: true }).click();
  await page.waitForLoadState('networkidle');
  const sections = (await navigation.count()) ? await navigation.locator('.dlp-nav-item').evaluateAll((items) => items.map((item) => item.getAttribute('aria-label'))) : [];
  if (!sections.length) visits.push({ group, section: group });
  for (const section of sections) visits.push({ group, section });
}
/** Opens a section: its group on the rail, then the section in the pane. */
const openSection = async ({ group, section }) => {
  await rail.getByRole('button', { name: group, exact: true }).click();
  if (section !== group) await navigation.getByRole('button', { name: section, exact: true }).click();
  // The section's code arrives on its own: its title is there when it has.
  await page.locator('.dlp-main h1').first().waitFor();
  await page.locator('.dlp-main [role=status][aria-label="Загрузка…"]').first().waitFor({ state: 'detached' }).catch(() => {});
};
let number = 1;
for (const visit of visits) {
  const { section } = visit;
  await openSection(visit);
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(400);
  const first = String(number).padStart(2, '0') + '-' + word(section);
  await shot(first);
  for (const fault of await sticking()) faults.add(`${section} / ${fault}`);
  // The other tabs of the section.
  const tabs = await page.locator('.dlp-main [role=tab]').evaluateAll((items) => items.map((item) => item.textContent ?? ''));
  for (const tab of tabs.slice(1)) {
    await page.locator('.dlp-main').getByRole('tab', { name: tab, exact: true }).click();
    await page.waitForLoadState('networkidle');
    await page.waitForTimeout(300);
    await shot(`${first}--${word(tab)}`);
    for (const fault of await sticking()) faults.add(`${section} / ${tab} / ${fault}`);
  }
  number += 1;
}

// The pane folded: the rail alone, and the sections of a group beside it.
await page.getByRole('button', { name: 'Свернуть навигацию' }).click();
await page.waitForTimeout(400);
await shot('90-rail');
await rail.getByRole('button', { name: 'Защита', exact: true }).click();
await page.waitForTimeout(400);
await shot('90-rail-sections');
await page.keyboard.press('Escape');
await page.getByRole('button', { name: 'Развернуть навигацию' }).click();

// A card beside the list, a form, the palette of commands.
await openSection({ group: 'Расследование', section: 'Инциденты' });
await page.locator('tbody tr').first().click();
await page.getByRole('dialog').waitFor();
await page.waitForTimeout(500);
await shot('91-card');
await page.getByRole('dialog').getByRole('button', { name: 'Закрыть' }).click();

await openSection({ group: 'Защита', section: 'Политики' });
await page.getByRole('button', { name: 'Создать политику' }).first().click();
await page.getByRole('dialog').waitFor();
await page.waitForTimeout(500);
await shot('92-form');
await page.keyboard.press('Escape');

await page.keyboard.press('Control+K');
await page.waitForTimeout(500);
await shot('93-palette');
await page.keyboard.press('Escape');

await browser.close();
console.log(`${pictures} pictures in ${folder}`);
if (faults.size) console.log('Sticks out of its cell:\n  ' + [...faults].join('\n  '));
