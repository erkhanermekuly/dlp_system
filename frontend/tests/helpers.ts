import { expect, type Locator, type Page } from '@playwright/test';
import { createHash, sign } from 'node:crypto';
import { mkdirSync, readFileSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

/** Administrator of the throwaway fixture server (tests/fixture-server.mjs); synthetic, not a real credential. */
export const adminPassword = (process.env.DLP_UI_URL ? process.env.DLP_UI_PASSWORD : process.env.DLP_FIXTURE_PASSWORD) ?? 'Browser-Fixture-Password-123!';

const screens = 'test-results/screens';

/**
 * A synthetic agent release signed with the key of the fixture server (tests/fixture-server.mjs writes its private
 * half to this file): the package, its manifest and the signature, as the form «Устройства → Обновления агента» takes them.
 */
export function signedRelease(version: string): { name: string; package: Buffer; manifest: string; signature: string } {
  const key = readFileSync(join(tmpdir(), `dlp-fixture-release-key-${process.env.DLP_FIXTURE_PORT ?? '8001'}.pem`), 'utf8');
  const content = Buffer.from('Synthetic agent package ' + version);
  // The signature covers the canonical form of the manifest: keys in order, no spaces.
  const manifest = JSON.stringify({ platform: 'win-x64', sha256: createHash('sha256').update(content).digest('hex'), size: content.length, version });
  return { name: 'agent.exe', package: content, manifest, signature: sign('sha256', Buffer.from(manifest), key).toString('base64') };
}

/**
 * Screenshot of the window under test-results/screens (ignored by Git).
 * The application frame scrolls its own regions, so the window is the whole page.
 */
export async function capture(page: Page, name: string): Promise<void> {
  mkdirSync(screens, { recursive: true });
  await page.screenshot({ path: `${screens}/${name}.png`, animations: 'disabled' });
}

/**
 * Tooltips, toasts, dialogs and drawers are drawn over the console, not instead of it:
 * the element that hosts them must not be an opaque sheet across the window.
 */
export async function expectPageNotCovered(page: Page): Promise<void> {
  const sheets = await page.evaluate(
    () =>
      [...document.body.children].filter(
        (host) => host.id !== 'root' && host.tagName !== 'SCRIPT' && host.getBoundingClientRect().height > 1 && getComputedStyle(host).backgroundColor !== 'rgba(0, 0, 0, 0)',
      ).length,
  );
  expect(sheets).toBe(0);
}

/**
 * Nothing inside the content area is wider than the area itself, apart from tables that scroll in their own panel.
 * Polled: right after the window is resized a chart keeps its previous width for a moment before it re-measures.
 */
export async function expectContentFits(page: Page): Promise<void> {
  await expect
    .poll(
      () =>
        page.evaluate(() => {
          const main = document.querySelector('main');
          return main ? main.scrollWidth - main.clientWidth : -1;
        }),
      { timeout: 5000 },
    )
    .toBe(0);
}

/** Collects uncaught page errors; assert `toEqual([])` at the end of a scenario. */
export function watchErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  return errors;
}

/** Wait for a form's server response before asserting its resulting UI. */
export async function clickAndWaitForPost(page: Page, button: Locator, path: string, status?: number): Promise<void> {
  const [response] = await Promise.all([
    page.waitForResponse((answer) => new URL(answer.url()).pathname === `/api/v1${path}` && answer.request().method() === 'POST'),
    button.click(),
  ]);
  const description = `POST ${path} returned status ${response.status()}`;
  if (status === undefined) expect(response.ok(), description).toBe(true);
  else expect(response.status(), description).toBe(status);
}

/** The navigation: one column with every group and its sections. `name` is its name in the language of the console. */
export const menu = (page: Page, name = 'Разделы консоли'): Locator => page.getByRole('navigation', { name });

export async function signIn(page: Page, username = 'admin', password = adminPassword): Promise<void> {
  await page.goto('/');
  await page.locator('input[name=username]').fill(username);
  await page.locator('input[name=password]').fill(password);
  await clickAndWaitForPost(page, page.getByRole('button', { name: 'Войти', exact: true }), '/auth/login');
  // The navigation exists only after the session is established.
  await expect(menu(page)).toBeVisible();
}

/** The names of every section the navigation offers, in its order. */
export async function sectionNames(page: Page): Promise<string[]> {
  return menu(page).locator('.dlp-nav-item').evaluateAll((items) => items.map((item) => item.getAttribute('aria-label') ?? ''));
}

/** Opens a section through the navigation. */
export async function open(page: Page, section: string, heading = section): Promise<void> {
  await menu(page).getByRole('button', { name: section, exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name: heading, exact: true })).toBeVisible();
}

/** The page fits the viewport width: no horizontal scrolling of the document. */
export async function expectNoHorizontalScroll(page: Page): Promise<void> {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
}

/** The visible list of a choice field (the list is drawn outside the field, at the end of the page). */
function openList(field: Locator): Locator {
  return field.page().locator('.ant-select-dropdown:not(.ant-select-dropdown-hidden)').last();
}

/**
 * Chooses an option of a choice field by the text the user sees.
 * `field` is the control itself, found by its label: page.getByLabel('Статус').
 */
export async function choose(field: Locator, option: string): Promise<void> {
  await field.locator('xpath=ancestor::*[contains(concat(" ", normalize-space(@class), " "), " ant-select ")][1]').click();
  await openList(field).getByText(option, { exact: true }).click();
}

/** Chooses the option at a position (0 is the first) when its text is not known in advance. */
export async function chooseNth(field: Locator, index: number): Promise<void> {
  await field.locator('xpath=ancestor::*[contains(concat(" ", normalize-space(@class), " "), " ant-select ")][1]').click();
  await openList(field).locator('.ant-select-item-option').nth(index).click();
}

/** The option a choice field shows as chosen. */
export async function expectChosen(field: Locator, option: string): Promise<void> {
  await expect(field.locator('xpath=ancestor::*[contains(concat(" ", normalize-space(@class), " "), " ant-select ")][1]')).toContainText(option);
}

/** A letter a mail server of a scenario took: its envelope and the letter as it came. */
export interface TakenLetter {
  from: string;
  to: string[];
  data: string;
}

/**
 * A mail server for a scenario: it listens on this computer only, takes every letter without a login and keeps it.
 * The console is pointed at it instead of a real mail server, so nothing a scenario sends ever leaves the computer.
 */
export async function fakeMailServer(): Promise<{ port: number; letters: TakenLetter[]; close: () => Promise<void> }> {
  const letters: TakenLetter[] = [];
  const server = createServer((socket) => {
    let from = '';
    let to: string[] = [];
    let body: string[] | null = null;
    let rest = '';
    socket.setEncoding('utf8');
    socket.on('error', () => undefined);
    socket.write('220 fake.test ESMTP\r\n');
    socket.on('data', (chunk: string) => {
      rest += chunk;
      for (let end = rest.indexOf('\r\n'); end >= 0; end = rest.indexOf('\r\n')) {
        const line = rest.slice(0, end);
        rest = rest.slice(end + 2);
        if (body) {
          if (line === '.') {
            letters.push({ from, to, data: body.join('\r\n') });
            [from, to, body] = ['', [], null];
            socket.write('250 stored\r\n');
          } else body.push(line.startsWith('..') ? line.slice(1) : line);
          continue;
        }
        const command = line.toUpperCase();
        if (command.startsWith('EHLO') || command.startsWith('HELO')) socket.write('250-fake.test\r\n250 8BITMIME\r\n');
        else if (command.startsWith('MAIL FROM:')) {
          from = line.slice(10).trim().split(' ')[0].replace(/[<>]/g, '');
          socket.write('250 ok\r\n');
        } else if (command.startsWith('RCPT TO:')) {
          to.push(line.slice(8).trim().replace(/[<>]/g, ''));
          socket.write('250 ok\r\n');
        } else if (command === 'DATA') {
          body = [];
          socket.write('354 go on\r\n');
        } else if (command === 'QUIT') {
          socket.end('221 bye\r\n');
        } else socket.write('250 ok\r\n');
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    port: (server.address() as AddressInfo).port,
    letters,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}
