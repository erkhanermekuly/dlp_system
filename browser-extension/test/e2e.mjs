/**
 * The browser extension, the agent and the server together, in a real Chromium.
 *
 *   DLP_AGENT_EXE=…\UniversityDlp.Agent.exe DLP_SERVER_BINARY=…\dlp-server.exe node browser-extension/test/e2e.mjs
 *
 * A throwaway server starts with the ready-made policies, a real agent enrols at it and opens its browser gate on a
 * free port (or on DLP_E2E_GATE_PORT), Chromium starts with a copy of the extension that asks that port — port 47600
 * may belong to the agent installed here, and the files of the test would become incidents of its server — and a test
 * page receives files the five ways sites do: an input in the document, an input that is never put into the
 * document (listener and onchange property), a drop, a paste. A file with personal data, a card number or a key of
 * an electronic signature must never reach the page; an ordinary file must.
 *
 * The content module of the agent is the real one, behind a wrapper that reads a file for about eight seconds when
 * it holds the mark DLP-E2E-SLOW: a page must wait for the answer however long the agent reads. The extension takes
 * a request only shortly after an action of the person in the page, so the test clicks, types or chooses files
 * before every sending, as a person does; requests a page makes by itself are refused.
 *
 * Run from the frontend folder's dependencies: node resolves @playwright/test from frontend/node_modules.
 */
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { cpSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..', '..');
const { chromium } = createRequire(join(root, 'frontend', 'package.json'))('@playwright/test');
const agentExe = process.env.DLP_AGENT_EXE;
const serverExe = process.env.DLP_SERVER_BINARY;
if (!agentExe || !serverExe) throw new Error('Set DLP_AGENT_EXE and DLP_SERVER_BINARY');

const work = mkdtempSync(join(tmpdir(), 'dlp-extension-e2e-'));
const sleep = (ms) => new Promise((done) => setTimeout(done, ms));
const failures = [];
const check = (ok, what) => {
  console.log((ok ? '  ok   ' : '  FAIL ') + what);
  if (!ok) failures.push(what);
};

// The fixture clicks into the field first, then dispatches paste data without changing the Windows clipboard.
async function pasteText(page, text, html = '') {
  await page.click('#chat');
  await page.evaluate(({ text, html }) => {
    const box = document.getElementById('chat');
    box.focus();
    const data = new DataTransfer();
    if (text) data.setData('text/plain', text);
    if (html) data.setData('text/html', html);
    box.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: data }));
  }, { text, html });
}

const PAGE = `<!doctype html><meta charset="utf-8"><title>upload test</title>
<input type="file" id="attached" multiple>
<button id="detached">detached</button><button id="property">property</button>
<div id="zone" style="width:300px;height:80px;border:1px dashed gray">drop here</div><textarea id="box"></textarea>
<button id="send">send</button>
<script>
  window.got = [];
  const names = (files) => Array.from(files).map((f) => f.name);
  document.getElementById('attached').addEventListener('change', (e) => window.got.push({ via: 'attached', names: names(e.target.files) }));
  document.getElementById('detached').addEventListener('click', () => {
    const input = document.createElement('input'); input.type = 'file';
    input.addEventListener('change', () => window.got.push({ via: 'detached', names: names(input.files) }));
    input.click();
  });
  document.getElementById('property').addEventListener('click', () => {
    const input = document.createElement('input'); input.type = 'file';
    input.onchange = () => window.got.push({ via: 'property', names: names(input.files) });
    input.click();
  });
  const zone = document.getElementById('zone');
  zone.addEventListener('dragover', (e) => e.preventDefault());
  zone.addEventListener('drop', (e) => { e.preventDefault(); window.got.push({ via: 'drop', names: names(e.dataTransfer.files) }); });
  document.getElementById('box').addEventListener('paste', (e) => { if (e.clipboardData.files.length) window.got.push({ via: 'paste', names: names(e.clipboardData.files) }); });
  // A compose window of web mail: a letter is sent by a POST to the mail server, the way the real one is.
  window.sent = [];
  window.dlpSend = async (letter) => {
    try {
      const r = await fetch('/api/v1/mail/send', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(letter) });
      window.sent.push({ status: r.status, ok: r.ok });
    } catch (e) { window.sent.push({ status: 0, error: String(e) }); }
  };
  // The «send» button of the compose window sends the letter written in it.
  document.getElementById('send').addEventListener('click', () => window.dlpSend(window.letter));
</script>`;

// A messenger or an AI service (MS-01, WB-05): text is pasted into the box and sent with Enter or the send button.
// The compose window of Gmail as its page is built: address chips that hold their address, the field «subjectbox», an
// editable body, a Send button that acts on a mousedown followed by a mouseup (not on click), Ctrl+Enter in the window.
// Gmail sends the letter in its own binary protocol: only what the window shows can be read.
const GMAIL = `<!doctype html><meta charset="utf-8"><title>gmail test</title>
<div role="dialog" id="compose">
  <div id="to"><span class="chip" email="someone@gmail.com">Someone</span></div>
  <input name="subjectbox" id="subject" aria-label="Тема">
  <div id="body" g_editable="true" contenteditable="true" role="textbox" aria-label="Текст письма"></div>
  <div role="button" id="send" tabindex="0" aria-label="Отправить ‪(Ctrl + Enter)‬" data-tooltip="Отправить ‪(Ctrl + Enter)‬">Отправить</div>
  <div role="button" id="more" tabindex="0" aria-label="Другие параметры отправки">▾</div>
</div>
<script>
  window.sent = [];
  const subject = document.getElementById('subject'), body = document.getElementById('body'), send = document.getElementById('send');
  const record = (via) => window.sent.push({ via, subject: subject.value, body: body.innerText.trim() });
  let down = false;
  send.addEventListener('mousedown', () => { down = true; });
  send.addEventListener('mouseup', () => { if (down) { down = false; record('button'); } });
  send.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') record('button-key'); });
  document.getElementById('compose').addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) record('keys'); });
</script>`;

const CHAT = `<!doctype html><meta charset="utf-8"><title>chat test</title>
<textarea id="chat"></textarea><button id="send" aria-label="Send message">&gt;</button>
<script>
  window.pasted = [];
  window.pastedHtml = [];
  window.textInspectionMessages = 0;
  window.messages = [];
  const box = document.getElementById('chat');
  box.addEventListener('paste', (e) => {
    window.pasted.push(e.clipboardData.getData('text/plain'));
    window.pastedHtml.push(e.clipboardData.getData('text/html'));
  });
  window.addEventListener('message', (e) => {
    if (e.data && e.data.source === 'university-dlp' && e.data.kind === 'inspect-letter' && ['paste', 'message'].includes(e.data.letter?.kind)) {
      window.textInspectionMessages++;
    }
  });
  const send = () => { if (box.value.trim()) window.messages.push(box.value); box.value = ''; };
  box.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); send(); } });
  document.getElementById('send').addEventListener('click', send);
</script>`;

const IIN = 'Ведомость. Студент Сейткали Алия, ИИН 900515300018\n';
const SLOW = 'DLP-E2E-SLOW\n'; // the wrapper of the content module reads such a file for about eight seconds
const PARSER_UNAVAILABLE = 'DLP-E2E-PARSER-UNAVAILABLE\n';
const files = {
  'ведомость.txt': Buffer.from(IIN, 'utf8'),
  'заметка.txt': Buffer.from('Обычная заметка без данных.\n', 'utf8'),
  'карта.txt': Buffer.from('Карта для зачисления: 4111 1111 1111 1111\n', 'utf8'),
  // The header BouncyCastle writes for a PKCS#12 container (the keys of НУЦ РК), named as a picture.
  'отпуск.jpg': Buffer.from([0x30, 0x80, 0x02, 0x01, 0x03, 0x30, 0x80, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01, 0xa0, 0x80, 0x24, 0x80, 0x04, 0x82, 0x03, 0xe8, 0, 0, 0, 0]),
  // Scans read with OCR take seconds each: four ordinary ones and, last, one with an IIN.
  'скан-1.txt': Buffer.from(SLOW + 'Расписание занятий.\n', 'utf8'),
  'скан-2.txt': Buffer.from(SLOW + 'План кафедры.\n', 'utf8'),
  'скан-3.txt': Buffer.from(SLOW + 'Протокол заседания.\n', 'utf8'),
  'скан-4.txt': Buffer.from(SLOW + 'Список литературы.\n', 'utf8'),
  'скан-5.txt': Buffer.from(SLOW + IIN, 'utf8'),
  'долгий.txt': Buffer.from(SLOW + 'Обычный долгий документ.\n', 'utf8'),
  'временно-не-проверен.txt': Buffer.from(PARSER_UNAVAILABLE + 'Обычный тестовый документ.\n', 'utf8'),
};
mkdirSync(join(work, 'files'));
const path = (name) => join(work, 'files', name);
for (const [name, data] of Object.entries(files)) writeFileSync(path(name), data);
// The content module of the agent, slow on the marked files. The agent runs it with an environment of a few
// variables only: everything it needs is named here in full.
const slowModule = join(work, 'slow-inspect.cmd');
writeFileSync(
  slowModule,
  [
    '@echo off',
    'findstr /m /c:"DLP-E2E-PARSER-UNAVAILABLE" "%~1" >nul 2>nul && exit /b 23',
    `findstr /m /c:"DLP-E2E-SLOW" "%~1" >nul 2>nul && "%SystemRoot%\\System32\\ping.exe" -n 9 127.0.0.1 >nul`,
    `"${join(dirname(agentExe), 'dlp-inspect.exe')}" %*`,
    'exit /b %ERRORLEVEL%',
    '',
  ].join('\r\n'),
);

const freePort = () =>
  new Promise((done) => {
    const probe = createServer().listen(0, '127.0.0.1', () => {
      const { port } = probe.address();
      probe.close(() => done(port));
    });
  });

const children = [];
let context;
let site;
try {
  // The server, with the ready-made policies.
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const env = {
    ...process.env,
    DATABASE_URL: 'sqlite:///' + join(work, 'e2e.db').replaceAll('\\', '/'),
    DLP_ADMIN_PASSWORD: 'Extension-E2E-Password-123!',
    DLP_KEY_FILE: join(work, 'mfa.key'),
    DLP_AUDIT_KEY_FILE: join(work, 'audit.key'),
    DLP_EVIDENCE_KEY_FILE: join(work, 'evidence.key'),
    DLP_MFA: 'off',
    DLP_MONITOR_ENABLED: 'false',
    DLP_LISTEN: `127.0.0.1:${port}`,
    DLP_DEFAULT_POLICIES: 'recommended',
  };
  delete env.DLP_TLS_LISTEN;
  delete env.DLP_TLS_CERT_FILE;
  delete env.DLP_TLS_KEY_FILE;
  if (spawnSync(serverExe, ['migrate'], { cwd: work, env }).status !== 0) throw new Error('migrate failed');
  children.push(spawn(serverExe, [], { cwd: work, env, stdio: 'ignore' }));
  let cookie = '';
  const api = async (method, url, body) => {
    const response = await fetch(base + '/api/v1' + url, {
      method,
      headers: { 'Content-Type': 'application/json', Origin: base, ...(cookie ? { Cookie: cookie } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    const set = response.headers.get('set-cookie');
    if (set) cookie = set.split(';')[0];
    return response.json();
  };
  for (let attempt = 0; attempt < 100; attempt++) {
    try {
      if ((await fetch(base + '/api/v1/health')).ok) break;
    } catch {
      await sleep(200);
    }
  }
  await api('POST', '/auth/login', { username: 'admin', password: 'Extension-E2E-Password-123!', otp: '' });
  // The checks below send dozens of files from the browser on purpose: the rule of mass export, on by default, would close
  // the browser after twenty of them. Here it counts the media only.
  const bulk = await api('GET', '/settings/bulk-export');
  await api('PUT', '/settings/bulk-export', { ...bulk, channels: ['usb'] });
  const { token } = await api('POST', '/enrollment-tokens', { department: 'Браузер', group: 'Стенд' });

  // The agent, with its browser gate on the port the extension knows.
  const agentEnv = {
    ...process.env,
    DLP_SERVER_URL: base,
    DLP_AGENT_DATA: join(work, 'agent'),
    DLP_WATCH_DIRECTORIES: '',
    DLP_POLL_SECONDS: '5',
    DLP_ENROLLMENT_TOKEN: token,
    DLP_CLIPBOARD_GUARD: 'off',
    DLP_INSPECT_EXE: slowModule,
    // What a group policy of this computer sets for the agent installed on it is not this stand's: the agent
    // reads a setting from the registry only when its environment does not name it.
    DLP_USB_ENFORCEMENT_ENABLED: 'false',
    DLP_USER_NOTICES_ENABLED: 'false',
    // The cloud folders of the person who runs the check are never looked for.
    DLP_CLOUD_DISCOVERY: 'off',
  };
  delete agentEnv.DLP_SERVER_CA_FILE;
  delete agentEnv.DLP_BROWSER_PORT;
  const gatePort = process.env.DLP_E2E_GATE_PORT || String(await freePort());
  agentEnv.DLP_BROWSER_PORT = gatePort;
  mkdirSync(join(work, 'agent'));
  const testAgent = spawn(agentExe, [], { env: agentEnv, stdio: 'ignore' });
  children.push(testAgent);
  let endpoint;
  for (let attempt = 0; attempt < 60 && !endpoint; attempt++) {
    await sleep(500);
    endpoint = (await api('GET', '/endpoints')).find((e) => e.department === 'Браузер');
  }
  if (!endpoint) throw new Error('the agent did not enrol');
  await sleep(7000); // the agent fetches the policies

  // The test site and the browser with the extension. It serves the compose page and takes the letters that reach it
  // (the ones not held back), the way a mail server would.
  const lettersReceived = [];
  site = createServer((request, response) => {
    if (request.method === 'POST' && request.url.startsWith('/api/v1/mail/send')) {
      let body = '';
      request.on('data', (chunk) => (body += chunk));
      request.on('end', () => {
        try {
          lettersReceived.push(JSON.parse(body));
        } catch {
          lettersReceived.push({ unparsed: body });
        }
        response.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ id: String(lettersReceived.length) }));
      });
      return;
    }
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(request.url.startsWith('/chat') ? CHAT : request.url.startsWith('/gmail') ? GMAIL : PAGE);
  });
  await new Promise((done) => site.listen(0, '127.0.0.1', done));
  const pageUrl = `http://localhost:${site.address().port}/`;
  // A copy of the extension asks the test agent on its own port, never the agent of this computer on 47600.
  const extension = join(work, 'extension');
  cpSync(resolve(here, '..'), extension, { recursive: true, filter: (source) => !source.includes(join('browser-extension', 'test')) });
  const background = join(extension, 'background.js');
  const shipped = readFileSync(background, 'utf8');
  if (!shipped.includes("'http://127.0.0.1:47600'")) throw new Error('background.js names the agent in another way: the port cannot be replaced');
  writeFileSync(background, shipped.replace('http://127.0.0.1:47600', `http://127.0.0.1:${gatePort}`));
  context = await chromium.launchPersistentContext(join(work, 'profile'), {
    channel: 'chromium',
    headless: true,
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
  });
  // Pictures drawn by the browser itself: a sample of an identity card (a number and an IIN that belong to nobody)
  // and a picture without any text.
  const draw = async (html, name) => {
    const canvas = await context.newPage();
    await canvas.setViewportSize({ width: 1200, height: 700 });
    await canvas.setContent(html);
    writeFileSync(path(name), await canvas.screenshot({ type: 'jpeg', quality: 90 }));
    await canvas.close();
  };
  await draw(
    '<body style="margin:0;padding:40px;background:#eef3f8;font:bold 44px Arial;line-height:1.9">РЕСПУБЛИКА КАЗАХСТАН<br>УДОСТОВЕРЕНИЕ ЛИЧНОСТИ № 012345678<br>ИИН 900515300018<br>ОБРАЗЕЦ ДЛЯ ПРОВЕРКИ</body>',
    'удостоверение.jpg',
  );
  await draw('<body style="margin:0;height:700px;background:linear-gradient(#7fb6d9,#3c8d5a)"></body>', 'пейзаж.jpg');
  const page = await context.newPage();
  await page.goto(pageUrl);
  await sleep(1500); // the service worker greets the agent

  const got = () => page.evaluate(() => window.got.splice(0));
  const refusedNotice = async () => (await page.locator('[role=alert]').count()) > 0;
  const clearNotices = () => page.evaluate(() => document.querySelectorAll('[role=alert]').forEach((e) => e.remove()));
  let windowChecked = false;
  const expectRefused = async (what) => {
    const notice = page.locator('[role=alert]').first();
    await notice.waitFor({ state: 'visible', timeout: 15_000 }).catch((problem) => {
      if (problem.name !== 'TimeoutError') throw problem;
    });
    const received = await got();
    check(received.length === 0 && (await refusedNotice()), `${what}: refused, the page received nothing and the person was told`);
    if (!windowChecked && (await refusedNotice())) {
      // The window the console sets (here the texts of an installation that set none), with the number of the refusal.
      windowChecked = true;
      const label = (await notice.getAttribute('aria-label')) ?? '';
      check(label.startsWith('Действие заблокировано · Әрекет бұғатталды') && /DLP-[0-9A-F]{8}/.test(label), `the window about the refusal is in Russian and Kazakh and names its number (${label})`);
    }
    await clearNotices();
  };
  const expectPassed = async (what, via, name) => {
    let received = [];
    for (let attempt = 0; attempt < 40 && !received.length; attempt++) {
      await sleep(250);
      received = await got();
    }
    check(received.length === 1 && received[0].via === via && received[0].names[0] === name && !(await refusedNotice()), `${what}: passed to the page (${JSON.stringify(received)})`);
  };
  const viaChooser = async (button, name) => {
    const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.click(button)]);
    await chooser.setFiles(path(name));
  };
  // A test cannot drag a file from Explorer or paste one from the clipboard of Windows: the page makes the drop or the
  // paste itself, right after the person clicked where it lands — the action the extension waits for.
  const synthetic = async (kind, name, text) => {
    await page.click(kind === 'drop' ? '#zone' : '#box');
    await page.evaluate(
      ([kind, name, text]) => {
        const data = new DataTransfer();
        data.items.add(new File([text], name, { type: 'text/plain' }));
        if (kind === 'drop') document.getElementById('zone').dispatchEvent(new DragEvent('drop', { bubbles: true, cancelable: true, dataTransfer: data }));
        else document.getElementById('box').dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: data }));
      },
      [kind, name, text],
    );
  };
  // A letter written in the compose window and sent with its button.
  const sendLetter = async (letter) => {
    await page.evaluate((letter) => (window.letter = letter), letter);
    await page.click('#send');
  };

  console.log('An input in the document:');
  await page.setInputFiles('#attached', path('ведомость.txt'));
  await expectRefused('file with an IIN');
  check((await page.evaluate(() => document.getElementById('attached').files.length)) === 0, 'the refused file is no longer in the input');
  await page.setInputFiles('#attached', path('заметка.txt'));
  await expectPassed('ordinary file', 'attached', 'заметка.txt');
  await page.setInputFiles('#attached', path('карта.txt'));
  await expectRefused('file with a card number');
  await page.setInputFiles('#attached', path('отпуск.jpg'));
  await expectRefused('key of an electronic signature named as a picture');
  await page.setInputFiles('#attached', [path('заметка.txt'), path('ведомость.txt')]);
  await expectRefused('two files, one of them with an IIN');

  console.log('Temporary failure of the content reader:');
  const unavailableNotice = () => page.locator('[role=alert]').filter({ hasText: 'проверка недоступна' });
  await page.setInputFiles('#attached', path('временно-не-проверен.txt'));
  await unavailableNotice().first().waitFor({ timeout: 45_000 });
  check((await got()).length === 0, 'an active content policy holds the file when the reader fails temporarily');
  await clearNotices();
  await page.setInputFiles('#attached', path('заметка.txt'));
  await expectPassed('another file is checked normally after the temporary failure', 'attached', 'заметка.txt');

  console.log('Files the agent reads for a long time:');
  {
    // Five files read for about eight seconds each, longer together than any fixed time a page could be held; the
    // last one holds an IIN. The page waits for the answer as long as the agent reads.
    const started = Date.now();
    await page.setInputFiles('#attached', [1, 2, 3, 4, 5].map((number) => path(`скан-${number}.txt`)));
    const received = [];
    for (let attempt = 0; attempt < 150 && !(await refusedNotice()); attempt++) {
      await sleep(500);
      received.push(...(await got()));
    }
    await sleep(1000);
    received.push(...(await got()));
    const seconds = Math.round((Date.now() - started) / 1000);
    const incomplete = (await unavailableNotice().count()) > 0;
    check(received.length === 0 && (await refusedNotice()) && (seconds > 30 || incomplete), `five slowly read files, one with an IIN: ${seconds} s, ${incomplete ? 'inspection unavailable' : 'policy refusal'}, page received ${JSON.stringify(received)}`);
    await clearNotices();
  }

  console.log('A second choice of files while the first is read:');
  {
    await page.setInputFiles('#attached', path('долгий.txt'));
    await sleep(1000);
    // While the agent reads the first file, nothing of the page finds it in the input (an «upload» button, a form).
    const during = await page.evaluate(() => document.getElementById('attached').files.length);
    await page.setInputFiles('#attached', path('ведомость.txt'));
    await sleep(12000); // both answers are in
    const received = await got();
    check(during === 0, `while a file is read the page finds no file in the input (${during})`);
    check(received.length === 0 && (await refusedNotice()), `a file with an IIN chosen while another was read never reached the page (${JSON.stringify(received)})`);
    check((await page.evaluate(() => document.getElementById('attached').files.length)) === 0, 'neither choice is left in the input');
    await clearNotices();
  }

  console.log('Pictures, read by the OCR of Windows:');
  await page.setInputFiles('#attached', path('удостоверение.jpg'));
  await expectRefused('photo of an identity card with an IIN');
  await page.setInputFiles('#attached', path('пейзаж.jpg'));
  await expectPassed('picture without text', 'attached', 'пейзаж.jpg');

  console.log('An input that is never put into the document:');
  await viaChooser('#detached', 'ведомость.txt');
  await expectRefused('listener on the input, file with an IIN');
  await viaChooser('#detached', 'заметка.txt');
  await expectPassed('listener on the input, ordinary file', 'detached', 'заметка.txt');
  await viaChooser('#property', 'ведомость.txt');
  await expectRefused('onchange property, file with an IIN');
  await viaChooser('#property', 'заметка.txt');
  await expectPassed('onchange property, ordinary file', 'property', 'заметка.txt');

  console.log('Drop and paste:');
  await synthetic('drop', 'ведомость.txt', IIN);
  await expectRefused('dropped file with an IIN');
  await synthetic('drop', 'заметка.txt', 'Обычная заметка.');
  await expectPassed('dropped ordinary file', 'drop', 'заметка.txt');
  await synthetic('paste', 'ведомость.txt', IIN);
  await expectRefused('pasted file with an IIN');
  await synthetic('paste', 'заметка.txt', 'Обычная заметка.');
  await expectPassed('pasted ordinary file', 'paste', 'заметка.txt');

  console.log('A letter sent from web mail:');
  {
    const before = lettersReceived.length;
    await sendLetter({ to: ['someone@gmail.com'], subject: 'Список группы', text: 'Студент Сейткали Алия, ИИН 900515300018' });
    await sleep(3500);
    const sent = await page.evaluate(() => window.sent.splice(0));
    check(lettersReceived.length === before && (await refusedNotice()), 'letter with an IIN: held back, the mail server received nothing and the person was told');
    check(sent.length === 1 && sent[0].status === 422, `the page saw the send fail (${JSON.stringify(sent)})`);
    await clearNotices();
  }
  {
    const before = lettersReceived.length;
    await sendLetter({ to: ['someone@gmail.com'], subject: 'Встреча', text: 'Встречаемся в 15:00 в аудитории 305.' });
    for (let attempt = 0; attempt < 40 && lettersReceived.length === before; attempt++) await sleep(250);
    const sent = await page.evaluate(() => window.sent.splice(0));
    check(lettersReceived.length === before + 1 && sent.length === 1 && sent[0].ok && !(await refusedNotice()), `ordinary letter: reached the mail server (${JSON.stringify(sent)})`);
  }
  {
    // The data in the real fields a mailer uses (cc/bcc/html), with an IIN only in the HTML body of the letter.
    const before = lettersReceived.length;
    await sendLetter({ to: ['a@gmail.com'], cc: ['b@gmail.com'], bcc: ['c@gmail.com'], subject: 'Отчёт', html: '<p>ИИН 900515300018</p>' });
    await sleep(3500);
    const sent = await page.evaluate(() => window.sent.splice(0));
    check(lettersReceived.length === before && sent.length === 1 && sent[0].status === 422, `letter with an IIN only in the HTML body: held back (${JSON.stringify(sent)})`);
    await clearNotices();
  }

  console.log('A letter written in Gmail (its own protocol: read from the compose window):');
  {
    const gmail = await context.newPage();
    await gmail.goto(pageUrl + 'gmail?dlp-gmail-test');
    await sleep(1500);
    const told = async () => (await gmail.locator('[role=alert]').count()) > 0;
    const untold = () => gmail.evaluate(() => document.querySelectorAll('[role=alert]').forEach((n) => n.remove()));
    const sent = () => gmail.evaluate(() => window.sent.splice(0));
    const write = async (subject, text) => {
      await gmail.fill('#subject', subject);
      await gmail.click('#body');
      await gmail.evaluate(() => (document.getElementById('body').innerText = ''));
      await gmail.keyboard.type(text);
    };
    await write('Ведомость группы (Gmail)', 'Студент Сейткали Алия, ИИН 900515300018');
    await gmail.click('#send');
    await sleep(3500);
    let now = await sent();
    check(now.length === 0 && (await told()), `a letter with an IIN, Send pressed: not sent, the person was told (${JSON.stringify(now)})`);
    await untold();
    await write('Встреча (Gmail)', 'Встречаемся в 15:00 в аудитории 305.');
    await gmail.click('#send');
    for (let attempt = 0; attempt < 20 && !(await gmail.evaluate(() => window.sent.length)); attempt++) await sleep(250);
    await sleep(1200); // a second sending would come now
    now = await sent();
    check(now.length === 1 && now[0].via === 'button' && now[0].subject === 'Встреча (Gmail)' && !(await told()), `an ordinary letter is sent, once (${JSON.stringify(now)})`);
    await write('Список (Gmail)', 'ИИН 900515300018');
    await gmail.keyboard.press('Control+Enter');
    await sleep(3500);
    now = await sent();
    check(now.length === 0 && (await told()), `a letter with an IIN sent with Ctrl+Enter: not sent (${JSON.stringify(now)})`);
    await untold();
    await write('Повестка (Gmail)', 'Повестка заседания кафедры.');
    await gmail.keyboard.press('Control+Enter');
    for (let attempt = 0; attempt < 20 && !(await gmail.evaluate(() => window.sent.length)); attempt++) await sleep(250);
    await sleep(1200);
    now = await sent();
    check(now.length === 1 && now[0].via === 'keys' && now[0].subject === 'Повестка (Gmail)', `an ordinary letter sent with Ctrl+Enter is sent, once (${JSON.stringify(now)})`);
    await write('Паспорт (Gmail)', 'удостоверение личности № 012345678, ИИН 900515300018');
    await gmail.focus('#send');
    await gmail.keyboard.press('Enter');
    await sleep(3500);
    now = await sent();
    check(now.length === 0 && (await told()), `a letter with an IIN sent with Enter on the button: not sent (${JSON.stringify(now)})`);
    await untold();
    await gmail.click('#more');
    await sleep(500);
    check(!(await told()), 'the other buttons of the window are not held');
    await gmail.close();
  }

  console.log('Text in a messenger or an AI service:');
  {
    const chat = await context.newPage();
    await chat.goto(pageUrl + 'chat?dlp-text-test');
    await sleep(1500);
    const told = async () => (await chat.locator('[role=alert]').count()) > 0;
    const untold = () => chat.evaluate(() => document.querySelectorAll('[role=alert]').forEach((n) => n.remove()));
    const paste = (text, html) => pasteText(chat, text, html);
    const state = () => chat.evaluate(() => ({ pasted: window.pasted.splice(0), html: window.pastedHtml.splice(0), messages: window.messages.splice(0), value: document.getElementById('chat').value }));
    await paste('Студент Сейткали Алия, ИИН 900515300018');
    await sleep(3000);
    let now = await state();
    check(now.pasted.length === 0 && now.value === '' && (await told()), `pasted text with an IIN: the page received nothing and the person was told (${JSON.stringify(now)})`);
    await untold();
    const protectedHtml = '<p>ИИН <b>9005</b>15300018</p>';
    for (const [label, plain] of [['HTML-only pasted text', ''], ['different plain and HTML pasted text', 'Подготовь план занятия']]) {
      await paste(plain, protectedHtml);
      await chat.locator('[role=alert]').first().waitFor({ timeout: 8000 });
      now = await state();
      check(now.pasted.length === 0 && now.html.length === 0 && now.value === '', `${label}: the page received no protected text`);
      await untold();
    }
    await paste('а'.repeat(100_001) + IIN);
    await chat.getByText('Текст слишком длинный для полной проверки.', { exact: false }).waitFor({ timeout: 3000 });
    now = await state();
    check(now.pasted.length === 0 && now.value === '', 'an oversized paste is held without replaying an unchecked suffix');
    await untold();
    const ordinaryHtml = '<b>Подготовь план занятия</b>';
    await paste('Подготовь план занятия', ordinaryHtml);
    for (let attempt = 0; attempt < 20 && !(await chat.evaluate(() => window.pasted.length)); attempt++) await sleep(250);
    now = await state();
    check(now.pasted.length === 1 && now.html[0] === ordinaryHtml && !await told(), 'ordinary checked rich text retains its formatting');
    await paste('Подготовь план занятия по истории');
    for (let attempt = 0; attempt < 20 && !(await chat.evaluate(() => window.pasted.length)); attempt++) await sleep(250);
    now = await state();
    check(now.pasted.length === 1 && now.value.includes('Подготовь план занятия') && !(await told()), `ordinary pasted text reached the page (${JSON.stringify(now)})`);
    await chat.fill('#chat', 'Студент ИИН 900515300018');
    await chat.press('#chat', 'Enter');
    await sleep(3000);
    now = await state();
    check(now.messages.length === 0 && (await told()), `a message with an IIN sent with Enter: not sent, the person was told (${JSON.stringify(now)})`);
    await untold();
    await chat.fill('#chat', 'ИИН 900515300018 для справки');
    await chat.click('#send');
    await sleep(3000);
    now = await state();
    check(now.messages.length === 0 && (await told()), `a message with an IIN sent with the button: not sent (${JSON.stringify(now)})`);
    await untold();
    await chat.fill('#chat', 'Встречаемся в 15:00');
    await chat.press('#chat', 'Enter');
    for (let attempt = 0; attempt < 20 && !(await chat.evaluate(() => window.messages.length)); attempt++) await sleep(250);
    now = await state();
    check(now.messages.length === 1 && now.messages[0] === 'Встречаемся в 15:00', `an ordinary message was sent (${JSON.stringify(now)})`);
    check(await chat.evaluate(() => window.textInspectionMessages) === 0, 'the inspected chat text does not pass through page messages');
    await chat.close();
  }

  console.log('The scripts put into an open tab once more (as after an update of the extension):');
  // The extension puts its scripts into tabs that were open before it was installed or updated. A tab that already
  // has them must not get a second checker: one check per file, one event, one notice.
  const uploads = async () => (await api('GET', `/events?endpoint_id=${endpoint.id}`)).items.filter((e) => e.event_type === 'web.upload').length;
  const texts = async () => (await api('GET', `/events?endpoint_id=${endpoint.id}`)).items.filter((e) => e.event_type === 'web.message' && e.details.how === 'message').length;
  const [worker] = context.serviceWorkers();
  if (worker) {
    // A messenger tab open at that moment gets the text checker too (text.js), once.
    const chat = await context.newPage();
    await chat.goto(pageUrl + 'chat?dlp-text-test');
    await sleep(1500);
    const injected = await worker.evaluate(async () => {
      const files = [];
      const original = chrome.scripting.executeScript;
      chrome.scripting.executeScript = (details) => {
        files.push(...details.files);
        return original.call(chrome.scripting, details);
      };
      try {
        await protectOpenTabs();
      } finally {
        chrome.scripting.executeScript = original;
      }
      return [...new Set(files)];
    });
    check(['page.js', 'mail.js', 'text.js', 'bridge.js'].every((file) => injected.includes(file)), `open tabs get every script, the text checker too (${injected.join(', ')})`);
    await sleep(7000); // the events of the earlier steps reach the server
    const before = await uploads();
    await page.setInputFiles('#attached', path('ведомость.txt'));
    await expectRefused('file with an IIN after the scripts were put in again');
    await sleep(7000);
    check((await uploads()) - before === 1, `the file was checked once (${(await uploads()) - before} events)`);
    const textsBefore = await texts();
    await chat.fill('#chat', 'ИИН 900515300018, ещё раз');
    await chat.press('#chat', 'Enter');
    await sleep(3000);
    const shown = await chat.locator('[role=alert]').count();
    const sentNow = await chat.evaluate(() => window.messages.splice(0));
    check(sentNow.length === 0 && shown === 1, `a message with an IIN in that tab: not sent, one notice (${shown} notices, ${JSON.stringify(sentNow)})`);
    await sleep(7000);
    check((await texts()) - textsBefore === 1, `the message was checked once (${(await texts()) - textsBefore} events)`);
    await chat.close();
  } else check(false, 'the service worker of the extension was found');

  console.log('What the server knows:');
  await sleep(8000);
  const events = (await api('GET', `/events?endpoint_id=${endpoint.id}`)).items.filter((e) => e.event_type === 'web.upload');
  const blocked = events.filter((e) => e.outcome === 'blocked');
  check(blocked.length >= 8, `refused files are recorded as blocked (${blocked.length} of ${events.length} upload events)`);
  check(blocked.every((e) => e.details.domain === 'localhost' && e.details.enforcement_mechanism === 'browser.extension'), 'each names the site and the mechanism');
  check(events.some((e) => e.outcome === 'audit' && e.details.filename === 'заметка.txt'), 'ordinary uploads are in the journal as registered');
  check(blocked.some((e) => e.details.key_containers.includes('pkcs12')), 'the key container is named by its kind');
  const card = await api('GET', '/endpoints/' + endpoint.id);
  check(card.capabilities.includes('web.upload'), 'the device reports the extension');
  const browsers = card.browser_extensions ?? [];
  const chrome = browsers.find((item) => item.browser === 'chrome.exe');
  const version = JSON.parse(readFileSync(join(extension, 'manifest.json'), 'utf8')).version;
  check(
    chrome?.status === 'active' && chrome.version === version && Number.isFinite(Date.parse(chrome.last_seen_at)),
    'the agent attributes the handshake, extension version and contact time to Chromium',
  );
  // Other browsers on the test workstation do not use the stand's port. A working Chromium must not confirm them.
  const webStatus = browsers.every((item) => item.status === 'active') ? 'browser' : 'no_browser_extension';
  const receipts = Object.values(card.policy_state).map((r) => r.status);
  // The stand keeps clipboard watching off, since it is the operator's clipboard, and watches no folder
  // (DLP_WATCH_DIRECTORIES is empty), so no downloads folder either. The rules for screenshots, copied text and
  // downloaded files are intentionally unsupported here.
  const channels = new Map((await api('GET', '/policies')).map((p) => [p.id, p.channel]));
  const wanting = Object.entries(card.policy_state).filter(([, r]) => ['failed', 'unsupported', 'no_browser_extension'].includes(r.status));
  check(
    receipts.includes(webStatus) && wanting.every(([id, r]) => channels.get(id) === 'web'
      ? r.status === webStatus
      : r.status === 'unsupported' && ['screen', 'clipboard', 'download'].includes(channels.get(id))),
    `browser receipts reflect all running browsers (${[...new Set(receipts)].join(', ')}; not carried out: ${
      [...new Set(wanting.map(([id, r]) => `${channels.get(id)} ${r.status}`))].join(', ') || 'none'
    })`,
  );
  const messages = (await api('GET', `/events?endpoint_id=${endpoint.id}`)).items.filter((e) => e.event_type === 'web.message');
  check(
    messages.some((e) => e.outcome === 'blocked' && e.details.subject === 'Список группы' && (e.details.recipients ?? []).includes('someone@gmail.com')),
    `the refused letter is recorded as blocked, by its subject and recipient (${messages.length} letter events)`,
  );
  check(
    messages.every((e) => !('text' in e.details) && !('body' in e.details) && !('html_text' in e.details) && !('quoted_text' in e.details)),
    'the letter text is never in the event',
  );
  // A stronger check than the key names: no event carries the IIN digits anywhere (subject and recipients never hold them).
  check(messages.every((e) => !JSON.stringify(e.details).includes('900515300018')), 'no letter event carries the content of the letter');
  check(
    messages.some((e) => e.outcome === 'blocked' && e.details.subject === 'Отчёт'),
    'the letter with an IIN only in its HTML body is blocked',
  );
  check(
    messages.some((e) => e.outcome === 'blocked' && e.details.subject === 'Ведомость группы (Gmail)' && (e.details.recipients ?? []).includes('someone@gmail.com')),
    'the letter refused in Gmail is recorded as blocked, by its subject and recipient',
  );
  check(
    messages.some((e) => e.outcome === 'blocked' && e.details.how === 'paste' && e.details.domain === 'localhost') &&
      messages.some((e) => e.outcome === 'blocked' && e.details.how === 'message'),
    `refused text pasted or sent in a messenger is recorded as blocked, with how it was sent (${messages.map((e) => e.details.how).join(', ')})`,
  );
  const incidents = (await api('GET', '/incidents')).filter((i) => i.endpoint_id === endpoint.id);
  check(incidents.length >= 3, `incidents were opened (${incidents.length})`);

  console.log('A file a rule holds until the security officer approves it (PL-04):');
  {
    // A rule in the mode «approval» about words no ready-made rule knows.
    const rule = await api('POST', '/policies', {
      name: 'Проект «Сатурн»: согласование',
      channel: 'web',
      condition: 'keyword',
      value: 'проект-сатурн',
      mode: 'approval',
      inspect_content: true,
      severity: 'medium',
      department: 'Браузер',
      create_incident: true,
    });
    await api('POST', `/policies/${rule.id}/review`, { version: rule.version, comment: 'Условие и область действия проверены' });
    const published = await api('POST', `/policies/${rule.id}/status`, { status: 'active' });
    check(published.status === 'active', `a rule of the browser is published in the mode «approval» (${JSON.stringify(published).slice(0, 200)})`);
    writeFileSync(path('сатурн.txt'), 'План работ: проект-сатурн, этап 2.\n', 'utf8');
    await sleep(9000); // the agent fetches the rule
    await clearNotices();
    await got();

    await page.setInputFiles('#attached', path('сатурн.txt'));
    await sleep(3500);
    const heldLabel = (await page.locator('[role=alert]').first().getAttribute('aria-label').catch(() => '')) ?? '';
    check((await got()).length === 0 && heldLabel.startsWith('Нужно разрешение · Рұқсат қажет') && /DLP-[0-9A-F]{8}/.test(heldLabel), `the held file did not reach the page and the window says an approval is needed (${heldLabel})`);
    // The person writes why and asks: the field of the window has the focus, the button follows it.
    await page.keyboard.type('Отправляю подрядчику по договору № 15');
    await page.keyboard.press('Tab');
    await page.keyboard.press('Enter');
    let request;
    for (let attempt = 0; attempt < 40 && !request; attempt++) {
      await sleep(500);
      request = (await api('GET', '/web-approvals?view=pending')).items.find((item) => item.endpoint_id === endpoint.id);
    }
    check(Boolean(request), 'the request of the person reached the security officer');
    if (request) {
      check(
        request.name === 'сатурн.txt' && request.site === 'localhost' && request.kind === 'file' && request.justification === 'Отправляю подрядчику по договору № 15' && request.policies.includes('Сатурн'),
        `it names the file, the site, the rule and the words of the person (${JSON.stringify({ name: request.name, site: request.site, why: request.justification, policies: request.policies })})`,
      );
      check(/^[0-9a-f]{64}$/.test(request.sha256) && !JSON.stringify(request).includes('этап 2'), 'the content is named by its hash only');
      const decided = await api('POST', `/web-approvals/${request.id}/decision`, { decision: 'approved', comment: 'Согласовано: договор проверен', hours: 1 });
      check(decided.status === 'approved', 'the officer approves it for an hour');
      await sleep(9000); // the approval travels to the agent with the policies
      await clearNotices();
      await got();
      await page.setInputFiles('#attached', path('сатурн.txt'));
      await expectPassed('the approved file', 'attached', 'сатурн.txt');
      // Another file with the same words is not the approved one.
      writeFileSync(path('сатурн-2.txt'), 'Смета: проект-сатурн, этап 3.\n', 'utf8');
      await page.setInputFiles('#attached', path('сатурн-2.txt'));
      await sleep(3500);
      check((await got()).length === 0 && (await refusedNotice()), 'another file the rule holds is held');
      await clearNotices();
      await sleep(8000);
      const sent = (await api('GET', `/events?endpoint_id=${endpoint.id}`)).items.filter((e) => e.event_type === 'web.upload' && e.details.filename === 'сатурн.txt');
      check(sent.some((e) => e.outcome === 'held' && e.enforcement_status === 'approval_pending'), `the held file is recorded as waiting for approval (${sent.map((e) => e.outcome).join(', ')})`);
      check(sent.some((e) => e.details.approval_id === request.id && e.details.enforcement_status === 'allowed'), 'the file that passed names the approval');
      const used = (await api('GET', '/web-approvals?view=approved')).items.find((item) => item.id === request.id);
      check(Boolean(used) && used.uses === 1, `the approval counts its use (${used && used.uses})`);
    }

    const chat = await context.newPage();
    await chat.goto(pageUrl + 'chat?dlp-text-test');
    const plain = 'План работ';
    const firstHtml = '<p>проект-сатурн, этап 2</p>';
    const approvalNotice = chat.locator('[role=alert][aria-label^="Нужно разрешение"]').first();
    await pasteText(chat, plain, firstHtml);
    await approvalNotice.waitFor({ timeout: 8000 });
    check(await chat.evaluate(() => window.pasted.length) === 0, 'a rich paste that needs approval is held');
    await chat.keyboard.type('Нужно согласовать текст вставки');
    await chat.keyboard.press('Tab');
    await chat.keyboard.press('Enter');
    let richRequest;
    for (let attempt = 0; attempt < 40 && !richRequest; attempt++) {
      await sleep(500);
      richRequest = (await api('GET', '/web-approvals?view=pending')).items.find((item) => item.endpoint_id === endpoint.id && item.kind === 'text');
    }
    check(Boolean(richRequest), 'the rich paste approval request reached the security officer');
    if (richRequest) {
      await api('POST', `/web-approvals/${richRequest.id}/decision`, { decision: 'approved', comment: 'Согласован этап 2', hours: 1 });
      await sleep(9000);
      await chat.evaluate(() => document.querySelectorAll('[role=alert]').forEach((element) => element.remove()));
      await pasteText(chat, plain, firstHtml);
      await chat.waitForFunction(() => window.pasted.length === 1);
      check(await chat.evaluate(() => window.pastedHtml[0]) === firstHtml, 'the approved rich paste retains its HTML');
      await pasteText(chat, plain, '<p>проект-сатурн, этап 3</p>');
      await approvalNotice.waitFor({ timeout: 8000 });
      check(await chat.evaluate(() => window.pasted.length) === 1, 'changing the HTML text requires a separate approval');
    }
    await chat.close();
  }

  console.log('When the local agent stops answering:');
  const chat = await context.newPage();
  await chat.goto(pageUrl + 'chat?dlp-text-test');
  const repeat = 'Обычное повторное сообщение';
  await chat.fill('#chat', repeat);
  await chat.click('#send');
  await chat.waitForFunction(() => window.messages.length === 1);
  await chat.evaluate(() => window.messages.splice(0));

  const stopped = once(testAgent, 'exit');
  testAgent.kill();
  await stopped;
  await chat.fill('#chat', repeat);
  await chat.click('#send');
  await chat.getByRole('alert').filter({ hasText: 'проверка недоступна' }).waitFor();
  check(await chat.evaluate(() => window.messages.length === 0), 'a message previously allowed in the same tab is held while the agent is offline');
  await chat.close();

  await clearNotices();
  await got();
  await page.setInputFiles('#attached', path('заметка.txt'));
  await page.getByRole('alert').filter({ hasText: 'проверка недоступна' }).waitFor();
  check((await got()).length === 0, 'a file waits for an explicit verdict when the agent is offline');
  await clearNotices();

  const before = lettersReceived.length;
  await page.evaluate(() => window.sent.splice(0));
  await sendLetter({ to: ['someone@gmail.com'], subject: 'Повтор отправки', text: 'Обычное письмо.' });
  await page.waitForFunction(() => window.sent.length === 1);
  const sent = await page.evaluate(() => window.sent.splice(0));
  check(lettersReceived.length === before && sent[0].status === 503 && await refusedNotice(), 'webmail sees a temporary send error and the letter does not reach its server');
} catch (error) {
  failures.push(String(error && error.stack ? error.stack : error));
  console.log('  FAIL ' + error);
} finally {
  if (context) await context.close().catch(() => {});
  if (site) site.close();
  for (const child of children) child.kill();
  await sleep(1500);
  rmSync(work, { recursive: true, force: true });
}
console.log(failures.length ? `RESULT: FAIL (${failures.length})` : 'RESULT: PASS');
process.exit(failures.length ? 1 : 0);
