// University DLP, in the extension's own world of the page. Takes the files page.js holds, hands them to the
// service worker (which asks the agent on this computer), returns the verdict and tells the person when a file
// was refused. The page cannot read or change anything here.
//
// The scripts of the page share `window` with page.js and can post the very requests it posts. So a request is
// taken only shortly after an action of the person in this frame — an event the browser made from a real click, key,
// drop, paste or choice of files, which no script can fake — and only so many of them: a page cannot drive the agent
// by itself, fill its queue with events in the person's name, or try the rules one after another. A request that is
// not taken is refused, not let through: the agent never saw it.
(() => {
  'use strict';
  const TAG = 'university-dlp';
  const UNAVAILABLE = { allowed: false, status: 'unavailable' };
  const SLICE = 768 * 1024; // bytes of the file per message to the service worker
  // How long after an action of the person a request is taken: a file dialog may stay open a while, a mailer may
  // hold a letter some seconds before it sends it.
  const ACTION_WINDOW = 60 * 1000;
  // How many files and texts one frame may have inspected at once, and how fast that comes back: one every four
  // seconds, 900 an hour.
  const BUDGET = 500;
  const REFILL = 4000;
  // How often the person is told about requests that were not taken.
  const RETELL = 30 * 1000;
  // Whether the extension this copy belongs to is still there (not removed, not replaced by an update).
  const alive = () => {
    try {
      return Boolean(chrome.runtime && chrome.runtime.id);
    } catch {
      return false;
    }
  };
  // One bridge per page. After an update of the extension a new copy is put into open pages; the old copy has lost its
  // extension, gives way and stays silent, so that it never answers «let it through» in place of the new one.
  const KEY = Symbol.for(TAG + ':bridge');
  if (typeof globalThis[KEY] === 'function' && globalThis[KEY]()) return;
  globalThis[KEY] = alive;

  // The last action of the person in this frame. Only events of the browser count (`isTrusted`), and only those a
  // script cannot cause: a choice of files, not any «change» (a script that types into a field and leaves it makes
  // one of those).
  let acted = -Infinity;
  const fileInput = (element) => element instanceof HTMLInputElement && element.type === 'file';
  const record = (event) => {
    if (!event.isTrusted) return;
    if ((event.type === 'change' || event.type === 'input') && !fileInput(event.target)) return;
    acted = Date.now();
  };
  for (const type of ['pointerdown', 'mousedown', 'click', 'keydown', 'touchend', 'dragenter', 'drop', 'paste', 'change', 'input']) {
    window.addEventListener(type, record, true);
  }

  let tokens = BUDGET;
  let filled = Date.now();
  let told = -Infinity;
  let unavailableNotice;
  // Why a request for `count` inspections is not taken; '' when it is.
  function refusal(count) {
    const now = Date.now();
    if (now - acted > ACTION_WINDOW) {
      return 'Отправка остановлена: University DLP не увидел вашего действия на этой странице. Если отправляли вы, повторите действие.';
    }
    if (count > BUDGET) {
      return `Выбрано слишком много файлов сразу (больше ${BUDGET}): University DLP не может их проверить. Отправьте их частями или одним архивом.`;
    }
    tokens = Math.min(BUDGET, tokens + (now - filled) / REFILL);
    filled = now;
    if (count > tokens) {
      return 'Слишком много отправок подряд: University DLP приостановил проверку. Подождите минуту и повторите.';
    }
    tokens -= count;
    return '';
  }

  const base64 = (blob) =>
    new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',', 2)[1] || '');
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(blob);
    });

  // A letter sent from web mail: its subject and text go to the service worker in one message, which asks the agent.
  // `working` is called whenever the service worker says it is still waiting for the agent.
  function inspectLetter(letter, working, unreadable) {
    return new Promise((resolve) => {
      let port;
      try {
        port = chrome.runtime.connect({ name: 'letter' });
      } catch {
        resolve(UNAVAILABLE);
        return;
      }
      let done = false;
      const finish = (verdict) => {
        if (done) return;
        done = true;
        resolve(verdict);
        try {
          port.disconnect();
        } catch {
          // already gone
        }
      };
      port.onDisconnect.addListener(() => finish(UNAVAILABLE));
      port.onMessage.addListener((message) => {
        if (message.kind === 'progress') return working();
        if (message.kind === 'verdict') finish(message);
      });
      try {
        port.postMessage({ kind: 'letter', letter, unreadable });
      } catch {
        finish(UNAVAILABLE);
      }
    });
  }

  async function checkLetter(letter, working, message, unreadable = '') {
    let verdict = UNAVAILABLE;
    try {
      // The extension takes the site from this frame rather than from an inspection request.
      verdict = await inspectLetter({ ...letter, site: location.hostname }, working, Boolean(unreadable));
    } catch {
      // The request failed before receiving a verdict.
    }
    if (verdict.allowed === true) return { allowed: true, unavailable: false };
    if (verdict.status === 'unavailable' || verdict.allowed !== false) {
      tellUnavailable();
      return { allowed: false, unavailable: true };
    }
    if (verdict.status === 'unreadable') {
      tell([unreadable], 'University DLP: проверка текста');
      return { allowed: false, unavailable: false };
    }
    tellRefusal([verdict], [verdict.message || message]);
    return { allowed: false, unavailable: false };
  }

  function tellRefusedRequest(message) {
    if (Date.now() - told > RETELL) {
      told = Date.now();
      tell([message], 'University DLP: отправка остановлена');
    }
  }

  // The paste/message listeners run in this same isolated world. The raw text and verdict stay off window.postMessage.
  globalThis[Symbol.for(TAG + ':text-gate')] = {
    alive,
    async check(letter, unreadable) {
      if (!alive() || globalThis[KEY] !== alive) return false;
      const refused = refusal(1);
      if (refused) {
        tellRefusedRequest(refused);
        return false;
      }
      const verdict = await checkLetter(letter, () => {}, 'Текст запрещён политикой защиты данных.', unreadable);
      return verdict.allowed;
    },
  };

  function inspect(file, how, working) {
    return new Promise((resolve) => {
      let port;
      try {
        port = chrome.runtime.connect({ name: 'inspect' });
      } catch {
        resolve(UNAVAILABLE);
        return;
      }
      let done = false;
      const finish = (verdict) => {
        if (done) return;
        done = true;
        resolve(verdict);
        try {
          port.disconnect();
        } catch {
          // already gone
        }
      };
      port.onDisconnect.addListener(() => finish(UNAVAILABLE));
      port.onMessage.addListener(async (message) => {
        if (message.kind === 'progress') return working();
        if (message.kind === 'verdict') return finish(message);
        if (message.kind !== 'ready') return;
        try {
          // A file larger than the agent reads is sent only by its beginning: enough to know a key container.
          const whole = file.size <= message.max;
          const end = whole ? file.size : 64 * 1024;
          for (let at = 0; at < end; at += SLICE) {
            port.postMessage({ kind: 'chunk', data: await base64(file.slice(at, Math.min(at + SLICE, end))) });
            working();
          }
          port.postMessage({ kind: 'end', truncated: !whole });
        } catch {
          finish(UNAVAILABLE);
        }
      });
      try {
        port.postMessage({ kind: 'begin', name: String(file.name || 'file').slice(0, 150), size: file.size, how, site: location.hostname });
      } catch {
        finish(UNAVAILABLE);
      }
    });
  }

  function tell(messages, title = 'University DLP: отправка запрещена') {
    const host = document.createElement('div');
    host.setAttribute('role', 'alert');
    host.style.cssText =
      'all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;max-width:440px;padding:14px 16px;border-radius:10px;' +
      'background:#1f2937;color:#f9fafb;font:14px/1.45 "Segoe UI",system-ui,sans-serif;box-shadow:0 10px 30px rgba(0,0,0,.35);' +
      'border-left:5px solid #ef4444;cursor:pointer;white-space:pre-wrap';
    const heading = document.createElement('div');
    heading.style.cssText = 'font-weight:600;margin-bottom:4px';
    heading.textContent = title;
    const body = document.createElement('div');
    body.textContent = messages.join('\n');
    host.append(heading, body);
    host.addEventListener('click', () => host.remove());
    (document.body || document.documentElement).append(host);
    setTimeout(() => host.remove(), 15000);
    return host;
  }

  function tellUnavailable() {
    if (unavailableNotice && unavailableNotice.isConnected) return;
    unavailableNotice = tell(['Повторите действие позже. / Кейінірек қайталаңыз.'], 'University DLP: проверка недоступна / Тексеру қолжетімсіз');
  }

  // The window about a refusal as the security officer set it in the console (the agent sends it with the verdict):
  // title, text and warning in Russian and Kazakh, what was found, where it was sent, when, and the number of the
  // refusal the person can name to the security officer. Several refused files make one window. An agent that sends
  // no such settings gets the plain notice.
  function tellRefusal(verdicts, messages) {
    const notice = verdicts.map((verdict) => verdict && verdict.notice).find((one) => one && typeof one === 'object');
    if (!notice) return tell(messages);
    const text = (value) => (typeof value === 'string' ? value : '');
    const pair = (ru, kk, glue) => [text(ru).trim(), text(kk).trim()].filter(Boolean).join(glue);
    const categories = [...new Set(verdicts.flatMap((verdict) => (verdict && verdict.notice && Array.isArray(verdict.notice.categories) ? verdict.notice.categories : [])))];
    const references = verdicts.map((verdict) => verdict && verdict.notice && text(verdict.notice.reference)).filter(Boolean);
    const seconds = Math.min(Math.max(Number(notice.seconds) || 15, 3), 120);
    // What a rule holds until the security officer approves it (the agent names it «approval» with the number of the
    // refusal): the window then lets the person ask for it. When nothing was refused outright, the window says «held».
    const asking = verdicts.map((verdict) => verdict && verdict.approval && text(verdict.approval.reference)).filter(Boolean);
    const heldOnly = asking.length > 0 && asking.length === verdicts.length;

    const host = document.createElement('div');
    host.setAttribute('role', 'alert');
    host.style.cssText = 'all:initial;position:fixed;inset:0;z-index:2147483647';
    // What a screen reader names first: the title and the number of the refusal.
    const heading = heldOnly ? 'Нужно разрешение · Рұқсат қажет' : pair(notice.title_ru, notice.title_kk, ' · ');
    host.setAttribute('aria-label', [heading, ...references].filter(Boolean).join(' · '));
    const root = host.attachShadow({ mode: 'closed' });
    const style = document.createElement('style');
    style.textContent = [
      '.shade{position:fixed;inset:0;background:rgba(17,24,39,.45);display:flex;align-items:center;justify-content:center;font:14px/1.45 "Segoe UI",system-ui,sans-serif}',
      '.card{width:min(480px,calc(100vw - 32px));max-height:calc(100vh - 32px);overflow:auto;background:#fff;color:#111827;border-radius:12px;box-shadow:0 20px 50px rgba(0,0,0,.35)}',
      '.head{display:flex;gap:12px;align-items:center;padding:16px 20px;background:linear-gradient(90deg,#b91c1c,#dc2626);color:#fff;border-radius:12px 12px 0 0}',
      '.shield{flex:none;width:28px;height:28px}',
      '.title{font-size:17px;font-weight:700}',
      '.sub{font-size:12px;opacity:.9}',
      '.body{padding:16px 20px}',
      '.text{margin:0 0 2px}',
      '.muted{color:#4b5563;margin:0 0 12px}',
      '.detail{color:#374151;font-size:12.5px;margin:0 0 12px;white-space:pre-wrap}',
      'table{width:100%;border-collapse:collapse;margin-bottom:14px}',
      'td{padding:7px 0;border-bottom:1px solid #e5e7eb;vertical-align:top;font-size:13px}',
      'td:first-child{color:#6b7280;width:45%;padding-right:10px}',
      '.chip{display:inline-block;margin:0 4px 4px 0;padding:1px 9px;border-radius:999px;background:#fee2e2;color:#b91c1c;font-weight:600;font-size:12px}',
      '.warn{background:#fffbeb;border:1px solid #fcd34d;border-radius:8px;padding:10px 12px;color:#92400e;font-size:12.5px}',
      '.warn b{display:block;margin-bottom:4px}',
      '.warn p{margin:0 0 6px}',
      '.foot{display:flex;align-items:center;justify-content:space-between;padding:12px 20px 8px}',
      '.brand{font-weight:700;font-size:12px;color:#374151}',
      'button{all:initial;cursor:pointer;background:#111827;color:#fff;border-radius:8px;padding:9px 18px;font:600 13px "Segoe UI",system-ui,sans-serif}',
      'button:focus-visible{outline:3px solid #93c5fd}',
      'button:disabled{opacity:.5;cursor:default}',
      '.held{background:linear-gradient(90deg,#b45309,#d97706)}',
      '.ask{margin:0 0 14px;padding:12px;border:1px solid #bfdbfe;background:#eff6ff;border-radius:8px}',
      '.ask b{display:block;font-size:13px;color:#1e3a8a}',
      '.ask button{background:#1d4ed8}',
      'textarea{all:initial;display:block;box-sizing:border-box;width:100%;min-height:64px;margin:8px 0;padding:8px 10px;border:1px solid #93c5fd;border-radius:8px;background:#fff;color:#111827;font:13px/1.4 "Segoe UI",system-ui,sans-serif;white-space:pre-wrap;overflow:auto}',
      'textarea:focus{outline:2px solid #1d4ed8}',
      '.state{margin:8px 0 0;font-size:12.5px;color:#1e3a8a}',
      '.left{font-size:11px;color:#9ca3af;text-align:right;padding:0 20px 12px}',
    ].join('\n');
    const make = (tag, className, content) => {
      const element = document.createElement(tag);
      if (className) element.className = className;
      if (content !== undefined) element.textContent = content;
      return element;
    };
    const shade = make('div', 'shade');
    const card = make('div', 'card');
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-modal', 'true');
    const head = make('div', 'head');
    const svg = 'http://www.w3.org/2000/svg';
    const shield = document.createElementNS(svg, 'svg');
    shield.setAttribute('viewBox', '0 0 24 24');
    shield.setAttribute('class', 'shield');
    for (const [shape, value] of [['path', 'M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5l-8-3z'], ['path', 'M12 8v5M12 16v.5']]) {
      const line = document.createElementNS(svg, shape);
      line.setAttribute('d', value);
      line.setAttribute('fill', 'none');
      line.setAttribute('stroke', '#fff');
      line.setAttribute('stroke-width', '2');
      shield.append(line);
    }
    const titles = make('div');
    if (heldOnly) head.classList.add('held');
    titles.append(make('div', 'title', heading), make('div', 'sub', 'University DLP — система предотвращения утечек данных'));
    head.append(shield, titles);
    const body = make('div', 'body');
    // The texts of the console are about a refusal; what is only held is told by the message of the agent.
    if (!heldOnly && text(notice.text_ru)) body.append(make('p', 'text', text(notice.text_ru)));
    if (!heldOnly && text(notice.text_kk)) body.append(make('p', 'muted', text(notice.text_kk)));
    if (messages.length) body.append(make('p', 'detail', messages.join('\n')));
    const table = make('table');
    const row = (label, value) => {
      const line = make('tr');
      const name = make('td', '', label);
      const cell = make('td');
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value;
      line.append(name, cell);
      table.append(line);
    };
    if (categories.length) {
      const chips = make('div');
      for (const category of categories) chips.append(make('span', 'chip', category));
      row('Категория данных / Дерек санаты', chips);
    }
    if (text(notice.service)) row('Сервис / Сервис', text(notice.service));
    if (text(notice.time)) row('Время / Уақыт', text(notice.time));
    if (references.length) row('Номер / Нөмір', references.join(', '));
    if (table.childElementCount) body.append(table);
    // PL-04: the request to the security officer — a few words why, sent through the agent under the numbers above.
    // Only the hash of what was held and these words leave the computer; the officer answers in the console.
    let why = null;
    if (asking.length) {
      const ask = make('div', 'ask');
      ask.append(make('b', '', 'Запросить разрешение у службы ИБ / АҚ қызметінен рұқсат сұрау'));
      why = document.createElement('textarea');
      why.maxLength = 500;
      why.rows = 3;
      why.placeholder = 'Зачем нужна эта отправка / Бұл жіберу не үшін қажет';
      why.setAttribute('aria-label', 'Зачем нужна эта отправка');
      const send = make('button', '', 'Запросить разрешение / Рұқсат сұрау');
      const state = make('p', 'state');
      state.setAttribute('role', 'status');
      ask.append(why, send, state);
      body.append(ask);
      // What is typed here is for the officer, not for the page behind the window.
      for (const type of ['keydown', 'keyup', 'keypress', 'input', 'paste', 'copy', 'cut']) why.addEventListener(type, (event) => event.stopPropagation());
      send.addEventListener('click', async () => {
        const words = why.value.trim();
        if (words.length < 3) {
          state.textContent = 'Напишите, зачем нужна отправка. / Жіберу не үшін қажет екенін жазыңыз.';
          why.focus();
          return;
        }
        send.disabled = true;
        why.disabled = true;
        let requested = 0;
        try {
          const reply = await chrome.runtime.sendMessage({ kind: 'approval', references: asking, justification: words });
          requested = Number(reply && reply.requested) || 0;
        } catch {
          // the extension was reloaded under the page, or its service worker did not answer
        }
        if (requested) {
          state.textContent =
            'Запрос отправлен специалисту ИБ. О решении придёт уведомление; после разрешения повторите отправку. / Сұрау АҚ маманына жіберілді. Шешім туралы хабарландыру келеді; рұқсат берілген соң жіберуді қайталаңыз.';
        } else {
          state.textContent = 'Запрос не отправлен: агент не ответил или прошло много времени. Повторите отправку и запросите снова. / Сұрау жіберілмеді: жіберуді қайталап, қайта сұраңыз.';
          send.disabled = false;
          why.disabled = false;
        }
      });
    }
    if (text(notice.warning_ru) || text(notice.warning_kk)) {
      const warn = make('div', 'warn');
      warn.append(make('b', '', 'Предупреждение / Ескерту'));
      if (text(notice.warning_ru)) warn.append(make('p', '', text(notice.warning_ru)));
      if (text(notice.warning_kk)) warn.append(make('p', '', text(notice.warning_kk)));
      body.append(warn);
    }
    const foot = make('div', 'foot');
    const button = make('button', '', 'Понятно / Түсінікті');
    foot.append(make('span', 'brand', 'University DLP'), button);
    const left = make('div', 'left');
    card.append(head, body, foot, left);
    shade.append(card);
    root.append(style, shade);
    (document.body || document.documentElement).append(host);
    let remaining = seconds;
    let timer = 0;
    const close = () => {
      clearInterval(timer);
      host.remove();
    };
    const count = () => {
      left.textContent = 'Закроется через ' + remaining + ' с / ' + remaining + ' с кейін жабылады';
      if (remaining-- <= 0) close();
    };
    // A window that asks the person to write something stays until the person closes it.
    if (!asking.length) {
      timer = setInterval(count, 1000);
      count();
    }
    button.addEventListener('click', close);
    shade.addEventListener('click', (event) => {
      if (event.target === shade) close();
    });
    card.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') close();
    });
    (why || button).focus({ preventScroll: true });
  }

  window.addEventListener('message', async (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.source !== TAG) return;
    // A copy whose extension is gone does not answer. If there is no current copy, the page stops waiting itself.
    if (!alive() || globalThis[KEY] !== alive) return;
    const letter = data.kind === 'inspect-letter' && data.letter && typeof data.letter === 'object';
    const files = data.kind === 'inspect' && Array.isArray(data.files) && data.files.length > 0 && data.files.every((file) => file instanceof Blob) ? data.files : null;
    if (!letter && !files) return;
    const answer = (allowed, unavailable = false) => window.postMessage({ source: TAG, kind: letter ? 'letter-verdict' : 'verdict', id: data.id, allowed, unavailable }, '*');
    // The page waits as long as it hears that the agent is at work, however many files it reads and however long.
    const working = () => window.postMessage({ source: TAG, kind: 'progress', id: data.id }, '*');

    const refused = refusal(letter ? 1 : files.length);
    if (refused) {
      answer(false);
      tellRefusedRequest(refused);
      return;
    }
    working();

    if (letter) {
      const verdict = await checkLetter(data.letter, working, 'Письмо не отправлено: это запрещено политикой защиты данных.');
      answer(verdict.allowed, verdict.unavailable);
      return;
    }

    const refusals = [];
    const refusedVerdicts = [];
    try {
      for (const file of files) {
        working();
        const verdict = await inspect(file, data.how, working);
        if (verdict.status === 'unavailable' || typeof verdict.allowed !== 'boolean') {
          answer(false, true);
          tellUnavailable();
          return;
        }
        if (!verdict.allowed) {
          refusals.push(verdict.message || `Файл «${file.name}» не отправлен: это запрещено политикой защиты данных.`);
          refusedVerdicts.push(verdict);
        }
      }
    } catch {
      answer(false, true);
      tellUnavailable();
      return;
    }
    answer(refusals.length === 0);
    if (refusals.length) tellRefusal(refusedVerdicts, refusals);
  });
})();
