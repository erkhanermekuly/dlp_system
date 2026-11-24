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
  function inspectLetter(letter, working) {
    return new Promise((resolve) => {
      let port;
      try {
        port = chrome.runtime.connect({ name: 'letter' });
      } catch {
        resolve({ allowed: true, status: 'no_extension' });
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
      port.onDisconnect.addListener(() => finish({ allowed: true, status: 'no_extension' }));
      port.onMessage.addListener((message) => {
        if (message.kind === 'progress') return working();
        if (message.kind === 'verdict') finish(message);
      });
      port.postMessage({ kind: 'letter', letter });
    });
  }

  function inspect(file, how, working) {
    return new Promise((resolve) => {
      let port;
      try {
        port = chrome.runtime.connect({ name: 'inspect' });
      } catch {
        resolve({ allowed: true, status: 'no_extension' }); // the extension was reloaded under an open page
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
      port.onDisconnect.addListener(() => finish({ allowed: true, status: 'no_extension' }));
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
          finish({ allowed: true, status: 'unreadable' });
        }
      });
      port.postMessage({ kind: 'begin', name: String(file.name || 'file').slice(0, 150), size: file.size, how, site: location.hostname });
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
  }

  window.addEventListener('message', async (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.source !== TAG) return;
    // A copy whose extension is gone does not answer: the current copy does (or, with no extension at all, the page's
    // own time limit lets the files, or the letter, through).
    if (!alive() || globalThis[KEY] !== alive) return;
    const letter = data.kind === 'inspect-letter' && data.letter && typeof data.letter === 'object';
    const files = data.kind === 'inspect' && Array.isArray(data.files) ? data.files.filter((file) => file instanceof Blob) : null;
    if (!letter && !files) return;
    const answer = (allowed) => window.postMessage({ source: TAG, kind: letter ? 'letter-verdict' : 'verdict', id: data.id, allowed }, '*');
    // The page waits as long as it hears that the agent is at work, however many files it reads and however long.
    const working = () => window.postMessage({ source: TAG, kind: 'progress', id: data.id }, '*');

    const refused = refusal(letter ? 1 : files.length);
    if (refused) {
      answer(false);
      if (Date.now() - told > RETELL) {
        told = Date.now();
        tell([refused], 'University DLP: отправка остановлена');
      }
      return;
    }
    working();

    if (letter) {
      let verdict = { allowed: true };
      try {
        // The site is set here, in the extension's own world, not taken from the page: a page cannot claim to be the
        // mail server of another site (the file path sets the site the same way).
        verdict = await inspectLetter({ ...data.letter, site: location.hostname }, working);
      } catch {
        // nothing here may keep the page from sending its letter
      }
      answer(verdict.allowed !== false);
      if (verdict.allowed === false) tell([verdict.message || 'Письмо не отправлено: это запрещено политикой защиты данных.']);
      return;
    }

    const refusals = [];
    try {
      for (const file of files) {
        working();
        const verdict = await inspect(file, data.how, working);
        if (verdict.allowed === false) refusals.push(verdict.message || `Файл «${file.name}» не отправлен: это запрещено политикой защиты данных.`);
      }
    } catch {
      // whatever went wrong here must not keep the page from its files
    }
    answer(refusals.length === 0);
    if (refusals.length) tell(refusals);
  });
})();
