// University DLP, in the world of the page. Files a site receives are held by page.js; this holds the other half of
// web mail — the letter itself: its subject, its text and the text it forwards. A letter is sent by a request from
// the page (fetch or XMLHttpRequest) to the mail server; the request is held here until the agent has read the letter,
// and a refused letter never leaves the browser. Attachments and inline pictures go through page.js as files.
//
// Nothing is decided here: the letter goes to bridge.js (the extension's own world), which asks the agent. This touches
// a request only when it looks like sending a letter (POST/PUT, a «send» address, a JSON body with recipients and
// something written); every other request goes straight through, untouched.
(() => {
  'use strict';
  const TAG = 'university-dlp';
  const KEY = Symbol.for(TAG + ':mail');
  if (window[KEY]) return;
  window[KEY] = true;

  // How long the bridge may stay silent before the letter goes without an answer: while the agent reads it (and
  // while it waits its turn behind files being read) the bridge says so every few seconds.
  const SILENCE = 20000;
  const waiting = new Map(); // request id -> { resolve, heard: when the bridge was last heard of }
  let counter = 0;

  window.addEventListener('message', (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.source !== TAG) return;
    const entry = waiting.get(data.id);
    if (!entry) return;
    if (data.kind === 'progress') {
      entry.heard = Date.now();
      return;
    }
    if (data.kind !== 'letter-verdict') return;
    waiting.delete(data.id);
    entry.resolve(data.allowed !== false);
  });

  // Ask the agent (through bridge.js) about a letter. Returns true (send it) only when no extension answers at all —
  // it was removed while the page stayed open; the page is never held for ever.
  function ask(letter) {
    return new Promise((resolve) => {
      const id = `${++counter}:${Math.random().toString(36).slice(2)}`;
      const entry = { resolve, heard: Date.now() };
      waiting.set(id, entry);
      window.postMessage({ source: TAG, kind: 'inspect-letter', id, letter }, '*');
      const wait = () => {
        if (!waiting.has(id)) return;
        const quiet = Date.now() - entry.heard;
        if (quiet < SILENCE) return void setTimeout(wait, SILENCE - quiet);
        waiting.delete(id);
        resolve(true);
      };
      setTimeout(wait, SILENCE);
    });
  }

  const LIMIT = 120_000; // the most text of one part of a letter that is sent to be read (the agent reads ~100k)
  const RECIPIENTS = 1000; // the most distinct recipients kept; more than that, the list counts as cut
  const bound = (value) => (typeof value === 'string' ? (value.length > LIMIT ? value.slice(0, LIMIT) : value) : '');
  const firstString = (object, keys) => {
    for (const key of keys) if (typeof object[key] === 'string' && object[key]) return object[key];
    return '';
  };

  // Reads one address out of whatever shape a mail page keeps recipients in: a string, or an object with the address
  // under one of several names, or a «Name <mailbox>» string (the mailbox in the last angle brackets is where it goes).
  function address(value) {
    if (typeof value === 'string') {
      const angled = value.match(/<([^<>]+)>/g);
      const inner = angled && angled.length ? angled[angled.length - 1].slice(1, -1) : value;
      return inner.trim();
    }
    if (value && typeof value === 'object') return address(firstString(value, ['address', 'email', 'addr', 'value', 'mail']));
    return '';
  }
  function addressesOf(value) {
    if (value == null) return [];
    if (Array.isArray(value)) return value.flatMap(addressesOf);
    if (typeof value === 'string')
      return value
        .split(/[,;]/)
        .map((part) => address(part))
        .filter(Boolean);
    const one = address(value);
    return one ? [one] : [];
  }

  // Whether a request address is the sending of a letter, by its path alone: a «send» path, not a draft or its
  // automatic saving. The query string is left out, so `.../send?draft_id=7` is still a send, and `.../drafts` is not.
  function sendPath(url) {
    let path = String(url || '').toLowerCase();
    try {
      const parsed = new URL(url, location.href);
      path = parsed.pathname.toLowerCase();
    } catch {
      const cut = path.search(/[?#]/);
      if (cut >= 0) path = path.slice(0, cut);
    }
    if (/draft|autosave/.test(path)) return false;
    return /send|outbox/.test(path);
  }

  // A letter being sent, read out of the body of a send request. null when the body is not a letter (e.g. a form, a
  // binary payload, or JSON without recipients and text).
  function letterOf(url, body) {
    let data = body;
    if (typeof data === 'string') {
      try {
        data = JSON.parse(data);
      } catch {
        return null; // not JSON: a shape this reader does not know (e.g. a Gmail protobuf) — left to the file gate
      }
    }
    if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
    const raw = [...addressesOf(data.to), ...addressesOf(data.cc), ...addressesOf(data.bcc), ...addressesOf(data.recipients), ...addressesOf(data.recipient)];
    const seen = new Set();
    const recipients = [];
    for (const one of raw) {
      const key = one.toLowerCase();
      if (!seen.has(key)) {
        seen.add(key);
        recipients.push(one);
      }
    }
    const subject = firstString(data, ['subject', 'title']);
    const text = firstString(data, ['text', 'body', 'bodyText', 'body_text', 'plainText', 'plain', 'content']);
    const html = firstString(data, ['html', 'bodyHtml', 'body_html', 'htmlBody']);
    const quoted = firstString(data, ['quoted', 'quotedText', 'quoted_text', 'forwardText', 'original', 'inReplyToText']);
    // A letter must have both a recipient and something written: this is not a «mark as read» or a «send receipt».
    if (!recipients.length || !(subject || text || html)) return null;
    return {
      subject: bound(subject),
      text: bound(text),
      html_text: bound(html),
      quoted_text: bound(quoted),
      recipients: recipients.slice(0, RECIPIENTS),
      recipients_truncated: recipients.length > RECIPIENTS,
      site: location.hostname,
    };
  }

  // A letter the agent refused: the request fails the way the mail page shows a send error, with the agent's message.
  function refusal(message) {
    const body = JSON.stringify({ error: { code: 'DLP_BLOCKED', message }, message, dlp: true });
    return new Response(body, { status: 422, statusText: 'Blocked by University DLP', headers: { 'Content-Type': 'application/json; charset=utf-8' } });
  }

  const urlOf = (input) =>
    typeof input === 'string'
      ? input
      : input && typeof input === 'object'
        ? typeof input.url === 'string'
          ? input.url // a Request
          : typeof input.href === 'string'
            ? input.href // a URL
            : ''
        : '';

  const realFetch = window.fetch;
  if (typeof realFetch === 'function') {
    window.fetch = function (input, init) {
      let url, method;
      try {
        url = urlOf(input);
        method = String((init && init.method) || (input && typeof input === 'object' && input.method) || 'GET').toUpperCase();
      } catch {
        return realFetch.apply(this, arguments);
      }
      // Only a POST/PUT to a «send» address is touched; the body of every other request is never read.
      if ((method !== 'POST' && method !== 'PUT') || !url || !sendPath(url)) return realFetch.apply(this, arguments);
      const self = this;
      const args = arguments;
      return (async () => {
        try {
          let body = init && init.body;
          // A Request carries its own body; read a text copy without disturbing the original. A body that is not text
          // (FormData, a Blob, a stream) is not a letter this reader knows — left untouched.
          if (typeof body !== 'string' && input && typeof input === 'object' && typeof input.clone === 'function') {
            try {
              body = await input.clone().text();
            } catch {
              body = null;
            }
          }
          if (typeof body === 'string') {
            const letter = letterOf(url, body);
            if (letter && !(await ask(letter))) return refusal('Письмо не отправлено: это запрещено политикой защиты данных. Обратитесь в службу информационной безопасности.');
          }
        } catch {
          // nothing here may keep the page from sending its letter
        }
        return realFetch.apply(self, args);
      })();
    };
  }

  // XMLHttpRequest, for a mail page that sends a letter that way. The real send is held until the verdict: on refusal
  // the request is not sent and the page is told it failed. A synchronous request cannot be held and is left untouched.
  const proto = XMLHttpRequest.prototype;
  const realOpen = proto.open;
  const realSend = proto.send;
  proto.open = function (method, url, async) {
    this[KEY] = { method: String(method || '').toUpperCase(), url: String(url || ''), async: async !== false };
    return realOpen.apply(this, arguments);
  };
  proto.send = function (body) {
    const info = this[KEY];
    if (!info || !info.async || (info.method !== 'POST' && info.method !== 'PUT') || typeof body !== 'string' || !sendPath(info.url)) return realSend.apply(this, arguments);
    const letter = letterOf(info.url, body);
    if (!letter) return realSend.apply(this, arguments);
    const xhr = this;
    const args = arguments;
    ask(letter).then((allowed) => {
      if (allowed) {
        try {
          realSend.apply(xhr, args);
        } catch {
          // the page aborted or closed the request while it was held
        }
        return;
      }
      // Refused: the request never goes out; the page sees it fail.
      try {
        xhr.dispatchEvent(new Event('error'));
        xhr.dispatchEvent(new Event('loadend'));
      } catch {
        // the request was already torn down
      }
    });
  };

  // Gmail (EM-04). It sends a letter in its own binary protocol, which the reader of requests above cannot read. So
  // the letter is read where it is written: when the Send button of a compose window is pressed (by the mouse, by Enter
  // or Space on the button, or by Ctrl+Enter in the window), the subject, the text and the recipients are read out of
  // that window and the agent is asked; the press reaches Gmail only once the letter is let through, and a refused
  // letter stays in its window, unsent. Attachments are files: page.js checks them when they are chosen or dropped.
  const gmail = location.hostname === 'mail.google.com' || new URLSearchParams(location.search).has('dlp-gmail-test');
  if (gmail) watchCompose();

  function watchCompose() {
    const BODY = '[g_editable="true"], div[contenteditable="true"][role="textbox"]';
    const replayed = new WeakSet(); // the presses given again after a verdict
    // The Send buttons whose letter is being read, and until when the rest of a held press is still swallowed after the
    // verdict (Infinity while the agent reads): a mouseup or click of the same press must not reach Gmail on its own.
    const pending = new WeakMap();
    const passed = new WeakMap(); // compose window -> the letter let through, as text

    // The Send button of Gmail: «Send (Ctrl-Enter)», «Отправить (Ctrl + Enter)», «Жіберу …» — not «More send
    // options», not «Отправить позже».
    const sendButton = (element) => {
      const button = element instanceof Element ? element.closest('[role="button"], button') : null;
      if (!button) return null;
      const label = (button.getAttribute('aria-label') || button.getAttribute('data-tooltip') || button.textContent || '').replace(/[‎‪-‮]/g, '').trim();
      return /^(send|отправить|жіберу|надіслати)(\s|\(|$)/i.test(label) ? button : null;
    };
    // The compose window a button or a field belongs to: the nearest element around it that holds the editable text of
    // a letter.
    const composeOf = (element) => {
      for (let node = element instanceof Element ? element : null, depth = 0; node && depth < 30; node = node.parentElement, depth++) {
        if (node.querySelector && node.querySelector(BODY) && (node.querySelector('input[name="subjectbox"]') || node.querySelector('[email], input[name="to"], textarea[name="to"]'))) return node;
      }
      return null;
    };
    const letterOfCompose = (root) => {
      const body = root.querySelector(BODY);
      const subject = (root.querySelector('input[name="subjectbox"]') || {}).value || '';
      const quoted = body ? [...body.querySelectorAll('.gmail_quote')].map((part) => part.innerText || '').join('\n') : '';
      const raw = [];
      // The recipients are the chips of the address fields (each holds its address) and, in the older window, the
      // hidden fields of the addresses.
      for (const chip of root.querySelectorAll('[email]')) raw.push(chip.getAttribute('email'));
      for (const chip of root.querySelectorAll('[data-hovercard-id]')) raw.push(chip.getAttribute('data-hovercard-id'));
      for (const field of root.querySelectorAll('input[name="to"], input[name="cc"], input[name="bcc"], textarea[name="to"], textarea[name="cc"], textarea[name="bcc"]')) raw.push(...addressesOf(field.value));
      const seen = new Set();
      const recipients = [];
      for (const one of raw.map((value) => address(value || '')).filter((value) => value.includes('@'))) {
        const key = one.toLowerCase();
        if (!seen.has(key)) {
          seen.add(key);
          recipients.push(one);
        }
      }
      return {
        subject: bound(subject),
        text: bound(body ? body.innerText || '' : ''),
        html_text: bound(body ? body.innerHTML : ''),
        quoted_text: bound(quoted),
        recipients: recipients.slice(0, RECIPIENTS),
        recipients_truncated: recipients.length > RECIPIENTS,
      };
    };
    const fingerprint = (letter) => JSON.stringify([letter.subject, letter.text, letter.html_text, letter.recipients]);

    // Holds a press of Send until the agent has read the letter; true when the press is held.
    function hold(event, button, again) {
      if (replayed.has(event)) return false;
      if (pending.has(button) && Date.now() < pending.get(button)) {
        // The rest of a held press (mouseup, click) waits with it.
        event.preventDefault();
        event.stopImmediatePropagation();
        return true;
      }
      const root = composeOf(button);
      if (!root) return false;
      const letter = letterOfCompose(root);
      if (!letter.subject.trim() && !letter.text.trim() && !letter.html_text.trim()) return false;
      if (passed.get(root) === fingerprint(letter)) return false;
      event.preventDefault();
      event.stopImmediatePropagation();
      pending.set(button, Infinity);
      ask(letter).then((allowed) => {
        // The rest of the press may still be on its way (a button held down a moment): it is swallowed a little longer.
        pending.set(button, Date.now() + 800);
        if (!allowed || !button.isConnected) return;
        passed.set(root, fingerprint(letter));
        again();
      });
      return true;
    }
    const press = (button) => () => {
      const options = { bubbles: true, cancelable: true, composed: true, view: window, button: 0 };
      for (const [Kind, type] of [[PointerEvent, 'pointerdown'], [MouseEvent, 'mousedown'], [PointerEvent, 'pointerup'], [MouseEvent, 'mouseup'], [MouseEvent, 'click']]) {
        const event = new Kind(type, options);
        replayed.add(event);
        button.dispatchEvent(event);
      }
    };
    const onPointer = (event) => {
      if (event.button !== 0) return;
      const button = sendButton(event.target);
      if (button) hold(event, button, press(button));
    };
    const onKey = (event) => {
      if (replayed.has(event) || event.isComposing) return;
      // Enter or Space on the Send button itself.
      const button = sendButton(event.target);
      if (button && (event.key === 'Enter' || event.key === ' ')) {
        hold(event, button, press(button));
        return;
      }
      // Ctrl+Enter (Cmd+Enter) in a compose window.
      if (event.key !== 'Enter' || !(event.ctrlKey || event.metaKey)) return;
      const root = composeOf(event.target);
      const send = root && [...root.querySelectorAll('[role="button"], button')].map(sendButton).find(Boolean);
      const target = event.target;
      if (!send) return;
      hold(event, send, () => {
        const again = new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, ctrlKey: event.ctrlKey, metaKey: event.metaKey, bubbles: true, cancelable: true, composed: true });
        replayed.add(again);
        (target.isConnected ? target : send).dispatchEvent(again);
      });
    };
    for (const type of ['pointerdown', 'mousedown', 'pointerup', 'mouseup', 'click']) window.addEventListener(type, onPointer, true);
    window.addEventListener('keydown', onKey, true);
  }
})();
