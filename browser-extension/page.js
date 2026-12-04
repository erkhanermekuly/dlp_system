// University DLP, in the world of the page. A site receives a file in three ways: from a file dialog (an
// <input type="file">), from a drop, from a paste. Each of them is held here until the agent has looked at the
// file; only then are its ordinary selection, drop or paste handlers called.
//
// Nothing is decided here: the files go to bridge.js (the extension's own world), which asks the agent.
(() => {
  'use strict';
  const TAG = 'university-dlp';
  if (window[Symbol.for(TAG)]) return;
  window[Symbol.for(TAG)] = true;

  // Progress allows a long inspection. If the bridge goes silent, finish the attempt without releasing the files.
  const SILENCE = 20000;
  const replayed = new WeakSet(); // events this script sends again after a verdict
  const waiting = new Map(); // request id -> { resolve, heard: when the bridge was last heard of }
  const holding = new WeakMap(); // file input -> the selection taken out of it while the agent reads it
  let counter = 0;

  // This notice also works when the bridge's extension context has been unloaded.
  window.addEventListener(TAG + ':inspection-unavailable', () => {
    const root = document.body || document.documentElement;
    if (!root || root.querySelector('[data-university-dlp-timeout]')) return;
    const notice = document.createElement('div');
    notice.setAttribute('role', 'alert');
    notice.setAttribute('data-university-dlp-timeout', '');
    notice.style.cssText = 'all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;max-width:440px;padding:14px 16px;background:#1f2937;color:#f9fafb;border-radius:8px;font:14px/1.45 system-ui,sans-serif';
    notice.textContent = 'University DLP: проверка недоступна. Повторите действие позже. / Тексеру қолжетімсіз. Кейінірек қайталаңыз.';
    root.append(notice);
    setTimeout(() => notice.remove(), 15000);
  });

  window.addEventListener('message', (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.source !== TAG) return;
    const entry = waiting.get(data.id);
    if (!entry) return;
    if (data.kind === 'progress') {
      entry.heard = Date.now();
      return;
    }
    if (data.kind !== 'verdict') return;
    waiting.delete(data.id);
    entry.resolve(data.allowed === true);
  });

  function ask(files, how) {
    return new Promise((resolve) => {
      const id = `${++counter}:${Math.random().toString(36).slice(2)}`;
      const entry = { resolve, heard: Date.now() };
      waiting.set(id, entry);
      window.postMessage({ source: TAG, kind: 'inspect', id, how, files }, '*');
      // The clock is asked, not the number of timers that ran: a page in the background has its timers slowed.
      const wait = () => {
        if (!waiting.has(id)) return;
        const quiet = Date.now() - entry.heard;
        if (quiet < SILENCE) return void setTimeout(wait, SILENCE - quiet);
        waiting.delete(id);
        resolve(false);
        window.dispatchEvent(new Event(TAG + ':inspection-unavailable'));
      };
      setTimeout(wait, SILENCE);
    });
  }

  const fileInput = (element) => element instanceof HTMLInputElement && element.type === 'file';
  const holdsFiles = (element) => fileInput(element) && element.files && element.files.length > 0;

  // One inspection for one selection, however many events and listeners ask about it; `null` when there is nothing
  // to wait for. The files of a new selection are taken out of the input until the agent has answered: nothing of
  // the page can read them meanwhile (a form sent at once, an «upload» button), and the files the agent read are
  // exactly those the input holds again. A selection made while another is being read replaces it: only the newer
  // one ever reaches the page.
  function verdictFor(input) {
    const held = holding.get(input);
    // The input is empty while its files are out: every event and every listener of that selection waits.
    if (held && !holdsFiles(input)) return held.verdict;
    if (!holdsFiles(input)) return null;
    const files = Array.from(input.files); // copied: emptying the input empties the list it gave
    const selection = { verdict: null };
    holding.set(input, selection);
    try {
      input.value = '';
    } catch {
      // an input the page took away meanwhile
    }
    selection.verdict = ask(files, 'picker').then((allowed) => {
      if (holding.get(input) !== selection) return false;
      holding.delete(input);
      if (!allowed) return false;
      try {
        input.files = carry(files, []).files;
      } catch {
        return false;
      }
      return input.files.length === files.length && files.every((file, index) => input.files[index] === file);
    });
    return selection.verdict;
  }

  // 1. A file input in the document: its event is stopped before any listener of the page and sent again when the
  //    files are let through — once for the selection, by the event that took its files out of the input.
  function onSelection(event) {
    const input = event.target;
    if (replayed.has(event) || !fileInput(input)) return;
    const before = holding.get(input);
    const verdict = verdictFor(input);
    if (!verdict) return;
    event.stopImmediatePropagation();
    if (holding.get(input) === before) return;
    verdict.then((allowed) => {
      if (!allowed) return;
      for (const type of ['input', 'change']) {
        const again = new Event(type, { bubbles: true, composed: true });
        replayed.add(again);
        input.dispatchEvent(again);
      }
    });
  }
  window.addEventListener('input', onSelection, true);
  window.addEventListener('change', onSelection, true);

  // 2. Listeners put on a file input itself. Many sites make an input that is never put into the document, click it
  //    and listen on it: its event passes nobody else, so the listener itself waits for the verdict.
  const wrappers = new WeakMap();
  function wrap(listener) {
    const callable = typeof listener === 'function';
    if (!callable && !(listener && typeof listener.handleEvent === 'function')) return listener;
    let wrapped = wrappers.get(listener);
    if (!wrapped) {
      wrapped = function (event) {
        const call = () => (callable ? listener.call(this, event) : listener.handleEvent(event));
        const input = event.target;
        if (replayed.has(event) || !fileInput(input)) return call();
        const verdict = verdictFor(input);
        if (!verdict) return call();
        verdict.then((allowed) => allowed && call());
        return undefined;
      };
      wrappers.set(listener, wrapped);
    }
    return wrapped;
  }
  const selection = (type) => type === 'change' || type === 'input';
  const add = EventTarget.prototype.addEventListener;
  const remove = EventTarget.prototype.removeEventListener;
  EventTarget.prototype.addEventListener = function (type, listener, options) {
    return add.call(this, type, this instanceof HTMLInputElement && selection(type) ? wrap(listener) : listener, options);
  };
  EventTarget.prototype.removeEventListener = function (type, listener, options) {
    return remove.call(this, type, (this instanceof HTMLInputElement && selection(type) && listener && wrappers.get(listener)) || listener, options);
  };
  for (const name of ['onchange', 'oninput']) {
    const native = Object.getOwnPropertyDescriptor(HTMLElement.prototype, name);
    if (!native || !native.set || !native.get) continue;
    const given = new WeakMap();
    Object.defineProperty(HTMLInputElement.prototype, name, {
      configurable: true,
      enumerable: true,
      get() {
        return given.has(this) ? given.get(this) : native.get.call(this);
      },
      set(handler) {
        given.set(this, handler);
        native.set.call(this, typeof handler === 'function' ? wrap(handler) : handler);
      },
    });
  }

  // 3. Files dropped onto the page and files pasted into it: the event is swallowed and sent again with the same
  //    files once they are let through.
  function carry(files, extras) {
    const data = new DataTransfer();
    for (const file of files) data.items.add(file);
    for (const [type, value] of extras) {
      try {
        data.setData(type, value);
      } catch {
        // a type this browser does not let a script set
      }
    }
    return data;
  }
  function textOf(data) {
    const extras = [];
    for (const type of data.types || []) {
      if (type === 'Files') continue;
      try {
        extras.push([type, data.getData(type)]);
      } catch {
        // not readable: left out
      }
    }
    return extras;
  }
  function onDrop(event) {
    const data = event.dataTransfer;
    if (replayed.has(event) || !data || !data.files || !data.files.length) return;
    const files = Array.from(data.files);
    const extras = textOf(data);
    const target = event.target;
    const init = {
      bubbles: true,
      cancelable: true,
      composed: true,
      clientX: event.clientX,
      clientY: event.clientY,
      screenX: event.screenX,
      screenY: event.screenY,
      ctrlKey: event.ctrlKey,
      shiftKey: event.shiftKey,
      altKey: event.altKey,
      metaKey: event.metaKey,
    };
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(files, 'drop').then((allowed) => {
      const where = target && target.isConnected ? target : document.body;
      // Refused: the page is told the drag has left, so that it takes its «drop here» layer away.
      const again = allowed ? new DragEvent('drop', { ...init, dataTransfer: carry(files, extras) }) : new DragEvent('dragleave', init);
      replayed.add(again);
      where.dispatchEvent(again);
    });
  }
  function onPaste(event) {
    const data = event.clipboardData;
    if (replayed.has(event) || !data || !data.files || !data.files.length) return;
    const files = Array.from(data.files);
    const extras = textOf(data);
    const target = event.target;
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(files, 'paste').then((allowed) => {
      if (!allowed) return;
      const again = new ClipboardEvent('paste', { bubbles: true, cancelable: true, composed: true, clipboardData: carry(files, extras) });
      replayed.add(again);
      (target && target.isConnected ? target : document.body).dispatchEvent(again);
    });
  }
  window.addEventListener('drop', onDrop, true);
  window.addEventListener('paste', onPaste, true);
})();
