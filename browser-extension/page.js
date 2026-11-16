// University DLP, in the world of the page. A site receives a file in three ways: from a file dialog (an
// <input type="file">), from a drop, from a paste. Each of them is held here until the agent has looked at the
// file; only then does the page hear of it. A refused file never reaches the page.
//
// Nothing is decided here: the files go to bridge.js (the extension's own world), which asks the agent.
(() => {
  'use strict';
  const TAG = 'university-dlp';
  if (window[Symbol.for(TAG)]) return;
  window[Symbol.for(TAG)] = true;

  const allowedFiles = new WeakSet(); // files the agent has let through
  const replayed = new WeakSet(); // events this script sends again after a verdict
  const waiting = new Map(); // request id -> resolve
  const checking = new WeakMap(); // file input -> the verdict being awaited for its selection
  let counter = 0;

  window.addEventListener('message', (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.source !== TAG || data.kind !== 'verdict') return;
    const resolve = waiting.get(data.id);
    if (!resolve) return;
    waiting.delete(data.id);
    resolve(data.allowed !== false);
  });

  function ask(files, how) {
    return new Promise((resolve) => {
      const id = `${++counter}:${Math.random().toString(36).slice(2)}`;
      waiting.set(id, resolve);
      window.postMessage({ source: TAG, kind: 'inspect', id, how, files }, '*');
      // The extension was removed while the page stayed open: the page is not held for ever. The agent takes at
      // most about ten seconds for a file.
      setTimeout(() => waiting.delete(id) && resolve(true), 30000);
    });
  }

  async function gate(files, how) {
    const fresh = files.filter((file) => !allowedFiles.has(file));
    if (!fresh.length) return true;
    const allowed = await ask(fresh, how);
    if (allowed) fresh.forEach((file) => allowedFiles.add(file));
    return allowed;
  }

  const holdsFiles = (element) => element instanceof HTMLInputElement && element.type === 'file' && element.files && element.files.length > 0;
  const allAllowed = (files) => Array.from(files).every((file) => allowedFiles.has(file));

  // One inspection for one selection, however many events and listeners ask about it.
  function verdictFor(input) {
    let verdict = checking.get(input);
    if (!verdict) {
      verdict = gate(Array.from(input.files), 'picker').then((allowed) => {
        checking.delete(input);
        if (!allowed) input.value = '';
        return allowed;
      });
      checking.set(input, verdict);
    }
    return verdict;
  }

  // 1. A file input in the document: its event is stopped before any listener of the page and sent again when the
  //    files are let through.
  function onSelection(event) {
    const input = event.target;
    if (replayed.has(event) || !holdsFiles(input) || allAllowed(input.files)) return;
    event.stopImmediatePropagation();
    const first = !checking.has(input);
    const verdict = verdictFor(input);
    if (!first) return;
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
        if (replayed.has(event) || !holdsFiles(input) || allAllowed(input.files)) return call();
        verdictFor(input).then((allowed) => allowed && call());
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
    if (replayed.has(event) || !data || !data.files || !data.files.length || allAllowed(data.files)) return;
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
    gate(files, 'drop').then((allowed) => {
      const where = target && target.isConnected ? target : document.body;
      // Refused: the page is told the drag has left, so that it takes its «drop here» layer away.
      const again = allowed ? new DragEvent('drop', { ...init, dataTransfer: carry(files, extras) }) : new DragEvent('dragleave', init);
      replayed.add(again);
      where.dispatchEvent(again);
    });
  }
  function onPaste(event) {
    const data = event.clipboardData;
    if (replayed.has(event) || !data || !data.files || !data.files.length || allAllowed(data.files)) return;
    const files = Array.from(data.files);
    const extras = textOf(data);
    const target = event.target;
    event.preventDefault();
    event.stopImmediatePropagation();
    gate(files, 'paste').then((allowed) => {
      if (!allowed) return;
      const again = new ClipboardEvent('paste', { bubbles: true, cancelable: true, composed: true, clipboardData: carry(files, extras) });
      replayed.add(again);
      (target && target.isConnected ? target : document.body).dispatchEvent(again);
    });
  }
  window.addEventListener('drop', onDrop, true);
  window.addEventListener('paste', onPaste, true);
})();
