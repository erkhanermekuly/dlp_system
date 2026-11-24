// University DLP, in the world of the page. Text, not files: what a person pastes into a web messenger or an AI
// service (WhatsApp Web, Telegram Web, ChatGPT and the like) and the message they send there with Enter or the send
// button (ТЗ 2.1: MS-01, WB-05). The text is held until the agent on this computer has read it, the way mail.js holds
// a letter: it goes to bridge.js as a «letter» with no subject and no recipients, and the agent decides it by the rules
// of the channel «Веб и облака». A refused text never reaches the page.
//
// Only the sites below are watched: on them text is how data leaves; elsewhere a paste stays the site's business.
(() => {
  'use strict';
  const TAG = 'university-dlp';
  const KEY = Symbol.for(TAG + ':text');
  if (window[KEY]) return;
  window[KEY] = true;

  const SITES = [
    // messengers
    'web.whatsapp.com', 'web.telegram.org', 'teams.microsoft.com', 'teams.live.com', 'app.slack.com', 'discord.com', 'vk.com', 'web.max.ru',
    // AI services
    'chatgpt.com', 'chat.openai.com', 'gemini.google.com', 'aistudio.google.com', 'claude.ai', 'copilot.microsoft.com', 'www.perplexity.ai',
    'perplexity.ai', 'chat.deepseek.com', 'chat.mistral.ai', 'poe.com', 'huggingface.co', 'giga.chat', 'alice.yandex.ru', 'chat.qwen.ai', 'grok.com',
  ];
  const host = location.hostname.toLowerCase();
  const watched = SITES.some((site) => host === site || host.endsWith('.' + site)) || new URLSearchParams(location.search).has('dlp-text-test');
  if (!watched) return;

  const LIMIT = 120_000;
  // How long the bridge may stay silent before the text goes without an answer: while the agent reads it the bridge
  // says so every few seconds.
  const SILENCE = 20000;
  const waiting = new Map(); // request id -> { resolve, heard: when the bridge was last heard of }
  const allowedTexts = new Set(); // texts the agent has let through in this page
  const replayed = new WeakSet(); // events this script sends again after a verdict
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

  function ask(text, how) {
    const clean = text.length > LIMIT ? text.slice(0, LIMIT) : text;
    if (allowedTexts.has(clean)) return Promise.resolve(true);
    return new Promise((resolve) => {
      const id = `t${++counter}:${Math.random().toString(36).slice(2)}`;
      const entry = {
        resolve: (allowed) => {
          if (allowed) allowedTexts.add(clean);
          resolve(allowed);
        },
        heard: Date.now(),
      };
      waiting.set(id, entry);
      const letter = { subject: '', text: clean, html_text: '', quoted_text: '', recipients: [], recipients_truncated: false, kind: how };
      window.postMessage({ source: TAG, kind: 'inspect-letter', id, letter }, '*');
      // The extension was removed while the page stayed open: the page is not held for ever.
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

  const editable = (element) =>
    element instanceof HTMLTextAreaElement ||
    (element instanceof HTMLInputElement && /^(text|search|)$/.test(element.type)) ||
    (element instanceof HTMLElement && element.isContentEditable);
  const composer = (from) => {
    let element = from instanceof Element ? from : null;
    while (element && !editable(element)) element = element.parentElement;
    return element;
  };
  const textOf = (element) => (element instanceof HTMLTextAreaElement || element instanceof HTMLInputElement ? element.value : element.innerText || '').trim();

  // 1. Pasted text: the paste is swallowed and given again once the text is let through.
  function onPaste(event) {
    if (replayed.has(event)) return;
    const data = event.clipboardData;
    if (!data || (data.files && data.files.length)) return; // files are page.js's business
    const text = data.getData('text/plain') || '';
    if (!text.trim() || allowedTexts.has(text)) return;
    const target = composer(event.target) || event.target;
    const html = data.getData('text/html') || '';
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(text, 'paste').then((allowed) => {
      if (!allowed || !target || !target.isConnected) return;
      const carry = new DataTransfer();
      carry.setData('text/plain', text);
      if (html) carry.setData('text/html', html);
      const again = new ClipboardEvent('paste', { bubbles: true, cancelable: true, composed: true, clipboardData: carry });
      replayed.add(again);
      target.focus();
      target.dispatchEvent(again);
      // An editor of the site handles a paste itself; a plain field does not take a paste a script sends, so the text
      // is typed in for it.
      if (!again.defaultPrevented) document.execCommand('insertText', false, text);
    });
  }

  // 2. A message sent with Enter: the key is held while the agent reads what is written.
  function onKey(event) {
    if (replayed.has(event) || event.key !== 'Enter' || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey || event.isComposing) return;
    const target = composer(event.target);
    if (!target) return;
    const text = textOf(target);
    if (!text || allowedTexts.has(text)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(text, 'message').then((allowed) => {
      if (!allowed || !target.isConnected) return;
      const again = new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, bubbles: true, cancelable: true, composed: true });
      replayed.add(again);
      target.focus();
      target.dispatchEvent(again);
    });
  }

  // 3. A message sent with the send button of the site.
  const sendButton = (element) => {
    const button = element instanceof Element ? element.closest('button, [role="button"]') : null;
    if (!button) return null;
    const name = `${button.getAttribute('aria-label') || ''} ${button.getAttribute('data-testid') || ''} ${button.getAttribute('title') || ''}`.toLowerCase();
    return /send|отправ|жіберу|submit/.test(name) ? button : null;
  };
  function onClick(event) {
    if (replayed.has(event)) return;
    const button = sendButton(event.target);
    if (!button) return;
    const scope = button.closest('form, footer, [role="region"], main') || document;
    const field = composer(document.activeElement) || scope.querySelector('textarea, [contenteditable="true"]');
    const text = field ? textOf(field) : '';
    if (!text || allowedTexts.has(text)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(text, 'message').then((allowed) => {
      if (!allowed || !button.isConnected) return;
      const again = new MouseEvent('click', { bubbles: true, cancelable: true, composed: true, view: window });
      replayed.add(again);
      button.dispatchEvent(again);
    });
  }

  window.addEventListener('paste', onPaste, true);
  window.addEventListener('keydown', onKey, true);
  window.addEventListener('click', onClick, true);
})();
