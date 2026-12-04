// University DLP, in the extension's own world. Text, not files: what a person pastes into a web messenger or an AI
// service (WhatsApp Web, Telegram Web, ChatGPT and the like) and the message they send there with Enter or the send
// button (ТЗ 2.1: MS-01, WB-05). The text is held until the local agent answers by the rules of «Веб и облака».
// The isolated bridge carries a «letter» with no subject or recipients and keeps its text out of page messages.
//
// Only the sites below are watched: on them text is how data leaves; elsewhere a paste stays the site's business.
(() => {
  'use strict';
  const TAG = 'university-dlp';
  const KEY = Symbol.for(TAG + ':text');
  const gate = globalThis[Symbol.for(TAG + ':text-gate')];
  if (!gate || (typeof globalThis[KEY] === 'function' && globalThis[KEY]())) return;
  const active = () => gate.alive();
  globalThis[KEY] = active;

  const SITES = [
    // messengers
    'web.whatsapp.com', 'web.telegram.org', 'teams.microsoft.com', 'teams.live.com', 'app.slack.com', 'discord.com', 'vk.com', 'web.max.ru',
    // AI services
    'chatgpt.com', 'chat.openai.com', 'gemini.google.com', 'aistudio.google.com', 'claude.ai', 'copilot.microsoft.com', 'www.perplexity.ai',
    'perplexity.ai', 'chat.deepseek.com', 'chat.mistral.ai', 'poe.com', 'huggingface.co', 'giga.chat', 'alice.yandex.ru', 'chat.qwen.ai', 'grok.com',
  ];
  const host = location.hostname.toLowerCase();
  const testPage = ['localhost', '127.0.0.1', '[::1]'].includes(host) && new URLSearchParams(location.search).has('dlp-text-test');
  const watched = testPage || SITES.some((site) => host === site || host.endsWith('.' + site));
  if (!watched) return;

  // dlp-gate reads 100,000 characters including the three separators between letter fields. In JavaScript these
  // limits are measured conservatively in UTF-16 units, so an allowed letter never loses an uninspected suffix.
  const LIMIT = 100_000 - 3;
  const HTML_LIMIT = LIMIT * 4;
  const LARGE_TEXT = 'Текст слишком длинный для полной проверки. Разделите его на части и повторите.';
  const UNREADABLE_HTML = 'Скопированный текст в этом формате не удалось проверить. Скопируйте его как обычный текст и повторите.';
  const replayed = new WeakSet(); // events this script sends again after a verdict

  function ask(text, how, htmlText = '', unreadable = '') {
    const alternate = htmlText === text ? '' : htmlText;
    // The agent's approval digest covers Letter.text. Put the distinct clipboard representations in that field
    // so an approval for a paste covers exactly the text that was checked in both forms.
    const length = text.length + alternate.length + (text && alternate ? 1 : 0);
    const problem = unreadable || (length > LIMIT ? LARGE_TEXT : '');
    const inspected = problem ? '' : text && alternate ? `${text}\n${alternate}` : text || alternate;
    const letter = { subject: '', text: inspected, html_text: '',
      quoted_text: '', recipients: [], recipients_truncated: false, kind: how };
    // In an installation with current confirmation that there is no web policy, even an oversized paste can proceed.
    return gate.check(letter, problem);
  }

  const blocks = new Set(['ADDRESS', 'ARTICLE', 'BLOCKQUOTE', 'BR', 'DIV', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'LI', 'P', 'PRE', 'SECTION', 'TABLE', 'TD', 'TH', 'TR']);
  const invisible = new Set(['HEAD', 'SCRIPT', 'STYLE', 'TEMPLATE']);
  function textFromHtml(html) {
    // A detached template parses the clipboard fragment without loading resources or executing its scripts.
    const template = document.createElement('template');
    template.innerHTML = html;
    const walker = document.createTreeWalker(template.content, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
      acceptNode: (node) => (invisible.has(node.nodeName) ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
    });
    const parts = [];
    while (walker.nextNode()) {
      const node = walker.currentNode;
      if (node.nodeType === Node.TEXT_NODE) parts.push(node.nodeValue);
      else if (blocks.has(node.nodeName)) parts.push('\n');
    }
    return parts.join('').trim();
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
    if (!active() || replayed.has(event)) return;
    const data = event.clipboardData;
    if (!data || (data.files && data.files.length)) return; // files are page.js's business
    const text = data.getData('text/plain') || '';
    const html = data.getData('text/html') || '';
    if (!text.trim() && !html) return;
    const target = composer(event.target) || event.target;
    event.preventDefault();
    event.stopImmediatePropagation();
    let problem = text.length > LIMIT || html.length > HTML_LIMIT ? LARGE_TEXT : '';
    let htmlText = '';
    if (html && !problem) {
      try {
        htmlText = textFromHtml(html);
      } catch {
        // A site with a restrictive parser policy may reject even inert markup.
      }
      if (!htmlText) problem = UNREADABLE_HTML;
    }
    ask(text, 'paste', htmlText, problem).then((allowed) => {
      if (!active() || !allowed || !target || !target.isConnected) return;
      const carry = new DataTransfer();
      carry.setData('text/plain', text);
      if (html) carry.setData('text/html', html);
      const again = new ClipboardEvent('paste', { bubbles: true, cancelable: true, composed: true, clipboardData: carry });
      replayed.add(again);
      target.focus();
      target.dispatchEvent(again);
      // An editor of the site handles a paste itself; a plain field does not take a paste a script sends, so the text
      // is typed in for it.
      if (!again.defaultPrevented) document.execCommand('insertText', false, text || htmlText);
    });
  }

  // 2. A message sent with Enter: the key is held while the agent reads what is written.
  function onKey(event) {
    if (!active() || replayed.has(event) || event.key !== 'Enter' || event.shiftKey || event.ctrlKey || event.altKey || event.metaKey || event.isComposing) return;
    const target = composer(event.target);
    if (!target) return;
    const text = textOf(target);
    if (!text) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(text, 'message').then((allowed) => {
      if (!active() || !allowed || !target.isConnected || textOf(target) !== text) return;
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
    if (!active() || replayed.has(event)) return;
    const button = sendButton(event.target);
    if (!button) return;
    const scope = button.closest('form, footer, [role="region"], main') || document;
    const field = composer(document.activeElement) || scope.querySelector('textarea, [contenteditable="true"]');
    const text = field ? textOf(field) : '';
    if (!text) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    ask(text, 'message').then((allowed) => {
      if (!active() || !allowed || !button.isConnected || !field.isConnected || textOf(field) !== text) return;
      const again = new MouseEvent('click', { bubbles: true, cancelable: true, composed: true, view: window });
      replayed.add(again);
      button.dispatchEvent(again);
    });
  }

  window.addEventListener('paste', onPaste, true);
  window.addEventListener('keydown', onKey, true);
  window.addEventListener('click', onClick, true);
})();
