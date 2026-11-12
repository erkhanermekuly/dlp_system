// University DLP, in the extension's own world of the page. Takes the files page.js holds, hands them to the
// service worker (which asks the agent on this computer), returns the verdict and tells the person when a file
// was refused. The page cannot read or change anything here.
(() => {
  'use strict';
  const TAG = 'university-dlp';
  const SLICE = 768 * 1024; // bytes of the file per message to the service worker

  const base64 = (blob) =>
    new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result).split(',', 2)[1] || '');
      reader.onerror = () => reject(reader.error);
      reader.readAsDataURL(blob);
    });

  function inspect(file, how) {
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
        if (message.kind === 'verdict') return finish(message);
        if (message.kind !== 'ready') return;
        try {
          // A file larger than the agent reads is sent only by its beginning: enough to know a key container.
          const whole = file.size <= message.max;
          const end = whole ? file.size : 64 * 1024;
          for (let at = 0; at < end; at += SLICE) port.postMessage({ kind: 'chunk', data: await base64(file.slice(at, Math.min(at + SLICE, end))) });
          port.postMessage({ kind: 'end', truncated: !whole });
        } catch {
          finish({ allowed: true, status: 'unreadable' });
        }
      });
      port.postMessage({ kind: 'begin', name: String(file.name || 'file').slice(0, 150), size: file.size, how, site: location.hostname });
    });
  }

  function tell(messages) {
    const host = document.createElement('div');
    host.setAttribute('role', 'alert');
    host.style.cssText =
      'all:initial;position:fixed;top:16px;right:16px;z-index:2147483647;max-width:440px;padding:14px 16px;border-radius:10px;' +
      'background:#1f2937;color:#f9fafb;font:14px/1.45 "Segoe UI",system-ui,sans-serif;box-shadow:0 10px 30px rgba(0,0,0,.35);' +
      'border-left:5px solid #ef4444;cursor:pointer;white-space:pre-wrap';
    const title = document.createElement('div');
    title.style.cssText = 'font-weight:600;margin-bottom:4px';
    title.textContent = 'University DLP: отправка файла запрещена';
    const body = document.createElement('div');
    body.textContent = messages.join('\n');
    host.append(title, body);
    host.addEventListener('click', () => host.remove());
    (document.body || document.documentElement).append(host);
    setTimeout(() => host.remove(), 15000);
  }

  window.addEventListener('message', async (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.source !== TAG || data.kind !== 'inspect' || !Array.isArray(data.files)) return;
    const refused = [];
    try {
      for (const file of data.files) {
        if (!(file instanceof Blob)) continue;
        const verdict = await inspect(file, data.how);
        if (verdict.allowed === false) refused.push(verdict.message || `Файл «${file.name}» не отправлен: это запрещено политикой защиты данных.`);
      }
    } catch {
      // whatever went wrong here must not keep the page from its files
    }
    window.postMessage({ source: TAG, kind: 'verdict', id: data.id, allowed: refused.length === 0 }, '*');
    if (refused.length) tell(refused);
  });
})();
