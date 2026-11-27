// University DLP, the service worker of the extension. It is the only part that talks to the agent: the gate of
// the agent on the loopback address of this computer answers extensions only. Files arrive from bridge.js in
// pieces, go to the agent in one request, and the agent's verdict goes back.
const AGENT = 'http://127.0.0.1:47600';
// How often the page is told that the agent is still at work: it waits as long as it hears so.
const PROGRESS = 2000;

let known = { at: 0, agent: null };

// Asks the agent, telling the page meanwhile that the agent is at work: a document read with OCR takes seconds, and
// files wait for their turn behind others.
async function asking(port, request) {
  const beat = setInterval(() => {
    try {
      port.postMessage({ kind: 'progress' });
    } catch {
      // the page is gone
    }
  }, PROGRESS);
  try {
    return await request();
  } finally {
    clearInterval(beat);
  }
}

function show(agent) {
  chrome.action.setBadgeBackgroundColor({ color: '#dc2626' });
  chrome.action.setBadgeText({ text: agent ? '' : '!' });
  chrome.action.setTitle({
    title: !agent
      ? 'University DLP: агент на этом компьютере не отвечает — файлы не проверяются'
      : agent.inspect
        ? `University DLP: файлы проверяются перед отправкой (агент ${agent.agent})`
        : `University DLP: политик для браузера нет (агент ${agent.agent})`,
  });
}

// What the agent says about itself; asked again after a quarter of a minute, sooner while it does not answer.
async function agent(force) {
  const age = Date.now() - known.at;
  if (!force && age < (known.agent ? 15000 : 4000)) return known.agent;
  try {
    const response = await fetch(AGENT + '/v1/hello', { method: 'POST' });
    known = { at: Date.now(), agent: response.ok ? await response.json() : null };
  } catch {
    known = { at: Date.now(), agent: null };
  }
  show(known.agent);
  return known.agent;
}

// Tabs opened before the extension was installed or updated have none of its scripts: the browser puts them only
// into pages loaded afterwards. They get them now, so that a WhatsApp or Telegram tab left open is checked without a reload:
// its files and, with text.js, the text pasted or sent there. Every script keeps one copy per page, so a tab that
// already has them is not checked twice.
async function protectOpenTabs() {
  let tabs = [];
  try {
    tabs = await chrome.tabs.query({ url: ['http://*/*', 'https://*/*'] });
  } catch {
    return;
  }
  for (const tab of tabs) {
    // The bridge first, as in the manifest: it notes the actions of the person before page.js holds their events.
    for (const [file, world] of [
      ['bridge.js', 'ISOLATED'],
      ['page.js', 'MAIN'],
      ['mail.js', 'MAIN'],
      ['text.js', 'MAIN'],
    ]) {
      try {
        await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, files: [file], world, injectImmediately: true });
      } catch {
        // a page the browser keeps extensions out of (the store, a PDF viewer)
      }
    }
  }
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create('hello', { periodInMinutes: 1 });
  agent(true);
  protectOpenTabs();
});
chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create('hello', { periodInMinutes: 1 });
  agent(true);
});
chrome.alarms.onAlarm.addListener((alarm) => alarm.name === 'hello' && agent(true));

chrome.runtime.onConnect.addListener((port) => {
  if (port.name === 'letter') {
    port.onMessage.addListener(async (message) => {
      if (message.kind !== 'letter' || !message.letter) return;
      const answer = (verdict) => {
        try {
          port.postMessage({ kind: 'verdict', ...verdict });
        } catch {
          // the page is gone
        }
      };
      const state = await agent(false);
      // Without the agent, without a policy for the browser, or with an older agent that does not read letters,
      // nothing is inspected and nothing is held.
      if (!state) return answer({ allowed: true, status: 'no_agent' });
      if (!state.inspect) return answer({ allowed: true, status: 'off' });
      if (!state.letters) return answer({ allowed: true, status: 'no_letters' });
      try {
        const verdict = await asking(port, async () => {
          const response = await fetch(AGENT + '/v1/message', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(message.letter),
          });
          return response.ok ? await response.json() : { allowed: true, status: 'agent_error' };
        });
        answer(verdict);
      } catch {
        known = { at: 0, agent: null };
        show(null);
        answer({ allowed: true, status: 'no_agent' });
      }
    });
    return;
  }
  if (port.name !== 'inspect') return;
  let file = null;
  const pieces = [];
  const answer = (verdict) => {
    try {
      port.postMessage({ kind: 'verdict', ...verdict });
    } catch {
      // the page is gone
    }
  };
  port.onMessage.addListener(async (message) => {
    if (message.kind === 'begin') {
      file = message;
      const state = await agent(false);
      // Without the agent, or without a policy for the browser, nothing is inspected and nothing is held.
      if (!state) return answer({ allowed: true, status: 'no_agent' });
      if (!state.inspect) return answer({ allowed: true, status: 'off' });
      port.postMessage({ kind: 'ready', max: state.max_bytes });
    } else if (message.kind === 'chunk') {
      pieces.push(Uint8Array.from(atob(message.data), (character) => character.charCodeAt(0)));
    } else if (message.kind === 'end' && file) {
      try {
        const verdict = await asking(port, async () => {
          const response = await fetch(AGENT + '/v1/inspect', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/octet-stream',
              'X-DLP-Name': encodeURIComponent(file.name),
              'X-DLP-Site': file.site,
              'X-DLP-How': file.how,
              'X-DLP-Size': String(file.size),
              'X-DLP-Truncated': message.truncated ? '1' : '0',
            },
            body: new Blob(pieces),
          });
          return response.ok ? await response.json() : { allowed: true, status: 'agent_error' };
        });
        answer(verdict);
      } catch {
        known = { at: 0, agent: null };
        show(null);
        answer({ allowed: true, status: 'no_agent' });
      }
    }
  });
});

// PL-04: the person asks the security officer for what a rule holds, from the window that told of it. The agent knows
// what it held by the number of the refusal, so nothing else can be asked for; the words of the person go with it.
chrome.runtime.onMessage.addListener((message, _sender, respond) => {
  if (!message || message.kind !== 'approval' || !Array.isArray(message.references)) return false;
  (async () => {
    let requested = 0;
    for (const reference of message.references.slice(0, 20)) {
      try {
        const response = await fetch(AGENT + '/v1/approval', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ reference: String(reference).slice(0, 40), justification: String(message.justification || '').slice(0, 1000) }),
        });
        if (response.ok && (await response.json()).requested) requested += 1;
      } catch {
        // the agent does not answer: the window says the request was not sent
      }
    }
    respond({ requested });
  })();
  return true; // the answer comes when the agent has taken the requests
});

// Special control (WT-04): the address of a page opened in a tab, without its query, goes to the agent. The agent
// writes it down only while the person of this computer is under special control; otherwise it is dropped there.
const lastVisit = new Map();
chrome.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (change.status !== 'complete' || !tab.url || !/^https?:/.test(tab.url)) return;
  let address;
  try {
    const url = new URL(tab.url);
    address = url.origin + url.pathname;
  } catch {
    return;
  }
  if (lastVisit.get(tabId) === address) return;
  lastVisit.set(tabId, address);
  fetch(AGENT + '/v1/visit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: address, title: String(tab.title || '').slice(0, 200) }),
  }).catch(() => {});
});
chrome.tabs.onRemoved.addListener((tabId) => lastVisit.delete(tabId));

// Special control (WT-06): the page that comes to the front of the browser — another tab, another window, a new
// title of the page in front — goes to the agent too. The agent keeps it only while the person is under special
// control, and pauses the recording of the screen while it is on a site the university excluded from recording.
function reportActive(tab) {
  if (!tab || !tab.url || !/^https?:/.test(tab.url)) return;
  let address;
  try {
    const url = new URL(tab.url);
    address = url.origin + url.pathname;
  } catch {
    return;
  }
  fetch(AGENT + '/v1/visit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: address, title: String(tab.title || '').slice(0, 200), active: true }),
  }).catch(() => {});
}
chrome.tabs.onActivated.addListener(({ tabId }) => chrome.tabs.get(tabId).then(reportActive, () => {}));
chrome.windows.onFocusChanged.addListener((windowId) => {
  if (windowId === chrome.windows.WINDOW_ID_NONE) return;
  chrome.tabs.query({ active: true, windowId }).then(([tab]) => reportActive(tab), () => {});
});
chrome.tabs.onUpdated.addListener((tabId, change, tab) => {
  if (tab.active && (change.status === 'complete' || change.title !== undefined)) reportActive(tab);
});
