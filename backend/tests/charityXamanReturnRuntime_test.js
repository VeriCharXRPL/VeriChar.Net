'use strict';

// Executes the Charity Portal's own Xaman return code with stubbed browser storage, DOM and API.
// Both a new tab (empty sessionStorage) and the original tab must finish the sign-in.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, '..', '..', 'web', 'charity.html'), 'utf8');
const inline = /<script id="vc-charity">([\s\S]*?)<\/script>/.exec(html);
assert.ok(inline, 'charity inline script exists');
const source = inline[1];

function between(startText, endText) {
  const start = source.indexOf(startText);
  const end = source.indexOf(endText, start + startText.length);
  assert.ok(start >= 0 && end > start, 'charity script section: ' + startText);
  return source.slice(start, end);
}

const sharedWindow = {};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, '..', '..', 'assets', 'verichar-safe-url.js'), 'utf8'), { window: sharedWindow, URL });
const keyDeclaration = /^  const XAMAN_KEY = .*;$/m.exec(source)[0];
const XAMAN_KEY = 'verichar.xamanSignIn.v1';
const ID = '11111111-2222-4333-8444-555555555555';
const OTHER_ID = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const API = 'https://api.verichar.net';

function storage(init = {}) {
  const data = new Map(Object.entries(init));
  return {
    getItem: (k) => (data.has(k) ? data.get(k) : null),
    setItem: (k, v) => { data.set(k, String(v)); },
    removeItem: (k) => { data.delete(k); },
  };
}

async function load({ returned = ID, stored = null, responses = [201], serverExpiry = null, browserSession = { status: 401 }, hold = null } = {}) {
  const url = new URL('https://verichar.net/charity');
  url.searchParams.set('keep', '1');
  if (returned !== null) url.searchParams.set('xaman', returned);
  url.hash = '#signin';
  const location = {
    hostname: url.hostname,
    pathname: url.pathname,
    get search() { return url.search; },
    get hash() { return url.hash; },
  };
  const history = {
    replaceState(_state, _title, next) {
      const n = new URL(next, url);
      url.href = n.href;
    },
  };
  const elements = new Map();
  const $ = (sel) => {
    if (!elements.has(sel)) {
      elements.set(sel, {
        hidden: true, value: '', textContent: '', innerHTML: '', src: '', href: '', attrs: {}, listeners: {},
        parentElement: { hidden: false },
        scrollIntoView() {},
        setAttribute(k, v) { this.attrs[k] = v; },
        removeAttribute(k) { delete this.attrs[k]; this[k] = ''; },
        addEventListener(type, fn) { this.listeners[type] = fn; },
        focus() {},
      });
    }
    return elements.get(sel);
  };
  $('#xamanSteps .only-mobile[0]').hidden = false;
  $('#xamanSteps .only-desktop[0]').hidden = false;
  $('#xamanSteps .only-desktop[1]').hidden = false;
  const windowEvents = {};
  const sessionStorage = storage(stored ? { [XAMAN_KEY]: JSON.stringify(stored) } : {});
  const localStorage = storage();
  const calls = [];
  const sessions = [];
  const errors = [];
  const delayed = [];
  const timers = new Set();
  const intervals = new Map();
  let nextInterval = 1;
  let elapsed = 0;
  const startedAt = Date.now();
  class FakeDate extends Date {
    constructor(...args) { if (args.length) super(...args); else super(startedAt + elapsed); }
    static now() { return startedAt + elapsed; }
  }

  async function fetch(target, opts = {}) {
    const p = new URL(target).pathname;
    calls.push({
      path: p,
      method: opts.method || 'GET',
      headers: { ...opts.headers },
      credentials: opts.credentials,
      body: opts.body === undefined ? undefined : JSON.parse(opts.body),
    });
    let status = 200;
    let body = {};
    if (p === '/v1/charity/signin-options') body = { xaman: true, email: true, manual: true };
    else if (p === '/v1/charity/xaman/finalize') {
      status = responses.length > 1 ? responses.shift() : responses[0];
      body = status === 201
        ? { session: { expiresAt: new Date(Date.now() + 3600_000).toISOString(), address: null, authMethod: 'wallet' }, charity: { name: 'Test charity' } }
        : status === 202 ? { status: 'pending', ...(serverExpiry === null ? {} : { expiresAt: new Date(startedAt + serverExpiry).toISOString() }) }
          : status === 410 ? { error: 'xaman_expired' }
          : status === 403 ? { error: 'csrf_check_failed' }
          : status === 408 ? { error: 'request_timeout' }
          : status === 429 ? { error: 'rate_limited' } : { error: 'not_found' };
      if (status && typeof status === 'object') {
        body = status.body;
        status = status.status;
      }
    } else if (p === '/v1/charity/xaman/start') {
      status = 201;
      body = {
        requestId: OTHER_ID,
        requestSecret: 'b'.repeat(64),
        signUrl: 'https://xumm.app/sign/restart',
        qrUrl: 'https://xumm.app/sign/restart_q.png',
        expiresAt: new Date(FakeDate.now() + 600_000).toISOString(),
      };
    } else if (p === '/v1/charity/session') {
      status = browserSession.status;
      body = status === 200
        ? { session: { expiresAt: new Date(Date.now() + 3600_000).toISOString(), address: null, authMethod: 'wallet' }, charity: { name: 'Test charity', canListNeeds: true } }
        : { error: status === 401 ? 'unauthorized' : 'charity_portal_unavailable' };
    } else throw new Error('Unexpected request: ' + p);
    if (p === '/v1/charity/xaman/finalize' && hold && hold.promise) await hold.promise;
    if (status === 0) throw new TypeError('Failed to fetch');
    return { ok: status >= 200 && status < 300, status, json: async () => body };
  }

  const sandbox = {
    $, $$: (sel) => {
      const prefixes = { '#xamanSteps .only-mobile': 'only-mobile', '#xamanSteps .only-desktop': 'only-desktop' };
      const cls = prefixes[sel];
      if (!cls) return [];
      return Array.from({ length: (html.match(new RegExp('<li class="' + cls + '">', 'g')) || []).length }, (_, i) => $(sel + '[' + i + ']'));
    },
    location, history, sessionStorage, localStorage, fetch,
    window: { addEventListener(type, fn) { windowEvents[type] = fn; } },
    document: { visibilityState: 'visible', addEventListener(type, fn) { windowEvents[type] = fn; } },
    URL, URLSearchParams, AbortController, console,
    API,
    Date: FakeDate,
    esc: (v) => String(v),
    ERRORS: Object.fromEntries(['xaman_expired', 'xaman_request_not_found', 'csrf_check_failed', 'rate_limited', 'xaman_unavailable', 'xaman_busy']
      .map((key) => [key, new RegExp("^\\s*" + key + ": '([^']+)'", 'm').exec(source)])
      .filter(([, match]) => match)
      .map(([key, match]) => [key, match[1]])),
    REASONS: {},
    WebSocket: class { constructor() { throw new Error('unexpected websocket'); } },
    setTimeout(fn, ms) {
      if (ms === 2500) { delayed.push(fn); return 0; }
      const t = setTimeout(fn, ms);
      timers.add(t);
      return t;
    },
    clearTimeout(t) { clearTimeout(t); timers.delete(t); },
    setInterval(fn, ms) { const id = nextInterval++; intervals.set(id, { fn, ms, next: elapsed + ms }); return id; },
    clearInterval(id) { intervals.delete(id); },
    saveSession(s) { sessions.push(s); },
    render() { $('#dashView').hidden = sessions.length === 0; },
    async refreshAll() { $('#dashView').hidden = sessions.length === 0; },
    ensureTurnstile() {},
  };
  const boot = source.split('\n').find((line) => line.includes('loadOptions().then(resumeXaman)'));
  assert.ok(boot, 'charity page starts the Xaman return flow');
  const code = [
    keyDeclaration,
    between('  function errorText(', '  function toast('),
    between('  async function api(', '  async function health('),
    'let charity = null; let options = { xaman: false, email: false, manual: true };',
    'const METHODS = ' + /const METHODS = (\[[^\]]*\]);/.exec(source)[1] + ';',
    between('  function selectMethod(', "  $$('.choice')"),
    between(source.includes('  let signInOptionsLoaded =') ? '  let signInOptionsLoaded =' : '  async function loadOptions(', '  // ---------- one-tap Xaman'),
    between('  // ---------- one-tap Xaman', "  $('#xamanForm').addEventListener"),
    source.includes('  let xamanPendingSeen =')
      ? between("  $('#xamanForm').addEventListener", '  let xamanPendingSeen =')
      : between("  $('#xamanForm').addEventListener", '  async function finalizeXaman('),
    source.includes('  let xamanPendingSeen =')
      ? between('  let xamanPendingSeen =', '  // ---------- email code')
      : between('  async function finalizeXaman(', '  // ---------- email code'),
    between('  function signedIn(', '  const isEmailSession'),
    boot,
  ].join('\n');
  sandbox.safeXamanUrl = sharedWindow.VeriCharSafeUrl.safeXamanUrl;
  vm.runInNewContext(code, sandbox, { filename: 'web/charity.html' }).catch?.((e) => errors.push(e));

  const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
  await flush();
  return {
    $, url, sessionStorage, calls, sessions, errors, intervals, browserSession,
    async event(type, ev = { persisted: true }) { if (windowEvents[type]) windowEvents[type](ev); await flush(); },
    flush,
    async advance(ms) {
      const end = elapsed + ms;
      while (elapsed < end) {
        elapsed = Math.min(end, elapsed + 1000);
        for (const [id, timer] of Array.from(intervals)) {
          if (intervals.has(id) && elapsed >= timer.next) {
            timer.next += timer.ms;
            timer.fn();
            await flush();
          }
        }
      }
      await flush();
    },
    async click(sel) { await $(sel).listeners.click(); await flush(); },
    finalizes: () => calls.filter((c) => c.path === '/v1/charity/xaman/finalize'),
    async retry() {
      while (delayed.length) { delayed.shift()(); await flush(); }
    },
    close() { for (const t of timers) clearTimeout(t); },
  };
}

// Track unhandled errors from the page's own startup promise.
describe('Charity Portal executes the Xaman return flow', () => {
  async function run(t, opts, check) {
    const unhandled = [];
    const onUnhandled = (e) => { unhandled.push(e); };
    process.on('unhandledRejection', onUnhandled);
    let page;
    try {
      page = await load(opts);
      await check(page);
      assert.deepEqual(page.errors, []);
      assert.deepEqual(unhandled, []);
    } finally {
      if (page) page.close();
      process.removeListener('unhandledRejection', onUnhandled);
    }
  }

  function assertFinalize(call, id = ID, secret) {
    assert.equal(call.method, 'POST');
    assert.equal(call.headers['x-verichar-csrf'], '1');
    assert.equal(call.headers['content-type'], 'application/json');
    assert.equal(call.credentials, 'include');
    assert.deepEqual(call.body, secret ? { requestId: id, requestSecret: secret } : { requestId: id });
  }

  const pending = (extra = {}) => ({
    requestId: ID,
    signUrl: 'https://xumm.app/sign/test',
    qrUrl: 'https://xumm.app/sign/test_q.png',
    expiresAt: new Date(Date.now() + 300_000).toISOString(),
    ...extra,
  });

  it('new tab with empty sessionStorage posts finalize with the request id and CSRF header', async (t) => {
    await run(t, {}, async (p) => {
      assert.equal(p.finalizes().length, 1);
      assertFinalize(p.finalizes()[0]);
      assert.equal(p.sessions.length, 1);
      assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.url.search, '?keep=1');
      assert.equal(p.url.hash, '#signin');
      assert.equal(p.$('#tabXaman').attrs['aria-selected'], 'true');
    });
  });

  it('new tab keeps the pending request while waiting and finishes on retry', async (t) => {
    await run(t, { responses: [202, 201] }, async (p) => {
      assert.equal(p.finalizes().length, 1);
      const saved = JSON.parse(p.sessionStorage.getItem(XAMAN_KEY));
      assert.deepEqual(Object.keys(saved).sort(), ['expiresAt', 'requestId']);
      assert.equal(saved.requestId, ID);
      await p.advance(4000);
      assert.equal(p.finalizes().length, 2);
      p.finalizes().forEach((c) => assertFinalize(c));
      assert.equal(p.sessions.length, 1);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
    });
  });

  it('new tab with an expired stored request resumes from the return URL', async (t) => {
    await run(t, { returned: ID.toUpperCase(), stored: pending({ requestId: OTHER_ID, expiresAt: new Date(Date.now() - 1000).toISOString() }) }, async (p) => {
      assert.equal(p.finalizes().length, 1);
      assertFinalize(p.finalizes()[0]);
      assert.equal(p.sessions.length, 1);
    });
  });

  it('same tab finalizes its stored request and clears it after signing in', async (t) => {
    await run(t, { stored: pending() }, async (p) => {
      assert.equal(p.finalizes().length, 1);
      assertFinalize(p.finalizes()[0]);
      assert.equal(p.$('#xamanOpen').href, 'https://xumm.app/sign/test');
      assert.equal(p.sessions.length, 1);
      assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.url.search, '?keep=1');
    });
  });

  it('same tab restores the waiting screen when there is no return parameter', async (t) => {
    await run(t, { returned: null, stored: pending() }, async (p) => {
      assert.equal(p.finalizes().length, 0);
      assert.equal(p.$('#xamanWait').hidden, false);
      assert.ok(p.sessionStorage.getItem(XAMAN_KEY));
    });
  });

  it('a different return id does not finalize either request automatically', async (t) => {
    await run(t, { returned: OTHER_ID, stored: pending() }, async (p) => {
      assert.equal(p.finalizes().length, 0);
      assert.equal(JSON.parse(p.sessionStorage.getItem(XAMAN_KEY)).requestId, ID);
    });
  });

  it('an invalid return id does not send a finalize request', async (t) => {
    await run(t, { returned: 'not-a-request-id' }, async (p) => {
      assert.equal(p.finalizes().length, 0);
      assert.equal(p.sessions.length, 0);
      assert.match(p.$('#xamanMsg').innerHTML, /same browser/);
    });
  });

  it('a rejected new-tab request clears the pending request and does not sign in', async (t) => {
    await run(t, { responses: [404] }, async (p) => {
      assert.equal(p.finalizes().length, 1);
      assertFinalize(p.finalizes()[0]);
      assert.equal(p.sessions.length, 0);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.match(p.$('#xamanMsg').innerHTML, /not_found/);
    });
  });

  function assertUnknownLinksHidden(p) {
    assert.equal(p.$('#xamanWait').hidden, false);
    assert.equal(p.$('#xamanForm').hidden, true);
    assert.equal(p.$('#xamanOpen').hidden, true);
    assert.equal(p.$('#xamanQr').hidden, true);
    assert.equal(p.$('#xamanQr').parentElement.hidden, true);
    for (const sel of ['#xamanOpen', '#xamanQr']) {
      assert.ok(!String(p.$(sel).href).includes('undefined'));
      assert.ok(!String(p.$(sel).src).includes('undefined'));
      assert.ok(!String(p.$(sel).attrs.href || '').includes('undefined'));
    }
    assert.ok(!p.$('#xamanOpen').href || p.$('#xamanOpen').href === '#');
  }

  it('new pending tab keeps showing the waiting state and polls every 4s until signed', async (t) => {
    const responses = [202];
    await run(t, { responses }, async (p) => {
      assertUnknownLinksHidden(p);
      assert.equal(Date.parse(JSON.parse(p.sessionStorage.getItem(XAMAN_KEY)).expiresAt) <= Date.now() + 10 * 60 * 1000, true);
      await p.retry();
      assert.equal(p.finalizes().length, 1);
      await p.advance(4000);
      await p.advance(4000);
      await p.advance(4000);
      await p.advance(6000);
      assert.equal(p.finalizes().length, 5);
      assert.equal(p.$('#xamanWait').hidden, false);

      await p.click('#xamanCheck');
      assert.match(p.$('#xamanMsg').innerHTML, /Not signed yet\. Finish in Xaman, then tap “I’ve signed, continue”\./);

      await p.advance(6 * 60 * 1000);
      assert.equal(p.$('#xamanWait').hidden, false);
      responses[0] = 201;
      await p.advance(4000);
      assert.equal(p.sessions.length, 1);
      assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.intervals.size, 0);
      const count = p.finalizes().length;
      await p.advance(8000);
      assert.equal(p.finalizes().length, count);
      p.finalizes().forEach((c) => assertFinalize(c));
    });
  });

  it('reloading a pending new tab keeps unknown signing links hidden and resumes polling', async (t) => {
    let stored;
    await run(t, { responses: [202] }, async (p) => {
      stored = JSON.parse(p.sessionStorage.getItem(XAMAN_KEY));
    });
    const responses = [202];
    await run(t, { returned: null, stored, responses }, async (p) => {
      assertUnknownLinksHidden(p);
      responses[0] = 201;
      await p.advance(4000);
      assert.equal(p.sessions.length, 1);
    });
  });

  it('new tab stops at ten minutes and shows the existing expiry message', async (t) => {
    await run(t, { responses: [202] }, async (p) => {
      await p.advance(10 * 60 * 1000 - 1000);
      assert.equal(p.$('#xamanWait').hidden, false);
      assert.ok(p.finalizes().length > 4);
      await p.advance(1000);
      assert.match(p.$('#xamanMsg').innerHTML, /That sign-in request expired\. Please start again\./);
      assert.equal(p.$('#xamanWait').hidden, true);
      assert.equal(p.$('#xamanForm').hidden, false);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.intervals.size, 0);
      const count = p.finalizes().length;
      await p.advance(8000);
      assert.equal(p.finalizes().length, count);
      assert.equal(p.sessions.length, 0);
    });
  });

  it('new tab respects the earlier expiry reported by the server', async (t) => {
    await run(t, { responses: [202], serverExpiry: 30000 }, async (p) => {
      await p.advance(30000);
      assert.match(p.$('#xamanMsg').innerHTML, /That sign-in request expired\. Please start again\./);
      assert.equal(p.$('#xamanWait').hidden, true);
      assert.equal(p.intervals.size, 0);
    });
  });

  it('an expired server response during polling shows the existing expiry message', async (t) => {
    const responses = [202];
    await run(t, { responses }, async (p) => {
      await p.advance(12000);
      responses[0] = 410;
      await p.advance(4000);
      assert.match(p.$('#xamanMsg').innerHTML, /That sign-in request expired\. Please start again\./);
      assert.equal(p.$('#xamanWait').hidden, true);
      assert.equal(p.intervals.size, 0);
    });
  });

  it('Cancel on a pending new tab returns to the start and stops polling', async (t) => {
    await run(t, { responses: [202] }, async (p) => {
      assert.equal(p.$('#xamanWait').hidden, false);
      await p.click('#xamanCancel');
      assert.equal(p.$('#xamanWait').hidden, true);
      assert.equal(p.$('#xamanForm').hidden, false);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.$('#xamanMsg').innerHTML, '');
      const count = p.finalizes().length;
      await p.advance(12000);
      assert.equal(p.finalizes().length, count);
    });
  });

  it('same tab still shows its signing link and QR code', async (t) => {
    await run(t, { stored: pending(), responses: [202] }, async (p) => {
      assert.equal(p.$('#xamanWait').hidden, false);
      assert.equal(p.$('#xamanOpen').hidden, false);
      assert.equal(p.$('#xamanOpen').href, 'https://xumm.app/sign/test');
      assert.equal(p.$('#xamanQr').hidden, false);
      assert.equal(p.$('#xamanQr').src, 'https://xumm.app/sign/test_q.png');
    });
  });

  function waitingStored(p) {
    assert.equal(p.$('#xamanWait').hidden, false);
    assert.equal(p.$('#xamanForm').hidden, true);
    const saved = JSON.parse(p.sessionStorage.getItem(XAMAN_KEY));
    assert.equal(saved.requestId, ID);
    assert.ok(Date.parse(saved.expiresAt) > 0);
    return saved;
  }

  it('offline return from Xaman keeps waiting, then finalizes after the connection and signature return', async (t) => {
    const responses = [0];
    await run(t, { responses }, async (p) => {
      const saved = waitingStored(p);
      assert.deepEqual(Object.keys(saved).sort(), ['expiresAt', 'requestId']);
      await p.click('#xamanCheck');
      waitingStored(p);
      assert.match(p.$('#xamanMsg').innerHTML, /Could not reach the VeriChar API\./);
      responses[0] = 202;
      await p.event('visibilitychange');
      waitingStored(p);
      assert.equal(p.$('#xamanMsg').innerHTML, '');
      responses[0] = 0;
      await p.event('visibilitychange');
      waitingStored(p);
      responses[0] = 201;
      await p.event('online');
      assert.equal(p.sessions.length, 1);
      assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.intervals.size, 0);
    });
  });

  it('503 keeps both new-tab and same-tab requests waiting until polling succeeds', async (t) => {
    for (const stored of [null, pending()]) {
      const responses = [503];
      await run(t, { stored, responses }, async (p) => {
        waitingStored(p);
        await p.advance(8000);
        waitingStored(p);
        assert.ok(p.finalizes().length >= 3);
        responses[0] = 201;
        await p.advance(4000);
        assert.equal(p.sessions.length, 1);
        assert.equal(p.intervals.size, 0);
      });
    }
  });

  it('repeated network errors end at expiry', async (t) => {
    await run(t, { responses: [0] }, async (p) => {
      await p.advance(20000);
      waitingStored(p);
      await p.advance(10 * 60 * 1000);
      assert.match(p.$('#xamanMsg').innerHTML, /That sign-in request expired\. Please start again\./);
      assert.equal(p.$('#xamanWait').hidden, true);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.intervals.size, 0);
    });
  });

  it('two-tab race: the losing tab shows the signed-in dashboard after 404 or 409', async (t) => {
    for (const status of [404, 409]) {
      await run(t, { responses: [status], browserSession: { status: 200 } }, async (p) => {
        assert.ok(p.calls.some((c) => c.path === '/v1/charity/session' && c.method === 'GET'));
        assert.equal(p.sessions.length, 1);
        assert.equal(p.$('#dashView').hidden, false);
        assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
        assert.equal(p.$('#xamanWait').hidden, true);
        assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
        assert.equal(p.intervals.size, 0);
      });
    }
  });

  it('404 or 409 shows the original error when the browser has no session', async (t) => {
    for (const status of [404, 409]) {
      await run(t, { responses: [status] }, async (p) => {
        if (status === 409) { await new Promise((resolve) => setTimeout(resolve, 1100)); await p.flush(); }
        assert.equal(p.sessions.length, 0);
        assert.match(p.$('#xamanMsg').innerHTML, /not_found/);
        assert.equal(p.$('#xamanWait').hidden, true);
        assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      });
    }
  });

  it('a failed session check after a two-tab conflict keeps waiting for the next poll', async (t) => {
    const browserSession = { status: 0 };
    await run(t, { responses: [404], browserSession }, async (p) => {
      waitingStored(p);
      browserSession.status = 200;
      await p.advance(4000);
      assert.equal(p.sessions.length, 1);
      assert.equal(p.$('#dashView').hidden, false);
    });
  });

  it('new tab hides instructions for opening or scanning when those controls are hidden', async (t) => {
    await run(t, { responses: [202] }, async (p) => {
      assert.equal(p.$('#xamanOpen').hidden, true);
      assert.equal(p.$('#xamanSteps .only-mobile[0]').hidden, true);
      assert.equal(p.$('#xamanSteps .only-desktop[0]').hidden, true);
      assert.equal(p.$('#xamanSteps .only-desktop[1]').hidden, true);
      const stored = JSON.parse(p.sessionStorage.getItem(XAMAN_KEY));
      await run(t, { returned: null, stored }, async (reload) => {
        assert.equal(reload.$('#xamanSteps .only-mobile[0]').hidden, true);
      });
      await run(t, { stored: pending(), responses: [202] }, async (same) => {
        assert.equal(same.$('#xamanOpen').hidden, false);
        assert.equal(same.$('#xamanSteps .only-mobile[0]').hidden, false);
        assert.equal(same.$('#xamanSteps .only-desktop[0]').hidden, false);
      });
    });
  });

  it('double taps send one finalize request, and a late error after Cancel does not change the page', async (t) => {
    let release;
    const hold = { promise: new Promise((resolve) => { release = resolve; }) };
    await run(t, { responses: [503], hold }, async (p) => {
      p.$('#xamanCheck').listeners.click();
      p.$('#xamanCheck').listeners.click();
      await p.flush();
      assert.equal(p.finalizes().length, 1);
      await p.click('#xamanCancel');
      hold.promise = null;
      release();
      await p.flush();
      assert.equal(p.$('#xamanWait').hidden, true);
      assert.equal(p.$('#xamanForm').hidden, false);
      assert.equal(p.$('#xamanMsg').innerHTML, '');
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.intervals.size, 0);
    });
  });

  it('CSRF failure on a new-tab return displays the existing message and the user can start again', async (t) => {
    const responses = [403];
    await run(t, { responses }, async (p) => {
      assert.equal(p.finalizes().length, 1);
      assertFinalize(p.finalizes()[0]);
      assert.equal(p.$('#xamanMsg').innerHTML, '<div class="msg err">That sign-in request is not valid here. Please start again in this browser.</div>');
      assert.doesNotMatch(p.$('#xamanMsg').innerHTML, /csrf_check_failed/);
      assert.equal(p.$('#xamanWait').hidden, true);
      assert.equal(p.$('#xamanForm').hidden, false);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.intervals.size, 0);
      await p.advance(8000);
      assert.equal(p.finalizes().length, 1);

      p.$('#xEin').value = '123456789';
      let prevented = false;
      await p.$('#xamanForm').listeners.submit({ preventDefault() { prevented = true; } });
      await p.flush();
      assert.equal(prevented, true);
      const starts = p.calls.filter((c) => c.path === '/v1/charity/xaman/start');
      assert.equal(starts.length, 1);
      assert.deepEqual(starts[0].body, { ein: '123456789' });
      assert.equal(starts[0].headers['x-verichar-csrf'], '1');
      assert.equal(p.$('#xamanMsg').innerHTML, '');
      assert.equal(p.$('#xamanWait').hidden, false);
      assert.equal(p.$('#xamanOpen').hidden, false);
      assert.equal(p.$('#xamanOpen').href, 'https://xumm.app/sign/restart');
      assert.equal(JSON.parse(p.sessionStorage.getItem(XAMAN_KEY)).requestId, OTHER_ID);

      responses[0] = 202;
      await p.advance(4000);
      assert.equal(p.sessions.length, 0);
      responses[0] = 201;
      await p.advance(4000);
      assertFinalize(p.finalizes()[p.finalizes().length - 1], OTHER_ID);
      assert.equal(p.sessions.length, 1);
      assert.equal(p.$('#dashView').hidden, false);
      assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
      assert.equal(p.intervals.size, 0);
    });
  });

  for (const status of [408, 429]) {
    it(status + ' during new-tab polling keeps waiting and finalizes once the user signs', async (t) => {
      const responses = [202];
      await run(t, { responses }, async (p) => {
        const saved = p.sessionStorage.getItem(XAMAN_KEY);
        responses[0] = status;
        await p.advance(4000);
        await p.advance(4000);
        assert.equal(p.finalizes().length, 3);
        waitingStored(p);
        assert.equal(p.sessionStorage.getItem(XAMAN_KEY), saved);
        assert.equal(p.sessions.length, 0);
        assert.equal(Array.from(p.intervals.values()).filter((timer) => timer.ms === 4000).length, 1);

        responses[0] = 201;
        await p.advance(4000);
        assert.equal(p.finalizes().length, 4);
        p.finalizes().forEach((c) => assertFinalize(c));
        assert.equal(p.sessions.length, 1);
        assert.equal(p.$('#dashView').hidden, false);
        assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
        assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
        assert.equal(p.intervals.size, 0);
        await p.advance(8000);
        assert.equal(p.finalizes().length, 4);
      });
    });
  }

  it('continuous 429 during new-tab polling stops at expiry with the expired message', async (t) => {
    await run(t, { responses: [202, 429], serverExpiry: 30000 }, async (p) => {
      await p.advance(28000);
      waitingStored(p);
      assert.equal(p.finalizes().length, 8);
      await p.advance(2000);
      assert.match(p.$('#xamanMsg').innerHTML, /That sign-in request expired\. Please start again\./);
      assert.equal(p.$('#xamanWait').hidden, true);
      assert.equal(p.$('#xamanForm').hidden, false);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.intervals.size, 0);
      const count = p.finalizes().length;
      await p.advance(12000);
      assert.equal(p.finalizes().length, count);
      assert.equal(p.sessions.length, 0);
    });
  });

  it('restoring the page from the back-forward cache leaves one poller and completes sign-in', async (t) => {
    const responses = [202];
    await run(t, { responses }, async (p) => {
      const pollers = () => Array.from(p.intervals.values()).filter((timer) => timer.ms === 4000).length;
      assert.equal(pollers(), 1);
      await p.event('pageshow', { persisted: false });
      assert.equal(p.finalizes().length, 1);

      await p.event('pageshow', { persisted: true });
      assert.equal(p.finalizes().length, 2);
      waitingStored(p);
      await p.event('pageshow', { persisted: true });
      assert.equal(p.finalizes().length, 3);
      assert.equal(pollers(), 1);
      assert.equal(p.intervals.size, 2);

      await p.advance(4000);
      assert.equal(p.finalizes().length, 4);
      assert.equal(pollers(), 1);
      responses[0] = 201;
      await p.event('pageshow', { persisted: true });
      assert.equal(p.finalizes().length, 5);
      assert.equal(p.sessions.length, 1);
      assert.equal(p.$('#dashView').hidden, false);
      assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
      assert.equal(p.intervals.size, 0);

      await p.event('pageshow', { persisted: true });
      await p.advance(8000);
      assert.equal(p.finalizes().length, 5);
      assert.equal(p.sessions.length, 1);
    });
  });

  for (const sameTab of [false, true]) {
    it('manual continue during temporary failures shows existing messages and keeps waiting (' + (sameTab ? 'same tab' : 'new tab') + ')', async (t) => {
      const unavailable = 'Xaman sign-in is not available right now. Please try again in a minute, or use the advanced option.';
      const unreachable = 'Could not reach the VeriChar API.';
      const limited = 'Too many requests. Please wait a minute and try again.';
      const cases = [
        [503, { error: 'unavailable' }, unavailable],
        [503, { error: 'charity_portal_unavailable' }, unavailable],
        [503, { error: 'application_service_unavailable' }, unavailable],
        [503, { error: 'wallet_proof_unavailable' }, unavailable],
        [503, { error: 'xaman_unavailable' }, unavailable],
        [503, null, unavailable],
        [500, { error: 'internal_error' }, unavailable],
        [502, null, unavailable],
        [408, { error: 'timeout' }, unreachable],
        [408, { error: 'request_timeout' }, unreachable],
        [408, null, unreachable],
        [408, {}, unreachable],
        [504, { error: 'timeout' }, unreachable],
        [429, { error: 'rate_limited' }, limited],
        [429, null, limited],
        [429, {}, limited],
        [429, { error: 'too_many_requests' }, limited],
        [429, { error: 'xaman_busy' }, 'Many people are signing in right now. Please wait a minute and try again.'],
        [0, null, unreachable],
      ];
      const responses = [202];
      const opts = sameTab ? { returned: null, stored: pending(), responses } : { responses };
      await run(t, opts, async (p) => {
        const saved = p.sessionStorage.getItem(XAMAN_KEY);
        for (const [status, body, expected] of cases) {
          responses[0] = status === 0 ? 0 : { status, body };
          const before = p.finalizes().length;
          await p.click('#xamanCheck');
          assert.equal(p.finalizes().length, before + 1);
          waitingStored(p);
          assert.equal(p.sessionStorage.getItem(XAMAN_KEY), saved);
          assert.equal(p.$('#xamanMsg').innerHTML, '<div class="msg err">' + expected + '</div>');
          assert.doesNotMatch(p.$('#xamanMsg').innerHTML, /Request failed/);
          assert.equal(p.intervals.size, 2);
          await p.advance(4000);
          assert.equal(p.finalizes().length, before + 2);
          waitingStored(p);
          assert.equal(p.$('#xamanMsg').innerHTML, '<div class="msg err">' + expected + '</div>');
        }
        responses[0] = 201;
        await p.click('#xamanCheck');
        assert.equal(p.sessions.length, 1);
        assert.equal(p.$('#dashView').hidden, false);
        assert.match(p.$('#xamanMsg').innerHTML, /Signed in\./);
        assert.equal(p.sessionStorage.getItem(XAMAN_KEY), null);
        assert.equal(p.intervals.size, 0);
      });
    });
  }

  it('manual continue shows an existing message when the shared session check is temporarily unavailable', async (t) => {
    const responses = [202];
    const browserSession = { status: 503 };
    await run(t, { responses, browserSession }, async (p) => {
      const saved = p.sessionStorage.getItem(XAMAN_KEY);
      responses[0] = { status: 409, body: { error: 'xaman_request_used' } };
      await p.click('#xamanCheck');
      waitingStored(p);
      assert.equal(p.sessionStorage.getItem(XAMAN_KEY), saved);
      assert.equal(p.$('#xamanMsg').innerHTML, '<div class="msg err">Xaman sign-in is not available right now. Please try again in a minute, or use the advanced option.</div>');
      browserSession.status = 200;
      await p.advance(4000);
      assert.equal(p.sessions.length, 1);
      assert.equal(p.$('#dashView').hidden, false);
      assert.equal(p.intervals.size, 0);
    });
  });

});
