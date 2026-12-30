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

async function load({ returned = ID, stored = null, responses = [201] } = {}) {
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
        hidden: true, value: '', textContent: '', innerHTML: '', src: '', href: '', attrs: {},
        setAttribute(k, v) { this.attrs[k] = v; },
        addEventListener() {},
        focus() {},
      });
    }
    return elements.get(sel);
  };
  const sessionStorage = storage(stored ? { [XAMAN_KEY]: JSON.stringify(stored) } : {});
  const localStorage = storage();
  const calls = [];
  const sessions = [];
  const errors = [];
  const delayed = [];
  const timers = new Set();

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
        : status === 202 ? { state: 'waiting_for_signature' } : { error: 'not_found' };
    } else throw new Error('Unexpected request: ' + p);
    return { ok: status >= 200 && status < 300, status, json: async () => body };
  }

  const sandbox = {
    $, $$: () => [], location, history, sessionStorage, localStorage, fetch,
    document: { visibilityState: 'visible' },
    URL, URLSearchParams, AbortController, console,
    API,
    esc: (v) => String(v),
    ERRORS: {}, REASONS: {},
    WebSocket: class { constructor() { throw new Error('unexpected websocket'); } },
    setTimeout(fn, ms) {
      if (ms === 2500) { delayed.push(fn); return 0; }
      const t = setTimeout(fn, ms);
      timers.add(t);
      return t;
    },
    clearTimeout(t) { clearTimeout(t); timers.delete(t); },
    setInterval() { return 1; },
    clearInterval() {},
    saveSession(s) { sessions.push(s); },
    async refreshAll() {},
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
    between('  async function loadOptions(', '  // ---------- one-tap Xaman'),
    between('  // ---------- one-tap Xaman', "  $('#xamanForm').addEventListener"),
    between('  async function finalizeXaman(', '  // ---------- email code'),
    between('  function signedIn(', '  const isEmailSession'),
    boot,
  ].join('\n');
  vm.runInNewContext(code, sandbox, { filename: 'web/charity.html' }).catch?.((e) => errors.push(e));

  const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };
  await flush();
  return {
    $, url, sessionStorage, calls, sessions, errors,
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
      await p.retry();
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
});
