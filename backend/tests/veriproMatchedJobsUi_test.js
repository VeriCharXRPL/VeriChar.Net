'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const { describe, it } = require('node:test');
const esbuild = require('esbuild');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');

const ROOT = path.resolve(__dirname, '../..');
const sleep = (ms = 15) => new Promise((r) => setTimeout(r, ms));

async function until(fn, label) {
  for (let i = 0; i < 100; i++) {
    if (await fn()) return;
    await sleep(15);
  }
  throw new Error('Timed out: ' + label);
}

function domPage(c, pro) {
  const html = fs.readFileSync(path.join(ROOT, 'veripro/veripro.html'), 'utf8');
  class El {
    constructor(tag = 'div', id = '') {
      this.tagName = tag.toUpperCase(); this.id = id; this.children = []; this.listeners = {};
      this.style = {}; this.value = ''; this.hidden = false; this.disabled = false; this._text = '';
    }
    set textContent(v) { this._text = String(v); this.children = []; }
    get textContent() { return this._text + this.children.map((x) => x.textContent).join(this.children.length ? ' ' : ''); }
    set innerHTML(v) { if (v === '') { this.children = []; this._text = ''; } }
    get innerHTML() { return ''; }
    appendChild(x) { this.children.push(x); return x; }
    addEventListener(k, f) { (this.listeners[k] ||= []).push(f); }
    async dispatch(k, e = { preventDefault() {} }) { for (const f of this.listeners[k] || []) await f(e); }
    setAttribute(k, v) { this[k] = v; }
    getAttribute(k) { return this[k]; }
    reset() {}
    find(pred, out = []) {
      if (pred(this)) out.push(this);
      for (const x of this.children) if (x instanceof El) x.find(pred, out);
      return out;
    }
  }
  const els = new Map();
  for (const m of html.matchAll(/id="(tab-[^"]+)"[^>]*\bhidden/g)) {
    const e = new El('section', m[1]); e.hidden = true; els.set(m[1], e);
  }
  const get = (id) => {
    if (!els.has(id)) els.set(id, new El('div', id));
    return els.get(id);
  };
  for (const id of ['tradeForm', 'openTradeSetup', 'payoutForm']) get(id).hidden = true;
  const calls = [];
  const recoveryTimers = new Map();
  const sandbox = {
    console, URLSearchParams, Date, Math, JSON, Array, Object, String, Number, Boolean, Set, Map, Promise,
    encodeURIComponent, setTimeout: (fn, ms, ...args) => {
      if (c.manualRecovery && ms === 4000) {
        const token = {};
        recoveryTimers.set(token, fn);
        return token;
      }
      const t = setTimeout(fn, c.fastTimers && (ms === 4000 || ms === 5000) ? (c.recoveryDelay || 100) : ms, ...args);
      if (c.fastTimers) t.unref();
      return t;
    }, clearTimeout: (t) => { if (!recoveryTimers.delete(t)) clearTimeout(t); },
    location: { hostname: '127.0.0.1', origin: 'http://127.0.0.1' },
    navigator: {}, addEventListener() {}, VeriCharXamanWatch: () => ({ close() {} }),
    document: {
      getElementById: get,
      createElement: (tag) => new El(tag),
      createTextNode: (t) => ({ textContent: t }),
      querySelectorAll: (sel) => sel === '#jobList input.vp-pick:checked'
        ? get('jobList').find((e) => e.tagName === 'INPUT' && e.checked) : [],
      querySelector: () => null,
    },
    fetch: async (url, opts = {}) => {
      const u = new URL(url, c.baseUrl);
      calls.push({ method: opts.method || 'GET', path: u.pathname });
      if (u.pathname.endsWith('/auth/xaman/start')) {
        return Response.json({ requestId: 'r1', requestSecret: 's1', qrUrl: 'https://xumm.app/q', signUrl: 'https://xumm.app/s' });
      }
      if (u.pathname.includes('/auth/xaman/r1')) {
        return Response.json({ session: { token: pro.token }, member: await c.veriproStore.getMember(pro.id) });
      }
      if (c.intercept) {
        const result = await c.intercept(u, opts);
        if (result !== undefined) return result;
      }
      return fetch((c.routeBase || c.baseUrl) + u.pathname + u.search, opts);
    },
  };
  sandbox.window = sandbox;
  vm.runInNewContext(html.match(/<script id="vc-veripro">([\s\S]*?)<\/script>/)[1], sandbox);
  const button = (label) => get('jobList').find((e) => e.tagName === 'BUTTON' && e.textContent === label)[0];
  return {
    get, calls, button,
    async advanceRecovery() {
      assert.equal(recoveryTimers.size, 1, 'one recovery reload scheduled for 4000 ms');
      const [token, fn] = [...recoveryTimers][0];
      recoveryTimers.delete(token);
      fn();
    },
    async signIn() {
      // The initial status request must finish before opening the jobs tab.
      await until(() => get('overviewStatus').textContent !== '', 'web status');
      await get('vpXamanStart').dispatch('click');
      await until(() => get('vpXamanMsg').textContent.startsWith('Scan or tap'), 'web sign-in started');
      await get('vpXamanCheck').dispatch('click');
      await until(() => get('vpXamanMsg').textContent.startsWith('Signed in with Xaman'), 'web signed in');
      await get('t-jobs').dispatch('click');
    },
    async start() {
      await this.signIn();
      await until(() => get('jobList').children.length > 0, 'web jobs');
    },
  };
}

function mobileScreen(c, pro) {
  const instances = new Map();
  let current;
  let visited = new Set();
  const pending = [];
  const timers = new Set();

  const createElement = (type, props, ...children) => ({ type, props: { ...(props || {}), children } });
  const React = {
    Fragment: 'Fragment', createElement,
    useState(init) {
      const s = current, k = s.index++;
      if (!s.slots[k]) s.slots[k] = { value: typeof init === 'function' ? init() : init };
      const slot = s.slots[k];
      return [slot.value, (v) => { slot.value = typeof v === 'function' ? v(slot.value) : v; }];
    },
    useRef(init) {
      const s = current, k = s.index++;
      if (!s.slots[k]) s.slots[k] = { current: init };
      return s.slots[k];
    },
    useEffect(fn, deps) {
      const s = current, k = s.index++;
      const old = s.slots[k];
      if (!old || !deps || deps.some((d, i) => !Object.is(d, old.deps[i]))) {
        const slot = { deps, cleanup: old && old.cleanup };
        s.slots[k] = slot;
        pending.push(() => {
          if (old && old.cleanup) old.cleanup();
          slot.cleanup = fn();
        });
      }
    },
    useMemo(fn) { current.index++; return fn(); },
    useCallback(fn) { current.index++; return fn; },
    useContext() { current.index++; return null; },
  };
  class ApiError extends Error {
    constructor(status, code, body) { super(status + ' ' + code); this.status = status; this.code = code; this.body = body; }
  }
  const native = {
    StyleSheet: { create: (s) => s }, Text: 'Text', View: 'View', ScrollView: 'ScrollView', Pressable: 'Pressable',
    Platform: { OS: 'android' },
    BackHandler: { addEventListener: () => ({ remove() {} }) },
    AppState: { addEventListener: () => ({ remove() {} }) },
  };
  const fallback = () => null;
  const generic = new Proxy({}, {
    get(target, key) {
      if (key === '__esModule') return true;
      if (key === 'default') return fallback;
      if (typeof key === 'symbol') return undefined;
      return target[key] || (target[key] = /^[A-Z]/.test(String(key)) ? String(key) : fallback);
    },
  });
  const cache = new Map();
  const load = (file) => {
    if (cache.has(file)) return cache.get(file);
    let source = fs.readFileSync(file, 'utf8');
    if (file.endsWith('VeriProApp.tsx')) source += '\nexport { JobsTab, ProofTab, AccountTab };\n';
    const code = esbuild.transformSync(source, { loader: file.endsWith('.tsx') ? 'tsx' : 'ts', format: 'cjs', jsx: 'transform', target: 'es2022' }).code;
    const module = { exports: {} };
    cache.set(file, module.exports);
    const requireMock = (name) => {
      if (name === 'react') return { ...React, default: React };
      if (name === 'react-native') return native;
      if (!name.startsWith('.')) return generic;
      const resolved = path.resolve(path.dirname(file), name);
      if (/\/(veripro\/(model|client|ConfidentialityScreen|PayoutRange|TradePicker)|ui\/(money|theme)|api\/client)\.tsx?$/.test(resolved)) return load(resolved);
      if (resolved.endsWith('/config/runtimeConfig.ts')) return { assertTestnetRuntimeConfig() {}, getRuntimeConfig: () => ({}) };
      if (/\/security\/(scopeGuard|proofHash)\.ts$/.test(resolved)) {
        return { normalizePath: (p) => p, ScopeError: class extends Error {}, assertSafeOutbound() {}, setSha256Provider() {} };
      }
      if (resolved.endsWith('/ui/kit.tsx') || resolved.endsWith('/ui/Amount.tsx')) return generic;
      if (resolved.endsWith('/flows/signer.tsx')) {
        return { useSigner: () => ({}), useXamanRecovered() {}, XamanStepUpContext: {} };
      }
      if (resolved.endsWith('/state/sessions.ts')) return { sessions: { account: () => null } };
      if (resolved.endsWith('/security/evidence.ts')) return { CONSENT_TEXT: { vendor: { title: 'Consent', note: '' } } };
      return generic;
    };
    vm.runInNewContext(code, {
      module, exports: module.exports, require: requireMock, React, console, Date, Error, Promise, JSON, Math,
      Object, Array, String, Number, Boolean, Set, Map, URL, URLSearchParams, AbortController,
      setTimeout(fn, ms) { const t = setTimeout(() => { timers.delete(t); fn(); }, ms); timers.add(t); return t; },
      clearTimeout(t) { timers.delete(t); clearTimeout(t); },
    }, { filename: file });
    cache.set(file, module.exports);
    return module.exports;
  };
  const app = load(path.join(ROOT, 'mobile/src/veripro/VeriProApp.tsx'));
  const { createVeriProClient } = load(path.join(ROOT, 'mobile/src/veripro/client.ts'));
  const api = createVeriProClient({
    config: { network: 'testnet', apiBaseUrl: c.baseUrl },
    getSessionToken: () => pro.token,
    fetchImpl: async (url, init) => {
      const u = new URL(url);
      let r = c.intercept ? await c.intercept(u, init || {}) : undefined;
      if (r === undefined) r = await fetch((c.routeBase || c.baseUrl) + u.pathname + u.search, init);
      return { status: r.status, text: () => r.text() };
    },
  });

  const TRADE = load(path.join(ROOT, 'mobile/src/veripro/model.ts')).TRADE_LABEL;
  let rootType = app.JobsTab;
  let rootProps;
  let tree;
  const proof = [];
  const session = { token: pro.token, memberId: pro.id, memberRole: 'professional', address: pro.address };
  rootProps = { api, session, onProof: (id) => proof.push(id) };

  function expand(node, key) {
    if (node == null || typeof node !== 'object') return node;
    if (Array.isArray(node)) return node.map((n, i) => expand(n, key + '.' + i));
    if (typeof node.type === 'function') {
      const k = key + ':' + node.type.name;
      visited.add(k);
      if (!instances.has(k)) instances.set(k, { slots: [], index: 0 });
      const s = instances.get(k);
      const prev = current;
      current = s; s.index = 0;
      let out;
      try { out = node.type(node.props); } finally { current = prev; }
      return expand(out, k);
    }
    return { type: node.type, props: { ...node.props, children: expand(node.props.children, key + '.c') } };
  }
  function cleanupInstance(s) {
    for (const slot of s.slots) if (slot && typeof slot.cleanup === 'function') slot.cleanup();
  }
  function render() {
    visited = new Set();
    tree = expand(createElement(rootType, rootProps), 'root');
    for (const [k, s] of instances) {
      if (!visited.has(k)) { cleanupInstance(s); instances.delete(k); }
    }
    while (pending.length) pending.shift()();
    return tree;
  }
  function all(node = tree, out = []) {
    if (node == null || typeof node !== 'object') return out;
    if (Array.isArray(node)) { node.forEach((n) => all(n, out)); return out; }
    out.push(node);
    all(node.props.children, out);
    return out;
  }
  function text(node = tree) {
    if (node == null || typeof node === 'boolean') return '';
    if (typeof node !== 'object') return String(node);
    if (Array.isArray(node)) return node.map(text).join(' ');
    return [node.props.label || '', node.props.children == null ? '' : text(node.props.children)].join(' ');
  }
  return {
    api, proof, render, text: () => text(render()),
    async settle() { await sleep(30); render(); await sleep(30); render(); },
    async press(label) {
      render();
      let b;
      await until(() => {
        render();
        b = all().find((n) => n.type === 'Button' && n.props.label === label && !n.props.disabled);
        return b;
      }, 'mobile button ' + label).catch((e) => { throw new Error(e.message + '\n' + text()); });
      b.props.onPress();
      await this.settle();
    },
    showJobs() {
      rootType = app.JobsTab;
      rootProps = { api, session, onProof: (id) => proof.push(id) };
      render();
    },
    showTrade() {
      rootType = app.JobsTab;
      rootProps = { api, session, onProof() {}, onTradeSetup: () => this.showAccount() };
      render();
    },
    showAccount() {
      const { TradePicker, tradeLabel } = load(path.join(ROOT, 'mobile/src/veripro/TradePicker.tsx'));
      rootType = TradePicker;
      rootProps = {
        api, active: true, onSaved: () => this.showJobs(),
        choices: ({ value, onChange }) => createElement('View', null, Object.keys(TRADE).map((key) => createElement('Pressable', {
          key, accessibilityLabel: TRADE[key], selected: value === key, onPress: () => onChange(key),
        }))),
      };
      render();
    },
    chooseTrade(label) {
      render();
      const options = all().filter((n) => n.props && n.props.accessibilityLabel === label);
      assert.ok(options.length, 'trade option ' + label);
      options[0].props.onPress();
      render();
    },
    chips(label) {
      render();
      return all().filter((n) => n.props && n.props.accessibilityLabel === label);
    },
    showPayout() {
      const PayoutRange = load(path.join(ROOT, 'mobile/src/veripro/PayoutRange.tsx')).PayoutRange;
      rootType = PayoutRange;
      rootProps = { api, active: true };
      render();
    },
    field(label, value) {
      render();
      const f = all().find((n) => n.type === 'Field' && n.props.label === label);
      assert.ok(f, 'field ' + label);
      if (value !== undefined) {
        f.props.onChangeText(value);
        render();
      }
      return all().find((n) => n.type === 'Field' && n.props.label === label).props;
    },
    showProof(id) {
      rootType = app.ProofTab;
      rootProps = { api, accountApi: {}, session, focusId: id, onAccount() {} };
      render();
    },
    close() {
      for (const s of instances.values()) cleanupInstance(s);
      instances.clear();
      for (const t of timers) clearTimeout(t);
    },
  };
}

describe('VeriPro web and mobile job privacy rendering', () => {
  it('web hides details, leaves the need unclaimed on Not now, and accepts after I agree', async () => {
    const c = await matchedJobsFixture();
    try {
      const charity = await c.charity({ name: 'Web Secret Charity', protectedCharity: true });
      const pro = await c.pro();
      const need = await c.need(charity, { postalCode: '78799' });
      const page = domPage(c, pro);
      await page.start();
      const before = page.get('jobList').textContent;
      assert.match(before, /3 × Water filters/);
      assert.equal(before.includes('Web Secret Charity'), false);
      assert.equal(before.includes('Austinville'), false);
      assert.equal(before.includes('private rear entrance'), false);

      const first = page.button('Accept job').dispatch('click');
      await until(() => !page.get('tab-confidentiality').hidden, 'web agreement');
      await page.get('confidentialityDecline').dispatch('click');
      await first;
      assert.equal((await c.portalStore.getNeed(need.id)).vendorAddress, null);
      assert.equal(page.get('tab-jobs').hidden, false);
      await until(() => page.button('Accept job'), 'web job restored');

      const second = page.button('Accept job').dispatch('click');
      await until(() => !page.get('tab-confidentiality').hidden && !page.get('confidentialityAgree').disabled, 'web agreement ready');
      await page.get('confidentialityAgree').dispatch('click');
      await second;
      assert.equal((await c.portalStore.getNeed(need.id)).claimedByMemberId, pro.id);
      await until(() => page.get('jobList').textContent.includes('Web Secret Charity'), 'web details after accept');
    } finally { await c.close(); }
  });

  it('mobile hides details, leaves the need unclaimed on Not now, and shows details after agreeing', async () => {
    const c = await matchedJobsFixture();
    let screen;
    try {
      const charity = await c.charity({ name: 'Mobile Secret Charity', protectedCharity: true });
      const pro = await c.pro();
      const need = await c.need(charity, { postalCode: '78799' });
      screen = mobileScreen(c, pro);
      screen.render();
      await screen.settle();
      const before = screen.text();
      assert.match(before, /3 × Water filters/);
      assert.equal(before.includes('Mobile Secret Charity'), false, before);
      assert.equal(before.includes('Austinville'), false, before);
      assert.equal(before.includes('private rear entrance'), false, before);

      await screen.press('Accept');
      await until(() => screen.text().includes('Keep protected charities safe'), 'mobile agreement');
      await screen.press('Not now');
      assert.equal((await c.portalStore.getNeed(need.id)).vendorAddress, null);
      assert.deepEqual(screen.proof, []);

      await screen.press('Accept');
      await screen.press('I agree');
      await until(() => screen.proof.length === 1, 'mobile acceptance');
      assert.equal((await c.portalStore.getNeed(need.id)).claimedByMemberId, pro.id);
      screen.showProof(need.id);
      await screen.settle();
      const after = screen.text();
      assert.match(after, /Mobile Secret Charity/);
      assert.match(after, /Austinville, TX/);
      assert.match(after, /private rear entrance/);
    } finally {
      if (screen) screen.close();
      await c.close();
    }
  });
});

describe('VeriPro web and mobile preferences and acceptance recovery', () => {
  async function setup(fn, { protectedCharity = false } = {}) {
    const c = await matchedJobsFixture();
    c.fastTimers = true;
    const screens = [];
    try {
      const charity = await c.charity({ name: 'UI Recovery Charity', protectedCharity });
      const pro = await c.pro();
      const need = await c.need(charity, { item: 'Medium payout filters', amountUsd: '150.00', postalCode: '73301' });
      await fn({ c, charity, pro, need, mobile: async () => {
        const s = mobileScreen(c, pro);
        screens.push(s);
        s.render();
        await s.settle();
        return s;
      } });
    } finally {
      for (const s of screens) s.close();
      await c.close();
    }
  }
  const v2 = () => {
    const a = require('../src/proConfidentiality');
    const text = a.CURRENT_AGREEMENT.text.replace('Some charities on VeriChar', 'Updated terms: some charities on VeriChar');
    return { ...a.CURRENT_AGREEMENT, version: '2', text };
  };
  const NOTICE = 'This agreement was updated. Please read it and agree again.';

  it('web saves a payout range after a transient failure, filters jobs and clears the range', async () => {
    await setup(async ({ c, charity, pro }) => {
      await c.need(charity, { item: 'High payout filters', amountUsd: '900.00' });
      const page = domPage(c, pro);
      await page.start();
      await page.get('t-auth').dispatch('click');
      await until(() => !page.get('payoutSave').disabled && page.calls.some((x) => x.path.endsWith('/payout-range')), 'web payout loaded');

      page.get('payoutMin').value = '500';
      page.get('payoutMax').value = '100';
      await page.get('payoutForm').dispatch('submit');
      assert.equal(page.calls.filter((x) => x.method === 'POST' && x.path.endsWith('/payout-range')).length, 0);

      let failed = false;
      c.intercept = async (u, opts) => {
        if (u.pathname.endsWith('/payout-range') && opts.method === 'POST' && !failed) {
          failed = true;
          return Response.json({ error: 'veripro_unavailable' }, { status: 503 });
        }
      };
      page.get('payoutMin').value = '100';
      page.get('payoutMax').value = '200';
      await page.get('payoutForm').dispatch('submit');
      await until(() => !page.get('tab-jobs').hidden && page.get('jobList').textContent.includes('Medium payout filters'), 'web filtered jobs');
      assert.equal(failed, true);
      assert.equal(page.get('jobList').textContent.includes('High payout filters'), false);

      await page.get('t-auth').dispatch('click');
      await until(() => !page.get('payoutClear').disabled, 'web clear ready');
      assert.equal(page.get('payoutMin').value, '100');
      await page.get('payoutClear').dispatch('click');
      await until(() => page.get('jobList').textContent.includes('High payout filters'), 'web cleared range');
    });
  });

  it('mobile saves a payout range after a transient failure, filters jobs and clears the range', async () => {
    await setup(async ({ c, charity, pro, mobile }) => {
      await c.need(charity, { item: 'High payout filters', amountUsd: '900.00' });
      const s = await mobile();
      await until(() => s.text().includes('High payout filters'), 'mobile initial jobs');
      s.showPayout();
      await until(() => s.field('Minimum payout in USD (optional)').editable, 'mobile payout loaded');
      s.field('Minimum payout in USD (optional)', '100');
      s.field('Maximum payout in USD (optional)', '200');
      let failed = false;
      c.intercept = async (u, opts) => {
        if (u.pathname.endsWith('/payout-range') && opts.method === 'POST' && !failed) {
          failed = true;
          throw new TypeError('Failed to fetch');
        }
      };
      await s.press('Save changes');
      await until(async () => (await c.veriproStore.getMember(pro.id)).payoutMinUsd === 100, 'mobile saved');
      assert.equal(failed, true);
      s.showJobs();
      await until(() => s.text().includes('Medium payout filters'), 'mobile filtered');
      await s.settle();
      assert.equal(s.text().includes('High payout filters'), false);

      s.showPayout();
      await until(() => s.field('Minimum payout in USD (optional)').editable
        && s.field('Minimum payout in USD (optional)').value === '100', 'mobile payout restored');
      await s.press('Clear');
      await until(async () => (await c.veriproStore.getMember(pro.id)).payoutMinUsd === null, 'mobile cleared');
      s.showJobs();
      await until(() => s.text().includes('High payout filters'), 'mobile cleared jobs');
    });
  });

  for (const failure of ['server', 'offline']) {
    it('web keeps an acceptance ' + failure + ' failure visible after agreeing and allows retry', async () => {
      await setup(async ({ c, pro, need }) => {
        c.manualRecovery = true;
        const page = domPage(c, pro);
        await page.start();
        let attempts = 0;
        let returning = false;
        let reloads = 0;
        let finished = 0;
        c.intercept = async (u, opts) => {
          if (returning && u.pathname === '/v1/veripro/jobs') {
            returning = false;
            await sleep(180);
          }
          if (attempts >= 2 && u.pathname === '/v1/veripro/jobs') {
            reloads++;
            const response = await fetch(c.baseUrl + u.pathname + u.search, opts);
            finished++;
            return response;
          }
          if (u.pathname.endsWith('/accept') && opts.method === 'POST') {
            attempts++;
            if (attempts === 2) {
              await sleep(80);
              if (failure === 'offline') throw new TypeError('Failed to fetch');
              return Response.json({ error: 'veripro_unavailable' }, { status: 500 });
            }
          }
        };
        const accepting = page.button('Accept job').dispatch('click');
        await until(() => !page.get('tab-confidentiality').hidden && !page.get('confidentialityAgree').disabled, 'agreement');
        returning = true;
        await page.get('confidentialityAgree').dispatch('click');
        await accepting;
        assert.equal(page.get('jobsMsg').textContent, 'Could not reach the VeriPro API.');
        const before = finished;
        if (failure === 'server') await page.advanceRecovery();
        else await page.get('t-jobs').dispatch('click');
        await until(() => finished > before && page.button('Accept job') && !page.button('Accept job').disabled, 'automatic reload');
        await sleep(30);
        assert.ok(reloads > 0);
        assert.equal(page.get('jobsMsg').textContent, 'Could not reach the VeriPro API.');
        await page.get('refreshJobs').dispatch('click');
        await page.get('t-jobs').dispatch('click');
        await sleep(60);
        assert.equal(page.get('jobsMsg').textContent, 'Could not reach the VeriPro API.');
        assert.equal(page.get('jobsMsg').className, 'msg err');
        assert.equal((await c.portalStore.getNeed(need.id)).vendorAddress, null);
        await until(() => page.button('Accept job') && !page.button('Accept job').disabled, 'retry available');
        await page.button('Accept job').dispatch('click');
        assert.equal((await c.portalStore.getNeed(need.id)).claimedByMemberId, pro.id);
        await until(() => !page.get('jobsMsg').textContent.includes('Could not reach'), 'retry clears acceptance error');
      }, { protectedCharity: true });
    });
  }

  it('web shows that the agreement changed above the new text', async () => {
    await setup(async ({ c, pro, need }) => {
      const page = domPage(c, pro);
      await page.start();
      const accepting = page.button('Accept job').dispatch('click');
      await until(() => !page.get('tab-confidentiality').hidden && !page.get('confidentialityAgree').disabled, 'agreement');
      assert.equal(page.get('confidentialityMsg').textContent, '');
      c.routeBase = await c.start({ confidentialityAgreement: v2() });
      await page.get('confidentialityAgree').dispatch('click');
      await until(() => page.get('confidentialityBody').textContent.includes('Updated terms'), 'updated agreement');
      assert.equal(page.get('confidentialityMsg').textContent, NOTICE);
      await page.get('confidentialityAgree').dispatch('click');
      await accepting;
      assert.equal((await c.portalStore.getNeed(need.id)).claimedByMemberId, pro.id);
    }, { protectedCharity: true });
  });

  it('mobile shows that the agreement changed above the new text', async () => {
    await setup(async ({ c, pro, need, mobile }) => {
      const s = await mobile();
      await s.press('Accept');
      await until(() => s.text().includes('I agree'), 'agreement');
      await s.settle();
      assert.equal(s.text().includes(NOTICE), false);
      c.routeBase = await c.start({ confidentialityAgreement: v2() });
      await s.press('I agree');
      await until(() => s.text().includes('Updated terms'), 'updated agreement');
      const shown = s.text();
      assert.ok(shown.includes(NOTICE), shown);
      assert.ok(shown.indexOf(NOTICE) < shown.indexOf('Updated terms'));
      await s.press('I agree');
      await until(() => s.proof.length === 1, 'mobile acceptance');
      assert.equal((await c.portalStore.getNeed(need.id)).claimedByMemberId, pro.id);
    }, { protectedCharity: true });
  });

  it('mobile reports when another professional accepted the job first', async () => {
    await setup(async ({ c, need, mobile }) => {
      const s = await mobile();
      await until(() => s.text().includes('Medium payout filters'), 'mobile job');
      const other = await c.pro({ name: 'Winning Pro' });
      assert.equal((await c.accept(need, other)).status, 200);
      await s.press('Accept');
      await until(() => s.text().includes('Already accepted by another verified pro.'), 'mobile conflict message');
      assert.equal(s.text().includes('Medium payout filters'), false);
    });
  });

  it('web and mobile use the same trade labels', async () => {
    await setup(async ({ charity, c, mobile }) => {
      // The fixture defaults to plumbing; render a heating and cooling job.
      const pro = await c.pro({ trade: 'hvac' });
      await c.need(charity, { item: 'Heating unit', tradeCategory: 'hvac' });
      const page = domPage(c, pro);
      await page.start();
      assert.match(page.get('jobList').textContent, /HVAC/);
      const s = mobileScreen(c, pro);
      try {
        s.render();
        await until(() => s.text().includes('Heating unit'), 'mobile hvac job');
        assert.match(s.text(), /HVAC/);
        assert.equal(s.text().includes('Heating and cooling'), false);
      } finally { s.close(); }
      await mobile();
    });
  });

  it('web and mobile explain how to get a verified trade when the feed is empty', async () => {
    await setup(async ({ c, pro, mobile, charity }) => {
      await c.pro();
      const s = await mobile();
      const page = domPage(c, pro);
      await page.start();
      await c.veriproStore.updateMember(pro.id, { publicRecord: { matchResult: 'revoked' } });
      await page.get('refreshJobs').dispatch('click', { type: 'click', preventDefault() {} });
      await until(() => page.get('jobsMsg').textContent === 'Add your verified trade to see matching jobs.', 'web verification message');
      await s.press('Refresh');
      await until(() => s.text().includes('Add your verified trade to see matching jobs.'), 'mobile verification message');
      assert.ok(charity);
    });
  });

  it('web charity editor makes trade and ZIP code read-only for a claimed need', async () => {
    await setup(async ({ c, pro, need, charity }) => {
      const html = fs.readFileSync(path.join(ROOT, 'web/charity.html'), 'utf8');
      const start = html.indexOf('  function openDrawer(need) {');
      const end = html.indexOf('  function closeDrawer()', start);
      const submitStart = html.indexOf("  form.addEventListener('submit', async (ev) => {");
      const elements = new Map();
      const element = () => ({
        value: '', checked: false, hidden: false, disabled: false, readOnly: false, textContent: '',
        style: {}, classList: { add() {}, remove() {}, toggle() {} }, focus() {}, setAttribute() {},
      });
      const form = new Proxy({ reset() {}, submit: null, addEventListener(k, f) { this.submit = f; } }, {
        get(t, k) {
          if (!(k in t)) t[k] = element();
          return t[k];
        },
      });
      const context = {
        form, charity: null, editingId: null, editingStatus: 'new', DAY: 86400000, Date, Number, String,
        dateInput: (iso) => new Date(iso).toISOString().slice(0, 10),
        isEmailSession: () => false,
        $: (sel) => { if (!elements.has(sel)) elements.set(sel, element()); return elements.get(sel); },
        updateTerms() {}, setTimeout() {}, ERRORS: {}, showMsg() {},
      };
      vm.createContext(context);
      const drawer = html.slice(start, end);
      vm.runInContext(drawer + '\nglobalThis.openEditor = openDrawer;', context);
      context.openEditor(need);
      assert.equal(form.tradeCategory.disabled, false);
      assert.equal(form.postalCode.readOnly, false);
      assert.equal((await c.accept(need, pro)).status, 200);
      const list = await c.call('GET', '/v1/charity/needs', charity);
      context.openEditor(list.body.needs.find((n) => n.id === need.id));
      assert.equal(form.tradeCategory.disabled, true);
      assert.equal(form.postalCode.readOnly, true);
      assert.equal(form.tradeCategory.value, 'plumbing');
      assert.equal(form.postalCode.value, '73301');

      // Run the beginning of the actual save handler and capture the outgoing body.
      const handler = html.slice(submitStart);
      const bodyEnd = handler.indexOf('    if (body.amountUsd');
      assert.ok(bodyEnd > 0);
      const capture = handler.slice(0, bodyEnd) + "    captured = body;\n  });";
      vm.runInContext(capture, context);
      await form.submit({ preventDefault() {} });
      assert.equal(Object.hasOwn(context.captured, 'tradeCategory'), false);
      assert.equal(Object.hasOwn(context.captured, 'postalCode'), false);

      context.openEditor(null);
      assert.equal(form.tradeCategory.disabled, false);
      assert.equal(form.postalCode.readOnly, false);
    });
  });
  it('web and mobile render the coarse area of a protected need before acceptance', async () => {
    const c = await matchedJobsFixture();
    let s;
    try {
      const charity = await c.charity({ name: 'Area Rendering Charity', protectedCharity: true });
      const saved = await c.call('POST', '/v1/charity/bio', charity, { bio: { city: 'Austin', region: 'TX', areaOnly: true, postalCode: '78701' } });
      assert.equal(saved.status, 200, saved.text);
      const pro = await c.pro();
      await c.need(charity, { item: 'Area rendering filters', postalCode: '78758' });
      const page = domPage(c, pro);
      await page.start();
      s = mobileScreen(c, pro);
      s.render();
      await until(() => s.text().includes('Area rendering filters'), 'mobile area job');
      for (const shown of [page.get('jobList').textContent, s.text()]) {
        assert.ok(shown.includes('Within the Austin, TX area'), shown);
        for (const secret of ['78701', '78758', 'Area Rendering Charity', 'private rear entrance']) {
          assert.equal(shown.includes(secret), false, secret);
        }
      }
    } finally {
      if (s) s.close();
      await c.close();
    }
  });

});

describe('VeriPro trade setup and claimed-need recovery screens', () => {
  it('web and mobile let a professional with no trade choose one and see matching jobs', async () => {
    for (const platform of ['web', 'mobile']) {
      const c = await matchedJobsFixture();
      let s;
      try {
        const charity = await c.charity();
        await c.need(charity, { item: 'Plumbing job for new trade', tradeCategory: 'plumbing' });
        await c.need(charity, { item: 'Electrical job for another trade', tradeCategory: 'electrical' });
        const pro = await c.pro({ trade: null });
        let saves = 0;
        c.intercept = async (u, opts) => {
          if (u.pathname === '/v1/veripro/trade' && opts.method === 'POST') {
            saves++;
            if (saves === 1) {
              // The server stores the trade, but the client loses the response.
              await fetch(c.baseUrl + u.pathname, opts);
              return Response.json({ error: 'veripro_unavailable' }, { status: 503 });
            }
          }
        };
        if (platform === 'web') {
          const page = domPage(c, pro);
          await page.signIn();
          await until(() => !page.get('openTradeSetup').hidden, 'web trade action');
          assert.equal(page.get('jobsMsg').textContent, 'Add your verified trade to see matching jobs.');
          assert.equal(page.get('tradeSave').disabled, true);
          await page.get('openTradeSetup').dispatch('click');
          assert.equal(page.get('tab-auth').hidden, false);
          assert.equal(page.get('tradeForm').hidden, false);
          assert.ok(page.get('tradeSelect').textContent.includes('HVAC'));
          page.get('tradeSelect').value = 'plumbing';
          await page.get('tradeSelect').dispatch('change');
          await page.get('tradeForm').dispatch('submit');
          await until(() => page.get('jobList').textContent.includes('Plumbing job for new trade'), 'web jobs after choosing trade');
          assert.equal(page.get('jobList').textContent.includes('Electrical job for another trade'), false);
          assert.equal(page.get('tradeForm').hidden, true);
          assert.equal(page.get('openTradeSetup').hidden, true);
        } else {
          s = mobileScreen(c, pro);
          s.showTrade();
          await until(() => s.text().includes('Choose your trade'), 'mobile trade action');
          await s.press('Choose your trade');
          await until(() => s.text().includes('Save changes') && s.chips('Plumbing').length > 0, 'mobile trade picker');
          // Select by the displayed trade label.
          s.chooseTrade('Plumbing');
          await s.press('Save changes');
          await until(() => s.text().includes('Plumbing job for new trade'), 'mobile jobs after choosing trade');
          assert.equal(s.text().includes('Electrical job for another trade'), false);
          s.showAccount();
          await s.settle();
          assert.equal(s.chips('Plumbing').length, 0);
        }
        assert.equal((await c.veriproStore.getMember(pro.id)).tradeCategory, 'plumbing');
      } finally {
        if (s) s.close();
        await c.close();
      }
    }
  });

  it('web charity editor shows the existing message and refreshes a need claimed during editing', async () => {
    const c = await matchedJobsFixture();
    try {
      const charity = await c.charity();
      const pro = await c.pro();
      const need = await c.need(charity, { tradeCategory: 'plumbing', postalCode: '73301' });
      const html = fs.readFileSync(path.join(ROOT, 'web/charity.html'), 'utf8');
      const elements = new Map();
      const element = () => ({
        value: '', checked: false, hidden: false, disabled: false, readOnly: false, textContent: '',
        style: {}, classList: { add() {}, remove() {}, toggle() {} }, focus() {}, setAttribute() {},
      });
      const form = new Proxy({ reset() {}, submit: null, addEventListener(k, f) { this.submit = f; } }, {
        get(t, k) {
          if (!(k in t)) t[k] = element();
          return t[k];
        },
      });
      const messages = [];
      let renders = 0;
      const context = {
        form, charity: null, editingId: null, editingStatus: 'new', DAY: 86400000, Date, Number, String, needs: [],
        dateInput: (iso) => new Date(iso).toISOString().slice(0, 10),
        isEmailSession: () => false,
        $: (sel) => { if (!elements.has(sel)) elements.set(sel, element()); return elements.get(sel); },
        updateTerms() {}, setTimeout() {}, ERRORS: {},
        showMsg(el, kind, text) { el.textContent = text; messages.push(text); },
        renderNeeds() { renders++; },
        api: async (p, opts = {}) => {
          const r = await c.call(opts.method || 'GET', p, charity, opts.body);
          return { ok: r.status >= 200 && r.status < 300, status: r.status, body: r.body };
        },
        closeDrawer() { throw new Error('editor closed'); },
        toast() {}, refreshAll() {},
        errorText: (body) => 'Request failed (' + (body && body.error) + ').',
      };
      vm.createContext(context);
      const start = html.indexOf('  function openDrawer(need) {');
      const end = html.indexOf('  function closeDrawer()', start);
      const submitStart = html.indexOf("  form.addEventListener('submit', async (ev) => {");
      const submitEnd = html.indexOf('  // ---------- tabs & preview ----------', submitStart);
      assert.ok(submitEnd > submitStart);
      vm.runInContext(html.slice(start, end) + html.slice(submitStart, submitEnd) + '\nglobalThis.openEditor = openDrawer;', context);
      context.openEditor(need);
      form.currency.value = 'XRP';
      form.tradeCategory.value = 'electrical';
      form.description.value = 'This edit must not be saved';
      assert.equal((await c.accept(need, pro)).status, 200);
      await form.submit({ preventDefault() {}, submitter: { dataset: { intent: 'draft' } } });
      assert.equal(context.$('#needFormMsg').textContent, 'Someone already accepted this job.', messages.join(' | '));
      assert.equal(form.tradeCategory.disabled, true);
      assert.equal(form.postalCode.readOnly, true);
      assert.equal(form.tradeCategory.value, 'plumbing');
      assert.equal(form.description.value, need.description);
      assert.equal(renders, 1);
      assert.equal((await c.portalStore.getNeed(need.id)).description, need.description);
    } finally { await c.close(); }
  });
});
