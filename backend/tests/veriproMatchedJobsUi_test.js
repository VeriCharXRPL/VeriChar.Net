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
  const calls = [];
  const sandbox = {
    console, URLSearchParams, Date, Math, JSON, Array, Object, String, Number, Boolean, Set, Map, Promise,
    encodeURIComponent, setTimeout, clearTimeout,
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
      return fetch(c.baseUrl + u.pathname + u.search, opts);
    },
  };
  sandbox.window = sandbox;
  vm.runInNewContext(html.match(/<script id="vc-veripro">([\s\S]*?)<\/script>/)[1], sandbox);
  const button = (label) => get('jobList').find((e) => e.tagName === 'BUTTON' && e.textContent === label)[0];
  return {
    get, calls, button,
    async start() {
      await sleep();
      await get('vpXamanStart').dispatch('click');
      await get('vpXamanCheck').dispatch('click');
      await get('t-jobs').dispatch('click');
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
    if (file.endsWith('VeriProApp.tsx')) source += '\nexport { JobsTab, ProofTab };\n';
    const code = esbuild.transformSync(source, { loader: file.endsWith('.tsx') ? 'tsx' : 'ts', format: 'cjs', jsx: 'transform', target: 'es2022' }).code;
    const module = { exports: {} };
    cache.set(file, module.exports);
    const requireMock = (name) => {
      if (name === 'react') return { ...React, default: React };
      if (name === 'react-native') return native;
      if (!name.startsWith('.')) return generic;
      const resolved = path.resolve(path.dirname(file), name);
      if (/\/(veripro\/(model|client|ConfidentialityScreen)|ui\/(money|theme)|api\/client)\.tsx?$/.test(resolved)) return load(resolved);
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
      const r = await fetch(url, init);
      return { status: r.status, text: () => r.text() };
    },
  });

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
