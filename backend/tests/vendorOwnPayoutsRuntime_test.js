'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = fs.readFileSync(path.join(__dirname, '..', '..', 'web', 'vendor.html'), 'utf8');
const ME = 'rLMGJzKz73j2xP2s98Xp3yZ5oM2LsYypVD';
const OTHER = 'raUWnoxnqAvWWnAPsp32ibCvaPsDc2Vk5q';
const MY_ORDER = '11111111-1111-4111-8111-111111111111';
const OTHER_ORDER = '22222222-2222-4222-8222-222222222222';
const flush = async () => { for (let i = 0; i < 30; i++) await new Promise((r) => setImmediate(r)); };

function section(start, end) {
  const a = SRC.indexOf(start);
  const b = SRC.indexOf(end, a + start.length);
  assert.ok(a >= 0 && b > a, start + ' section exists');
  return SRC.slice(a, b);
}

function makeDom() {
  const voids = new Set(['area', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
  function element(tag) {
    return {
      tag, parentNode: null, children: [], ownText: '', attrs: {}, hidden: false, value: '', listeners: {},
      get dataset() { return this.attrs; },
      matches(sel) {
        if (sel.startsWith('#')) return this.attrs.id === sel.slice(1);
        if (sel.startsWith('[') && sel.endsWith(']')) return Object.prototype.hasOwnProperty.call(this.attrs, sel.slice(1, -1));
        if (sel.startsWith('.')) return (this.attrs.class || '').split(/\s+/).includes(sel.slice(1));
        return this.tag === sel;
      },
      querySelectorAll(sel) {
        const out = [];
        const walk = (n) => { for (const c of n.children) { if (c.tag && c.matches(sel)) out.push(c); walk(c); } };
        walk(this);
        return out;
      },
      querySelector(sel) { return this.querySelectorAll(sel)[0] || null; },
      get textContent() {
        if (this.hidden) return '';
        return this.ownText + this.children.map((c) => c.textContent).join('');
      },
      set textContent(v) { this.children = []; this.ownText = String(v); },
      set innerHTML(v) { this.children = []; this.ownText = ''; parse(this, String(v)); },
      addEventListener(type, fn) { (this.listeners[type] || (this.listeners[type] = [])).push(fn); },
      async fire(type) { for (const fn of this.listeners[type] || []) await fn({ type, preventDefault() {} }); await flush(); },
      classList: { add() {}, remove() {}, toggle() {} },
    };
  }
  function parse(root, html) {
    const stack = [root];
    let skip = '';
    for (const m of html.matchAll(/<\/?([a-zA-Z][\w-]*)\b([^>]*)>|([^<]+)/g)) {
      const parent = stack[stack.length - 1];
      if (skip) {
        if (m[1] && m[1].toLowerCase() === skip && m[0].startsWith('</')) skip = '';
        continue;
      }
      if (m[1] && !m[0].startsWith('</') && ['script', 'style'].includes(m[1].toLowerCase())) {
        skip = m[1].toLowerCase();
        continue;
      }
      if (m[3] !== undefined) {
        const t = element('#text'); t.ownText = m[3]; t.parentNode = parent;
        t.tag = '';
        parent.children.push(t);
        continue;
      }
      const tag = m[1].toLowerCase();
      if (m[0].startsWith('</')) {
        for (let i = stack.length - 1; i > 0; i--) if (stack[i].tag === tag) { stack.length = i; break; }
        continue;
      }
      const n = element(tag);
      for (const a of m[2].matchAll(/([^\s=]+)(?:="([^"]*)")?/g)) n.attrs[a[1]] = a[2] === undefined ? '' : a[2];
      n.hidden = Object.prototype.hasOwnProperty.call(n.attrs, 'hidden');
      n.parentNode = parent;
      parent.children.push(n);
      if (!voids.has(tag) && !m[2].endsWith('/')) stack.push(n);
    }
  }
  const doc = element('document');
  parse(doc, SRC);
  doc.getElementById = (id) => doc.querySelector('#' + id);
  return doc;
}

async function open(options = {}) {
  const state = {
    account: { role: 'vendor', address: ME },
    sessionFailure: 0,
    prepared: false,
    includeForeignQueueGift: false,
    ...options,
  };
  const document = makeDom();
  document.hidden = false;
  const calls = [];
  const downloads = [];
  const timers = new Map();
  let timerId = 0;
  const window = { events: {}, addEventListener(type, fn) { (this.events[type] = this.events[type] || []).push(fn); } };
  const orders = {
    [MY_ORDER]: { address: ME, tag: 101 },
    [OTHER_ORDER]: { address: OTHER, tag: 202 },
  };
  const fetch = async (url, opts = {}) => {
    const u = new URL(url);
    calls.push({ path: u.pathname, search: u.searchParams, credentials: opts.credentials });
    const reply = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });
    if (u.pathname === '/v1/account/session') {
      if (state.sessionFailure === 'offline') throw new TypeError('Failed to fetch');
      if (state.sessionFailure) return reply(state.sessionFailure, { error: 'account_security_unavailable' });
      return state.account ? reply(200, { signedIn: true, account: state.account, session: {} }) : reply(401, { error: 'account_session_required' });
    }
    if (u.pathname.startsWith('/v1/deliveries/needs/')) {
      const id = u.pathname.split('/').pop();
      const o = orders[id];
      if (!o) return reply(404, { error: 'not_found' });
      const status = state.prepared ? 'funded' : 'released';
      const acct = state.account;
      const isVendor = Boolean(acct && ['vendor', 'clinician'].includes(acct.role) && acct.address === o.address);
      return reply(200, {
        viewer: isVendor ? 'vendor' : null,
        need: { id, quantity: 1, item: 'School Backpack Kit', totalXrp: '2', amountUsd: null, destinationTag: o.tag, vendor: { name: 'Vendor', address: o.address } },
        charity: { name: 'Charity' },
        stage: state.prepared ? 'confirmed' : 'released',
        timeline: [],
        gifts: [{
          timeline: [],
          escrow: { id: 'gift-' + o.tag, destination: state.destination || o.address, destinationTag: o.tag, amountXrp: '2', status, owner: ME, refundWindowOpensAt: new Date(Date.now() + 86400000 * 10).toISOString() },
          proof: state.prepared ? { status: 'confirmed', releasePackage: { ready: true } } : null,
        }],
      });
    }
    if (u.pathname === '/v1/custody/release-queue') {
      const vendor = u.searchParams.get('vendor');
      const gifts = Object.entries(orders)
        .filter(([, o]) => state.includeForeignQueueGift || o.address === vendor)
        .map(([id, o]) => ({ gift: { id: 'gift-' + o.tag, needId: id, destination: o.address, destinationTag: o.tag, amountDrops: '2000000' }, need: {}, release: { state: 'released', escrow: { id: 'gift-' + o.tag } } }));
      return reply(200, { vendor, gifts });
    }
    return reply(404, { error: 'not_found' });
  };
  const store = new Map();
  if (state.account || state.sessionFailure) store.set('verichar.accountSession.v1', JSON.stringify({ expiresAt: new Date(Date.now() + 3600000).toISOString() }));
  const api = section('  const errorText =', '  function toast(');
  const code = [
    'const API = "http://127.0.0.1:3000";',
    section('  const UUID_RE =', '  const CLASSIC_RE ='),
    section('  const STAGE_LABEL =', '  // Plain USD amounts'),
    api,
    "  const VAULT_WHO = 'the wallet this order pays';",
    section('  const VAULT_STEPS =', '  async function renderVaultBar()'),
    section('  function accountSessionInfo()', '  let needId = null;').replace(/  api\('\/healthz'\)[^\n]*\n/, ''),
    section('  let needId = null;', '  function saveFile('),
    section('  async function acctGet(', '  async function acctPost('),
    section('  // ---------- payouts:', '  // Opens the payout on THIS device'),
    section('  async function checkLedger(gift)', "  $('#findGifts').addEventListener"),
    section('  function currentGiftId()', '  function shipHtml('),
    "const setNb = (key, n) => { document.getElementById('nb-' + key).textContent = n > 0 ? String(n) : ''; };",
    section('  // Boot:', '  // Accessible sub-view switchers'),
  ].join('\n');
  const context = {
    document, window, fetch, URL, URLSearchParams, AbortController, console, Date, performance,
    location: { search: '?need=' + (options.order || OTHER_ORDER), pathname: '/vendor', hash: '' },
    history: { replaceState() {} },
    ERRORS: {},
    sessionStorage: {
      getItem: (k) => (state.noTabStorage ? null : (store.get(k) || null)),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
    setTimeout, clearTimeout,
    setInterval(fn, ms) { timerId += 1; timers.set(timerId, { fn, ms }); return timerId; },
    clearInterval(id) { timers.delete(id); },
    loadKey() {}, hubAfterLoad() {}, loadVendorAccount() {}, download() { downloads.push("package"); },
  };
  vm.runInNewContext(code, context, { filename: 'vendor.html' });
  await flush();
  const el = (id) => {
    const n = document.getElementById(id);
    assert.ok(n, id + ' exists');
    return n;
  };
  return {
    state, calls, el, document, downloads,
    async find(id) { el('needInput').value = id; await el('findForm').fire('submit'); },
    async refresh() { await el('refreshQueue').fire('click'); },
    async poll() { for (const t of [...timers.values()]) if (t.ms === 30000) await t.fn(); await flush(); },
    async online() { for (const fn of window.events.online || []) await fn(); await flush(); },
    queues() { return calls.filter((c) => c.path === '/v1/custody/release-queue').map((c) => c.search.get('vendor')); },
  };
}

describe('vendor portal payout ownership', () => {
  it("shows another vendor's completed order without calling its payment yours", async () => {
    const p = await open({ order: OTHER_ORDER });
    // Another vendor is not on this order, so the order itself is not shown.
    assert.equal(p.el('needView').hidden, true);
    assert.equal(p.el('giftArea').textContent, '');
    assert.match(p.el('findMsg').textContent, /different wallet or role/);
    assert.deepEqual(p.queues(), []);
    assert.doesNotMatch(p.el('queueList').textContent, /gift tag 202/);
    assert.doesNotMatch(p.el('queueList').textContent, /gift tag 202/);
  });

  it('keeps the signed-in vendor payout and their own orders', async () => {
    const p = await open({ order: MY_ORDER, includeForeignQueueGift: true });
    assert.equal(p.el('stageChip').textContent, 'Paid to you');
    assert.match(p.el('giftArea').textContent, /Gift: 2 XRP paid to you\./);
    assert.match(p.el('queueList').textContent, /Paid to you.*gift tag 101/s);
    assert.doesNotMatch(p.el('queueList').textContent, /gift tag 202/);
    await p.find(OTHER_ORDER);
    assert.equal(p.el('needView').hidden, true);
    assert.doesNotMatch(p.el('queueList').textContent, /gift tag 202/);
    await p.find(MY_ORDER);
    assert.equal(p.el('stageChip').textContent, 'Paid to you');
  });

  it('uses the actual gift destination and hides prepared payout messages for other vendors', async () => {
    const p = await open({ order: MY_ORDER, destination: OTHER });
    assert.equal(p.el('stageChip').textContent, 'Paid to vendor');
    assert.doesNotMatch(p.el('giftArea').textContent, /paid to you/i);

    const other = await open({ order: OTHER_ORDER, prepared: true });
    assert.doesNotMatch(other.el('giftArea').textContent, /payout to you is prepared/);
    other.state.account = { role: 'vendor', address: OTHER };
    await other.poll();
    assert.match(other.el('giftArea').textContent, /payout to you is prepared/);
  });

  it('shows no personal payouts to signed-out users or other account roles', async () => {
    for (const account of [null, { role: 'donor', address: OTHER }, { role: 'vendor', address: null }]) {
      const p = await open({ order: OTHER_ORDER, account });
      assert.equal(p.el('needView').hidden, true);
      assert.doesNotMatch(p.el('giftArea').textContent, /paid to you/i);
      assert.doesNotMatch(p.el('queueList').textContent, /gift tag/);
      assert.deepEqual(p.queues(), []);
    }
  });

  it('recognizes the cookie session in a new tab and clears payouts when the session ends', async () => {
    const p = await open({ order: MY_ORDER, noTabStorage: true });
    assert.equal(p.el('stageChip').textContent, 'Paid to you');
    assert.match(p.el('queueList').textContent, /gift tag 101/);
    p.state.account = null;
    await p.refresh();
    assert.equal(p.el('stageChip').textContent, 'Paid to vendor');
    assert.doesNotMatch(p.el('giftArea').textContent, /paid to you/i);
    assert.match(p.el('queueList').textContent, /No gifts payable to you yet\./);
  });

  it('recovers automatically after the session check fails', async () => {
    for (const failure of [503, 'offline']) {
      const p = await open({ order: MY_ORDER, sessionFailure: failure });
      assert.equal(p.el('stageChip').textContent, 'Paid to vendor');
      assert.notEqual(p.el('queueMsg').textContent, '');
      p.state.sessionFailure = 0;
      if (failure === 'offline') await p.online(); else await p.poll();
      assert.equal(p.el('stageChip').textContent, 'Paid to you');
      assert.match(p.el('queueList').textContent, /gift tag 101/);
      assert.equal(p.el('queueMsg').textContent, '');
    }
  });

  it("hides the personal payment banner on another vendor's order and restores it on your own", async () => {
    const p = await open({ order: OTHER_ORDER });
    const banner = () => p.document.querySelector('.banner').textContent;
    const personal = 'The gift is locked on the XRP Ledger and can only be paid to you, after the charity confirms delivery.';
    assert.equal(banner().includes(personal), false);
    assert.match(banner(), /XRPL Testnet only/);
    assert.match(banner(), /VeriChar never holds funds or keys/);

    await p.find(MY_ORDER);
    assert.equal(banner().includes(personal), true);
    await p.find(OTHER_ORDER);
    assert.equal(banner().includes(personal), false);

    await p.find(MY_ORDER);
    assert.equal(banner().includes(personal), true);
    p.state.account = null;
    await p.poll();
    assert.equal(banner().includes(personal), false);

    for (const options of [
      { account: null },
      { account: { role: 'donor', address: ME } },
      { destination: ME.toLowerCase() },
      { destination: OTHER },
    ]) {
      const q = await open({ order: MY_ORDER, ...options });
      assert.equal(q.document.querySelector('.banner').textContent.includes(personal), false);
    }
  });

  it('shows release downloads only while the signed-in vendor is the exact payee', async () => {
    const buttons = (p) => ['dlPkg', 'dlKitBackup'].map((id) => {
      let n = p.el(id);
      for (; n; n = n.parentNode) if (n.hidden) return false;
      return true;
    });
    const p = await open({ order: OTHER_ORDER, prepared: true });
    assert.equal(p.el('needView').hidden, true);
    assert.equal(p.document.getElementById('dlPkg'), null);
    assert.deepEqual(p.downloads, []);
    assert.equal(p.calls.some((c) => c.path.startsWith('/v1/custody/release-kits/')), false);

    p.state.account = { role: 'vendor', address: OTHER };
    await p.poll();
    assert.deepEqual(buttons(p), [true, true]);
    await p.el('dlPkg').fire('click');
    assert.deepEqual(p.downloads, ['package']);

    p.state.account = null;
    await p.refresh();
    assert.deepEqual(buttons(p), [false, false]);

    for (const options of [
      { account: null },
      { account: { role: 'vendor', address: null } },
      { account: { role: 'charity', address: ME } },
      { destination: ME.toLowerCase() },
      { destination: OTHER },
    ]) {
      const q = await open({ order: MY_ORDER, prepared: true, ...options });
      if (q.el('needView').hidden) assert.equal(q.document.getElementById('dlPkg'), null);
      else assert.deepEqual(buttons(q), [false, false]);
    }
    const own = await open({ order: MY_ORDER, prepared: true, noTabStorage: true });
    assert.deepEqual(buttons(own), [true, true]);
    const recovered = await open({ order: MY_ORDER, prepared: true, sessionFailure: 503 });
    assert.deepEqual(buttons(recovered), [false, false]);
    recovered.state.sessionFailure = 0;
    await recovered.online();
    assert.deepEqual(buttons(recovered), [true, true]);
  });

  it('uses the existing payment status for another vendor and keeps your own gift wording', async () => {
    const p = await open({ order: OTHER_ORDER });
    assert.equal(p.el('needView').hidden, true);
    assert.doesNotMatch(p.el('giftArea').textContent, /paid to/i);
    await p.find(MY_ORDER);
    assert.match(p.el('giftArea').textContent, /Gift: 2 XRP paid to you\./);
  });

});
