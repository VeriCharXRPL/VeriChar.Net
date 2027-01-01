'use strict';

const assert = require('node:assert/strict');
const { describe, it, before, after } = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { matchedJobsFixture } = require('./helpers/matchedJobsFixture');

const ROOT = path.resolve(__dirname, '../..');
const sleep = (ms = 15) => new Promise((r) => setTimeout(r, ms));
async function until(fn, label) {
  for (let i = 0; i < 120; i++) {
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
      this.parentElement = null;
    }
    set textContent(v) { this._text = String(v); this.children = []; }
    get textContent() { return this._text + this.children.map((x) => x.textContent).join(this.children.length ? ' ' : ''); }
    set innerHTML(v) { if (v === '') { this.children = []; this._text = ''; } }
    get innerHTML() { return ''; }
    appendChild(x) { if (x && typeof x === 'object') x.parentElement = this; this.children.push(x); return x; }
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
  const trade = get('qTrade');
  trade.tagName = 'SELECT';
  const field = new El('div', 'qTradeField');
  field.appendChild(trade);
  for (const value of ['', 'electrical', 'plumbing', 'hvac']) {
    const opt = new El('option');
    opt.value = value;
    opt.textContent = value || 'All trades';
    trade.appendChild(opt);
  }
  trade.options = trade.children;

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
  sandbox.window.VeriCharSafeUrl = require('./helpers/safeUrl');
  vm.runInNewContext(html.match(/<script id="vc-veripro">([\s\S]*?)<\/script>/)[1], sandbox);
  return {
    get, trade, field,
    buttons(label) { return get('jobList').find((e) => e.tagName === 'BUTTON' && e.textContent === label); },
    async signIn() {
      await until(() => get('overviewStatus').textContent !== '', 'web status');
      await get('vpXamanStart').dispatch('click');
      await until(() => get('vpXamanMsg').textContent.startsWith('Scan or tap'), 'web sign-in started');
      await get('vpXamanCheck').dispatch('click');
      await until(() => get('vpXamanMsg').textContent.startsWith('Signed in with Xaman'), 'web signed in');
      await get('t-jobs').dispatch('click');
    },
  };
}

describe('VeriPro web trade rule', () => {
  let c;
  before(async () => { c = await matchedJobsFixture({}); });
  after(async () => { if (c) await c.close(); });

  it('hides Accept job when signed out and limits a signed-in pro to their own trade', async () => {
    const charity = await c.charity({ name: 'Web Trade Charity' });
    await c.need(charity, { tradeCategory: 'electrical', postalCode: '73301' });
    await c.need(charity, { tradeCategory: 'hvac', postalCode: '73301' });
    const pro = await c.pro({ trade: 'electrical', name: 'Web Electrician' });

    const out = domPage(c, pro);
    await until(() => out.get('overviewStatus').textContent !== '', 'web status');
    await out.get('t-jobs').dispatch('click');
    await until(() => out.get('jobList').children.length > 0, 'signed-out jobs');
    assert.equal(out.buttons('Accept job').length, 0, 'signed-out web jobs must not show Accept job');
    assert.equal(out.trade.children.some((o) => o.value === '' && !o.hidden), true, 'signed-out visitors keep All trades');

    await out.signIn();
    await until(() => out.get('jobList').children.length > 0, 'signed-in jobs');
    const allTrades = out.trade.children.find((o) => o.value === '');
    assert.equal(Boolean(allTrades && allTrades.hidden) || out.field.hidden, true, 'signed-in pro must not see All trades');
    const visible = out.trade.children.filter((o) => !o.hidden).map((o) => o.value);
    assert.deepEqual(visible, ['electrical']);
    assert.equal(out.field.hidden, true, 'signed-in pro with one trade has no trade filter');
  });
});
