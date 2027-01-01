'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { randomUUID } = require('node:crypto');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createApiServer } = require('../src/api');
const { validateNeedInput } = require('../src/charityPortal');

const ROOT = path.resolve(__dirname, '../..');
const tick = () => new Promise((resolve) => setTimeout(resolve, 15));

async function loadVeriPro() {
  const html = fs.readFileSync(path.join(ROOT, 'veripro/veripro.html'), 'utf8');
  const scriptMatch = html.match(/<script id="vc-veripro">([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch);
  class FakeEl {
    constructor(tag, id = '') {
      this.tagName = tag.toUpperCase();
      this.id = id;
      this.className = '';
      this.textContent = '';
      this.value = '';
      this.type = '';
      this.checked = false;
      this.disabled = false;
      this.hidden = false;
      this.style = {};
      this.dataset = {};
      this.children = [];
      this.listeners = new Map();
      this.attrs = new Map();
    }
    set innerHTML(v) { if (v === '') this.children = []; }
    get innerHTML() { return ''; }
    appendChild(child) { this.children.push(child); return child; }
    addEventListener(ev, fn) {
      if (!this.listeners.has(ev)) this.listeners.set(ev, []);
      this.listeners.get(ev).push(fn);
    }
    async dispatch(ev, eventObj = { preventDefault() {} }) {
      for (const fn of (this.listeners.get(ev) || [])) await fn(eventObj);
    }
    setAttribute(k, v) { this.attrs.set(k, v); }
    getAttribute(k) { return this.attrs.get(k); }
    reset() {}
    findAll(pred, acc = []) {
      if (pred(this)) acc.push(this);
      for (const c of this.children) if (c && typeof c.findAll === 'function') c.findAll(pred, acc);
      return acc;
    }
  }

  const byId = new Map();
  const getEl = (id) => {
    if (!byId.has(id)) byId.set(id, new FakeEl('div', id));
    return byId.get(id);
  };
  // Pre-create key elements referenced during init
  for (const id of ['jobList', 'jobsMsg', 'acceptSelected', 'jobFilterForm', 'refreshJobs', 'postJobForm', 'vpXamanStart', 'vpXamanOut', 'vpXamanCancel', 'vpXamanWait', 'vpXamanStartRow', 'vpEarnPrev', 'vpEarnNext', 'vpEarnCsv', 'takeDropPhotoBtn', 'dropPhotoInput', 'overviewStatus', 'sideGate']) {
    getEl(id);
  }

  const calls = [];
  const jsonRes = (status, data) => ({ ok: status >= 200 && status < 300, status, json: async () => data, text: async () => JSON.stringify(data) });
  let fetchHandler = async () => jsonRes(200, { gate: { allowed: true }, jobs: [] });

  const sandbox = {
    console,
    URLSearchParams,
    Date,
    Math,
    JSON,
    Array,
    Object,
    String,
    Number,
    Boolean,
    Set,
    Map,
    Promise,
    encodeURIComponent,
    setTimeout,
    clearTimeout,
    location: { hostname: '127.0.0.1', origin: 'http://127.0.0.1' },
    navigator: {},
    window: {},
    document: {
      getElementById: (id) => getEl(id),
      createElement: (tag) => new FakeEl(tag),
      createTextNode: (t) => ({ nodeType: 3, textContent: t }),
      querySelectorAll: (sel) => {
        if (sel === '#jobList input.vp-pick:checked') {
          return getEl('jobList').findAll((el) => el.tagName === 'INPUT' && el.className === 'vp-pick' && el.checked);
        }
        return [];
      },
      querySelector: () => null,
    },
    fetch: async (url, opts = {}) => {
      calls.push({ url, method: opts.method || 'GET', headers: { ...(opts.headers || {}) }, body: opts.body ? JSON.parse(opts.body) : null });
      return fetchHandler(url, opts);
    },
  };
  sandbox.window = sandbox;
  sandbox.VeriCharXamanWatch = () => ({ close() {} });
  const windowListeners = new Map();
  sandbox.addEventListener = (type, fn) => {
    if (!windowListeners.has(type)) windowListeners.set(type, []);
    windowListeners.get(type).push(fn);
  };


  sandbox.window.VeriCharSafeUrl = require('./helpers/safeUrl');
  vm.runInNewContext(scriptMatch[1], sandbox);
  await tick();
  return {
    getEl, calls, jsonRes,
    setFetch(fn) { fetchHandler = fn; },
    setTimer(fn) { sandbox.setTimeout = fn; },
    async dispatchWindow(type) {
      for (const fn of (windowListeners.get(type) || [])) fn({ type });
      await tick();
    },
    async signIn() {
      const previous = fetchHandler;
      fetchHandler = async (url, opts) => {
        if (url.endsWith('/auth/xaman/start')) return jsonRes(200, { requestId: 'r1', requestSecret: 's1', qrUrl: 'https://xumm.app/q', signUrl: 'https://xumm.app/s' });
        if (url.includes('/auth/xaman/r1')) return jsonRes(200, { session: { token: 'vcs_' + 'a'.repeat(64) }, member: { id: 'm1', organizationName: 'Pro', memberRole: 'supplier' } });
        return previous(url, opts);
      };
      await getEl('vpXamanStart').dispatch('click');
      await getEl('vpXamanCheck').dispatch('click');
      assert.ok(getEl('vpXamanMsg').textContent.startsWith('Signed in'), getEl('vpXamanMsg').textContent);
      await tick();
      fetchHandler = previous;
    },
  };
}

const openJob = (title = 'Gloves') => ({
  needId: randomUUID(), jobTitle: title, scopeSummary: 'Supplies', tradeCategory: 'general_contracting',
  jurisdiction: 'TX', sourceWing: 'verichar', posterMemberId: null, status: 'open', amountUsd: 250, totalXrp: '20',
});
const button = (page, label) => page.getEl('jobList').findAll((el) => el.tagName === 'BUTTON' && el.textContent === label);

describe('VeriPro web review regressions', () => {
  it('sends only CORS-allowed headers from signed-in job and earnings requests', async (t) => {
    const server = createApiServer({ corsOrigins: ['https://verichar.net'], rateLimiter: null, veriproEnv: { VERIPRO_TESTNET: 'enabled' } });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(async () => {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    });
    const base = 'http://127.0.0.1:' + server.address().port;
    const page = await loadVeriPro();
    const job = openJob();
    const token = 'vcs_' + 'a'.repeat(64);
    page.setFetch(async (url, opts) => {
      const headers = Object.keys(opts.headers || {}).map((h) => h.toLowerCase());
      const method = opts.method || 'GET';
      const preflight = await fetch(base + new URL(url, 'https://api.verichar.net').pathname, {
        method: 'OPTIONS',
        headers: { origin: 'https://verichar.net', 'access-control-request-method': method, 'access-control-request-headers': headers.join(',') },
      });
      assert.equal(preflight.headers.get('access-control-allow-origin'), 'https://verichar.net');
      const allowed = (preflight.headers.get('access-control-allow-headers') || '').toLowerCase().split(',').map((h) => h.trim());
      for (const h of headers) assert.ok(h === 'accept' || allowed.includes(h), 'CORS preflight does not allow ' + h);
      if (url.includes('/earnings.csv')) return page.jsonRes(503, { error: 'unavailable' });
      if (url.includes('/jobs')) return page.jsonRes(200, { jobs: [job] });
      return page.jsonRes(200, {});
    });
    await page.signIn();
    page.calls.length = 0;
    await page.getEl('refreshJobs').dispatch('click');
    await page.getEl('vpEarnCsv').dispatch('click');
    await tick();
    const authenticated = page.calls.filter((c) => c.url.includes('/jobs') || c.url.includes('/earnings.csv'));
    assert.ok(authenticated.some((c) => c.url.includes('/earnings.csv')));
    assert.ok(authenticated.some((c) => c.url.includes('/jobs')));
    for (const c of authenticated) {
      const entries = Object.fromEntries(Object.entries(c.headers).map(([k, v]) => [k.toLowerCase(), v]));
      assert.equal(entries.authorization, 'Bearer ' + token, c.url);
      assert.equal(entries['x-charity-session'], undefined);
    }
  });

  it('keeps single and batch acceptance results visible after the job list reloads', async () => {
    const page = await loadVeriPro();
    const job = openJob();
    let action = null;
    page.setFetch(async (url) => {
      if (url.endsWith('/accept') || url.endsWith('/accept-batch')) return action;
      if (url.includes('/jobs')) return page.jsonRes(200, { jobs: [job] });
      return page.jsonRes(200, {});
    });
    await page.signIn();
    const scenarios = [
      { batch: false, status: 200, data: { job }, text: 'Job accepted! Your XRPL wallet is now bound; payer may sign EscrowCreate.', kind: 'msg ok' },
      { batch: false, status: 409, data: { error: 'job_already_accepted' }, text: 'Already accepted by another verified pro.', kind: 'msg err' },
      { batch: true, status: 200, data: { accepted: [job], failed: [{ needId: randomUUID(), error: 'job_already_accepted' }] }, text: 'Accepted 1 job (1 already taken).', kind: 'msg ok' },
      { batch: true, status: 503, data: { error: 'veripro_unavailable' }, text: 'Could not reach the VeriPro API.', kind: 'msg err' },
    ];
    for (const s of scenarios) {
      await page.getEl('refreshJobs').dispatch('click');
      action = page.jsonRes(s.status, s.data);
      if (s.batch) {
        const pick = page.getEl('jobList').findAll((el) => el.className === 'vp-pick')[0];
        pick.checked = true;
        await pick.dispatch('change');
        await page.getEl('acceptSelected').dispatch('click');
      } else {
        await button(page, 'Accept job')[0].dispatch('click');
      }
      await tick();
      assert.equal(page.getEl('jobsMsg').textContent, s.text);
      assert.equal(page.getEl('jobsMsg').className, s.kind);
    }
    await page.getEl('refreshJobs').dispatch('click');
    assert.equal(page.getEl('jobsMsg').textContent, 'Could not reach the VeriPro API.');
  });

  it('loads every page and lets only the claiming professional release an unfunded claim', async () => {
    const page = await loadVeriPro();
    const mine = { ...openJob('Mine'), status: 'accepted', acceptedProId: 'm1', escrow: null };
    const other = { ...openJob('Other'), status: 'accepted', acceptedProId: 'm2', escrow: null };
    const funded = { ...openJob('Funded'), status: 'accepted', acceptedProId: 'm1', escrow: { id: randomUUID(), status: 'funded' } };
    let released = false;
    let fail = true;
    page.setFetch(async (url) => {
      if (url.endsWith('/release-claim')) {
        if (fail) { fail = false; throw new Error('offline'); }
        released = true;
        return page.jsonRes(200, { released: true });
      }
      if (url.includes('/jobs?') && new URL(url, 'https://api.verichar.net').searchParams.get('cursor') === 'next') {
        return page.jsonRes(200, { jobs: [released ? { ...mine, status: 'open', acceptedProId: null } : mine, funded], nextCursor: null });
      }
      if (url.includes('/jobs')) return page.jsonRes(200, { jobs: [other], nextCursor: 'next' });
      return page.jsonRes(200, {});
    });
    await page.signIn();
    await page.getEl('refreshJobs').dispatch('click');
    assert.equal(page.getEl('jobList').children.length, 3);
    const releases = button(page, 'Release claim');
    assert.equal(releases.length, 1);
    await releases[0].dispatch('click');
    assert.equal(releases[0].disabled, false);
    assert.equal(page.getEl('jobsMsg').textContent, 'Could not reach the VeriPro API.');
    await releases[0].dispatch('click');
    assert.equal(released, true);
    assert.ok(page.calls.some((c) => c.method === 'POST' && c.url.endsWith('/jobs/' + mine.needId + '/release-claim')));
    assert.equal(button(page, 'Release claim').length, 0);
    assert.equal(button(page, 'Accept job').length, 1);
  });
});



describe('VeriPro web acceptance recovery', () => {
  async function setup() {
    const page = await loadVeriPro();
    const job = openJob('Mine');
    const state = { jobs: [job], response: null, loads: 0, loadFails: false };
    page.setFetch(async (url) => {
      if (url.endsWith('/accept') || url.endsWith('/accept-batch')) {
        if (state.response === 'offline') throw new Error('offline');
        return state.response;
      }
      if (url.includes('/jobs')) {
        state.loads++;
        if (state.loadFails) return page.jsonRes(503, { error: 'internal_error' });
        return page.jsonRes(200, { jobs: state.jobs });
      }
      return page.jsonRes(200, {});
    });
    await page.signIn();
    await page.getEl('refreshJobs').dispatch('click');
    async function act(batch) {
      const accept = button(page, 'Accept job')[0];
      if (batch) {
        const pick = page.getEl('jobList').findAll((el) => el.className === 'vp-pick')[0];
        pick.checked = true;
        await pick.dispatch('change');
        await page.getEl('acceptSelected').dispatch('click');
        assert.equal(page.getEl('acceptSelected').disabled, false);
      } else {
        await accept.dispatch('click');
        assert.equal(accept.disabled, false);
      }
      await tick();
    }
    return { page, job, state, act };
  }

  for (const batch of [false, true]) {
    const kind = batch ? 'batch' : 'single';

    it(kind + ' accept shows a plain race message and refreshes silently after unmapped errors', async () => {
      const { page, job, state, act } = await setup();
      state.response = batch
        ? page.jsonRes(409, { accepted: [], failed: [{ needId: job.needId, error: 'job_already_accepted' }] })
        : page.jsonRes(409, { error: 'job_already_accepted' });
      let loads = state.loads;
      await act(batch);
      assert.equal(page.getEl('jobsMsg').textContent, 'Already accepted by another verified pro.');
      assert.ok(state.loads > loads);

      for (const status of [400, 403, 404, 409, 422]) {
        loads = state.loads;
        const error = 'unmapped_private_code';
        state.response = batch
          ? page.jsonRes(status, { error, failed: [{ needId: job.needId, error }] })
          : page.jsonRes(status, { error });
        await act(batch);
        assert.ok(state.loads > loads, String(status));
        assert.equal(page.getEl('jobsMsg').textContent, 'Showing 1 VeriPro job.', String(status));
        assert.notEqual(page.getEl('jobsMsg').className, 'msg err');
        assert.equal(button(page, 'Accept job')[0].disabled, false);
      }
    });

    it(kind + ' accept keeps buttons enabled offline and after 5xx, then refreshes automatically', async (t) => {
      const { page, job, state, act } = await setup();
      const original = globalThis.setTimeout;
      const timers = [];
      // Capture only the page's delayed recovery timer.
      page.setTimer((fn, ms, ...args) => {
        if (ms === 4000) { timers.push(fn); return { unref() {} }; }
        return original(fn, ms, ...args);
      });

      state.response = 'offline';
      let loads = state.loads;
      await act(batch);
      assert.equal(page.getEl('jobsMsg').textContent, 'Could not reach the VeriPro API.');
      assert.equal(state.loads, loads);
      await page.dispatchWindow('online');
      assert.ok(state.loads > loads);
      assert.equal(page.getEl('jobsMsg').textContent, 'Could not reach the VeriPro API.');

      state.response = page.jsonRes(500, { error: 'internal_error' });
      loads = state.loads;
      await act(batch);
      assert.equal(page.getEl('jobsMsg').textContent, 'Could not reach the VeriPro API.');
      assert.equal(timers.length, 1);
      // The server accepted the job even though the response failed.
      state.jobs = [{ ...job, status: 'accepted', acceptedProId: 'm1' }];
      timers.shift()();
      await tick();
      assert.ok(state.loads > loads);
      assert.equal(button(page, 'Accept job').length, 0);
      assert.equal(button(page, 'Release claim').length, 1);
      assert.equal(page.getEl('jobsMsg').textContent, 'Could not reach the VeriPro API.');
    });
  }
});

describe('VeriPro web release recovery', () => {
  it('refreshes silently when a claim was already released or funded', async () => {
    for (const scenario of [
      { status: 409, error: 'need_not_claimed', after: { status: 'open', acceptedProId: null, escrow: null } },
      { status: 403, error: 'wrong_wallet', after: { status: 'accepted', acceptedProId: 'm2', escrow: null } },
      { status: 409, error: 'need_reserved', after: { status: 'funded', acceptedProId: 'm1', escrow: { id: 'e1', status: 'funded' } } },
      { status: 404, error: 'job_not_found', after: null },
    ]) {
      const page = await loadVeriPro();
      const mine = { ...openJob('Mine'), status: 'accepted', acceptedProId: 'm1', escrow: null };
      let current = [mine];
      page.setFetch(async (url) => {
        if (url.endsWith('/release-claim')) {
          current = scenario.after ? [{ ...mine, ...scenario.after }] : [];
          return page.jsonRes(scenario.status, { error: scenario.error });
        }
        if (url.includes('/jobs')) return page.jsonRes(200, { jobs: current });
        return page.jsonRes(200, {});
      });
      await page.signIn();
      await page.getEl('refreshJobs').dispatch('click');
      const release = button(page, 'Release claim')[0];
      assert.ok(release);
      page.calls.length = 0;
      await release.dispatch('click');
      assert.ok(page.calls.some((c) => c.method === 'GET' && c.url.includes('/jobs')), scenario.error);
      assert.equal(button(page, 'Release claim').length, 0, scenario.error);
      assert.equal(page.getEl('jobList').children.length, current.length);
      assert.equal(page.getEl('jobsMsg').textContent, current.length ? 'Showing 1 VeriPro job.' : 'No matching jobs yet.', scenario.error);
      assert.notEqual(page.getEl('jobsMsg').className, 'msg err');
    }
  });

  it('keeps Release claim enabled after offline and server errors and refreshes when back online', async () => {
    const page = await loadVeriPro();
    const mine = { ...openJob('Mine'), status: 'accepted', acceptedProId: 'm1', escrow: null };
    let mode = 'offline';
    let current = [mine];
    page.setFetch(async (url) => {
      if (url.endsWith('/release-claim')) {
        if (mode === 'offline') throw new Error('offline');
        return page.jsonRes(503, { error: 'veripro_unavailable' });
      }
      if (url.includes('/jobs')) return page.jsonRes(200, { jobs: current });
      return page.jsonRes(200, {});
    });
    await page.signIn();
    await page.getEl('refreshJobs').dispatch('click');
    for (mode of ['offline', 'server']) {
      const release = button(page, 'Release claim')[0];
      await release.dispatch('click');
      assert.equal(release.disabled, false, mode);
      assert.equal(page.getEl('jobsMsg').textContent, 'Could not reach the VeriPro API.', mode);
      assert.equal(page.getEl('jobsMsg').className, 'msg err');
    }
    // The server may have completed a release whose response was lost.
    current = [{ ...mine, status: 'open', acceptedProId: null }];
    await page.dispatchWindow('online');
    assert.equal(button(page, 'Release claim').length, 0);
    assert.equal(button(page, 'Accept job').length, 1);
    assert.equal(page.getEl('jobsMsg').textContent, 'Showing 1 VeriPro job.');
  });

  it('keeps the job and its Release claim button if refreshing after a conflict fails', async () => {
    const page = await loadVeriPro();
    const mine = { ...openJob('Mine'), status: 'accepted', acceptedProId: 'm1', escrow: null };
    let failed = false;
    page.setFetch(async (url) => {
      if (url.endsWith('/release-claim')) {
        failed = true;
        return page.jsonRes(409, { error: 'need_reserved' });
      }
      if (url.includes('/jobs')) return failed ? page.jsonRes(503, { error: 'veripro_unavailable' }) : page.jsonRes(200, { jobs: [mine] });
      return page.jsonRes(200, {});
    });
    await page.signIn();
    await page.getEl('refreshJobs').dispatch('click');
    const release = button(page, 'Release claim')[0];
    await release.dispatch('click');
    assert.equal(page.getEl('jobList').children.length, 1);
    assert.equal(release.disabled, false);
    assert.equal(page.getEl('jobsMsg').textContent, 'Could not reach the VeriPro API.');
  });
});

function loadCharity({ actualRefresh = false } = {}) {
  const html = fs.readFileSync(path.join(ROOT, 'web/charity.html'), 'utf8');
  const source = /<script id="vc-charity">([\s\S]*?)<\/script>/.exec(html)[1];
  const start = source.indexOf('  function renderNeeds()');
  const end = source.indexOf('  // ---------- deliveries ----------', start);
  assert.ok(start >= 0 && end > start);
  const formHtml = /<form id="needForm"[\s\S]*?<\/form>/.exec(html)[0];

  class El {
    constructor() {
      this.value = '';
      this.innerHTML = '';
      this.textContent = '';
      this.dataset = {};
      this.listeners = new Map();
      this.disabled = false;
      this.classList = { add() {}, remove() {}, contains() { return false; } };
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    async dispatch(type, ev = {}) {
      for (const fn of this.listeners.get(type) || []) await fn({ preventDefault() {}, ...ev });
    }
    setAttribute() {}
    focus() {}
    reset() {}
  }
  const elements = new Map();
  const $ = (sel) => {
    if (!elements.has(sel)) elements.set(sel, new El());
    return elements.get(sel);
  };
  const form = $('#needForm');
  const fields = [];
  for (const m of formHtml.matchAll(/<(input|select|textarea)\b([^>]*)>/g)) {
    const name = /\bname="([^"]+)"/.exec(m[2]);
    if (!name) continue;
    const el = new El();
    const value = /\bvalue="([^"]*)"/.exec(m[2]);
    el.value = value ? value[1] : '';
    form[name[1]] = el;
    fields.push(name[1]);
  }
  form.currency.value = 'XRP';

  const state = { needs: [], calls: [], releaseError: null };
  const actions = new Map();
  const sandbox = {
    $,
    document: { addEventListener() {} },
    setTimeout: () => 0, clearTimeout() {},
    Date, Math, Number, String, Boolean, BigInt, Array, Object, JSON, encodeURIComponent, console,
    DAY: 86400000, RIPPLE_EPOCH: 946684800,
    charity: { id: randomUUID(), publicDirectory: true },
    session: { address: null, authMethod: 'wallet' },
    isEmailSession: () => false,
    renderDeviceKey() {}, toast() {}, confirm: () => true,
    vaultState: async () => 'open',
    STATUS_LABEL: { open: 'Open', draft: 'Draft' },
    ERRORS: {},
    esc: (v) => String(v == null ? '' : v),
    short: (v) => String(v), fmtDate: (v) => String(v), xrpFmt: (v) => String(v) + ' XRP',
    amtHtml: (usd) => String(usd || ''), usdLabel: (v) => String(v || ''),
    showMsg(el, kind, text) { el.textContent = text; },
    errorText(body, status) { return (body && body.error) || String(status); },
    $$ (sel) {
      const attr = /^\[data-([^\]]+)\]$/.exec(sel);
      if (!attr) return [];
      const out = [];
      const rx = new RegExp('data-' + attr[1] + '="([^"]+)"', 'g');
      for (const m of $('#needsTable').innerHTML.matchAll(rx)) {
        const el = new El();
        el.dataset[attr[1].replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = m[1];
        out.push(el);
      }
      actions.set(sel, out);
      return out;
    },
    loadDeliveries() {}, loadNotices() {}, resumeDecision() {}, renderSecurity() {}, hubTab: '',
    api: async (p, opts = {}) => {
      if (!opts.method || opts.method === 'GET') {
        state.gets = (state.gets || 0) + 1;
        if (actualRefresh) {
          if (state.expireSession) {
            sandbox.session = null;
            return { ok: false, status: 401, body: { error: 'session_expired_or_invalid' } };
          }
          if (p === '/v1/charity/session') return { ok: true, status: 200, body: { charity: sandbox.charity, registryCheck: null } };
          if (state.listFailure) return state.listFailure;
        }
        return { ok: true, status: 200, body: { needs: state.needs } };
      }
      state.calls.push({ path: p, body: opts.body ? JSON.parse(JSON.stringify(opts.body)) : null });
      if (p.endsWith('/release-claim')) {
        if (state.releaseThrow) throw new Error('unexpected_internal_error');
        if (state.releaseResponse) {
          if (state.afterRelease) state.afterRelease();
          return state.releaseResponse;
        }
        if (state.releaseError) return { ok: false, status: 409, body: { error: state.releaseError } };
        state.needs = state.needs.map((n) => p.includes(n.id) ? { ...n, vendor: null, claimed: false, claimedByPro: false } : n);
        return { ok: true, status: 200, body: {} };
      }
      const { draft, ...input } = opts.body;
      const valid = validateNeedInput(input);
      const existing = p === '/v1/charity/needs' ? null : state.needs.find((n) => p.endsWith('/' + n.id));
      if (existing) Object.assign(existing, { item: input.item, description: input.description });
      else state.needs.push({
        ...input, id: randomUUID(), status: draft ? 'draft' : 'open',
        vendor: valid.vendorAddress ? { name: valid.vendorName, address: valid.vendorAddress } : null,
        destinationTag: 1, totalXrp: '10', totalDrops: '10000000',
      });
      return { ok: true, status: 201, body: {} };
    },
  };
  let actualSource = '';
  if (actualRefresh) {
    const from = (text) => {
      const at = source.indexOf(text);
      assert.ok(at >= 0, text);
      return at;
    };
    sandbox.charity.canListNeeds = true;
    sandbox.renderOverview = () => {};
    sandbox.renderPending = () => {};
    sandbox.hubState = () => {};
    sandbox.registry = null;
    sandbox.toast = (text) => { state.toast = text; };
    sandbox.ERRORS = vm.runInNewContext(source.slice(from('  const ERRORS = {'), from('  const FIELD_LABEL =')) + '\nERRORS');
    actualSource = source.slice(from('  async function refreshAll('), from('  function profileRows()'));
    actualSource += '\n' + source.slice(from('  function errorText('), from('  function showMsg(')) + '\n';
  }
  const context = vm.createContext(sandbox);
  vm.runInContext(
    'let needs = []; let editingId = null;\n' +
    (actualRefresh ? actualSource : 'async function refreshAll() { needs = await api("/v1/charity/needs").then((r) => r.body.needs); renderNeeds(); }\n') +
    source.slice(start, end) + '\n' +
    'globalThis.page = { refreshAll, renderNeeds, loadPreview };',
    context);

  return { $, form, fields, state, actions, page: sandbox.page };
}

describe('Charity portal runtime form', () => {
  it('creates and edits a need without vendor fields and renders needs awaiting a verified pro', async () => {
    const c = loadCharity();
    await c.page.refreshAll();
    assert.ok(c.$('#needsTable').innerHTML.includes('No needs yet'));
    await c.$('#newNeed').dispatch('click');

    for (const name of c.fields) assert.equal(/vendor/i.test(name), false, 'unexpected form field ' + name);
    c.form.item.value = 'Winter coats';
    c.form.quantity.value = '2';
    c.form.unitPriceXrp.value = '5';
    c.form.amountUsd.value = '100';
    c.form.description.value = 'Warm coats for families.';
    await c.form.dispatch('input');
    await c.form.dispatch('submit', { submitter: c.$('#saveNeed') });

    assert.equal(c.state.calls.length, 1, c.$('#needFormMsg').textContent);
    const submitted = c.state.calls[0];
    assert.equal(submitted.path, '/v1/charity/needs');
    assert.equal(submitted.body.item, 'Winter coats');
    assert.equal(Object.hasOwn(submitted.body, 'vendorName'), false);
    assert.equal(Object.hasOwn(submitted.body, 'vendorAddress'), false);
    assert.ok(c.$('#needsTable').innerHTML.includes('Awaiting verified pro'));

    await c.$('#refreshPreview').dispatch('click');
    assert.ok(c.$('#previewCards').innerHTML.includes('Awaiting verified pro'));

    await c.actions.get('[data-edit]')[0].dispatch('click');
    c.form.description.value = 'Updated winter coats.';
    await c.form.dispatch('submit', { submitter: c.$('#saveNeed') });
    assert.equal(c.state.calls.length, 2);
    assert.equal(c.state.calls[1].path, '/v1/charity/needs/' + c.state.needs[0].id);
    assert.equal(Object.hasOwn(c.state.calls[1].body, 'vendorName'), false);
    assert.equal(Object.hasOwn(c.state.calls[1].body, 'vendorAddress'), false);
    assert.ok(c.$('#needsTable').innerHTML.includes('Updated winter coats.'));
  });

  it('silently removes the release button when a claim became funded and releases an unfunded claim', async () => {
    const c = loadCharity();
    const id = randomUUID();
    const other = randomUUID();
    const address = 'r' + '1'.repeat(33);
    const need = (needId, item) => ({
      id: needId, item, quantity: 1, unitPriceXrp: '2', amountUsd: '5', description: item,
      status: 'open', vendor: { name: 'Claiming Pro', address }, claimed: true, claimedByPro: true,
      destinationTag: 2, listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 30,
    });
    c.state.needs = [need(id, 'Water'), need(other, 'Blankets')];
    await c.page.refreshAll();
    const release = () => c.actions.get('[data-release-claim]') || [];
    assert.equal(release().length, 2);
    c.$('#needsMsg').textContent = 'Previous message';
    c.state.releaseError = 'need_reserved';
    c.state.needs[0] = { ...c.state.needs[0], funded: true };
    await release()[0].dispatch('click');
    const message = c.$('#needsMsg').textContent;
    assert.equal(message, '');
    assert.equal(/need_reserved|Request failed/.test(c.$('#needsTable').innerHTML + message), false);
    assert.deepEqual(release().map((b) => b.dataset['releaseClaim']), [other]);
    assert.ok(c.$('#needsTable').innerHTML.includes('Claiming Pro'));

    await c.page.refreshAll();
    assert.deepEqual(release().map((b) => b.dataset['releaseClaim']), [other]);
    c.state.needs[0] = { ...c.state.needs[0], status: 'expired' };
    await c.page.refreshAll();
    assert.deepEqual(release().map((b) => b.dataset['releaseClaim']), [other]);

    c.state.releaseError = null;
    await release()[0].dispatch('click');
    assert.equal(c.state.calls.at(-1).path, '/v1/charity/needs/' + other + '/release-claim');
    assert.equal(release().length, 0);
    assert.ok(c.$('#needsTable').innerHTML.includes('Awaiting verified pro'));

    // Another need: the refusal itself hides the button even if the refreshed list is stale.
    const third = randomUUID();
    c.state.needs.push(need(third, 'Coats'));
    await c.page.refreshAll();
    c.state.releaseError = 'need_reserved';
    await release()[0].dispatch('click');
    assert.equal(release().length, 0);
    assert.equal(c.$('#needsMsg').textContent, '');

    c.state.needs.push(need(randomUUID(), 'Shoes'));
    await c.page.refreshAll();
    c.state.releaseError = 'some_unmapped_code';
    await release()[0].dispatch('click');
    assert.equal(c.$('#needsMsg').textContent, 'Something went wrong. Please try again.');
  });

  it('shows a safe recoverable error for every failed charity release and silently drops a missing need', async () => {
    const generic = 'Something went wrong. Please try again.';
    const offline = 'Could not reach the VeriChar API.';
    async function open() {
      const c = loadCharity({ actualRefresh: true });
      const id = randomUUID();
      const other = randomUUID();
      const need = (key, item) => ({
        id: key, item, quantity: 1, unitPriceXrp: '2', amountUsd: '5', description: item,
        status: 'open', vendor: { name: 'Claiming Pro', address: 'r' + '1'.repeat(33) },
        claimed: true, claimedByPro: true, destinationTag: 2,
        listingExpiresAt: new Date(Date.now() + 86400000).toISOString(), cancelAfterDays: 30,
      });
      c.state.needs = [need(id, 'Missing water'), need(other, 'Remaining blankets')];
      await c.page.refreshAll();
      const buttons = () => c.actions.get('[data-release-claim]') || [];
      return { c, id, other, buttons };
    }

    const cases = [
      [400, { error: 'some_unmapped_code' }, generic],
      [400, { error: 'invalid_field', field: 'draft' }, generic],
      [409, { error: 'claim_not_releasable' }, generic],
      [400, { error: '__proto__' }, generic],
      [400, { error: 'constructor' }, generic],
      [403, null, generic],
      [404, { error: 'not_found' }, generic],
      [409, { error: 'need_not_open' }, 'Only open needs can be changed.'],
      [403, { error: 'wallet_signature_required' }, 'Publishing or changing a public need needs your wallet. Sign in with your wallet to continue. Your drafts are saved.'],
      [429, null, 'Too many requests. Please wait a minute and try again.'],
      [0, null, offline],
      [408, null, offline],
      [500, { error: 'internal_error' }, offline],
    ];
    for (const [status, body, expected] of cases) {
      const { c, id, buttons } = await open();
      c.state.releaseResponse = { ok: false, status, body };
      const before = c.state.gets;
      await buttons()[0].dispatch('click');
      const label = status + ' ' + JSON.stringify(body);
      const text = c.$('#needsMsg').textContent;
      assert.equal(text, expected, label);
      assert.equal(text.includes('Request failed'), false, label);
      assert.ok(c.state.gets > before, label);
      assert.equal(buttons().length, 2, label);
      assert.equal(buttons()[0].disabled, false, label);

      c.state.releaseResponse = null;
      await buttons()[0].dispatch('click');
      assert.equal(c.state.calls.at(-1).path, '/v1/charity/needs/' + id + '/release-claim');
      assert.equal(buttons().length, 1, label);
    }

    {
      const { c, id, other, buttons } = await open();
      c.$('#needsMsg').textContent = 'Previous message';
      c.state.releaseResponse = { ok: false, status: 404, body: { error: 'need_not_found' } };
      c.state.afterRelease = () => { c.state.needs = c.state.needs.filter((n) => n.id !== id); };
      await buttons()[0].dispatch('click');
      assert.equal(c.$('#needsMsg').textContent, '');
      assert.equal(c.$('#needsTable').innerHTML.includes('Missing water'), false);
      assert.deepEqual(buttons().map((b) => b.dataset.releaseClaim), [other]);
    }

    {
      const { c, id, other, buttons } = await open();
      c.state.releaseResponse = { ok: false, status: 409, body: { error: 'need_not_claimed' } };
      c.state.afterRelease = () => {
        c.state.needs = c.state.needs.map((n) => n.id === id ? { ...n, vendor: null, claimed: false, claimedByPro: false } : n);
      };
      await buttons()[0].dispatch('click');
      assert.equal(c.$('#needsMsg').textContent, '');
      assert.deepEqual(buttons().map((b) => b.dataset.releaseClaim), [other]);
      assert.ok(c.$('#needsTable').innerHTML.includes('Awaiting verified pro'));
    }

    for (const response of [
      { ok: false, status: 0, body: null },
      { ok: false, status: 404, body: { error: 'need_not_found' } },
      { ok: true, status: 200, body: {} },
    ]) {
      const { c, id, buttons } = await open();
      c.state.releaseResponse = response;
      c.state.listFailure = { ok: false, status: 503, body: { error: 'list_unavailable_code' } };
      await buttons()[0].dispatch('click');
      assert.equal(c.$('#needsMsg').textContent, offline);
      assert.ok(c.$('#needsTable').innerHTML.includes('Remaining blankets'));
      const ids = buttons().map((b) => b.dataset.releaseClaim);
      assert.equal(ids.includes(id), response.status === 0);
      assert.ok(buttons().every((b) => !b.disabled));
    }

    {
      const { c, buttons } = await open();
      c.state.releaseThrow = true;
      await buttons()[0].dispatch('click');
      assert.equal(c.$('#needsMsg').textContent, generic);
      assert.equal(buttons()[0].disabled, false);
    }

    {
      const { c, buttons } = await open();
      c.$('#emailPanel').hidden = false;
      c.$('#xamanPanel').hidden = true;
      c.$('#manualPanel').hidden = true;
      c.state.releaseResponse = { ok: false, status: 401, body: { error: 'session_expired_or_invalid' } };
      c.state.afterRelease = () => { c.state.expireSession = true; };
      await buttons()[0].dispatch('click');
      assert.equal(c.$('#signinView').hidden, false);
      assert.equal(c.$('#emailMsg').textContent, 'Your session has ended. Please sign in again.');
    }
  });
});
