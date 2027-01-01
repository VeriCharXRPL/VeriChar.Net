'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..', '..');
const read = (name) => fs.readFileSync(path.join(root, 'web', name), 'utf8');

function between(source, start, end) {
  const a = source.indexOf(start);
  assert.ok(a >= 0, start);
  const b = source.indexOf(end, a + start.length);
  assert.ok(b > a, end);
  return source.slice(a, b);
}

const SHORT = 'Signed. Waiting for the ledger to confirm it (usually a few seconds)…';

function donorPage() {
  const html = read('donate.html');
  const elements = new Map();
  const element = (selector) => {
    if (!elements.has(selector)) elements.set(selector, { innerHTML: '', textContent: '', addEventListener() {}, disabled: false });
    return elements.get(selector);
  };
  const area = element('#signArea');
  let rendered = '';
  Object.defineProperty(area, 'innerHTML', {
    get() { return rendered + (area.updatedHeld || ''); },
    set(value) { rendered = value; area.updatedHeld = ''; },
  });
  const held = {
    get textContent() { return area.updatedHeld; },
    set textContent(value) { area.updatedHeld = value; },
  };
  const responses = [];
  const messages = [];
  const context = {
    Date,
    $: (s) => (s === '#heldUntil' ? held : element(s)),
    document: { body: { contains: () => true } },
    lockHtml: () => '',
    netLabel: () => 'Testnet',
    wireKitBackup() {},
    watchXaman() {},
    stopXamanWatch() {},
    store: { get: () => null, set() {}, del() {} },
    PENDING_KEY: 'pending',
    api: async () => ({ status: 202, ok: false, body: responses.shift() }),
    sleep: async () => { messages.push(element('#finishMsg').innerHTML); },
  };
  const fmt = between(html, '  const esc = ', '  const short = ');
  const show = html.split('\n').find((line) => line.startsWith('  function showMsg('));
  const render = between(html, '  function renderSign(p) {', '  // Xaman\'s read-only status socket');
  const finish = between(html, '  const STATE_TEXT = {', '  // ---------------------------------------------------------------- my gifts');
  vm.createContext(context);
  vm.runInContext(fmt + '\n' + show + '\n' + render + '\n' + finish + '\nthis.page = { renderSign, finish };', context);
  return { page: context.page, area, element, responses, messages };
}

test('donor page shows the time for a hold today and includes the date for another day', async () => {
  const env = donorPage();
  const today = new Date();
  today.setHours(12, 16, 0, 0);
  const later = new Date(today);
  later.setDate(later.getDate() + 21);
  const tomorrow = new Date(today);
  tomorrow.setDate(tomorrow.getDate() + 1);
  tomorrow.setHours(0, 1, 0, 0);

  const p = { giftId: 'gift-1', method: 'xaman', heldUntil: today.toISOString(), xaman: { qrUrl: 'https://xumm.app/qr', signUrl: 'https://xumm.app/sign' } };
  env.page.renderSign(p);
  const time = (d) => d.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit' });
  assert.ok(env.area.innerHTML.includes('<p class="note"' ));
  assert.match(env.area.innerHTML, new RegExp('Held for you until ' + time(today) + '\\.</p>'));

  for (const d of [later, tomorrow]) {
    const expected = d.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
    env.page.renderSign({ ...p, heldUntil: d.toISOString() });
    assert.ok(env.area.innerHTML.includes('Held for you until ' + expected + '.</p>'), env.area.innerHTML);
  }

  env.page.renderSign(p);
  for (let i = 0; i < 6; i++) env.responses.push({ state: 'waiting_for_ledger', heldUntil: later.toISOString(), signedPendingHold: true });
  await env.page.finish(p);
  const expected = later.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' });
  assert.equal(env.area.updatedHeld, 'Held for you until ' + expected + '.');
});

test('donor page shows the few-seconds message only for a normal short wait', async () => {
  const env = donorPage();
  const p = { giftId: 'gift-1', method: 'xaman', heldUntil: new Date(Date.now() + 15 * 60_000).toISOString() };
  env.page.renderSign({ ...p, xaman: { qrUrl: 'https://xumm.app/qr', signUrl: 'https://xumm.app/sign' } });

  const short = { state: 'waiting_for_ledger', heldUntil: new Date(Date.now() + 15 * 60_000).toISOString(), signedPendingHold: false };
  const long = { state: 'waiting_for_ledger', heldUntil: new Date(Date.now() + 21 * 86400_000).toISOString(), signedPendingHold: true };
  env.responses.push(short, long, long, long, long, long);
  await env.page.finish(p);
  assert.ok(env.messages[0].includes(SHORT), env.messages[0]);
  for (const message of env.messages.slice(1)) {
    assert.equal(message.includes('usually a few seconds'), false, message);
    assert.ok(message.includes('Still waiting…'), message);
  }
  assert.equal(env.messages.length, 6);
});

test('enterprise page shows the few-seconds message only for a normal short wait', async () => {
  const html = read('enterprise.html');
  const el = { innerHTML: '' };
  const responses = [];
  const messages = [];
  const context = {
    Date,
    $: () => el,
    esc: (v) => String(v),
    api: async () => ({ status: 202, ok: false, body: responses.shift() }),
    sleep: async () => { messages.push(el.innerHTML); },
    forgetPending() {},
    closeWs() {},
  };
  const msg = html.split('\n').find((line) => line.startsWith('  function msg(sel, kind, text)'));
  const states = between(html, '  var STATE_TEXT = {', '  // ---------- pending marker');
  const finish = between(html, '  var finishing = false;', '  // ---------- back from Xaman ----------');
  vm.createContext(context);
  vm.runInContext(msg + '\n' + states + '\n' + finish + '\nthis.finishGrant = finishGrant;', context);

  responses.push({ state: 'waiting_for_ledger', heldUntil: new Date(Date.now() + 15 * 60_000).toISOString(), signedPendingHold: false });
  await context.finishGrant({ id: 'grant-1' }, 1);
  assert.ok(el.innerHTML.includes(SHORT), el.innerHTML);

  for (let i = 0; i < 2; i++) responses.push({ state: 'waiting_for_ledger', heldUntil: new Date(Date.now() + 21 * 86400_000).toISOString(), signedPendingHold: true });
  await context.finishGrant({ id: 'grant-1' }, 2);
  for (const message of [...messages, el.innerHTML]) {
    assert.equal(message.includes('usually a few seconds'), false, message);
    assert.ok(message.includes('Still waiting…'), message);
  }
});
