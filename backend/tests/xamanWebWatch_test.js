'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.join(__dirname, '..', '..');
const helper = fs.readFileSync(path.join(root, 'assets', 'verichar-xaman-watch.js'), 'utf8');
const pages = {
  'web/charity.html': 'vc-charity',
  'web/donate.html': 'vc-donate',
  'web/vendor.html': 'vc-vendor',
  'web/enterprise.html': 'vc-fund',
  'veripro/veripro.html': 'vc-veripro',
};

function setup() {
  let now = 0;
  let seq = 0;
  const timers = new Map();
  const sockets = [];
  const schedule = (fn, ms, repeat) => {
    const id = ++seq;
    timers.set(id, { fn, at: now + ms, ms, repeat });
    return id;
  };
  class WebSocket {
    constructor(url) { this.url = url; this.closed = false; sockets.push(this); }
    close() { if (this.closed) return; this.closed = true; if (this.onclose) this.onclose(); }
    send(data) { if (this.onmessage) this.onmessage({ data: typeof data === 'string' ? data : JSON.stringify(data) }); }
  }
  const document = { visibilityState: 'visible', hidden: false };
  const context = {
    window: {}, document, WebSocket, Promise, JSON, Math,
    Date: { now: () => now },
    setTimeout: (fn, ms) => schedule(fn, ms, false),
    clearTimeout: (id) => timers.delete(id),
    setInterval: (fn, ms) => schedule(fn, ms, true),
    clearInterval: (id) => timers.delete(id),
  };
  vm.runInNewContext(helper, context);
  const flush = async () => { for (let i = 0; i < 5; i++) await Promise.resolve(); };
  async function advance(ms) {
    const end = now + ms;
    for (;;) {
      const next = [...timers.entries()].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!next) break;
      const [id, t] = next;
      now = t.at;
      if (t.repeat) t.at += t.ms; else timers.delete(id);
      t.fn();
      await flush();
    }
    now = end;
    await flush();
  }
  return { watch: context.window.VeriCharXamanWatch, sockets, timers, document, advance, flush };
}

test('Xaman web watcher reconnects, polls every 4 seconds, and stops when closed', async () => {
  const env = setup();
  let polls = 0;
  const messages = [];
  const w = env.watch('wss://xumm.app/sign/example', { poll: () => { polls++; }, message: (m) => messages.push(m) });
  assert.equal(env.sockets.length, 1);
  env.sockets[0].send('not json');
  env.sockets[0].send({ opened: true });
  assert.equal(messages.length, 1);
  env.sockets[0].close();
  await env.advance(1499);
  assert.equal(env.sockets.length, 1);
  await env.advance(1);
  assert.equal(env.sockets.length, 2);
  await env.advance(2500);
  assert.equal(polls, 1);
  env.document.visibilityState = 'hidden';
  await env.advance(4000);
  assert.equal(polls, 1);
  env.document.visibilityState = 'visible';
  await env.advance(4000);
  assert.equal(polls, 2);
  w.close();
  assert.equal(env.timers.size, 0);
  await env.advance(20000);
  assert.equal(polls, 2);
});

test('Xaman web watcher polls without a trusted socket and ends after five minutes or when inactive', async () => {
  const env = setup();
  let polls = 0;
  env.watch('wss://evil.example/sign', { poll: () => { polls++; }, message: () => {} });
  assert.equal(env.sockets.length, 0);
  await env.advance(304000);
  assert.equal(polls, 75);
  assert.equal(env.timers.size, 0);

  let active = true;
  env.watch('wss://xumm.app/a', { active: () => active, poll: () => { polls++; }, message: () => {} });
  active = false;
  await env.advance(4000);
  assert.equal(polls, 75);
  assert.equal(env.sockets[0].closed, true);

  env.watch('wss://xumm.app/b', { poll: () => false, message: () => {} });
  await env.advance(4000);
  assert.equal(env.timers.size, 0);
});

test('Xaman web watcher limits reconnect attempts and does not overlap polls', async () => {
  const env = setup();
  let polls = 0;
  let release;
  const w = env.watch('wss://xumm.app/a', {
    poll: () => { polls++; return new Promise((resolve) => { release = resolve; }); },
    message: () => {},
  });
  for (let i = 0; i < 8; i++) {
    env.sockets[env.sockets.length - 1].close();
    await env.advance(10000);
  }
  assert.equal(env.sockets.length, 6);
  assert.equal(polls, 1);
  release(true);
  await env.flush();
  await env.advance(4000);
  assert.equal(polls, 2);
  w.close();
});

test('every portal uses the shared Xaman watcher with SRI', () => {
  for (const [file, id] of Object.entries(pages)) {
    const html = fs.readFileSync(path.join(root, file), 'utf8');
    const tag = /<script src="\/assets\/verichar-xaman-watch\.js" integrity="sha384-[^"]+"><\/script>/.exec(html);
    assert.ok(tag, file);
    assert.ok(tag.index < html.indexOf('<script id="' + id + '">'), file);
    assert.match(html, /window\.VeriCharXamanWatch\(/, file);
    if (file !== 'web/charity.html') assert.doesNotMatch(html, /new WebSocket\(/, file);
    else assert.equal((html.match(/new WebSocket\(/g) || []).length, 1, 'charity sign-in keeps its existing reconnecting watcher');
    const open = '<script id="' + id + '">';
    const start = html.indexOf(open) + open.length;
    const end = html.indexOf('</script>', start);
    assert.ok(end > start, file);
    assert.doesNotThrow(() => new vm.Script(html.slice(start, end)), file + ' ' + id);
  }
});
