// Tests for the prepared (not deployed) Cloudflare Worker that redirects paths ending in
// encoded trailing whitespace to the canonical path. See docs/security/encoded-path-csp-gap.md.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const workerUrl = pathToFileURL(path.join(__dirname, '..', '..', 'cloudflare', 'trim-trailing-whitespace-worker.mjs')).href;
const ORIGIN = 'https://verichar.net';

let worker;
test.before(async () => { worker = await import(workerUrl); });

// Runs the Worker with a stubbed origin fetch that records pass-through requests.
async function run(pathname, { method = 'GET', origin = ORIGIN } = {}) {
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (req) => { calls.push(req); return new Response('origin', { status: 200 }); };
  try {
    const res = await worker.default.fetch(new Request(origin + pathname, { method, redirect: 'manual' }));
    return { res, passedThrough: calls.length === 1, calls };
  } finally {
    globalThis.fetch = realFetch;
  }
}

async function expectRedirect(pathname, expectedLocation, opts) {
  const { res, passedThrough } = await run(pathname, opts);
  assert.equal(passedThrough, false, pathname + ' should not reach the origin');
  assert.equal(res.status, 308, pathname);
  assert.equal(res.headers.get('location'), expectedLocation, pathname);
  assert.equal(res.headers.get('cache-control'), 'no-store', pathname);
  // Target is absolute and on the request's own origin.
  const loc = new URL(res.headers.get('location'));
  assert.equal(loc.origin, new URL(opts && opts.origin ? opts.origin : ORIGIN).origin, pathname);
  // Target never ends in encoded whitespace, so it cannot redirect again (no loop).
  assert.equal(worker.canonicalPathFor(loc.pathname), null, pathname + ' target must be canonical');
  return res;
}

async function expectPassThrough(pathname, opts) {
  const { res, passedThrough, calls } = await run(pathname, opts);
  assert.equal(passedThrough, true, pathname + ' should pass through unchanged');
  assert.equal(res.status, 200, pathname);
  assert.equal(new URL(calls[0].url).pathname + new URL(calls[0].url).search,
    new URL(ORIGIN + pathname).pathname + new URL(ORIGIN + pathname).search, pathname);
}

test('normal and canonical paths pass through unchanged', async () => {
  for (const p of ['/', '/index.html', '/charity', '/charity/', '/charity.html', '/vendor.html',
    '/vendor', '/account.html', '/404.html', '/assets/verichar-pq.js', '/robots.txt',
    '/sitemap.xml', '/verichar-whitepaper.html', '/whitepaper', '/.well-known/security.txt',
    '/charity.html/', '/charity.html.', '/Charity.html']) {
    await expectPassThrough(p);
  }
});

test('query strings on canonical paths pass through unchanged, including whitespace in the query', async () => {
  for (const p of ['/charity.html?x=1', '/?a=%20', '/vendor.html?next=/x%20', '/charity?q=%20%09',
    '/donate.html?']) {
    await expectPassThrough(p);
  }
});

test('every listed trailing whitespace encoding redirects to the canonical page', async () => {
  const suffixes = ['%20', '%09', '%0a', '%0A', '%0d', '%0D', '%0b', '%0c', '%C2%A0', '%c2%a0', '%E3%80%80'];
  for (const page of ['/charity.html', '/vendor.html', '/index.html', '/account.html', '/donate.html',
    '/demo.html', '/enterprise.html', '/clinician.html', '/review.html', '/privacy.html',
    '/terms.html', '/hurdles.html', '/verichar-whitepaper.html', '/404.html']) {
    for (const s of suffixes) await expectRedirect(page + s, ORIGIN + page);
  }
});

test('home page variants /%20 and /%09 redirect to /', async () => {
  for (const s of ['%20', '%09', '%0a', '%0d', '%C2%A0', '%E3%80%80']) await expectRedirect('/' + s, ORIGIN + '/');
});

test('repeated and combined trailing whitespace is removed in one redirect', async () => {
  for (const s of ['%20%20', '%09%20', '%20%09%C2%A0', '%0d%0a', '%E3%80%80%20%C2%A0%09',
    '%20'.repeat(50)]) {
    await expectRedirect('/charity.html' + s, ORIGIN + '/charity.html');
  }
  await expectRedirect('/%20%09%20', ORIGIN + '/');
});

test('other Unicode whitespace (NEL, Ogham, U+2000..U+200A, line/paragraph separators, NNBSP, MMSP)', async () => {
  for (const s of ['%C2%85', '%E1%9A%80', '%E2%80%80', '%E2%80%81', '%E2%80%87', '%E2%80%8A',
    '%E2%80%A8', '%E2%80%A9', '%E2%80%AF', '%E2%81%9F']) {
    await expectRedirect('/charity.html' + s, ORIGIN + '/charity.html');
  }
});

test('directory-style paths ending in %0a (live: served without CSP) redirect to the canonical directory URL', async () => {
  await expectRedirect('/charity/%0a', ORIGIN + '/charity/');
  await expectRedirect('/charity/index.html%0a', ORIGIN + '/charity/index.html');
  await expectRedirect('/charity/index.html%20%0a', ORIGIN + '/charity/index.html');
  // Already covered by /charity/* on Render, but redirecting to /charity/ is still canonical and safe.
  await expectRedirect('/charity/%20', ORIGIN + '/charity/');
});

test('query string is preserved byte for byte', async () => {
  await expectRedirect('/charity.html%20?x=1', ORIGIN + '/charity.html?x=1');
  await expectRedirect('/charity.html%20?x=1&y=%20&z=%2F%3D+a', ORIGIN + '/charity.html?x=1&y=%20&z=%2F%3D+a');
  await expectRedirect('/%20?utm_source=a%20b', ORIGIN + '/?utm_source=a%20b');
  // A bare trailing '?' carries no query; the URL parser drops it.
  await expectRedirect('/vendor.html%09?', ORIGIN + '/vendor.html');
});

test('encoded slashes and other escapes are kept verbatim; only the trailing whitespace goes', async () => {
  await expectPassThrough('/charity%2F');
  await expectPassThrough('/charity.html%2F');
  await expectPassThrough('/charity.html%2f');
  await expectPassThrough('/a%2Fb');
  await expectRedirect('/charity.html%2F%20', ORIGIN + '/charity.html%2F');
  await expectRedirect('/a%2Fb%20', ORIGIN + '/a%2Fb');
  await expectRedirect('/charity%2F%09', ORIGIN + '/charity%2F');
  await expectPassThrough('/charity.html%2F%20%2F'); // whitespace not at the end
});

test('paths that must not change: leading whitespace, double encoding, plus, dots, BOM, ZWSP, controls', async () => {
  for (const p of ['/%20charity.html', '/charity%20.html', '/charity.html%2520',
    '/charity.html+', '/charity.html%2b', '/charity.html%2B', '/charity.html.', '/charity.html%2e',
    '/charity.html%EF%BB%BF', '/charity.html%E2%80%8B', '/charity.html%7f', '/charity.html%00',
    '/charity.html%1f', '/charity.html%85', '/%1f', '/%85', '/charity.html%1f%85',
    '/charity.html%20x', '/charity.html%', '/charity.html%2', '/%zz%20'.replace(/%20$/, 'x')]) {
    await expectPassThrough(p);
  }
});

test('a trailing whitespace after a malformed escape still redirects, keeping the malformed escape', async () => {
  await expectRedirect('/%zz%20', ORIGIN + '/%zz');
});

test('clean URLs with trailing whitespace currently 404 live; they redirect to the clean URL, which has the headers', async () => {
  await expectRedirect('/charity%20', ORIGIN + '/charity');
  await expectRedirect('/vendor%09', ORIGIN + '/vendor');
});

test('internal whitespace is not touched; only trailing whitespace is removed', async () => {
  await expectRedirect('/a%20b%20', ORIGIN + '/a%20b');
  await expectPassThrough('/a%20b');
});

test('no open redirect: protocol-relative and backslash paths stay on the request origin', async () => {
  for (const p of ['//evil.example%20', '///evil.example%20', '/\\evil.example%20',
    '/%2F%2Fevil.example%20', '/%5Cevil.example%20', '//evil.example/%20']) {
    const { res } = await run(p);
    assert.equal(res.status, 308, p);
    const loc = res.headers.get('location');
    assert.ok(loc.startsWith(ORIGIN + '/'), p + ' -> ' + loc);
    assert.equal(new URL(loc, ORIGIN).origin, ORIGIN, p);
    assert.ok(!new URL(loc).pathname.startsWith('//'), p + ' must not be protocol-relative: ' + loc);
  }
  await expectRedirect('//evil.example%20', ORIGIN + '/evil.example');
});

test('redirect stays on whatever host received the request and never changes scheme', async () => {
  await expectRedirect('/charity.html%20', 'https://www.verichar.net/charity.html', { origin: 'https://www.verichar.net' });
});

test('non-GET/HEAD methods pass through unchanged', async () => {
  for (const method of ['POST', 'PUT', 'DELETE', 'OPTIONS']) {
    await expectPassThrough('/charity.html%20', { method });
  }
  await expectRedirect('/charity.html%20', ORIGIN + '/charity.html', { method: 'HEAD' });
});

test('following the redirect once always lands on a path that passes through', async () => {
  for (const p of ['/charity.html%20%09', '/%20', '/charity/%0a', '//x%20', '/charity.html%20?q=%20']) {
    const { res } = await run(p);
    const loc = new URL(res.headers.get('location'));
    await expectPassThrough(loc.pathname + loc.search);
  }
});

test('canonicalPathFor edge cases', async () => {
  assert.equal(worker.canonicalPathFor('/charity.html'), null);
  assert.equal(worker.canonicalPathFor(''), null);
  assert.equal(worker.canonicalPathFor('charity.html%20'), null);
  assert.equal(worker.canonicalPathFor('/%20'), '/');
  assert.ok(worker.TRAILING_WHITESPACE.includes('%20'));
});
