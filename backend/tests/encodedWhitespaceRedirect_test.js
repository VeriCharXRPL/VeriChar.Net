// Tests for the deployed Cloudflare Worker that redirects paths ending in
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
    '/how-it-works.html', '/enterprise.html', '/clinician.html', '/review.html', '/privacy.html',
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

// Adds Content-Security-Policy and Permissions-Policy where Render's response lacks them.
async function runWithOrigin(pathname, originResponse, { origin = ORIGIN } = {}) {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => originResponse;
  try {
    return await worker.default.fetch(new Request(origin + pathname, { redirect: 'manual' }));
  } finally {
    globalThis.fetch = realFetch;
  }
}

const htmlResponse = (status, headers = {}) => new Response('<!doctype html><title>page</title>', {
  status,
  headers: { 'Content-Type': 'text/html; charset=utf-8', ...headers },
});
const RESTRICTED = 'camera=(), geolocation=(), microphone=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), browsing-topics=()';

test('/index/ without headers gets the home page CSP and Permissions-Policy', async () => {
  const res = await runWithOrigin('/index/', htmlResponse(200));
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /'sha256-D5IZ2\+Z1iNybkPfs6NjPBtEhYSStBx5PNjLUaK9azfA='/);
  assert.match(res.headers.get('content-security-policy'), /frame-src https:\/\/challenges\.cloudflare\.com https:\/\/www\.youtube\.com/);
  assert.equal(res.headers.get('permissions-policy'), RESTRICTED);
  assert.equal(await res.text(), '<!doctype html><title>page</title>');
});

test('/verichar-whitepaper/ without headers gets the white paper CSP and Permissions-Policy', async () => {
  const res = await runWithOrigin('/verichar-whitepaper/', htmlResponse(200));
  assert.equal(res.status, 200);
  assert.match(res.headers.get('content-security-policy'), /script-src 'self'; script-src-attr 'none'/);
  assert.match(res.headers.get('content-security-policy'), /frame-src 'none'/);
  assert.equal(res.headers.get('permissions-policy'), RESTRICTED);
});

test('HTML 404 responses without headers get the 404 page CSP and Permissions-Policy', async () => {
  for (const p of ['/does-not-exist-xyz', '/charity.html/', '/donate.html/', '/index.html/', '/assets/']) {
    const res = await runWithOrigin(p, htmlResponse(404));
    assert.equal(res.status, 404, p);
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'; script-src-attr 'none'/, p);
    assert.equal(res.headers.get('permissions-policy'), RESTRICTED, p);
  }
});

test('responses that already have both headers keep them unchanged', async () => {
  const res = await runWithOrigin('/charity.html', htmlResponse(200, {
    'Content-Security-Policy': "default-src 'self'; existing",
    'Permissions-Policy': 'camera=(self), geolocation=(self)',
  }));
  assert.equal(res.headers.get('content-security-policy'), "default-src 'self'; existing");
  assert.equal(res.headers.get('permissions-policy'), 'camera=(self), geolocation=(self)');
});

test('308 redirects carry full baseline security headers, CSP, and Permissions-Policy', async () => {
  const { res } = await run('/charity.html%20');
  assert.equal(res.status, 308);
  assert.equal(res.headers.get('strict-transport-security'), 'max-age=63072000; includeSubDomains; preload');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.equal(res.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
  assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin');
  assert.match(res.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(res.headers.get('permissions-policy'), RESTRICTED);
});

test('HEAD and text/plain 404 responses without headers also get full security headers', async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, { status: 404, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
  try {
    const res = await worker.default.fetch(new Request(ORIGIN + '/does-not-exist-xyz', { method: 'HEAD', redirect: 'manual' }));
    assert.equal(res.status, 404);
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'; script-src-attr 'none'/);
    assert.equal(res.headers.get('permissions-policy'), RESTRICTED);
    assert.equal(res.headers.get('strict-transport-security'), 'max-age=63072000; includeSubDomains; preload');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('non-HTML 200 responses get missing CSP and Permissions-Policy, while other HTML 200 pages get baseline headers without inventing a CSP', async () => {
  const text = await runWithOrigin('/robots.txt', new Response('User-agent: *', { status: 200, headers: { 'Content-Type': 'text/plain' } }));
  assert.match(text.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal(text.headers.get('permissions-policy'), RESTRICTED);
  assert.equal(text.headers.get('strict-transport-security'), 'max-age=63072000; includeSubDomains; preload');
  assert.equal(text.headers.get('cross-origin-opener-policy'), 'same-origin');
  for (const [path, type] of [['/llms.txt', 'text/plain'], ['/sitemap.xml', 'application/xml'], ['/favicon.ico', 'image/vnd.microsoft.icon']]) {
    const res = await runWithOrigin(path, new Response('x', { status: 200, headers: { 'Content-Type': type } }));
    assert.match(res.headers.get('content-security-policy'), /default-src 'self'/, path);
    assert.equal(res.headers.get('permissions-policy'), RESTRICTED, path);
    assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin', path);
  }
  const other = await runWithOrigin('/some-other-page', htmlResponse(200));
  assert.equal(other.headers.get('content-security-policy'), null);
  assert.equal(other.headers.get('permissions-policy'), null);
  assert.equal(other.headers.get('strict-transport-security'), 'max-age=63072000; includeSubDomains; preload');
  assert.equal(other.headers.get('x-frame-options'), 'DENY');
  assert.equal(other.headers.get('cross-origin-opener-policy'), 'same-origin');
});

test('origin 301/302/307/308 redirects (including www -> apex) get full security headers', async () => {
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(
    '<a href="https://verichar.net/does-not-exist-xyz">Moved Permanently</a>.\n',
    {
      status: 301,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        Location: 'https://verichar.net/does-not-exist-xyz',
      },
    },
  );
  try {
    const res = await worker.default.fetch(new Request('https://www.verichar.net/does-not-exist-xyz', { redirect: 'manual' }));
    assert.equal(res.status, 301);
    assert.equal(res.headers.get('location'), 'https://verichar.net/does-not-exist-xyz');
    assert.match(res.headers.get('content-security-policy'), /script-src 'self'; script-src-attr 'none'/);
    assert.doesNotMatch(res.headers.get('content-security-policy'), /challenges\.cloudflare\.com/);
    assert.equal(res.headers.get('permissions-policy'), RESTRICTED);
    assert.equal(res.headers.get('strict-transport-security'), 'max-age=63072000; includeSubDomains; preload');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
    assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('bodyless 302 redirect gets full security headers and 304 Not Modified is left unchanged', async () => {
  const r302 = await runWithOrigin('/moved', new Response(null, { status: 302, headers: { Location: 'https://verichar.net/' } }));
  assert.equal(r302.status, 302);
  assert.equal(r302.headers.get('location'), 'https://verichar.net/');
  assert.match(r302.headers.get('content-security-policy'), /script-src 'self'; script-src-attr 'none'/);
  assert.equal(r302.headers.get('permissions-policy'), RESTRICTED);
  assert.equal(r302.headers.get('strict-transport-security'), 'max-age=63072000; includeSubDomains; preload');
  assert.equal(r302.headers.get('cross-origin-opener-policy'), 'same-origin');

  const r304 = await runWithOrigin('/styles.css', new Response(null, { status: 304 }));
  assert.equal(r304.status, 304);
  assert.equal(r304.headers.get('content-security-policy'), null);
  assert.equal(r304.headers.get('strict-transport-security'), null);
  assert.equal(r304.headers.get('cross-origin-opener-policy'), null);

  const r301Index = await runWithOrigin('/index/', new Response(null, { status: 301, headers: { Location: 'https://verichar.net/' } }));
  assert.equal(r301Index.status, 301);
  assert.doesNotMatch(r301Index.headers.get('content-security-policy'), /challenges\.cloudflare\.com/);
});

test('percent-encoded /index/ and /verichar-whitepaper/ get CSP and Permissions-Policy', async () => {
  const idx = await runWithOrigin('/%69ndex/', htmlResponse(200));
  assert.equal(idx.status, 200);
  assert.match(idx.headers.get('content-security-policy'), /'sha256-D5IZ2\+Z1iNybkPfs6NjPBtEhYSStBx5PNjLUaK9azfA='/);
  assert.equal(idx.headers.get('permissions-policy'), RESTRICTED);

  const wp = await runWithOrigin('/%76erichar-whitepaper/', htmlResponse(200));
  assert.equal(wp.status, 200);
  assert.match(wp.headers.get('content-security-policy'), /script-src 'self'; script-src-attr 'none'/);
  assert.equal(wp.headers.get('permissions-policy'), RESTRICTED);

  for (const p of ['/index%2F', '/index%2f', '/%69ndex%2F', '/%2Findex/', '//index/']) {
    const res = await runWithOrigin(p, htmlResponse(200));
    assert.equal(res.status, 200, p);
    assert.match(res.headers.get('content-security-policy') || '', /'sha256-D5IZ2\+Z1iNybkPfs6NjPBtEhYSStBx5PNjLUaK9azfA='/, p);
    assert.equal(res.headers.get('permissions-policy'), RESTRICTED, p);
  }
  for (const p of ['/verichar-whitepaper%2F', '/%76erichar-whitepaper%2F', '/%2Fverichar-whitepaper/']) {
    const res = await runWithOrigin(p, htmlResponse(200));
    assert.equal(res.status, 200, p);
    assert.match(res.headers.get('content-security-policy') || '', /script-src 'self'; script-src-attr 'none'/, p);
    assert.equal(res.headers.get('permissions-policy'), RESTRICTED, p);
  }

  const bad = await runWithOrigin('/%ZZ', htmlResponse(404));
  assert.equal(bad.status, 404);
  assert.match(bad.headers.get('content-security-policy'), /script-src 'self'; script-src-attr 'none'/);
  assert.equal(bad.headers.get('permissions-policy'), RESTRICTED);
});

test('COOP: an origin Cross-Origin-Opener-Policy is kept as sent, never overridden', async () => {
  const res = await runWithOrigin('/charity.html', htmlResponse(200, { 'Cross-Origin-Opener-Policy': 'same-origin-allow-popups' }));
  assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin-allow-popups');
});

test('every response carries exactly one HSTS preload header, replacing the value Render sends', async () => {
  const PRELOAD = 'max-age=63072000; includeSubDomains; preload';
  const count = (res) => [...res.headers].filter(([name]) => name === 'strict-transport-security').length;
  const fromRender = await runWithOrigin('/', htmlResponse(200, { 'Strict-Transport-Security': 'max-age=31536000; includeSubDomains' }));
  assert.equal(fromRender.headers.get('strict-transport-security'), PRELOAD);
  assert.equal(count(fromRender), 1);
  const already = await runWithOrigin('/index/', htmlResponse(200, { 'Strict-Transport-Security': PRELOAD }));
  assert.equal(already.headers.get('strict-transport-security'), PRELOAD);
  assert.equal(count(already), 1);
  const missing = await runWithOrigin('/does-not-exist-xyz', htmlResponse(404));
  assert.equal(missing.headers.get('strict-transport-security'), PRELOAD);
  assert.equal(count(missing), 1);
  const { res: redirect } = await run('/charity.html%20');
  assert.equal(redirect.status, 308);
  assert.equal(redirect.headers.get('strict-transport-security'), PRELOAD);
  assert.equal(count(redirect), 1);
});

test('plain HTTP responses never carry HSTS; HTTPS responses keep exactly one preload header', async () => {
  const PRELOAD = 'max-age=63072000; includeSubDomains; preload';
  const HTTP = 'http://verichar.net';
  const hsts = (res) => [...res.headers].filter(([name]) => name === 'strict-transport-security');
  const html = (status, extra = {}) => new Response(status === 301 ? null : '<!doctype html><p>x</p>', {
    status, headers: { 'Content-Type': 'text/html; charset=utf-8', ...extra },
  });

  // The Worker passes the request through; Cloudflare answers plain HTTP with its redirect to HTTPS.
  const httpRedirect = await runWithOrigin('/', html(301, { Location: 'https://verichar.net/', 'Strict-Transport-Security': PRELOAD }), { origin: HTTP });
  assert.equal(httpRedirect.status, 301);
  assert.equal(httpRedirect.headers.get('location'), 'https://verichar.net/');
  assert.deepEqual(hsts(httpRedirect), [], 'no HSTS on the plain HTTP redirect');
  assert.equal(httpRedirect.headers.get('x-content-type-options'), 'nosniff', 'other headers unchanged');

  const httpPage = await runWithOrigin('/does-not-exist-xyz', html(404), { origin: HTTP });
  assert.deepEqual(hsts(httpPage), []);
  assert.match(httpPage.headers.get('content-security-policy'), /script-src 'self'/);

  // The Worker's own trailing-whitespace redirect.
  const { res: httpWs } = await run('/charity.html%20', { origin: HTTP });
  assert.equal(httpWs.status, 308);
  assert.equal(httpWs.headers.get('location'), 'http://verichar.net/charity.html');
  assert.deepEqual(hsts(httpWs), []);
  assert.equal(httpWs.headers.get('x-frame-options'), 'DENY');

  const httpsPage = await runWithOrigin('/', html(200));
  assert.deepEqual(hsts(httpsPage), [['strict-transport-security', PRELOAD]]);
  const { res: httpsWs } = await run('/charity.html%20');
  assert.deepEqual(hsts(httpsWs), [['strict-transport-security', PRELOAD]]);
});
