/**
 * Regression tests for Group 4 security hardening:
 *   - W-1: Charity portal HttpOnly Secure SameSite=Strict cookie + CSRF protection + no token in sessionStorage
 *   - W-2: Reviewer token kept in memory only in web/review.html (never written to sessionStorage)
 *   - W-3: Xaman requestSecrets moved out of localStorage in web/charity.html & web/vendor.html
 *   - C-6: keyVault prfKek rejects missing/short/malformed prfSalt (backend & mobile byte-identical)
 *   - donate.html: explorerHref fails closed to '' on non-allowlisted URLs
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { randomBytes } = require('node:crypto');

const keyVault = require('../src/keyVault');
const charityPortal = require('../src/charityPortal');
const { createCharityPortalRoutes } = require('../src/charityPortalApi');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryApplicationStore } = { createMemoryApplicationStore: require('../src/applicationStore').createMemoryStore || (() => { const m = new Map(); return { async save(a) { m.set(a.id, a); }, async get(id) { return m.get(id) || null; }, async list() { return [...m.values()]; } }; }) };
const { encryptPrivateData } = require('../src/applicationData');

const REPO_ROOT = path.resolve(__dirname, '..', '..');

// ---- C-6: keyVault prfKek salt validation + backend/mobile parity ----
test('C-6: backend and mobile keyVault.js remain byte-identical', () => {
  const a = fs.readFileSync(path.join(REPO_ROOT, 'backend/src/keyVault.js'), 'utf8');
  const b = fs.readFileSync(path.join(REPO_ROOT, 'mobile/src/crypto/shared/keyVault.js'), 'utf8');
  assert.equal(a, b);
});

test('C-6: keyVault addPrfSlot rejects empty, short, and non-32-byte prfSalt', async () => {
  const { record, dek, payload } = await keyVault.createVault({
    passcode: 'correct horse battery staple',
    accountId: 'acc_test_1',
  });
  const prfOutput = randomBytes(32);
  for (const badSalt of [null, undefined, '', new Uint8Array(0), new Uint8Array(16), new Uint8Array(31), new Uint8Array(33), 'AAAA']) {
    await assert.rejects(
      () => keyVault.addPrfSlot(record, {
        dek,
        payload,
        prfOutput,
        credentialId: 'cred_1',
        prfSalt: badSalt,
        rpId: 'verichar.net',
        accountId: 'acc_test_1',
      }),
      /prf_salt_invalid/
    );
  }
  // Valid 32-byte salt succeeds
  const updated = await keyVault.addPrfSlot(record, {
    dek,
    payload,
    prfOutput,
    credentialId: 'cred_1',
    prfSalt: randomBytes(32),
    rpId: 'verichar.net',
    accountId: 'acc_test_1',
  });
  assert.equal(updated.slots.some((s) => s.kind === 'webauthn_prf'), true);
});

// ---- W-1: Charity portal HttpOnly cookie + CSRF enforcement ----
test('W-1: charityPortal sets __Host- HttpOnly Secure SameSite=Strict cookie on HTTPS and enforces CSRF on writes', async () => {
  const dataKey = randomBytes(32);
  const linkKey = randomBytes(32);
  const appStore = createMemoryApplicationStore();
  const portalStore = createMemoryCharityPortalStore();
  const addr = 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh';
  const ein = '12-3456789';
  const email = 'director@charity.org';

  await appStore.save({
    id: 'app_1',
    kind: 'charity',
    status: 'verified',
    organizationName: 'Test Charity',
    website: 'https://charity.org',
    ...(() => { const enc = encryptPrivateData({ taxId: ein, xrplAccount: addr, contactEmail: email, address: '123 Main St' }, dataKey, { id: 'app_1', kind: 'charity' }); return { private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag }; })(),
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  });

  const token = charityPortal.createSessionToken();
  await portalStore.createSession({
    tokenHash: charityPortal.hashSessionToken(token),
    applicationId: 'app_1',
    address: addr,
    expiresAt: new Date(Date.now() + 3600_000).toISOString(),
    authMethod: 'wallet',
  });

  const sendJson = (res, status, body) => {
    res.statusCode = status;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify(body));
  };
  const methodNotAllowed = (res, allow) => {
    res.statusCode = 405;
    res.setHeader('Allow', allow);
    res.end(JSON.stringify({ error: 'method_not_allowed' }));
  };
  const routes = createCharityPortalRoutes({
    portalStore,
    applicationStore: { getForReview: (id) => appStore.get(id) },
    resolveCharity: (id) => appStore.get(id),
    applicationDataKey: dataKey.toString('hex'),
    now: () => Date.now(),
    production: true,
    corsOrigins: ['https://verichar.net'],
    sendJson,
    readBody: async () => ({}),
  });

  const server = http.createServer((req, res) => {
    routes(req, res, new URL(req.url, 'http://localhost'))
      .then((handled) => { if (!handled) { res.statusCode = 404; res.end(); } });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = 'http://127.0.0.1:' + server.address().port;

  try {
    // 1. Cookie works on GET without CSRF header
    const getRes = await fetch(base + '/v1/charity/session', {
      headers: {
        cookie: '__Host-vc_charity_session=' + token,
        'x-forwarded-proto': 'https',
      },
    });
    assert.equal(getRes.status, 200);

    // 2. Cookie on POST without x-verichar-csrf -> 403 csrf_check_failed
    const noCsrf = await fetch(base + '/v1/charity/session/logout', {
      method: 'POST',
      headers: {
        cookie: '__Host-vc_charity_session=' + token,
        origin: 'https://verichar.net',
        'x-forwarded-proto': 'https',
      },
    });
    assert.equal(noCsrf.status, 403);
    assert.equal((await noCsrf.json()).error, 'csrf_check_failed');

    // 3. Cookie on POST with wrong origin -> 403 csrf_check_failed
    const badOrigin = await fetch(base + '/v1/charity/session/logout', {
      method: 'POST',
      headers: {
        cookie: '__Host-vc_charity_session=' + token,
        'x-verichar-csrf': '1',
        origin: 'https://evil.example',
        'x-forwarded-proto': 'https',
      },
    });
    assert.equal(badOrigin.status, 403);
    assert.equal((await badOrigin.json()).error, 'csrf_check_failed');

    // 4. Bearer header still works for mobile/API callers without CSRF header
    const bearerGet = await fetch(base + '/v1/charity/session', {
      headers: { authorization: 'Bearer ' + token },
    });
    assert.equal(bearerGet.status, 200);

    // 5. Cookie on POST with x-verichar-csrf + allowed origin succeeds and clears cookie
    const logoutOk = await fetch(base + '/v1/charity/session/logout', {
      method: 'POST',
      headers: {
        cookie: '__Host-vc_charity_session=' + token,
        'x-verichar-csrf': '1',
        origin: 'https://verichar.net',
        'x-forwarded-proto': 'https',
      },
    });
    assert.equal(logoutOk.status, 200);
    const setCookie = logoutOk.headers.get('set-cookie') || '';
    assert.match(setCookie, /__Host-vc_charity_session=;/);
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /Secure/);
    assert.match(setCookie, /SameSite=Strict/);
    assert.match(setCookie, /Max-Age=0/);
  } finally {
    server.closeAllConnections(); await new Promise((r) => server.close(r));
  }
});

test('W-1: web/charity.html never persists bearer token to sessionStorage or sends Authorization header', () => {
  const html = fs.readFileSync(path.join(REPO_ROOT, 'web/charity.html'), 'utf8');
  assert.doesNotMatch(html, /headers\.authorization\s*=\s*'Bearer '\s*\+\s*session\.token/);
  assert.doesNotMatch(html, /authorization:\s*'Bearer '\s*\+\s*session\.token/);
  assert.doesNotMatch(html, /saveSession\(\{\s*token:\s*body\.session\.token/);
});

// ---- W-2: web/review.html keeps reviewer token in memory only ----
test('W-2: web/review.html never writes reviewer token to sessionStorage or localStorage', () => {
  const html = fs.readFileSync(path.join(REPO_ROOT, 'web/review.html'), 'utf8');
  assert.doesNotMatch(html, /sessionStorage\.setItem/);
  assert.doesNotMatch(html, /localStorage\.setItem/);
});

// ---- W-3: Xaman requestSecrets moved out of localStorage ----
test('W-3: web/charity.html and web/vendor.html never store Xaman secrets in localStorage or vendor sessionStorage', async () => {
  const charityHtml = fs.readFileSync(path.join(REPO_ROOT, 'web/charity.html'), 'utf8');
  const vendorHtml = fs.readFileSync(path.join(REPO_ROOT, 'web/vendor.html'), 'utf8');
  assert.doesNotMatch(charityHtml, /localStorage\.setItem\(\s*(XAMAN_KEY|DECISION_KEY|CKEY_SIGN)/);
  assert.doesNotMatch(vendorHtml, /localStorage\.setItem\(\s*(KEY_SIGN|SIGN_KEY)/);
  // W-3: execute the real vendor page code and inspect what reaches sessionStorage.
  const storage = new Map();
  const sessionStorage = {
    getItem: (k) => (storage.has(k) ? storage.get(k) : null),
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  };
  const localStorage = { removeItem() {} };
  const saveStart = vendorHtml.indexOf('    const { requestSecret: _proofSecret, ...storedP } = p;');
  const saveEnd = vendorHtml.indexOf('    showSign(p);', saveStart);
  assert.ok(saveStart > 0 && saveEnd > saveStart);
  const readLine = vendorHtml.split('\n').find((line) => line.includes('const readSign ='));
  assert.ok(readLine);
  const secret = 'd'.repeat(64);
  const proof = { needId: 'need', requestId: 'request', requestSecret: secret, expiresAt: new Date(Date.now() + 60000).toISOString() };
  const page = new Function('p', 'sessionStorage', 'localStorage', 'SIGN_KEY',
    vendorHtml.slice(saveStart, saveEnd) + readLine + '; return { readSign };')(proof, sessionStorage, localStorage, 'proof');
  const saved = JSON.parse(sessionStorage.getItem('proof'));
  assert.equal(Object.hasOwn(saved, 'requestSecret'), false);
  assert.equal(saved.requestId, 'request');
  assert.ok(!sessionStorage.getItem('proof').includes(secret));
  assert.equal(proof.requestSecret, secret, 'the in-memory proof is unchanged');

  // A value saved by an older version of the page loses its secret when it is read.
  sessionStorage.setItem('proof', JSON.stringify(proof));
  assert.equal(Object.hasOwn(page.readSign(), 'requestSecret'), false);
  assert.ok(!sessionStorage.getItem('proof').includes(secret));

  const writes = vendorHtml.split('\n').filter((line) => line.includes('sessionStorage.setItem(SIGN_KEY'));
  assert.equal(writes.length, 3);
  assert.ok(writes.includes('    sessionStorage.setItem(SIGN_KEY, JSON.stringify(storedP));'));
  assert.ok(writes.includes('        try { sessionStorage.setItem(SIGN_KEY, JSON.stringify(p)); } catch (e) { /* ignore */ }'));
  assert.ok(writes.includes(readLine));
  assert.ok(readLine.indexOf('delete p.requestSecret') < readLine.indexOf('return p;'));

  const finishStart = vendorHtml.indexOf('  let finishingProof = false;');
  const finishEnd = vendorHtml.indexOf('  // ---------- hub shell:', finishStart);
  assert.ok(finishStart > 0 && finishEnd > finishStart);
  // Finish from the stored proof uses the HttpOnly cookie; cancelled and expired requests stop.
  for (const [status, error] of [[409, 'signature_declined'], [409, 'signature_expired'], [410, 'signature_request_expired'], [409, 'signature_request_used']]) {
    sessionStorage.setItem('proof', JSON.stringify(saved));
    const calls = [];
    const messages = [];
    const finish = new Function('api', 'readSign', '$', 'showMsg', 'ERRORS', 'errorText', 'sessionStorage', 'SIGN_KEY',
      vendorHtml.slice(finishStart, finishEnd) + '; return finish;')(
      async (url, opts) => { calls.push({ url, opts }); return { ok: false, status, body: { error } }; },
      page.readSign, () => null, (el, kind, text) => messages.push(text), {}, (body) => body.error, sessionStorage, 'proof');
    await finish(false, { auto: true, attempts: 4 });
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0].opts.body, {});
    assert.deepEqual(messages, [error]);
    assert.equal(sessionStorage.getItem('proof'), null);
  }
});


// ---- donate.html explorerHref fails closed ----
test('donate.html: explorerHref fails closed to empty string on non-XRPL or javascript: URLs', () => {
  const html = fs.readFileSync(path.join(REPO_ROOT, 'web/donate.html'), 'utf8');
  const m = /function explorerHref\(url\)\s*\{[\s\S]*?\n  \}/.exec(html);
  assert.ok(m, 'explorerHref function must exist');
  const fn = new Function('isMainnet', m[0] + '; return explorerHref;')(() => false);
  assert.equal(fn('javascript:alert(1)'), '');
  assert.equal(fn('https://evil.example/tx/123'), '');
  assert.equal(fn('http://testnet.xrpl.org/transactions/abc'), '');
  assert.equal(fn('https://testnet.xrpl.org/transactions/abc'), 'https://testnet.xrpl.org/transactions/abc');
});
