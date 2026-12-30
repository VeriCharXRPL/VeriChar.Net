'use strict';

// Add a passkey on the phone: the passkey sheet can send the app to the background, and unlocking on return
// refreshes a remembered session, which rotates its token. The registration challenge was issued to the token
// before the sheet opened, so finishing it with the rotated token of the SAME sign-in must still work.
// A different sign-in (another session family) of the same account must still be refused.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const partyKeys = require('../src/partyKeys');
const sec = require('../src/accountSecurity');
const { createSoftAuthenticator } = require('./helpers/softAuthenticator');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');

describe('Passkey registration survives a session token rotation within the same sign-in', () => {
  let server; let base; const clock = Date.parse('2026-12-30T02:00:00Z');
  const store = createMemoryAccountSecurityStore();
  const call = async (method, path, { body, token } = {}) => {
    const h = {};
    if (body !== undefined) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    let json = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, body: json };
  };
  async function signIn(wallet, role = 'vendor') {
    const ch = await call('POST', '/v1/account/signin/challenge', { body: { role, address: wallet.classicAddress } });
    const fin = await call('POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
    return fin.body.token;
  }
  async function fullSession() {
    const wallet = xrpl.Wallet.generate();
    let token = await signIn(wallet);
    const Vault = require('../src/keyVault');
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets('correct horse 42', kdf);
    const ps = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    assert.equal(ps.status, 200);
    if (ps.body.sessionToken) token = ps.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
    const cf = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, clock) } });
    assert.equal(cf.status, 200);
    if (cf.body.sessionToken) token = cf.body.sessionToken;
    return { token, wallet };
  }
  const refresh = async (token) => {
    const r = await call('POST', '/v1/account/session/refresh', { token, body: {} });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.equal(typeof r.body.sessionToken, 'string', 'refresh rotates the token');
    assert.notEqual(r.body.sessionToken, token);
    return r.body.sessionToken;
  };

  before(async () => {
    server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], rateLimiter: null, applicationDataKey: DATA_KEY,
      accountSecurityStore: store, now: () => clock, screeningGate: null,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
  });
  after(() => server.close());

  it('register/verify with the token rotated by an unlock refresh registers the passkey', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    const o = await call('POST', '/v1/account/security/webauthn/register/options', { token: s.token, body: {} });
    assert.equal(o.status, 200, JSON.stringify(o.body));
    const cred = a.register({ challenge: o.body.publicKey.challenge, publicKey: a.publicKeySpki, publicKeyAlgorithm: a.alg });
    // The phone unlocks after the passkey sheet closes: refresh rotates the token.
    const rotated = await refresh(s.token);
    const v = await call('POST', '/v1/account/security/webauthn/register/verify', { token: rotated, body: { challengeId: o.body.challengeId, credential: cred } });
    assert.equal(v.status, 201, JSON.stringify(v.body));
    const list = await call('GET', '/v1/account/security/webauthn/credentials', { token: v.body.sessionToken || rotated });
    assert.equal(list.status, 200, JSON.stringify(list.body));
    assert.equal(list.body.credentials.length, 1);
  });

  it('step-up/verify with the token rotated by an unlock refresh still confirms the passkey', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    let o = await call('POST', '/v1/account/security/webauthn/register/options', { token: s.token, body: {} });
    let v = await call('POST', '/v1/account/security/webauthn/register/verify', { token: s.token, body: { challengeId: o.body.challengeId, credential: a.register({ challenge: o.body.publicKey.challenge, publicKey: a.publicKeySpki, publicKeyAlgorithm: a.alg }) } });
    assert.equal(v.status, 201, JSON.stringify(v.body));
    let token = v.body.sessionToken || s.token;
    o = await call('POST', '/v1/account/security/webauthn/step-up/options', { token, body: {} });
    assert.equal(o.status, 200, JSON.stringify(o.body));
    const assertion = a.assert({ challenge: o.body.publicKey.challenge });
    token = await refresh(token);
    v = await call('POST', '/v1/account/security/webauthn/step-up/verify', { token, body: { challengeId: o.body.challengeId, credential: assertion } });
    assert.equal(v.status, 200, JSON.stringify(v.body));
    assert.equal(v.body.steppedUp, true);
  });

  it('a challenge issued to a different sign-in of the same account is still refused', async () => {
    const s = await fullSession();
    const a = createSoftAuthenticator();
    const o = await call('POST', '/v1/account/security/webauthn/register/options', { token: s.token, body: {} });
    assert.equal(o.status, 200);
    const cred = a.register({ challenge: o.body.publicKey.challenge, publicKey: a.publicKeySpki, publicKeyAlgorithm: a.alg });
    // A second, separate sign-in of the same wallet starts a new session family.
    let other = await signIn(s.wallet);
    const v = await call('POST', '/v1/account/security/webauthn/register/verify', { token: other, body: { challengeId: o.body.challengeId, credential: cred } });
    assert.notEqual(v.status, 201, 'another sign-in must not finish this challenge: ' + JSON.stringify(v.body));
  });
});
