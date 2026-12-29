'use strict';

/** Test helper: drive the Account API over HTTP to a FULL session (wallet sign-in, passcode, TOTP). */

const partyKeys = require('../../src/partyKeys');
const sec = require('../../src/accountSecurity');
const Vault = require('../../src/keyVault');

async function jsonCall(base, method, path, { body, token, headers = {} } = {}) {
  const h = { ...headers };
  if (body !== undefined) h['content-type'] = 'application/json';
  if (token) h.authorization = 'Bearer ' + token;
  const res = await fetch(base + path, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  let json = null; try { json = await res.json(); } catch { json = null; }
  return { status: res.status, body: json };
}

async function walletSession(base, role, wallet) {
  const ch = await jsonCall(base, 'POST', '/v1/account/signin/challenge', { body: { role, address: wallet.classicAddress } });
  if (ch.status !== 201) throw new Error('challenge ' + JSON.stringify(ch.body));
  const fin = await jsonCall(base, 'POST', '/v1/account/signin/finish', { body: { challengeId: ch.body.challengeId, ...partyKeys.signStatement(ch.body.statement, wallet) } });
  if (fin.status !== 201) throw new Error('finish ' + JSON.stringify(fin.body));
  return fin.body;
}

/** Returns { token, account, totpSecret, recoveryCodes, authVerifier, kdf }. */
async function fullSession(base, role, wallet, nowMs, passcode = 'correct horse 42') {
  const s = await walletSession(base, role, wallet);
  const kdf = Vault.newKdf();
  const { authVerifier } = await Vault.deriveSecrets(passcode, kdf);
  let token = s.token;
  const p = await jsonCall(base, 'POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
  if (p.status !== 200) throw new Error('passcode ' + JSON.stringify(p.body));
  if (p.body && p.body.sessionToken) token = p.body.sessionToken;
  const en = await jsonCall(base, 'POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
  const ok = await jsonCall(base, 'POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, nowMs()) } });
  if (ok.status !== 200) throw new Error('totp ' + JSON.stringify(ok.body));
  if (ok.body && ok.body.sessionToken) token = ok.body.sessionToken;
  return { token, account: s.account, totpSecret: en.body.secret, recoveryCodes: ok.body.recoveryCodes, authVerifier, kdf };
}

module.exports = { jsonCall, walletSession, fullSession };
