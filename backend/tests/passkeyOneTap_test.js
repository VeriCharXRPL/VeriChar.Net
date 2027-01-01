'use strict';

// keyVault.js one-tap passkey flow (browser code run in Node with a mocked navigator.credentials backed by a
// software authenticator): ONE navigator.credentials.get() carries the server's challenge AND the PRF
// extension, opens the vault locally, and yields an assertion the server verifies. The PRF output never
// appears in what is sent. Plus static checks of account / vendor / charity wiring.

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const { randomBytes } = require('node:crypto');
const Vault = require('../src/keyVault');
const wa = require('../src/webauthn');
const { createSoftAuthenticator, sha256 } = require('./helpers/softAuthenticator');

const ACCOUNT = '0b7c5a52-6b7e-4c1d-9a51-0d2b6f7e8a90';
const PRF = new Uint8Array(32).fill(21);
const PRF_HEX = Buffer.from(PRF).toString('hex');
const config = wa.normalizeConfig({ rpId: 'verichar.net', origins: ['https://verichar.net'] });
const ab = (b64) => { const b = Buffer.from(b64, 'base64url'); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); };

describe('keyVault one-tap passkey step-up (single navigator.credentials.get)', () => {
  const auth = createSoftAuthenticator();
  const calls = { get: [], create: [] };
  let made; let record;
  const saved = {};
  before(async () => {
    saved.pkc = Object.getOwnPropertyDescriptor(globalThis, 'PublicKeyCredential');
    saved.creds = globalThis.navigator ? Object.getOwnPropertyDescriptor(globalThis.navigator, 'credentials') : undefined;
    globalThis.PublicKeyCredential = function PublicKeyCredential() {};
    const credentials = {
      async get(options) {
        calls.get.push(options);
        const challenge = Buffer.from(options.publicKey.challenge).toString('base64url');
        const j = auth.assert({ challenge });
        return { rawId: ab(j.id), type: 'public-key', response: { clientDataJSON: ab(j.response.clientDataJSON), authenticatorData: ab(j.response.authenticatorData), signature: ab(j.response.signature), userHandle: null },
          getClientExtensionResults: () => ({ prf: { results: { first: PRF.buffer.slice(0) } } }) };
      },
      async create(options) {
        calls.create.push(options);
        const challenge = Buffer.from(options.publicKey.challenge).toString('base64url');
        const j = auth.register({ challenge });
        return { rawId: ab(j.id), type: 'public-key', response: { clientDataJSON: ab(j.response.clientDataJSON), attestationObject: ab(j.response.attestationObject),
          getPublicKey: () => ab(auth.publicKeySpki), getPublicKeyAlgorithm: () => -7, getTransports: () => ['internal'] },
          getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: PRF.buffer.slice(0) } } }) };
      },
    };
    Object.defineProperty(globalThis.navigator, 'credentials', { value: credentials, configurable: true });
    made = await Vault.createVault({ passcode: 'correct horse 42', accountId: ACCOUNT });
  });
  after(() => {
    if (saved.pkc) Object.defineProperty(globalThis, 'PublicKeyCredential', saved.pkc); else delete globalThis.PublicKeyCredential;
    if (saved.creds) Object.defineProperty(globalThis.navigator, 'credentials', saved.creds); else delete globalThis.navigator.credentials;
  });

  it('registration: create() uses the server challenge + user handle, and the registration JSON verifies server-side without any PRF output', async () => {
    const c = randomBytes(32);
    const server = { challenge: c.toString('base64url'), rp: { id: 'verichar.net', name: 'VeriChar' }, user: { id: Buffer.alloc(16, 5).toString('base64url') }, excludeCredentials: [] };
    const pk = await Vault.registerPasskey({ rpId: 'verichar.net', userName: 'VeriChar vendor', server });
    assert.equal(calls.create.length, 1);
    assert.equal(Buffer.from(calls.create[0].publicKey.challenge).toString('base64url'), server.challenge);
    assert.equal(Buffer.from(calls.create[0].publicKey.user.id).toString('base64url'), server.user.id);
    assert.ok(calls.create[0].publicKey.extensions.prf, 'the same create() also asks for PRF');
    assert.equal(calls.get.length, 0, 'PRF came back on create: no second ceremony');
    assert.doesNotMatch(JSON.stringify(pk.registration), new RegExp(PRF_HEX + '|' + Buffer.from(PRF).toString('base64url')));
    assert.equal(Object.keys(pk.registration.response).includes('clientExtensionResults'), false);
    assert.ok(Vault.assertWebAuthnSafe({ challengeId: 'x', credential: pk.registration, label: 'Phone' }), 'the account page’s upload guard accepts it');
    assert.throws(() => Vault.assertWebAuthnSafe({ challengeId: 'x', credential: { ...pk.registration, response: { ...pk.registration.response, prfOutput: 'x' } } }), /refusing/);
    assert.throws(() => Vault.assertWebAuthnSafe({ challengeId: 'x', clientDataJSON: 'x', credential: pk.registration }), /refusing/);
    assert.throws(() => Vault.assertWebAuthnSafe({ challengeId: 'x', credential: { ...pk.registration, prfOutput: 'x' } }), /refusing/);
    const rec = wa.verifyRegistration(pk.registration, { challengeHash: sha256(c), config });
    assert.equal(rec.credentialId, auth.credentialId);
    record = await Vault.addPrfSlot(made.record, { dek: made.dek, payload: made.payload, prfOutput: pk.prfOutput, credentialId: pk.credentialId, prfSalt: pk.prfSalt, rpId: 'verichar.net', accountId: ACCOUNT });
    Vault.wipe(pk.prfOutput);
  });

  it('step-up: ONE get() with the server challenge AND PRF opens the vault and yields a server-verifiable assertion', async () => {
    calls.get.length = 0;
    const c = randomBytes(32);
    const server = { challenge: c.toString('base64url'), rpId: 'verichar.net', allowCredentials: [{ type: 'public-key', id: auth.credentialId }] };
    const out = await Vault.passkeyStepUp(record, { rpId: 'verichar.net', accountId: ACCOUNT, server });
    assert.equal(calls.get.length, 1, 'one biometric tap');
    const opts = calls.get[0].publicKey;
    assert.equal(Buffer.from(opts.challenge).toString('base64url'), server.challenge, 'the server challenge, not a local one');
    assert.ok(opts.extensions.prf.evalByCredential[auth.credentialId], 'and the PRF extension in the same call');
    assert.equal(opts.userVerification, 'required');
    assert.equal(out.payload.keys[0].keyId, made.record.publicKeys.keyId, 'vault opened locally');
    const sent = JSON.stringify(out.assertion);
    assert.doesNotMatch(sent, new RegExp(PRF_HEX + '|' + Buffer.from(PRF).toString('base64url')), 'no PRF output in what is sent');
    assert.deepEqual(Object.keys(out.assertion.response).sort(), ['authenticatorData', 'clientDataJSON', 'signature', 'userHandle']);
    const stored = { credentialId: auth.credentialId, publicKeySpki: auth.publicKeySpki, algorithm: -7, signCount: 0 };
    assert.ok(wa.verifyAssertion(out.assertion, { challengeHash: sha256(c), config, stored }).signCount > 0);
    Vault.wipe(out.dek);
  });

  it('falls back (no_server_passkey) when no vault passkey is registered with the server; never prompts', async () => {
    calls.get.length = 0;
    await assert.rejects(Vault.passkeyStepUp(record, { rpId: 'verichar.net', accountId: ACCOUNT, server: { challenge: 'AAAA', allowCredentials: [{ id: 'other' }] } }), /no_server_passkey/);
    assert.equal(calls.get.length, 0);
  });
});

describe('pages: one-tap step-up wiring (account, vendor, charity)', () => {
  const ROOT = path.join(__dirname, '..', '..');
  const read = (f) => fs.readFileSync(repoFile(f), 'utf8');
  const fnSource = (src, name) => {
    const start = src.indexOf('function ' + name + '(');
    assert.ok(start >= 0, name + ' exists');
    let depth = 0;
    for (let i = src.indexOf(') {', start) + 2; i < src.length; i += 1) {
      if (src[i] === '{') depth += 1;
      if (src[i] === '}') { depth -= 1; if (depth === 0) return src.slice(start, i + 1); }
    }
    throw new Error('unbalanced ' + name);
  };
  for (const page of ['vendor.html', 'charity.html']) {
    it(page + ': the passkey path asks the server for a challenge, taps once, and sends only the assertion', () => {
      const html = read(page);
      const f = fnSource(html, 'passkeyOneTap');
      assert.match(f, /acctPost\('\/v1\/account\/security\/webauthn\/step-up\/options', grant \? \{ grant \} : \{\}\)/);
      assert.match(f, /Vault\.passkeyStepUp\(/);
      assert.match(f, /acctPost\('\/v1\/account\/security\/webauthn\/step-up\/verify', \{ challengeId: o\.body\.challengeId, credential: r\.assertion, \.\.\.\(grant \? \{ grant \} : \{\}\) \}\)/);
      const sent = [...f.matchAll(/acctPost\(([^;]*)\);/g)].map((m) => m[1]);
      assert.equal(sent.length, 2);
      for (const b of sent) assert.doesNotMatch(b, /prf|dek|passcode|authVerifier|payload/i, 'nothing secret is sent');
      assert.match(f, /no_server_passkey/, 'falls back when the server has no passkey');
      const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map((m) => m[1]).filter((s) => s.trim() && !/^\s*\{/.test(s));
      for (const s of scripts) assert.doesNotThrow(() => new vm.Script(s));
    });
  }
  it('vendor freshVaultUnlock and charity openVault try the one tap first, then the old unlock', () => {
    assert.match(fnSource(read('vendor.html'), 'freshVaultUnlock'), /how === 'passkey'[\s\S]*passkeyOneTap\(v\.body\.vault, grant\)[\s\S]*Vault\.unlockWithPasskey/);
    assert.match(fnSource(read('charity.html'), 'openVault'), /serverStepUp && how === 'passkey'[\s\S]*passkeyOneTap\(v\.body\.vault, grant\)[\s\S]*Vault\.unlockWithPasskey/);
    assert.match(fnSource(read('charity.html'), 'stepUp'), /openVault\(how, passcode, \{ serverStepUp: true, grant \}\)/);
  });
  it('account: adding a passkey registers it with the server from the same create(); no PRF output is sent', () => {
    const js = read('assets/verichar-account.js');
    assert.match(js, /\/v1\/account\/security\/webauthn\/register\/options/);
    assert.match(js, /if \(path\.indexOf\('\/v1\/account\/security\/webauthn\/'\) === 0\) Vault\.assertWebAuthnSafe\(body\);[^\n]*\n\s*else Vault\.assertServerSafe\(body\);/);
    assert.match(js, /Vault\.registerPasskey\(\{ rpId: RP_ID, userName: [^}]*server: server && server\.publicKey \}\)/);
    assert.match(js, /\/v1\/account\/security\/webauthn\/register\/verify', \{ method: 'POST', body: \{ challengeId: server\.challengeId, credential: pk\.registration/);
    assert.doesNotThrow(() => new vm.Script(js));
    assert.match(read('account.html'), /id="passkeyPass"/);
  });
});
