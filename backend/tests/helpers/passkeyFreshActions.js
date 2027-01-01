'use strict';
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { it } = require('node:test');
const Vault = require('../../src/keyVault');
const partyKeys = require('../../src/partyKeys');
const sec = require('../../src/accountSecurity');
const { createApiServer } = require('../../src/api');
const { createMemoryAccountSecurityStore } = require('../../src/accountSecurityStore');
const { createSoftAuthenticator, FLAGS } = require('./softAuthenticator');
const { locationBody } = require('./locationFixture');
const { repoFile } = require('./repoFile');

const PRF = new Uint8Array(32).fill(17);
const ab = (b64) => { const b = Buffer.from(b64, 'base64url'); return b.buffer.slice(b.byteOffset, b.byteOffset + b.length); };

function block(src, marker) {
  const start = src.indexOf(marker);
  assert.ok(start >= 0, marker);
  const open = marker.endsWith('{') ? start + marker.length - 1 : src.indexOf(') {', start) + 2;
  let depth = 0;
  for (let i = open; i < src.length; i += 1) {
    if (src[i] === '{') depth += 1;
    else if (src[i] === '}') { depth -= 1; if (depth === 0) return src.slice(start, i + 1); }
  }
  throw new Error('unbalanced ' + marker);
}

function registerFreshActionTests(env) {
  async function scenario(action, client = 'web') {
    const { charity, vendor, xaman, backend, ledger } = env;
    const charityAction = action === 'delivery';
    const wallet = charityAction ? charity : vendor;
    const role = charityAction ? 'charity' : 'vendor';
    const gift = await env.fundedGift(env.sequence());
    const proof = charityAction ? await env.provenProof(gift.escrow.id) : null;
    const accounts = createMemoryAccountSecurityStore();
    const server = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: backend.applicationStore, applicationDataKey: env.DATA_KEY,
      verifyApplication: async () => true, walletProofNonces: backend.walletProofNonces, charityPortalStore: backend.charityPortalStore,
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => backend.applicationStore.getForReview(id),
      xamanClient: xaman, emailSender: { name: 'test', send: async () => {} }, verifyEmailChallenge: async () => true,
      portalUrl: 'https://verichar.net/charity', now: env.now, codeHash: env.codeHash, vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore, deliveryLedger: ledger, accountSecurityStore: accounts, accountSecurityEnforced: true, screeningGate: null,
      webauthnConfig: { rpId: 'verichar.net', origins: ['https://verichar.net'] },
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const base = 'http://127.0.0.1:' + server.address().port;
    const key = createSoftAuthenticator();
    const events = [];
    let token = null;
    let accountId = null;
    let userId = null;
    const originalCreate = xaman.createPayload;
    const originalSignIn = xaman.createSignIn;

    async function request(method, path, body, extra = {}) {
      const headers = { ...extra };
      if (body !== undefined) headers['content-type'] = 'application/json';
      if (token) {
        headers[path.startsWith('/v1/account') ? 'authorization' : 'x-verichar-account-session'] =
          path.startsWith('/v1/account') ? 'Bearer ' + token : token;
      }
      const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
      const result = { ok: res.ok, status: res.status, body: await res.json() };
      if (res.ok && result.body && result.body.sessionToken) token = result.body.sessionToken;
      return result;
    }
    const account = (method, path, body) => request(method, path, body);
    const ok = (r) => { assert.ok(r.ok, JSON.stringify(r.body)); return r.body; };

    const savedPkc = Object.getOwnPropertyDescriptor(globalThis, 'PublicKeyCredential');
    const savedCreds = Object.getOwnPropertyDescriptor(globalThis.navigator, 'credentials');
    let cancel = false;
    globalThis.PublicKeyCredential = function PublicKeyCredential() {};
    Object.defineProperty(globalThis.navigator, 'credentials', { configurable: true, value: {
      async get(options) {
        if (cancel) { cancel = false; events.push('cancel'); throw Object.assign(new Error('cancelled'), { name: 'NotAllowedError' }); }
        events.push('fingerprint');
        assert.equal(options.publicKey.userVerification, 'required');
        const j = key.assert({ challenge: Buffer.from(options.publicKey.challenge).toString('base64url') });
        return {
          id: j.id, rawId: ab(j.id), type: 'public-key',
          response: { clientDataJSON: ab(j.response.clientDataJSON), authenticatorData: ab(j.response.authenticatorData), signature: ab(j.response.signature), userHandle: null },
          getClientExtensionResults: () => ({ prf: { results: { first: PRF.buffer.slice(0) } } }),
        };
      },
    } });

    try {
      const ch = ok(await account('POST', '/v1/account/signin/challenge', { role, address: wallet.classicAddress }));
      const fin = ok(await account('POST', '/v1/account/signin/finish', { challengeId: ch.challengeId, ...partyKeys.signStatement(ch.statement, wallet) }));
      token = fin.token;
      const kdf = Vault.newKdf();
      const { authVerifier } = await Vault.deriveSecrets('passkey action 42', kdf);
      ok(await account('POST', '/v1/account/passcode', { authVerifier, kdf }));
      const en = ok(await account('POST', '/v1/account/2fa/totp/enroll', {}));
      ok(await account('POST', '/v1/account/2fa/totp/confirm', { code: sec.totpCode(en.secret, env.now()) }));
      const reg = ok(await account('POST', '/v1/account/security/webauthn/register/options', {}));
      userId = reg.publicKey.user.id;
      ok(await account('POST', '/v1/account/security/webauthn/register/verify', {
        challengeId: reg.challengeId, credential: key.register({ challenge: reg.publicKey.challenge }),
      }));
      const initial = await accounts.getSession(createHash('sha256').update(token).digest('hex'));
      accountId = initial.accountId;
      const made = await Vault.createVault({ passcode: 'passkey action 42', accountId, kdf });
      const prf = await Vault.addPrfSlot(made.record, {
        dek: made.dek, payload: made.payload, prfOutput: PRF, credentialId: key.credentialId,
        prfSalt: Buffer.alloc(32, 3).toString('base64url'), rpId: 'verichar.net', accountId,
      });
      const kit = await Vault.addRecoverySlot(prf, { dek: made.dek, payload: made.payload, accountId });
      const removed = await Vault.removePasscodeSlot(kit.record, { dek: made.dek, payload: made.payload, accountId });
      const record = await Vault.sealAsNewVault(removed, { dek: made.dek, payload: made.payload, accountId });
      const saved = await accounts.putVault(accountId, record, { expectedVersion: null }, env.now());
      assert.ok(!saved.conflict, JSON.stringify(saved));
      Vault.wipe(made.dek);

      token = null;
      const loginClient = client === 'web' ? {} : { client };
      const lo = ok(await account('POST', '/v1/account/security/webauthn/signin/options', {}));
      const loginAssertion = key.assert({ challenge: lo.publicKey.challenge });
      loginAssertion.response.userHandle = userId;
      const login = ok(await account('POST', '/v1/account/security/webauthn/signin/verify', { challengeId: lo.challengeId, credential: loginAssertion }));
      token = login.token;

      const act = () => {
        if (charityAction) {
          return request('POST', '/v1/charity/deliveries/' + proof.id + '/decision',
            { decision: 'confirm', location: locationBody(env.now()), ...loginClient },
            { authorization: 'Bearer ' + env.walletToken() });
        }
        if (action === 'vault') return account('GET', '/v1/account/vault');
        return request('POST', '/v1/deliveries/escrows/' + gift.escrow.id + '/proofs',
          { evidence: env.evidenceFor(gift.escrow.id), deliveredAt: new Date(env.now() - 3600000).toISOString(), location: locationBody(env.now()), ...loginClient });
      };

      // Immediately after signing in, the server itself refuses the action.
      const beforeXaman = xaman.created.length;
      const refused = await act();
      assert.equal(refused.status, 403, JSON.stringify(refused.body));
      assert.equal(refused.body.error, 'step_up_required');
      assert.equal(login.session.stepUpFresh, false);
      assert.equal(xaman.created.length, beforeXaman);
      if (action === 'vault') {
        assert.equal(refused.body.vault, undefined);
        const meta = ok(await account('GET', '/v1/account/vault?metadata=1'));
        assert.equal(meta.vault.ciphertext, undefined);
        for (const slot of meta.vault.slots) {
          assert.equal(slot.wrapped, undefined);
          assert.equal(slot.wrappedKey, undefined);
          assert.equal(slot.tag, undefined);
        }
      }

      // An assertion without user verification cannot authorize the action.
      const unverified = ok(await account('POST', '/v1/account/security/webauthn/step-up/options', {}));
      const bad = await account('POST', '/v1/account/security/webauthn/step-up/verify', {
        challengeId: unverified.challengeId, includeVault: true,
        credential: key.assert({ challenge: unverified.publicKey.challenge, flags: FLAGS.UP }),
      });
      assert.equal(bad.ok, false);
      assert.equal(bad.body.vault, undefined);
      assert.equal((await act()).status, 403);

      if (client !== 'web') {
        const o = ok(await account('POST', '/v1/account/security/webauthn/step-up/options', {}));
        events.push('fingerprint');
        const v = ok(await account('POST', '/v1/account/security/webauthn/step-up/verify', {
          challengeId: o.challengeId, credential: key.assert({ challenge: o.publicKey.challenge }), includeVault: true,
        }));
        assert.deepEqual(v.vault, record);
        events.length = 0;
        // The same verified step-up must cover the next request without another prompt.
        const started = await act();
        assert.equal(started.status, 201, JSON.stringify(started.body));
        const url = xaman.last().body.options.return_url;
        const scheme = client === 'veripro-mobile' ? 'veripro' : 'verichar';
        assert.deepEqual(url, { app: scheme + '://xaman/return?k=' + (charityAction ? 'decision' : 'proof') + '&r=' + started.body.requestId });
        xaman.sign(xaman.last().uuid, wallet);
        const finishPath = (charityAction ? '/v1/charity/deliveries/signatures/' : '/v1/deliveries/signatures/') + started.body.requestId + '/finish';
        const done = await request('POST', finishPath, { requestSecret: started.body.requestSecret },
          charityAction ? { authorization: 'Bearer ' + env.walletToken() } : {});
        assert.equal(done.status, 200, JSON.stringify(done.body));
        assert.deepEqual(events, [], 'returning from Xaman does not ask for another fingerprint');
        if (!charityAction) {
          const replay = await request('POST', '/v1/deliveries/escrows/' + gift.escrow.id + '/proofs',
            { evidence: env.evidenceFor(gift.escrow.id + '2'), deliveredAt: new Date(env.now() - 3600000).toISOString(), location: locationBody(env.now()) });
          assert.equal(replay.status, 403);
          assert.equal(replay.body.error, 'step_up_required');
        }
        return;
      }

      const timers = new Set();
      const elements = new Map();
      const messages = [];
      const makeEl = () => {
        const children = new Map();
        return {
          value: '', innerHTML: '', hidden: false, disabled: false, checked: true, dataset: {},
          classList: { add() {}, remove() {} }, listeners: {},
          addEventListener(type, fn) { this.listeners[type] = fn; },
          setAttribute() {}, focus() {},
          querySelector(sel) { if (!children.has(sel)) children.set(sel, makeEl()); return children.get(sel); },
        };
      };
      const $ = (sel) => { if (!elements.has(sel)) elements.set(sel, makeEl()); return elements.get(sel); };

      let signing = null;
      const ctx = {
        Vault, $, PASSKEY_RP_ID: 'verichar.net', VAULT_ENDED: 'ended',
        vaultInfo: { account: { id: accountId }, vault: { passkeys: 1 } },
        accountSessionInfo: () => ({ expiresAt: new Date(Date.now() + 3600000).toISOString() }),
        acctGet: (p) => account('GET', p),
        acctPost: async (p, b) => {
          const r = await account('POST', p, b);
          if (p.endsWith('/step-up/verify') && r.ok) events.push('verified');
          return r;
        },
        api: async (p, o) => charityAction
          ? request(o.method, p, o.body, { authorization: 'Bearer ' + env.walletToken() })
          : request(o.method, p, o.body),
        vaultState: async () => 'locked', lockVault() {}, renderVault() {}, focusVault() {}, onVaultChange() {},
        showMsg: (_el, kind, text) => { messages.push({ kind, text }); },
        toast() {}, errorText: (b) => JSON.stringify(b), ERRORS: {}, GEO_ERRORS: {},
        recoveryKeyInput: () => '', vaultNote: null,
        setTimeout: (fn, ms) => { const t = setTimeout(fn, ms); timers.add(t); return t; },
        clearTimeout,
        reCheck: async () => { throw new Error('unexpected fallback: ' + JSON.stringify(messages)); },
        consentAt: {}, receiptPhotos: {}, geoChecks: {},
        geoPermission: async () => 'granted', enableSlide() {}, resetSlide() {}, slideEl: () => null,
        setSlide() {}, livePosition: async () => locationBody(env.now()), locationBlock: () => locationBody(env.now()),
        giftFor: () => [null, { proof }], DECISION_KEY: 'decision', SIGN_KEY: 'sign',
        sessionStorage: { setItem() {}, removeItem() {} }, localStorage: { removeItem() {} },
        showSignBox: (_box, d) => { signing = d; events.push('show Xaman'); },
        showSign: (p) => { signing = p; events.push('show Xaman'); },
        view: { gifts: [{ escrow: gift.escrow }] },
        files: env.evidenceFor(gift.escrow.id), dropoffMissing: () => [], renderDropoff() {},
        livePhoto: { sha256: 'ab'.repeat(32), metaSha256: locationBody(env.now()).photoMetadataSha256 },
        liveGps: locationBody(env.now()).gps, GEO_CONSENT: 'test', needId: gift.need.id,
        crypto: globalThis.crypto, TextEncoder, navigator: globalThis.navigator, Array, Uint8Array, Date,
      };
      ctx.consentAt.g = new Date(env.now()).toISOString();
      ctx.receiptPhotos.g = true;
      const charityPage = action === 'delivery' || action === 'vault';
      const src = fs.readFileSync(repoFile(charityPage ? 'charity.html' : 'vendor.html'), 'utf8');
      const names = charityPage
        ? ['openVault', 'passkeyOneTap', 'stepUpFresh', 'stepUp', 'slideComplete', 'startDecision']
        : ['freshVaultUnlock', 'passkeyOneTap', 'stepUpFresh'];
      // The vault test also exercises the vendor page's standalone unlock.
      const load = (source, context, list, extra = '') => {
        const code = list.map((n) => {
          const asyncMarker = 'async function ' + n + '(';
          return block(source, source.includes(asyncMarker) ? asyncMarker : 'function ' + n + '(');
        }).join('\n');
        vm.createContext(context);
        vm.runInContext('let vaultOpen = null; let vaultLockTimer = null;\n' + code + '\n' + extra +
          '\nthis.loaded = { ' + list.join(', ') + ' }; this.state = () => vaultOpen;', context);
      };
      load(src, ctx, names);

      const watch = (name) => {
        xaman[name] = async function (...args) {
          events.push('Xaman request');
          return (name === 'createPayload' ? originalCreate : originalSignIn).apply(xaman, args);
        };
      };
      watch('createPayload'); watch('createSignIn');

      let perform;
      let unlockVendor;
      if (action === 'delivery') {
        perform = () => ctx.loaded.slideComplete(Object.assign(makeEl(), { dataset: { slide: 'g' } }));
      } else if (action === 'vault') {
        perform = () => ctx.loaded.openVault('passkey', '');
        const vendorCtx = { ...ctx, vaultNote: null };
        load(fs.readFileSync(repoFile('vendor.html'), 'utf8'), vendorCtx, ['unlockVault']);
        unlockVendor = () => vendorCtx.loaded.unlockVault('passkey');
      } else {
        const body = locationBody(env.now());
        // The page compares the form date with the browser's real clock.
        $('#deliveredAt').value = new Date(Date.now() - 3600000).toISOString();
        const vendorApi = ctx.api;
        ctx.api = (p, o) => vendorApi(p, { ...o, body: { ...o.body, location: body } });
        const handler = block(src, "$('#signProof').addEventListener('click', async () => {") + ');';
        // The extracted web handler uses its own Date; keep it in the VM context.
        vm.runInContext(handler, ctx);
        perform = () => $('#signProof').listeners.click();
      }

      cancel = true;
      let cancelled = perform();
      if (action === 'delivery' || action === 'proof') {
        const box = action === 'delivery' ? $('#g-stepup') : $('#proofStep');
        for (let i = 0; i < 200 && !messages.some((m) => m.kind === 'err'); i += 1) await new Promise((r) => setTimeout(r, 10));
        assert.ok(messages.some((m) => m.kind === 'err'), JSON.stringify(messages));
        assert.equal(ctx.state(), null);
        const cancelButton = box.querySelector(action === 'delivery' ? '[data-stepcancel]' : '[data-pfcancel]');
        for (let i = 0; i < 500 && !cancelButton.listeners.click; i += 1) await new Promise((r) => setTimeout(r, 10));
        cancelButton.listeners.click();
      }
      await cancelled;
      assert.equal(ctx.state(), null);
      assert.equal(xaman.created.length, beforeXaman);
      assert.equal((await act()).status, 403);

      messages.length = 0;
      events.length = 0;
      const running = perform();
      await Promise.race([
        running,
        new Promise((_, reject) => { const t = setTimeout(() => { const box = action === 'delivery' ? $('#g-stepup') : $('#proofStep');
          const c = box.querySelector(action === 'delivery' ? '[data-stepcancel]' : '[data-pfcancel]');
          if (c.listeners.click && action !== 'vault') c.listeners.click();
          reject(new Error('action did not finish: ' + JSON.stringify({ messages, events }))); }, 5000); t.unref(); }),
      ]);
      assert.ok(ctx.state(), JSON.stringify({ messages, events }));
      if (action === 'vault') {
        assert.deepEqual(events, ['fingerprint', 'verified']);
        assert.equal(xaman.created.length, beforeXaman);
        // A new sign-in is again unconfirmed; the vendor's own vault button needs one new tap.
        token = null;
        const lo2 = ok(await account('POST', '/v1/account/security/webauthn/signin/options', {}));
        const a2 = key.assert({ challenge: lo2.publicKey.challenge }); a2.response.userHandle = userId;
        token = ok(await account('POST', '/v1/account/security/webauthn/signin/verify', { challengeId: lo2.challengeId, credential: a2 })).token;
        events.length = 0;
        cancel = true;
        await unlockVendor();
        await unlockVendor();
        assert.deepEqual(events, ['cancel', 'fingerprint', 'verified']);
        assert.equal(xaman.created.length, beforeXaman);
      } else {
        assert.deepEqual(events, ['fingerprint', 'verified', 'Xaman request', 'show Xaman'], JSON.stringify(messages));
        assert.ok(signing);
        xaman.sign(xaman.last().uuid, wallet);
        const finishPath = (charityAction ? '/v1/charity/deliveries/signatures/' : '/v1/deliveries/signatures/') + signing.requestId + '/finish';
        const done = await request('POST', finishPath, { requestSecret: signing.requestSecret },
          charityAction ? { authorization: 'Bearer ' + env.walletToken() } : {});
        assert.equal(done.status, 200, JSON.stringify(done.body));
        assert.equal(events.filter((e) => e === 'fingerprint').length, 1);
      }
      for (const t of timers) clearTimeout(t);
    } finally {
      xaman.createPayload = originalCreate;
      xaman.createSignIn = originalSignIn;
      if (savedPkc) Object.defineProperty(globalThis, 'PublicKeyCredential', savedPkc); else delete globalThis.PublicKeyCredential;
      if (savedCreds) Object.defineProperty(globalThis.navigator, 'credentials', savedCreds); else delete globalThis.navigator.credentials;
      await new Promise((resolve) => server.close(resolve));
    }
  }

  it('passkey sign-in then delivery confirmation requires a fresh fingerprint before Xaman', () => scenario('delivery'));
  it('passkey sign-in then opening the vault requires a fresh fingerprint and no Xaman', () => scenario('vault'));
  it('passkey sign-in then submitting completed work requires a fresh fingerprint before Xaman', () => scenario('proof'));
  it('mobile delivery confirmation after passkey sign-in finishes through the app return link', () => scenario('delivery', 'mobile'));
  it('mobile completion proof after passkey sign-in finishes through the app return link', () => scenario('proof', 'mobile'));
  it('VeriPro completion proof after passkey sign-in finishes through the VeriPro return link', () => scenario('proof', 'veripro-mobile'));
}

module.exports = { registerFreshActionTests };
