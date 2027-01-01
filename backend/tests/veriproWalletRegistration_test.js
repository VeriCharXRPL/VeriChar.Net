'use strict';

const { randomUUID, randomBytes, createHash, generateKeyPairSync, sign } = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createMemoryVeriProStore } = require('../src/veriproStore');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { signInBlob } = require('./helpers/xamanFake');

if (!process.env.APPLICATION_DATA_KEY) process.env.APPLICATION_DATA_KEY = '5a'.repeat(32);

const sha256 = (v) => createHash('sha256').update(v, 'utf8').digest('hex');
const REVIEWER_TOKEN = 'veripro-reg-reviewer-token-0123456789abcdef';

function makeFakeXaman() {
  const payloads = new Map();
  return {
    payloads,
    async createSignIn({ message }) {
      const uuid = randomUUID();
      payloads.set(uuid, { message, signedBy: null, state: 'pending' });
      return {
        uuid,
        signUrl: 'https://xumm.app/sign/' + uuid,
        qrUrl: 'https://xumm.app/sign/' + uuid + '_q.png',
        websocketUrl: 'wss://xumm.app/sign/' + uuid,
      };
    },
    async getPayload(uuid) {
      const entry = payloads.get(uuid);
      if (!entry) throw new Error('unknown payload');
      if (entry.state === 'pending') {
        return { meta: { exists: true, uuid, resolved: false, signed: false, expired: false }, payload: {}, response: {} };
      }
      const wallet = entry.signedBy;
      const blob = signInBlob(wallet, entry.message);
      return {
        meta: { exists: true, uuid, resolved: true, signed: true, expired: false, app_opened: true },
        payload: { tx_type: 'SignIn' },
        response: { account: wallet.classicAddress, hex: blob },
      };
    },
  };
}

function makeNonceStore() {
  const nonces = new Map();
  return {
    async issue({ nonce, challengeHash, expiresAt }) {
      nonces.set(nonce, { challengeHash, expiresAt, used: false });
    },
    async consume({ nonce, challengeHash, nowMs = Date.now() }) {
      const rec = nonces.get(nonce);
      if (!rec) return { ok: false, reason: 'unknown_nonce' };
      if (rec.used) return { ok: false, reason: 'nonce_used' };
      if (rec.challengeHash !== challengeHash) return { ok: false, reason: 'challenge_mismatch' };
      if (Date.parse(rec.expiresAt) <= nowMs) return { ok: false, reason: 'expired' };
      rec.used = true;
      return { ok: true };
    },
  };
}

function makeDeviceKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const pub = publicKey.export({ format: 'jwk' });
  const jwk = { kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y };
  return {
    jwk,
    proof(method, path) {
      const header = Buffer.from(JSON.stringify({ typ: 'verichar-dpop+jwt', alg: 'ES256', jwk })).toString('base64url');
      const payload = Buffer.from(JSON.stringify({
        jti: randomBytes(16).toString('base64url'), htm: method.toUpperCase(),
        htu: 'https://api.verichar.net' + path, iat: Math.floor(Date.now() / 1000),
      })).toString('base64url');
      const sig = sign('sha256', Buffer.from(header + '.' + payload, 'ascii'), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
      return header + '.' + payload + '.' + sig;
    },
  };
}

async function req(base, method, urlPath, { body, token, device } = {}) {
  const headers = { accept: 'application/json' };
  if (device) headers['x-verichar-device-proof'] = device.proof(method, urlPath);
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.authorization = 'Bearer ' + token;
  const res = await fetch(base + urlPath, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: res.status, body: json };
}

describe('VeriPro Xaman not-linked wallet registration proof', () => {
  it('issues a server-proven walletProofToken on wallet_not_linked, rejects tampering/mismatch/expiry, and registers without trusting client xrplAddress', async () => {
    let nowMs = Date.now();
    const emails = [];
    const xamanClient = makeFakeXaman();
    const server = createApiServer({
      tokenRecords: [{ tenantId: 'reviewer-1', keyHash: sha256(REVIEWER_TOKEN), scopes: ['applications:review'] }],
      veriproEnv: { VERIPRO_TESTNET: 'enabled' },
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      screeningGate: { check: async () => ({ ok: true }) },
      veriproStore: createMemoryVeriProStore(),
      charityPortalStore: createMemoryCharityPortalStore(),
      deliveryStore: createMemoryDeliveryStore(),
      donorStore: createMemoryDonorStore(),
      vendorStore: createMemoryVendorStore(),
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      verifyVeriProChallenge: async () => true,
      xamanClient,
      walletProofNonces: makeNonceStore(),
      now: () => nowMs,
      rateLimiter: null,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;

    try {
      const wallet = xrpl.Wallet.generate();
      const otherWallet = xrpl.Wallet.generate();
      const phone = makeDeviceKey();

      // 1. Start Xaman sign-in and sign with an unregistered wallet
      const start = await req(base, 'POST', '/v1/veripro/auth/xaman/start', { body: { client: 'veripro-mobile' }, device: phone });
      assert.equal(start.status, 201);
      const uuid = start.body.signUrl.split('/').pop();
      const payloadEntry = xamanClient.payloads.get(uuid);
      payloadEntry.signedBy = wallet;
      payloadEntry.state = 'signed';

      // 2. Poll returns 403 wallet_not_linked WITH server-proven registration object
      const poll = await req(base, 'POST', '/v1/veripro/auth/xaman/' + start.body.requestId, {
        body: { requestSecret: start.body.requestSecret }, device: phone,
      });
      assert.equal(poll.status, 403);
      assert.equal(poll.body.error, 'wallet_not_linked');
      assert.ok(poll.body.registration, 'registration proof object should be returned');
      assert.equal(poll.body.registration.xrplAddress, wallet.classicAddress);
      assert.ok(typeof poll.body.registration.walletProofToken === 'string' && poll.body.registration.walletProofToken.startsWith('vpwp_'));

      // 3. Replaying the same Xaman poll is rejected (request consumed)
      const replay = await req(base, 'POST', '/v1/veripro/auth/xaman/' + start.body.requestId, {
        body: { requestSecret: start.body.requestSecret }, device: phone,
      });
      assert.equal(replay.status, 409);
      assert.equal(replay.body.error, 'xaman_request_used');

      const baseReg = {
        memberRole: 'tradesperson',
        organizationName: 'Breezy Plumbing LLC',
        tradeCategory: 'plumbing',
        jurisdiction: 'Cook County, IL',
        publicRecord: { source: 'state_contractor_license', recordId: 'IL-PL-9988' },
        contactEmail: 'pro@breezyplumbing.example',
      };

      // 4. Tampered token is rejected
      const tampered = await req(base, 'POST', '/v1/veripro/members', {
        body: { ...baseReg, walletProofToken: poll.body.registration.walletProofToken.slice(0, -4) + 'AAAA' }, device: phone,
      });
      assert.equal(tampered.status, 401);
      assert.equal(tampered.body.error, 'wallet_proof_failed');

      // 5. Mismatched client xrplAddress alongside valid token is rejected (never trusts client address)
      const mismatch = await req(base, 'POST', '/v1/veripro/members', {
        body: { ...baseReg, xrplAddress: otherWallet.classicAddress, walletProofToken: poll.body.registration.walletProofToken }, device: phone,
      });
      assert.equal(mismatch.status, 400);
      assert.equal(mismatch.body.error, 'invalid_xrpl_address');

      // 6. Expired token is rejected
      const savedNow = nowMs;
      nowMs = savedNow + 31 * 60 * 1000;
      const expired = await req(base, 'POST', '/v1/veripro/members', {
        body: { ...baseReg, walletProofToken: poll.body.registration.walletProofToken }, device: phone,
      });
      assert.equal(expired.status, 410);
      assert.equal(expired.body.error, 'xaman_expired');
      nowMs = savedNow;

      // 7. Valid walletProofToken WITHOUT client xrplAddress registers using the server-proven address
      const reg = await req(base, 'POST', '/v1/veripro/members', {
        body: { ...baseReg, walletProofToken: poll.body.registration.walletProofToken }, device: phone,
      });
      assert.equal(reg.status, 201, JSON.stringify(reg.body));
      assert.equal(reg.body.member.xrplAddress, wallet.classicAddress);
      assert.equal(reg.body.member.status, 'pending');

      // 8. Verify email from captured token
      const emailMsg = emails.find((e) => e.to === 'pro@breezyplumbing.example');
      assert.ok(emailMsg, 'verification email should be sent');
      const tokenMatch = /:\s*([0-9a-f]{48})/i.exec(emailMsg.text);
      assert.ok(tokenMatch, 'email should contain 48-hex verification token');
      const emailVerify = await req(base, 'POST', '/v1/veripro/members/' + reg.body.member.id + '/verify-email', {
        body: { token: tokenMatch[1] },
      });
      assert.equal(emailVerify.status, 200);
      assert.equal(emailVerify.body.member.contactEmail.verified, true);

      // 9. Reviewer approves member -> Xaman sign-in now succeeds
      const approve = await req(base, 'POST', '/v1/veripro/members/' + reg.body.member.id + '/verify', {
        token: REVIEWER_TOKEN,
        body: { decision: 'approve', publicRecord: { matchResult: 'matched' } },
      });
      assert.equal(approve.status, 200, JSON.stringify(approve.body));
      assert.equal(approve.body.member.status, 'verified');

      const start2 = await req(base, 'POST', '/v1/veripro/auth/xaman/start', { body: { client: 'veripro-mobile' }, device: phone });
      const uuid2 = start2.body.signUrl.split('/').pop();
      const pe2 = xamanClient.payloads.get(uuid2);
      pe2.signedBy = wallet;
      pe2.state = 'signed';
      const poll2 = await req(base, 'POST', '/v1/veripro/auth/xaman/' + start2.body.requestId, {
        body: { requestSecret: start2.body.requestSecret }, device: phone,
      });
      assert.equal(poll2.status, 201, JSON.stringify(poll2.body));
      assert.equal(poll2.body.session.address, wallet.classicAddress);
      assert.equal(poll2.body.member.id, reg.body.member.id);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });


  async function startUnlinkedProof(base, xamanClient, wallet, phone) {
    const start = await req(base, 'POST', '/v1/veripro/auth/xaman/start', { body: { client: 'veripro-mobile' }, device: phone });
    assert.equal(start.status, 201, JSON.stringify(start.body));
    const pe = xamanClient.payloads.get(start.body.signUrl.split('/').pop());
    pe.signedBy = wallet;
    pe.state = 'signed';
    return req(base, 'POST', '/v1/veripro/auth/xaman/' + start.body.requestId, {
      body: { requestSecret: start.body.requestSecret }, device: phone,
    });
  }

  async function withServer(fn) {
    const xamanClient = makeFakeXaman();
    const veriproStore = createMemoryVeriProStore();
    const server = createApiServer({
      tokenRecords: [],
      veriproEnv: { VERIPRO_TESTNET: 'enabled' },
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      screeningGate: { check: async () => ({ ok: true }) },
      veriproStore,
      charityPortalStore: createMemoryCharityPortalStore(),
      deliveryStore: createMemoryDeliveryStore(),
      donorStore: createMemoryDonorStore(),
      vendorStore: createMemoryVendorStore(),
      emailSender: { name: 'test', send: async () => {} },
      verifyVeriProChallenge: async () => true,
      xamanClient,
      walletProofNonces: makeNonceStore(),
      rateLimiter: null,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    try {
      await fn({ base: 'http://127.0.0.1:' + server.address().port, xamanClient, veriproStore });
    } finally {
      await new Promise((r) => server.close(r));
    }
  }

  const regBody = (email) => ({
    memberRole: 'tradesperson',
    organizationName: 'Single Use Plumbing',
    tradeCategory: 'plumbing',
    jurisdiction: 'Cook County, IL',
    publicRecord: { source: 'state_contractor_license', recordId: 'IL-PL-1001' },
    contactEmail: email,
  });

  it('a wallet registration proof is single-use: reusing it after the pending member is deleted is refused', async () => {
    const { createMemoryVeriProStore: _m } = require('../src/veriproStore');
    await withServer(async ({ base, xamanClient, veriproStore }) => {
      const wallet = xrpl.Wallet.generate();
      const phone = makeDeviceKey();
      const poll = await startUnlinkedProof(base, xamanClient, wallet, phone);
      assert.equal(poll.status, 403);
      const token = poll.body.registration.walletProofToken;
      const first = await req(base, 'POST', '/v1/veripro/members', { body: { ...regBody('one@singleuse.example'), walletProofToken: token }, device: phone });
      assert.equal(first.status, 201, JSON.stringify(first.body));
      assert.equal(await veriproStore.deleteMember(first.body.member.id), true);
      assert.equal(await veriproStore.getMemberByAddress(wallet.classicAddress), null);
      const reuse = await req(base, 'POST', '/v1/veripro/members', { body: { ...regBody('two@singleuse.example'), walletProofToken: token }, device: phone });
      assert.equal(reuse.status, 401, JSON.stringify(reuse.body));
      assert.equal(reuse.body.error, 'wallet_proof_failed');
      assert.equal(await veriproStore.getMemberByAddress(wallet.classicAddress), null);
    });
    void _m;
  });

  it('a wallet registration proof is bound to the device key that did the Xaman sign-in', async () => {
    await withServer(async ({ base, xamanClient, veriproStore }) => {
      const wallet = xrpl.Wallet.generate();
      const phone = makeDeviceKey();
      const otherPhone = makeDeviceKey();
      const poll = await startUnlinkedProof(base, xamanClient, wallet, phone);
      assert.equal(poll.status, 403);
      const token = poll.body.registration.walletProofToken;

      const other = await req(base, 'POST', '/v1/veripro/members', { body: { ...regBody('other@devicebound.example'), walletProofToken: token }, device: otherPhone });
      assert.equal(other.status, 401, JSON.stringify(other.body));
      assert.equal(await veriproStore.getMemberByAddress(wallet.classicAddress), null);

      const none = await req(base, 'POST', '/v1/veripro/members', { body: { ...regBody('none@devicebound.example'), walletProofToken: token } });
      assert.equal(none.status, 401, JSON.stringify(none.body));

      // A different device key cannot finish a sign-in started by this phone.
      const start = await req(base, 'POST', '/v1/veripro/auth/xaman/start', { body: { client: 'veripro-mobile' }, device: phone });
      const pe = xamanClient.payloads.get(start.body.signUrl.split('/').pop());
      pe.signedBy = wallet;
      pe.state = 'signed';
      const stolen = await req(base, 'POST', '/v1/veripro/auth/xaman/' + start.body.requestId, { body: { requestSecret: start.body.requestSecret }, device: otherPhone });
      assert.equal(stolen.status, 401, JSON.stringify(stolen.body));
      const own = await req(base, 'POST', '/v1/veripro/auth/xaman/' + start.body.requestId, { body: { requestSecret: start.body.requestSecret }, device: phone });
      assert.equal(own.status, 403, JSON.stringify(own.body));
      assert.ok(own.body.registration);

      const ok = await req(base, 'POST', '/v1/veripro/members', { body: { ...regBody('same@devicebound.example'), walletProofToken: token }, device: phone });
      assert.equal(ok.status, 201, JSON.stringify(ok.body));
    });
  });

  it('Android Digital Asset Links (.well-known/assetlinks.json) lists Companion preview and VeriPro preview with valid SHA-256 fingerprints', () => {
    const file = path.resolve(__dirname, '../../.well-known/assetlinks.json');
    const parsed = JSON.parse(readFileSync(file, 'utf8'));
    assert.ok(Array.isArray(parsed), 'assetlinks.json must be a JSON array');
    const shaRe = /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/;
    const byPkg = new Map();
    for (const stmt of parsed) {
      assert.ok(Array.isArray(stmt.relation) && stmt.relation.includes('delegate_permission/common.handle_all_urls'));
      assert.equal(stmt.target?.namespace, 'android_app');
      assert.ok(Array.isArray(stmt.target?.sha256_cert_fingerprints) && stmt.target.sha256_cert_fingerprints.length >= 1);
      for (const fp of stmt.target.sha256_cert_fingerprints) {
        assert.match(fp, shaRe, 'Invalid SHA-256 fingerprint: ' + fp);
      }
      byPkg.set(stmt.target.package_name, stmt.target.sha256_cert_fingerprints);
    }
    assert.ok(byPkg.has('net.verichar.companion.preview'), 'Companion preview package must be listed');
    assert.ok(byPkg.has('net.veripro.app.preview'), 'VeriPro preview package must be listed');
    assert.equal(byPkg.has('net.veripro.app'), false, 'VeriPro production package waits for its release signing fingerprint');
  });
});
