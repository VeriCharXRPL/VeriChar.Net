'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const {
  readXamanConfig,
  signInMessage,
  signInPayloadBody,
  createXamanClient,
  verifySignedSignIn,
  SIGNIN_TTL_SECONDS,
} = require('../src/xamanSignIn');
const { signInBlob } = require('./helpers/xamanFake');

// tests/fixtures/xaman-signin-vector.hex is a real SignIn blob returned by Xaman, published
// as a test vector by the open-source wallet-signature-verify project. It has no
// TransactionType field.
const UUID = '0b1c2d3e-4f50-4617-8899-aabbccddeeff';

function msg(over = {}) {
  return signInMessage({
    domain: 'verichar.net',
    nonce: 'ab'.repeat(32),
    issuedAt: '2026-12-05T22:00:00.000Z',
    expiresAt: '2026-12-05T22:10:00.000Z',
    ...over,
  });
}

function signedPayload(blob, over = {}) {
  return {
    meta: { exists: true, uuid: UUID, resolved: true, signed: true, expired: false, app_opened: true, ...over.meta },
    payload: { tx_type: 'SignIn', ...over.payload },
    response: { hex: blob, account: over.account ?? null },
  };
}

describe('Xaman SignIn verification', () => {
  it('verifies a real Xaman SignIn blob with xrpl.js (decode + verifySignature)', () => {
    const vector = require('node:fs').readFileSync(require.resolve('./fixtures/xaman-signin-vector.hex'), 'utf8').trim();
    const tx = xrpl.decode(vector);
    assert.equal(tx.TransactionType, undefined, 'Xaman SignIn blobs carry no TransactionType');
    assert.equal(xrpl.verifySignature(vector), true);
    assert.equal(xrpl.deriveAddress(tx.SigningPubKey), tx.Account);
    const memo = Buffer.from(tx.Memos[0].Memo.MemoData, 'hex').toString('utf8');
    const result = verifySignedSignIn(signedPayload(vector, { account: tx.Account }), { payloadUuid: UUID, message: memo });
    assert.deepEqual([result.state, result.address], ['signed', 'rBLiJjnGhQr8t1DUSXWfvcNWxX5mPiVSWU']);
  });

  it('accepts a correctly signed blob for both secp256k1 and ed25519 master keys', () => {
    for (const algorithm of [xrpl.ECDSA.secp256k1, xrpl.ECDSA.ed25519]) {
      const wallet = xrpl.Wallet.generate(algorithm);
      const blob = signInBlob(wallet, msg());
      const r = verifySignedSignIn(signedPayload(blob, { account: wallet.classicAddress }), { payloadUuid: UUID, message: msg() });
      assert.equal(r.state, 'signed', algorithm);
      assert.equal(r.address, wallet.classicAddress);
      assert.match(r.publicKeyHash, /^[0-9a-f]{64}$/);
    }
  });

  it('works for a brand-new wallet that holds no XRP (no ledger lookup is made)', () => {
    const fresh = xrpl.Wallet.generate();
    const r = verifySignedSignIn(signedPayload(signInBlob(fresh, msg())), { payloadUuid: UUID, message: msg() });
    assert.equal(r.state, 'signed');
  });

  it('accepts Xaman-added xaman-signin UUID memo alongside VeriChar memo, and refuses wrong UUID or extra memos', () => {
    const wallet = xrpl.Wallet.generate();
    const withXamanMemo = signInBlob(wallet, msg(), { memoType: 'verichar/account-link', xamanSignInUuid: UUID });
    const ok = verifySignedSignIn(signedPayload(withXamanMemo, { account: wallet.classicAddress }), { payloadUuid: UUID, message: msg() });
    assert.deepEqual([ok.state, ok.address], ['signed', wallet.classicAddress]);

    for (const blob of [
      signInBlob(wallet, msg(), { memoType: 'verichar/account-link', xamanSignInUuid: '11111111-2222-4333-8444-555555555555' }),
      signInBlob(wallet, msg(), { memoType: 'verichar/account-link', xamanSignInUuid: 'not-a-uuid' }),
      signInBlob(wallet, msg(), { memoType: 'verichar/account-link', xamanSignInUuid: UUID, extraMemo: true }),
    ]) {
      const bad = verifySignedSignIn(signedPayload(blob, { account: wallet.classicAddress }), { payloadUuid: UUID, message: msg() });
      assert.deepEqual([bad.state, bad.reason], ['invalid', 'challenge_mismatch']);
    }
  });

  it('refuses a different memo (other nonce, other domain, extra memo)', () => {
    const wallet = xrpl.Wallet.generate();
    for (const blob of [
      signInBlob(wallet, msg({ nonce: 'cd'.repeat(32) })),
      signInBlob(wallet, msg({ domain: 'verichar.net.example.com' })),
      signInBlob(wallet, msg(), { extraMemo: true }),
    ]) {
      const r = verifySignedSignIn(signedPayload(blob), { payloadUuid: UUID, message: msg() });
      assert.deepEqual([r.state, r.reason], ['invalid', 'challenge_mismatch']);
    }
  });

  it('refuses a regular-key signature (public key does not derive to the Account)', () => {
    const master = xrpl.Wallet.generate();
    const regular = xrpl.Wallet.generate();
    const blob = signInBlob(regular, msg(), { account: master.classicAddress });
    const r = verifySignedSignIn(signedPayload(blob), { payloadUuid: UUID, message: msg() });
    assert.deepEqual([r.state, r.reason], ['invalid', 'not_master_key']);
  });

  it('refuses a tampered signature and a mismatched response account', () => {
    const wallet = xrpl.Wallet.generate();
    const blob = signInBlob(wallet, msg());
    const decoded = xrpl.decode(blob);
    const sig = decoded.TxnSignature;
    decoded.TxnSignature = sig.slice(0, -2) + (sig.endsWith('00') ? '01' : '00');
    const r1 = verifySignedSignIn(signedPayload(xrpl.encode(decoded)), { payloadUuid: UUID, message: msg() });
    assert.equal(r1.state, 'invalid');
    const r2 = verifySignedSignIn(signedPayload(blob, { account: xrpl.Wallet.generate().classicAddress }), { payloadUuid: UUID, message: msg() });
    assert.deepEqual([r2.state, r2.reason], ['invalid', 'account_mismatch']);
  });

  it('refuses real ledger transactions, wrong payload ids, and non-SignIn payloads', () => {
    const wallet = xrpl.Wallet.generate();
    const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));
    const payment = {
      TransactionType: 'Payment', Account: wallet.classicAddress, Destination: xrpl.Wallet.generate().classicAddress,
      Amount: '1', Fee: '12', Sequence: 1, SigningPubKey: wallet.publicKey,
      Memos: [{ Memo: { MemoData: Buffer.from(msg()).toString('hex').toUpperCase() } }],
    };
    const signedPayment = xrpl.encode({ ...payment, TxnSignature: keypairs.sign(xrpl.encodeForSigning(payment), wallet.privateKey) });
    assert.equal(verifySignedSignIn(signedPayload(signedPayment), { payloadUuid: UUID, message: msg() }).reason, 'not_signin');
    const blob = signInBlob(wallet, msg());
    assert.equal(verifySignedSignIn(signedPayload(blob, { meta: { uuid: '11111111-2222-4333-8444-555555555555' } }), { payloadUuid: UUID, message: msg() }).reason, 'payload_mismatch');
    assert.equal(verifySignedSignIn(signedPayload(blob, { payload: { tx_type: 'Payment' } }), { payloadUuid: UUID, message: msg() }).reason, 'not_signin');
  });

  it('reports pending, rejected, and expired states without trusting a client signal', () => {
    const base = { payloadUuid: UUID, message: msg() };
    assert.equal(verifySignedSignIn(signedPayload(null, { meta: { resolved: false, signed: false } }), base).state, 'pending');
    assert.equal(verifySignedSignIn(signedPayload(null, { meta: { resolved: true, signed: false } }), base).state, 'rejected');
    assert.equal(verifySignedSignIn(signedPayload(null, { meta: { resolved: false, signed: false, expired: true, app_opened: false } }), base).state, 'expired');
    // Opened in time: Xaman lets the signer finish after the open-by time.
    assert.equal(verifySignedSignIn(signedPayload(null, { meta: { resolved: false, signed: false, expired: true, app_opened: true } }), base).state, 'pending');
    // "signed" with no blob yet: still waiting, not a decline.
    assert.equal(verifySignedSignIn(signedPayload(null), base).state, 'pending');
    assert.equal(verifySignedSignIn(null, base).state, 'invalid');
  });
});

describe('Xaman sign-in message and payload', () => {
  it('binds domain, nonce, and times, and carries no EIN or personal data', () => {
    const m = msg();
    assert.match(m, /^VeriChar Charity Portal sign-in v1\ndomain: verichar\.net\nnonce: [0-9a-f]{64}\n/);
    assert.match(m, /sends nothing and costs nothing/);
    assert.throws(() => msg({ nonce: 'xyz' }), /invalid nonce/);
    assert.throws(() => msg({ domain: 'Bad Domain' }), /invalid domain/);
    assert.throws(() => msg({ issuedAt: 'yesterday' }), /invalid timestamp/);
    const body = signInPayloadBody({ message: m, returnUrl: 'https://verichar.net/charity?xaman=abc' });
    assert.equal(body.txjson.TransactionType, 'SignIn');
    assert.equal(body.options.submit, false);
    assert.equal(body.options.force_network, undefined, 'off-ledger SignIn omits force_network so Xaman never requires a live Testnet node just to sign');
    assert.deepEqual(body.options.return_url, { app: 'https://verichar.net/charity?xaman=abc', web: 'https://verichar.net/charity?xaman=abc' });
    const mobileBody = signInPayloadBody({ message: m, returnUrl: 'verichar://xaman/return?k=link&r=2500693e-9dc5-469a-b7d3-82997dd06e3e' });
    assert.deepEqual(mobileBody.options.return_url, { app: 'verichar://xaman/return?k=link&r=2500693e-9dc5-469a-b7d3-82997dd06e3e' }, 'native app return_url sets app only (no web) to avoid Android browser hop');
    assert.equal(Buffer.from(body.txjson.Memos[0].Memo.MemoData, 'hex').toString('utf8'), m);
    assert.ok(SIGNIN_TTL_SECONDS <= 900);
  });
});

describe('Xaman configuration and REST client', () => {
  const KEY = '11111111-2222-4333-8444-555555555555';
  const SECRET = '66666666-7777-4888-9999-aaaaaaaaaaaa';

  it('is off when unset and refuses half or malformed configuration', () => {
    assert.equal(readXamanConfig({}), null);
    assert.deepEqual(readXamanConfig({ XAMAN_API_KEY: KEY, XAMAN_API_SECRET: SECRET }), { apiKey: KEY, apiSecret: SECRET });
    assert.throws(() => readXamanConfig({ XAMAN_API_KEY: KEY }), /must both be set/);
    assert.throws(() => readXamanConfig({ XAMAN_API_KEY: 'key', XAMAN_API_SECRET: 'secret' }), /must both be set/);
  });

  it('sends the key and secret only as server-side headers and validates responses', async () => {
    const calls = [];
    const fetchImpl = async (url, init) => {
      calls.push({ url, init });
      return new Response(JSON.stringify({
        uuid: UUID,
        next: { always: `https://xumm.app/sign/${UUID}` },
        refs: { qr_png: `https://xumm.app/sign/${UUID}_q.png`, websocket_status: `wss://xumm.app/sign/${UUID}` },
        pushed: false,
      }), { status: 200 });
    };
    const client = createXamanClient({ apiKey: KEY, apiSecret: SECRET, fetchImpl });
    const r = await client.createSignIn({ message: msg(), returnUrl: 'https://verichar.net/charity?xaman=1' });
    assert.equal(r.uuid, UUID);
    assert.equal(calls[0].url, 'https://xumm.app/api/v1/platform/payload');
    assert.equal(calls[0].init.method, 'POST');
    assert.equal(calls[0].init.headers['x-api-key'], KEY);
    assert.equal(calls[0].init.headers['x-api-secret'], SECRET);
    assert.ok(!calls[0].init.body.includes(SECRET));
  });

  it('refuses sign links that do not point at Xaman, and maps HTTP errors', async () => {
    const bad = createXamanClient({
      apiKey: KEY,
      apiSecret: SECRET,
      fetchImpl: async () => new Response(JSON.stringify({
        uuid: UUID, next: { always: 'https://evil.example/sign' },
        refs: { qr_png: 'https://xumm.app/q.png', websocket_status: 'wss://xumm.app/sign/x' },
      }), { status: 200 }),
    });
    await assert.rejects(bad.createSignIn({ message: msg() }), { code: 'xaman_bad_response' });
    const denied = createXamanClient({ apiKey: KEY, apiSecret: SECRET, fetchImpl: async () => new Response('{"error":{}}', { status: 403 }) });
    await assert.rejects(denied.getPayload(UUID), { code: 'xaman_auth_failed' });
    const limited = createXamanClient({ apiKey: KEY, apiSecret: SECRET, fetchImpl: async () => new Response('{}', { status: 429 }) });
    await assert.rejects(limited.getPayload(UUID), { code: 'xaman_rate_limited' });
    const down = createXamanClient({ apiKey: KEY, apiSecret: SECRET, fetchImpl: async () => { throw new Error('down'); } });
    await assert.rejects(down.getPayload(UUID), { code: 'xaman_unreachable' });
    await assert.rejects(down.getPayload('../../etc'), { code: 'xaman_bad_request' });
  });
});

describe('signed payload whose blob is not ready yet', () => {
  it('stays pending instead of being treated as declined', () => {
    const base = { payloadUuid: UUID, message: msg() };
    assert.equal(verifySignedSignIn(signedPayload(null), base).state, 'pending');
    assert.equal(verifySignedSignIn(signedPayload(''), base).state, 'pending');
  });
});
