'use strict';

/**
 * Donor API contract (fake validated ledger, fake Xaman), own-oracle model (Q1): each need's
 * vendor and charity register their release keys with signed statements; giving from the
 * donor's own wallet (Xaman sign request or a manual unsigned transaction) with a release
 * lock made on the donor's own device and locked to those two keys (releaseKit.js, R10);
 * linking only what the ledger shows; vendor delivers, charity confirms, the charity re-locks
 * its half to the vendor key (R35), and the vendor's auto-release engine submits EscrowFinish
 * automatically (releaseEngine.js); "my gifts", the refund package, and no pool.
 * Run on memory (donorApi_test.js) and Postgres (donorStore_pg_test.js).
 */

const { locationBody, assertNoLocationLeak } = require('./locationFixture');
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../../src/api');
const kitLib = require('../../src/releaseKit');
const partyKeys = require('../../src/partyKeys');
const { charityHalfBody } = require('../../src/oracleKeys');
const { signStatement } = require('../../src/signStatement');
const { createReleaseEngine, createHttpApi } = require('../../src/releaseEngine');
const { validateFulfillment } = require('../../src/condition');
const { escrowFinishFeeDrops } = require('../../src/escrow');
const { createFakeXrplClient } = require('./fakeXrplClient');
const { readNeedMemo } = require('../../src/needMemo');
const { createFakeXamanClient } = require('./xamanFake');
const { createFakeLedger } = require('./deliveryApiSuite');
const { createMemoryAccountSecurityStore } = require('../../src/accountSecurityStore');
const { jsonCall, walletSession, fullSession } = require('./accountSession');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const EIN = '123456789';
const sha = (t) => createHash('sha256').update(t).digest('hex');

function donorApiSuite(label, makeBackend, { skip = false } = {}) {
describe(`donor API (${label})`, { skip }, () => {
  let server;
  let base;
  let backend;
  let clock = Date.now();
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const donor = xrpl.Wallet.generate();
  const stranger = xrpl.Wallet.generate();
  let vendorKey;
  let charityKey;
  let walletToken;
  let charityAppId;
  let seq = 100;

  const giftSecrets = new Map();
  // A fresh full vendor session each time: the suite moves its clock past the 30-minute session.
  let vendorCreds = null;
  const vendorSession = async () => {
    const sec = require('../../src/accountSecurity');
    if (!vendorCreds) {
      vendorCreds = await fullSession(base, 'vendor', vendor, () => clock);
      return vendorCreds.token;
    }
    const s = await walletSession(base, 'vendor', vendor);
    let token = s.token;
    const p = await jsonCall(base, 'POST', '/v1/account/passcode/verify', { token, body: { authVerifier: vendorCreds.authVerifier } });
    if (p.body && p.body.sessionToken) token = p.body.sessionToken;
    const v = await jsonCall(base, 'POST', '/v1/account/2fa/verify', { token, body: { method: 'recovery', code: vendorCreds.recoveryCodes.shift() } });
    if (v.status !== 200) throw new Error('vendor 2fa ' + JSON.stringify(v.body));
    if (v.body && v.body.sessionToken) token = v.body.sessionToken;
    return token;
  };
  const call = async (method, path, { body, token, account } = {}) => {
    if (!account && !token && method === 'GET' && path.startsWith('/v1/custody/release-queue?vendor=' + vendor.classicAddress)) account = await vendorSession();
    if (!token && method === 'GET' && /^\/v1\/deliveries\/needs\/[0-9a-f-]{36}$/i.test(path) && walletToken) token = walletToken;
    const finishMatch = method === 'POST' && /^[/]v1[/]donor[/]gifts[/]([^/]+)[/]finish$/.exec(path);
    let sent = body;
    if (finishMatch && body && typeof body === 'object' && body.requestSecret === undefined && giftSecrets.has(finishMatch[1])) {
      sent = { ...body, requestSecret: giftSecrets.get(finishMatch[1]) };
    }
    const response = await fetch(base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: `Bearer ${token}` } : {}), ...(account ? { 'x-verichar-account-session': account } : {}) },
      body: sent === undefined ? undefined : JSON.stringify(sent),
    });
    const json = await response.json();
    if (json && json.gift && json.gift.id && typeof json.requestSecret === 'string') giftSecrets.set(json.gift.id, json.requestSecret);
    return { status: response.status, body: json };
  };

  const pub = (k) => ({ publicKeyJwk: k.publicKeyJwk, ...(k.mlKemPublicKey ? { mlKemPublicKey: k.mlKemPublicKey } : {}) });
  const partyKeysFor = () => ({ vendor: pub(vendorKey), charity: pub(charityKey) });
  /** What the donor's browser does: make the release kit for this need on the device. */
  const kitFor = (need, keys = partyKeysFor()) => kitLib.createReleaseKit({
    need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops },
    keys,
  });
  /** What a party's machine does: sign a key statement for one need (oracleKeys.js register). */
  const keyBody = (needId, role, pair, wallet) => {
    const statement = partyKeys.keyStatement({ needId, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
    return { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, ...(pair.mlKemPublicKey ? { mlKemPublicKey: pair.mlKemPublicKey } : {}), ...partyKeys.signStatement(statement, wallet) };
  };
  const registerKeys = async (need) => {
    for (const [role, pair, wallet] of [['vendor', vendorKey, vendor], ['charity', charityKey, charity]]) {
      const r = await call('POST', `/v1/custody/needs/${need.id}/release-keys`, { body: keyBody(need.id, role, pair, wallet) });
      assert.equal(r.status, 201, JSON.stringify(r.body));
    }
  };
  const kitBody = (kit) => ({ condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares });
  const give = async (need, extra = {}, kit = null) => {
    const k = kit || await kitFor(need);
    const r = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { ...extra, ...kitBody(k) } });
    return { ...r, kit: k };
  };

  async function publishNeed(o = {}, { keys = true } = {}) {
    const r = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: {
        item: 'Winter coats', quantity: 6, unitPriceXrp: '5', vendorName: 'Harbor Outfitters',
        vendorAddress: vendor.classicAddress, description: 'Coats for the shelter.',
        listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21, ...o,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    if (keys) await registerKeys(r.body.need);
    return r.body.need;
  }

  /** Put what the donor's wallet would have created on the fake validated ledger. */
  function landOnLedger(tx, { owner = donor.classicAddress, hash = sha(`tx${seq}`).toUpperCase(), ...o } = {}) {
    seq += 1;
    const memo = tx.Memos ? readNeedMemo(tx.Memos) : null;
    ledger.add({
      owner, sequence: seq, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null, amount: tx.Amount,
      condition: tx.Condition, cancelAfter: tx.CancelAfter, finishAfter: null, createTxHash: hash,
      createdAt: new Date(clock).toISOString(), needMemo: memo, ...o,
    });
    ledger.txs.set(hash, { owner, sequence: seq, hash, condition: o.condition ?? tx.Condition, destination: o.destination ?? tx.Destination, destinationTag: tx.DestinationTag ?? null });
    return { hash, sequence: seq };
  }

  before(async () => {
    vendorKey = await kitLib.generateHybridPartyKeyPair();
    charityKey = await kitLib.generateHybridPartyKeyPair();
    backend = await makeBackend();
    const apps = backend.applicationStore;
    server = createApiServer({
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: apps,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: backend.walletProofNonces,
      charityPortalStore: backend.charityPortalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => apps.getForReview(id),
      xamanClient: xaman,
      emailSender: { name: 'test', send: async () => {} },
      verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore,
      deliveryLedger: ledger,
      donorStore: backend.donorStore,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = `http://127.0.0.1:${server.address().port}`;
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Harbor Family Shelter', contactName: 'Intake Coordinator', contactEmail: 'office@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Family shelter by the harbor.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201);
    charityAppId = created.body.application.id;
    await backend.verify(charityAppId, charity.classicAddress);
    walletToken = await newWalletSession();
  });

  async function newWalletSession() {
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, charity);
    const f = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(f.status, 201);
    return f.body.session.token;
  }
  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
    if (backend) await backend.close();
  });

  it('lists open needs with their gift tags and the need\'s two registered release keys', async () => {
    const need = await publishNeed();
    const r = await call('GET', '/v1/donor/needs');
    assert.equal(r.status, 200);
    const row = r.body.needs.find((n) => n.id === need.id);
    assert.equal(row.destinationTag, need.destinationTag);
    assert.equal(row.funded, false);
    assert.equal(row.vendor.address, vendor.classicAddress);
    assert.deepEqual(r.body.giving, {
      xaman: true, manual: true, available: true, releaseLock: 'made_on_donor_device', oracleModel: 'vendor_and_charity_keys',
      keyVerification: 'donor_browser_verifies_wallet_signatures', shareWrapping: 'hybrid_ml_kem_768_p256_when_both_keys_are_hybrid', postQuantumRequired: true,
    });
    assert.equal(row.givingPausedReason, null);
    // H2 follow-up: the charity's linked wallet is in the listing, and it is the charity key's signer.
    assert.deepEqual(row.charity, { id: charityAppId, name: row.charity.name, walletAddress: charity.classicAddress });
    assert.equal(row.releaseKeys.charity.signerAddress, row.charity.walletAddress);
    const keysRead = await call('GET', `/v1/custody/needs/${need.id}/release-keys`);
    assert.deepEqual(keysRead.body.signers, { vendor: vendor.classicAddress, charity: charity.classicAddress });
    const pub = (await call('GET', '/v1/public/needs')).body.needs.find((n) => n.id === need.id);
    assert.equal(pub.charity.walletAddress, charity.classicAddress);
    assert.deepEqual([row.releaseKeys.vendor.keyId, row.releaseKeys.vendor.signerAddress], [vendorKey.keyId, vendor.classicAddress]);
    assert.deepEqual([row.releaseKeys.charity.keyId, row.releaseKeys.charity.signerAddress], [charityKey.keyId, charity.classicAddress]);
    assert.doesNotMatch(JSON.stringify(r.body), /"d":/, 'public keys only');
    assert.match(r.body.labels.custody, /never holds your XRP, your keys, or the release secret/);
    assert.match(r.body.labels.lock, /split between the vendor and the charity/);
  });

  it('pauses giving in the listing when the charity key was not signed by the charity\'s current linked wallet (H2)', async () => {
    const need = await publishNeed();
    const listed = async () => (await call('GET', '/v1/donor/needs')).body.needs.find((n) => n.id === need.id);
    assert.equal((await listed()).givingPausedReason, null);
    const other = xrpl.Wallet.generate();
    await backend.verify(charityAppId, other.classicAddress);
    try {
      const row = await listed();
      assert.equal(row.charity.walletAddress, other.classicAddress);
      assert.equal(row.givingPausedReason, 'charity_wallet_mismatch');
    } finally {
      await backend.verify(charityAppId, charity.classicAddress);
    }
    assert.equal((await listed()).givingPausedReason, null);
  });

  it('wallet-signed route: a new release key must be an account-vault key (zk_vault); software, device_webauthn and a missing value are refused', async () => {
    const need = await publishNeed({}, { keys: false });
    const path = `/v1/custody/needs/${need.id}/release-keys`;
    const base = keyBody(need.id, 'vendor', vendorKey, vendor);
    const { keyProtection, ...missing } = base;
    for (const body of [missing, { ...base, keyProtection: 'software' }, { ...base, keyProtection: 'device_webauthn' }]) {
      const r = await call('POST', path, { body });
      assert.deepEqual([r.status, r.body.error], [400, 'invalid_key_protection'], JSON.stringify(r.body));
    }
    assert.equal((await call('POST', path, { body: base })).status, 201);
    assert.equal((await call('GET', path)).body.vendor.keyProtection, 'zk_vault');
  });

  it('registers a need\'s vendor key and charity key only with a valid statement from the right account (R10, R16)', async () => {
    const need = await publishNeed({}, { keys: false });
    const path = `/v1/custody/needs/${need.id}/release-keys`;
    const post = (body) => call('POST', path, { body });
    const before = await call('GET', path);
    assert.deepEqual([before.status, before.body.ready, before.body.vendor, before.body.charity], [200, false, null, null]);
    // Giving is paused for this need until both keys are registered.
    const listed = (await call('GET', '/v1/donor/needs')).body.needs.find((n) => n.id === need.id);
    assert.equal(listed.givingPausedReason, 'release_keys_not_registered');
    const paused = await call('POST', `/v1/donor/needs/${need.id}/gifts`, { body: { method: 'manual', ...kitBody(await kitFor(need)) } });
    assert.deepEqual([paused.status, paused.body.error], [409, 'release_keys_not_registered']);

    const vendorBody = keyBody(need.id, 'vendor', vendorKey, vendor);
    assert.equal((await post({ ...vendorBody, extra: 1 })).body.error, 'unknown_field');
    assert.equal((await post({ ...vendorBody, role: 'donor' })).body.error, 'invalid_role');
    assert.equal((await post({ ...vendorBody, publicKeyJwk: vendorKey.privateKeyJwk })).body.error, 'public_key_only');
    assert.equal((await post({ ...vendorBody, publicKeyJwk: { kty: 'RSA' } })).body.error, 'invalid_release_key');
    // Signed by someone other than the need's vendor address, or for the other role.
    const byStranger = await post(keyBody(need.id, 'vendor', vendorKey, stranger));
    assert.deepEqual([byStranger.status, byStranger.body.error, byStranger.body.reason], [400, 'key_statement_invalid', 'address_mismatch']);
    assert.equal(Object.hasOwn(byStranger.body.statement, 'address'), false);
    assert.equal(JSON.stringify(byStranger.body).includes(vendor.classicAddress), false);
    assert.equal((await post(keyBody(need.id, 'charity', charityKey, vendor))).body.reason, 'address_mismatch', 'the vendor cannot register the charity key');
    assert.equal((await post({ ...vendorBody, signature: keyBody(need.id, 'charity', vendorKey, vendor).signature })).body.reason, 'bad_signature');
    const ok = await post(vendorBody);
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
    assert.equal(partyKeys.verifyStatement(ok.body.statement, ok.body.key.signerPublicKey ? { publicKey: ok.body.key.signerPublicKey, signature: ok.body.key.signature } : {}), null, 'anyone can re-check the statement');
    assert.equal((await post(vendorBody)).status, 200, 'registering the same key again is a no-op');
    const other = await kitLib.generateHybridPartyKeyPair();
    assert.deepEqual([(await post(keyBody(need.id, 'vendor', other, vendor))).body.error], ['release_key_already_registered']);
    assert.equal((await post(keyBody(need.id, 'charity', vendorKey, charity))).body.error, 'release_key_reused', 'vendor and charity never share a key');
    assert.equal((await post(keyBody(need.id, 'charity', charityKey, charity))).status, 201);
    const after = await call('GET', path);
    assert.deepEqual([after.body.ready, after.body.vendor.keyId, after.body.charity.keyId], [true, vendorKey.keyId, charityKey.keyId]);
    assert.equal((await call('GET', `/v1/custody/needs/${'0'.repeat(8)}-0000-4000-8000-${'0'.repeat(12)}/release-keys`)).status, 404);
  });

  it('has no release condition pool: the pool routes do not exist', async () => {
    for (const method of ['GET', 'POST']) {
      const r = await call(method, '/v1/custody/conditions', method === 'POST' ? { body: { batchId: 'b1', conditions: [] } } : {});
      assert.ok(![200, 201, 410].includes(r.status), `${method} /v1/custody/conditions is gone (${r.status})`);
      assert.notEqual(r.body.error, 'release_condition_pool_retired');
    }
  });

  it('checks a gift request and its release kit before reserving anything', async () => {
    const need = await publishNeed();
    const other = await publishNeed();
    const kit = await kitFor(need);
    const start = (body) => call('POST', `/v1/donor/needs/${need.id}/gifts`, { body });
    assert.equal((await start({ method: 'wire', ...kitBody(kit) })).body.error, 'invalid_method');
    assert.equal((await start({ method: 'manual', account: 'rNope', ...kitBody(kit) })).body.error, 'invalid_account');
    assert.equal((await start({ method: 'manual', account: vendor.classicAddress, ...kitBody(kit) })).body.error, 'donor_is_vendor');
    assert.equal((await start({ method: 'manual', note: 'x', ...kitBody(kit) })).body.error, 'unknown_field');
    assert.equal((await start({ method: 'manual' })).body.error, 'invalid_condition', 'no lock, no gift');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), condition: '00' })).body.error, 'invalid_condition');
    // A kit made for another need, or with its condition swapped, names the wrong gift.
    const otherKit = await kitFor(other);
    assert.equal((await start({ method: 'manual', ...kitBody(otherKit) })).body.error, 'release_kit_wrong_gift');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), condition: otherKit.condition })).body.error, 'release_kit_wrong_gift');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), oracleShares: [kit.oracleShares[0]] })).body.error, 'release_kit_shares_invalid');
    // R10: a kit locked to any key other than this need's registered vendor and charity keys.
    const outsider = await kitLib.generateHybridPartyKeyPair();
    const wrongKeys = await kitFor(need, { vendor: pub(outsider), charity: pub(charityKey) });
    assert.equal((await start({ method: 'manual', ...kitBody(wrongKeys) })).body.error, 'release_kit_wrong_key');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), oracleShares: [kit.oracleShares[1], kit.oracleShares[0]] })).body.error, 'release_kit_wrong_key');
    const readable = { ...kitBody(kit), oracleShares: [{ v: 1, threshold: 2, x: 1, y: 'ab'.repeat(32) }, kit.oracleShares[1]] };
    assert.equal((await start({ method: 'manual', ...readable })).body.error, 'release_kit_shares_invalid', 'a readable share is refused');
    // Secrets are refused by name before anything else looks at the body.
    assert.equal((await start({ method: 'manual', ...kitBody(kit), fulfillment: 'A022' })).body.error, 'secret_fields_not_accepted');
    assert.equal((await start({ method: 'manual', ...kitBody(kit), sealedEnvelope: { ...kit.sealedEnvelope, sealingKey: '00' } })).body.error, 'secret_fields_not_accepted');
    assert.equal((await call('POST', `/v1/donor/needs/${'0'.repeat(8)}-0000-4000-8000-${'0'.repeat(12)}/gifts`, { body: { method: 'manual', ...kitBody(kit) } })).status, 404);
    const ok = await start({ method: 'manual', ...kitBody(kit) });
    assert.equal(ok.status, 201, 'rejected requests reserved nothing: ' + JSON.stringify(ok.body));
  });

  let manualNeed;
  let manualGift;
  it('gives with a manual unsigned transaction that carries the tag, memo, and the donor device condition', async () => {
    manualNeed = await publishNeed();
    const r = await give(manualNeed, { method: 'manual', account: donor.classicAddress });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const tx = r.body.unsignedTx;
    assert.equal(tx.TransactionType, 'EscrowCreate');
    assert.equal(tx.Account, donor.classicAddress);
    assert.equal(tx.Destination, vendor.classicAddress);
    assert.equal(tx.DestinationTag, manualNeed.destinationTag);
    assert.equal(tx.Amount, String(manualNeed.totalDrops));
    assert.equal(tx.Condition, r.kit.condition, 'the condition the donor device made, not one from the server');
    assert.equal(r.body.gift.condition, r.kit.condition);
    assert.equal(tx.LastLedgerSequence, ledger.ledgerIndex + 250);
    assert.equal(tx.CancelAfter, xrpl.unixTimeToRippleTime(clock) + 21 * 86400);
    assert.deepEqual(readNeedMemo(tx.Memos), { needId: manualNeed.id });
    assert.ok(!('Fee' in tx) && !('Sequence' in tx) && !('TxnSignature' in tx), 'VeriChar never signs or autofills');
    assert.equal(r.body.xaman, undefined);
    assert.deepEqual(r.body.releaseKit.keys, { vendor: vendorKey.keyId, charity: charityKey.keyId });
    manualGift = { id: r.body.gift.id, tx, kit: r.kit };

    // The sealed kit is public, exactly as the donor device made it.
    const kit = await call('GET', r.body.releaseKit.url);
    assert.equal(kit.status, 200);
    assert.deepEqual([kit.body.condition, kit.body.made_on, kit.body.gift.status], [r.kit.condition, 'donor_device', 'started']);
    assert.deepEqual(kit.body.sealedEnvelope, r.kit.sealedEnvelope);
    assert.deepEqual(kit.body.oracleShares, r.kit.oracleShares);
    assert.equal((await call('GET', `/v1/custody/release-kits/${r.kit.condition.toLowerCase()}`)).status, 200);
    assert.equal((await call('GET', `/v1/custody/release-kits/A0258020${'0'.repeat(64)}810120`)).body.error, 'release_kit_not_found');
    assert.equal(kit.body.release.state, 'not_linked');
    // Only the vendor key and the charity key together can open what VeriChar stored.
    const s1 = await kitLib.openShare(kit.body.oracleShares[0], vendorKey.privateKeyJwk, { recipient: 'vendor', condition: tx.Condition });
    const s2 = await kitLib.openShare(kit.body.oracleShares[1], charityKey.privateKeyJwk, { recipient: 'charity', condition: tx.Condition });
    const { recoverFulfillment } = require('../../src/fulfillmentCustody');
    const f = recoverFulfillment({ envelope: kit.body.sealedEnvelope, keyShares: [s1, s2], condition: tx.Condition, needId: manualNeed.id, destination: tx.Destination, destinationTag: tx.DestinationTag, amountDrops: tx.Amount });
    assert.ok(await kitLib.fulfillmentMatchesCondition(f, tx.Condition));

    const second = await give(manualNeed, { method: 'manual' });
    assert.deepEqual([second.status, second.body.error], [409, 'need_reserved']);
    const listed = (await call('GET', '/v1/donor/gifts?account=' + donor.classicAddress)).body;
    assert.equal(listed.pending.length, 1);
    assert.equal(Object.hasOwn(listed.pending[0], 'id'), false);
  });

  it('links the manual gift only when the validated ledger shows it with the registered condition', async () => {
    const finish = (body) => call('POST', `/v1/donor/gifts/${manualGift.id}/finish`, { body });
    assert.equal((await finish({})).body.error, 'tx_hash_required');
    assert.equal((await finish({ txHash: 'abc' })).body.error, 'invalid_tx_hash');
    const pendingHash = sha('not yet').toUpperCase();
    const waiting = await finish({ txHash: pendingHash });
    assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger']);

    const stranger = await kitFor(manualNeed);
    const other = landOnLedger({ ...manualGift.tx, Condition: stranger.condition });
    const mismatch = await finish({ txHash: other.hash });
    assert.deepEqual([mismatch.status, mismatch.body.error], [409, 'escrow_condition_mismatch']);
    const untagged = landOnLedger({ ...manualGift.tx, DestinationTag: undefined });
    assert.equal((await finish({ txHash: untagged.hash })).body.error, 'escrow_missing_destination_tag');

    const real = landOnLedger(manualGift.tx);
    const ok = await finish({ txHash: real.hash.toLowerCase() });
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
    assert.equal(ok.body.state, 'linked');
    assert.equal(ok.body.escrow.matchMethod, 'destination_tag');
    assert.match(ok.body.gift.createTxUrl, new RegExp(`^https://testnet\\.xrpl\\.org/transactions/${real.hash}$`));
    const again = await finish({ txHash: real.hash });
    assert.deepEqual([again.status, again.body.state], [200, 'linked']);
    manualGift.escrowId = ok.body.gift.escrowId;
    const kit = await call('GET', `/v1/custody/release-kits/${manualGift.tx.Condition}`);
    assert.deepEqual([kit.body.gift.status, kit.body.gift.escrowId], ['linked', manualGift.escrowId]);

    const needs = (await call('GET', '/v1/donor/needs')).body.needs;
    assert.equal(needs.find((n) => n.id === manualNeed.id).funded, true);
    const late = await give(manualNeed, { method: 'manual' });
    assert.equal(late.body.error, 'need_already_funded');
  });

  it('vendor delivers, charity confirms and re-locks its half, and the vendor\'s engine releases automatically (R35, R36, R37)', async () => {
    const need = await publishNeed({ amountUsd: '30' });
    const given = await give(need, { method: 'manual', account: donor.classicAddress });
    assert.equal(given.status, 201, JSON.stringify(given.body));
    const landed = landOnLedger(given.body.unsignedTx);
    const linked = await call('POST', `/v1/donor/gifts/${given.body.gift.id}/finish`, { body: { txHash: landed.hash } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    const escrowId = linked.body.gift.escrowId;
    const condition = given.kit.condition;
    const kitUrl = `/v1/custody/release-kits/${condition}`;
    const stateOf = async () => (await call('GET', kitUrl)).body.release.state;
    const fakeClient = createFakeXrplClient(ledger, { closeTime: () => xrpl.unixTimeToRippleTime(clock) });
    const engine = createReleaseEngine({ api: createHttpApi(base, undefined, { accountSession: vendorSession }), client: fakeClient, wallet: vendor, vendorPrivateKeyJwk: vendorKey.privateKeyJwk });
    const halfFor = async (o = {}) => charityHalfBody({
      kit: (await call('GET', kitUrl)).body, vendorKey: pub(vendorKey), charityPrivateKeyJwk: charityKey.privateKeyJwk, wallet: charity, ...o,
    });
    assert.equal(await stateOf(), 'waiting_for_delivery_proof');
    const early = await halfFor();
    assert.deepEqual([(await call('POST', `${kitUrl}/charity-half`, { body: early.body })).body.error], ['gift_not_confirmed']);

    // The vendor proves delivery (signed by the escrow Destination key).
    clock += 2 * 3600_000;
    walletToken = await newWalletSession();
    const evidence = [{ kind: 'invoice', sha256: sha(`invoice-${condition}`) }, { kind: 'photo', sha256: sha(`photo-${condition}`) }];
    const p = await call('POST', `/v1/deliveries/escrows/${escrowId}/proofs`, { body: { evidence, deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock) } });
    assert.equal(p.status, 201, JSON.stringify(p.body));
    const vf = await call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { body: { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) } });
    assert.equal(vf.status, 200, JSON.stringify(vf.body));
    assert.equal(await stateOf(), 'waiting_for_charity_confirmation');
    assert.deepEqual(await engine.runOnce(), [], 'nothing is released before the charity confirms');

    // The charity confirms with its linked wallet.
    const d = await call('POST', `/v1/charity/deliveries/${vf.body.proof.id}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
    assert.equal(d.status, 201, JSON.stringify(d.body));
    const cf = await call('POST', `/v1/charity/deliveries/signatures/${d.body.requestId}/finish`, { token: walletToken, body: { requestSecret: d.body.requestSecret, signature: signStatement(d.body.statement, charity.seed) } });
    assert.equal(cf.status, 200, JSON.stringify(cf.body));
    assert.equal(await stateOf(), 'waiting_for_charity_half');
    assert.deepEqual(await engine.runOnce(), [], 'nothing is released before the charity half arrives');
    assert.equal(fakeClient.submitted.length, 0);

    // The charity re-locks its half to the vendor key on its own machine and signs it.
    const half = await halfFor();
    const post = (body) => call('POST', `${kitUrl}/charity-half`, { body });
    assert.equal((await post({ ...half.body, note: 1 })).body.error, 'unknown_field');
    const byStranger = await halfFor({ wallet: stranger });
    const strangerHalf = await post(byStranger.body);
    assert.deepEqual([strangerHalf.body.error, strangerHalf.body.reason], ['charity_half_statement_invalid', 'address_mismatch']);
    assert.equal(Object.hasOwn(strangerHalf.body.statement, 'address'), false);
    assert.equal(JSON.stringify(strangerHalf.body).includes(charity.classicAddress), false);
    const toCharity = await kitLib.relockCharityHalf({ kit: (await call('GET', kitUrl)).body, charityPrivateKeyJwk: charityKey.privateKeyJwk, vendorKey: pub(charityKey) });
    assert.equal((await post({ ...half.body, half: toCharity })).body.error, 'charity_half_wrong_key');
    assert.equal((await post({ ...half.body, half: given.kit.oracleShares[1] })).body.error, 'charity_half_invalid', 'the un-relocked charity share is refused');
    const ok = await post(half.body);
    assert.deepEqual([ok.status, ok.body.release.state], [201, 'ready']);
    assert.equal((await post(half.body)).status, 200, 'posting the same half again is a no-op');
    assert.equal((await post((await halfFor()).body)).body.error, 'charity_half_already_set');

    // The vendor's release queue shows it ready, with the release package. Ciphertext only.
    const queue = await call('GET', `/v1/custody/release-queue?vendor=${vendor.classicAddress}`);
    const mine = queue.body.gifts.find((g) => g.condition === condition);
    assert.equal(mine.release.state, 'ready');
    // M6: the order row carries the need's stored dollar amount and its XRP total (for hover / tap reveal);
    // gifts for needs saved without dollars carry null, never a converted figure.
    assert.deepEqual(mine.need, { id: need.id, amountUsd: '30.00', totalXrp: need.totalXrp, currency: 'XRP' });
    assert.ok(queue.body.gifts.filter((g) => g.gift.needId !== need.id).every((g) => g.need && g.need.amountUsd === null));
    assert.equal(mine.release.releasePackage.unsigned_escrow_finish.Fulfillment, undefined);
    assert.doesNotMatch(JSON.stringify(queue.body), /A0228020[0-9A-F]{64}/, 'no fulfillment anywhere VeriChar serves');
    assert.equal((await call('GET', '/v1/custody/release-queue?vendor=nope')).body.error, 'invalid_vendor');

    // Automatic release: the vendor's engine finishes the escrow on the vendor's machine.
    const results = await engine.runOnce();
    const mineResult = results.find((r) => r.condition === condition);
    assert.equal(mineResult.outcome, 'released', JSON.stringify(results));
    assert.equal(fakeClient.submitted.length, 1);
    const finished = fakeClient.submitted[0];
    assert.deepEqual([finished.TransactionType, finished.Account, finished.Owner, finished.OfferSequence, finished.Condition],
      ['EscrowFinish', vendor.classicAddress, donor.classicAddress, landed.sequence, condition]);
    assert.ok(validateFulfillment(finished.Fulfillment, condition), 'R36: the fulfillment derives the condition');
    assert.ok(BigInt(finished.Fee) >= BigInt(escrowFinishFeeDrops(finished.Fulfillment, '10')), 'R37: fee at least the fulfillment minimum');
    assert.equal(finished.Memos.length, 1, 'the hash-only verichar/vendor-pod-verified memo rides along');
    assert.equal(await stateOf(), 'released', 'VeriChar recorded the release from the ledger');
    assert.equal((await call('GET', `/v1/custody/release-kits/${condition}`)).body.release.escrow.closeTxHash, mineResult.txHash);
    // Idempotent: a second pass submits nothing.
    await engine.runOnce();
    assert.equal(fakeClient.submitted.length, 1);
  });

  it('charity portal: the charity key is device-bound (non-extractable, registered under the wallet sign-in), the half is posted from the browser, and release is automatic', async () => {
    walletToken = await newWalletSession();
    const need = await publishNeed({}, { keys: false });
    const legacyDevice = await kitLib.generateDeviceKeyPair(); // what charityDevice.setup() made in the browser before
    const device = await kitLib.generateHybridPartyKeyPair(); // new charity keys come from the account vault, hybrid
    await assert.rejects(globalThis.crypto.subtle.exportKey('jwk', legacyDevice.privateKey), 'the device key cannot be exported or copied');
    const keysUrl = `/v1/custody/needs/${need.id}/release-keys`;
    const unsignedBody = { role: 'charity', publicKeyJwk: device.publicKeyJwk, mlKemPublicKey: device.mlKemPublicKey, keyProtection: 'zk_vault' };
    // H2: the session alone is no longer enough; the charity wallet signs the key statement.
    const unsigned = await call('POST', keysUrl, { token: walletToken, body: unsignedBody });
    assert.deepEqual([unsigned.status, unsigned.body.error, unsigned.body.reason], [400, 'key_statement_invalid', 'wallet_signature_required']);
    assert.equal(Object.hasOwn(unsigned.body.statement, 'address'), false);
    const signedStatement = { ...unsigned.body.statement, address: charity.classicAddress };
    const deviceBody = { ...unsignedBody, ...partyKeys.signStatement(signedStatement, charity) };
    assert.equal((await call('POST', keysUrl, { token: walletToken, body: { ...deviceBody, keyProtection: 'device_webauthn' } })).body.error, 'invalid_key_protection', 'no new device-only keys');
    assert.equal((await call('POST', keysUrl, { token: walletToken, body: { ...deviceBody, keyProtection: 'software' } })).body.error, 'invalid_key_protection');
    assert.equal((await call('POST', keysUrl, { token: walletToken, body: { ...deviceBody, role: 'vendor' } })).body.error, 'invalid_role', 'only the charity key comes from the portal');
    assert.equal((await call('POST', keysUrl, { token: walletToken, body: { ...deviceBody, extra: 'AB' } })).body.error, 'unknown_field');
    const mismatch = await call('POST', keysUrl, { token: walletToken, body: { ...deviceBody, ...partyKeys.signStatement({ ...unsigned.body.statement, address: vendor.classicAddress }, vendor) } });
    assert.equal(mismatch.body.reason, 'address_mismatch', 'only the charity wallet can sign it');
    assert.deepEqual(mismatch.body.statement, unsigned.body.statement);
    assert.equal(JSON.stringify(mismatch.body).includes(charity.classicAddress), false);
    assert.equal((await call('POST', keysUrl, { token: 'nope', body: deviceBody })).status, 401);
    const reg = await call('POST', keysUrl, { token: walletToken, body: deviceBody });
    assert.equal(reg.status, 201, JSON.stringify(reg.body));
    assert.deepEqual([reg.body.key.keyProtection, reg.body.key.attestation, reg.body.key.signerAddress, reg.body.key.signature],
      ['zk_vault', 'wallet_signature', charity.classicAddress, deviceBody.signature]);
    assert.equal((await call('POST', keysUrl, { token: walletToken, body: deviceBody })).status, 200, 'same key again is a no-op');
    const v = await call('POST', keysUrl, { body: keyBody(need.id, 'vendor', vendorKey, vendor) });
    assert.equal(v.status, 201, JSON.stringify(v.body));

    const given = await give(need, { method: 'manual', account: donor.classicAddress },
      await kitFor(need, { vendor: pub(vendorKey), charity: pub(device) }));
    assert.equal(given.status, 201, JSON.stringify(given.body));
    const landed = landOnLedger(given.body.unsignedTx);
    const linked = await call('POST', `/v1/donor/gifts/${given.body.gift.id}/finish`, { body: { txHash: landed.hash } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    const condition = given.kit.condition;
    const kitUrl = `/v1/custody/release-kits/${condition}`;
    clock += 2 * 3600_000;
    walletToken = await newWalletSession();
    const evidence = [{ kind: 'invoice', sha256: sha(`invoice-d-${condition}`) }, { kind: 'photo', sha256: sha(`photo-d-${condition}`) }];
    const p = await call('POST', `/v1/deliveries/escrows/${linked.body.gift.escrowId}/proofs`, { body: { evidence, deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock) } });
    const vf = await call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { body: { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) } });
    assert.equal(vf.status, 200, JSON.stringify(vf.body));
    const d = await call('POST', `/v1/charity/deliveries/${vf.body.proof.id}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
    const cf = await call('POST', `/v1/charity/deliveries/signatures/${d.body.requestId}/finish`, { token: walletToken, body: { requestSecret: d.body.requestSecret, signature: signStatement(d.body.statement, charity.seed) } });
    assert.equal(cf.status, 200, JSON.stringify(cf.body));

    // The charity's browser, after the device unlock, re-locks its half with the device key.
    const kit = (await call('GET', kitUrl)).body;
    assert.equal(kit.release.state, 'waiting_for_charity_half');
    const half = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: device.privateKeyJwk, vendorKey: pub(vendorKey) });
    assert.equal((await call('POST', `${kitUrl}/charity-half`, { body: { half } })).body.error, 'charity_half_statement_invalid', 'without the wallet sign-in a signed statement is required');
    assert.equal((await call('POST', `${kitUrl}/charity-half`, { token: walletToken, body: { half, publicKey: 'x' } })).body.error, 'unknown_field');
    {
      const store = backend.donorStore;
      const original = store.getReleaseKeys;
      store.getReleaseKeys = async function (...args) {
        const value = await original.apply(this, args);
        return value ? { ...value, charity: { ...value.charity, signerAddress: stranger.classicAddress } } : value;
      };
      const proofs = backend.deliveryStore.listProofsForEscrows;
      backend.deliveryStore.listProofsForEscrows = async function (...args) {
        return (await proofs.apply(this, args)).map((proof) => ({ ...proof, receiverAddress: stranger.classicAddress }));
      };
      try {
        const mismatch = await call('POST', `${kitUrl}/charity-half`, { token: walletToken, body: { half } });
        assert.deepEqual([mismatch.status, mismatch.body], [403, { error: 'wrong_wallet' }]);
      } finally {
        store.getReleaseKeys = original;
        backend.deliveryStore.listProofsForEscrows = proofs;
      }
    }
    const posted = await call('POST', `${kitUrl}/charity-half`, { token: walletToken, body: { half } });
    assert.deepEqual([posted.status, posted.body.release && posted.body.release.state], [201, 'ready'], JSON.stringify(posted.body));
    assert.equal((await call('GET', kitUrl)).body.charityHalfStatement.attestation, 'charity_wallet_session');

    const fakeClient = createFakeXrplClient(ledger, { closeTime: () => xrpl.unixTimeToRippleTime(clock) });
    const engine = createReleaseEngine({ api: createHttpApi(base, undefined, { accountSession: vendorSession }), client: fakeClient, wallet: vendor, vendorPrivateKeyJwk: vendorKey.privateKeyJwk });
    const res = (await engine.runOnce()).find((r) => r.condition === condition);
    assert.equal(res && res.outcome, 'released', 'EscrowFinish submitted automatically once the charity half arrived');
    assert.ok(validateFulfillment(fakeClient.submitted.at(-1).Fulfillment, condition));
    assert.equal((await call('GET', kitUrl)).body.release.state, 'released');
  });

  it('gives with a Xaman sign request that Xaman submits from the donor app', async () => {
    const need = await publishNeed();
    const r = await give(need, { method: 'xaman' });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    assert.match(r.body.xaman.signUrl, /^https:\/\/xumm\.app\/sign\//);
    const sent = xaman.last();
    assert.equal(sent.body.txjson.TransactionType, 'EscrowCreate');
    assert.equal(sent.body.txjson.Account, undefined, 'the signer is whoever opens it in Xaman');
    assert.equal(sent.body.txjson.DestinationTag, need.destinationTag);
    assert.equal(sent.body.txjson.Condition, r.kit.condition);
    assert.equal(sent.body.txjson.LastLedgerSequence, undefined);
    assert.deepEqual([sent.body.options.submit, sent.body.options.force_network, sent.body.options.expire], [true, 'TESTNET', 10]);
    assert.equal(sent.body.custom_meta.blob.verichar.signed_by_verichar, false);
    assert.match(sent.body.options.return_url.web, new RegExp(`^https://verichar\\.net/donate\\?gift=${r.body.gift.id}$`));
    assert.doesNotMatch(JSON.stringify(sent.body), /123456789|office@example|sealedEnvelope|oracleShares/);

    const finish = () => call('POST', `/v1/donor/gifts/${r.body.gift.id}/finish`, { body: {} });
    assert.equal((await finish()).body.state, 'waiting_for_signature');
    const tx = { ...sent.body.txjson, Account: donor.classicAddress };
    const hash = sha('xaman-signed').toUpperCase();
    xaman.signTx(sent.uuid, { txid: hash, account: donor.classicAddress });
    assert.equal((await finish()).body.state, 'waiting_for_ledger', 'Xaman saying it was sent is not enough');
    landOnLedger(tx, { hash });
    const ok = await finish();
    assert.equal(ok.status, 201, JSON.stringify(ok.body));
    assert.equal(ok.body.gift.createTxHash, hash);
  });

  it('never accepts a condition twice, even after a reservation lapses', async () => {
    const need = await publishNeed();
    const first = await give(need, { method: 'xaman' });
    assert.equal(first.status, 201, JSON.stringify(first.body));
    xaman.reject(xaman.last().uuid);
    assert.equal((await call('POST', `/v1/donor/gifts/${first.body.gift.id}/finish`, { body: {} })).body.state, 'declined');
    clock += 16 * 60 * 1000;
    const reused = await give(need, { method: 'xaman' }, first.kit);
    assert.deepEqual([reused.status, reused.body.error], [409, 'condition_already_used']);
    const fresh = await give(need, { method: 'xaman' });
    assert.equal(fresh.status, 201, JSON.stringify(fresh.body));
    assert.notEqual(fresh.body.unsignedTx.Condition, first.body.unsignedTx.Condition);
  });

  it('tracks my gifts with the timeline and offers the refund only after the window opens', async () => {
    const mine = await call('GET', '/v1/donor/gifts?account=' + donor.classicAddress);
    assert.equal(mine.status, 200);
    assert.equal(mine.body.gifts.length, 4, "two released (signed half, device half), the manual gift, and the Xaman gift");
    const g = mine.body.gifts.find((x) => x.escrow.id === manualGift.escrowId);
    assert.equal(g.need.destinationTag, manualNeed.destinationTag);
    assert.equal(typeof g.need.charity.name, 'string');
    assert.deepEqual(g.timeline.map((s) => s.key), ['listed', 'funded', 'delivered', 'confirmed', 'released', 'refund_window']);
    assert.equal(g.refund.available, false);
    assert.doesNotMatch(JSON.stringify(mine.body), /sealedEnvelope|oracleShares/);
    assert.equal((await call('GET', '/v1/donor/gifts?account=nope')).body.error, 'invalid_account');
    const early = await call('POST', `/v1/donor/escrows/${manualGift.escrowId}/refund-xaman`, { body: {} });
    assert.equal(early.body.error, 'refund_window_not_open');

    clock += 22 * DAY;
    const later = (await call('GET', '/v1/donor/gifts?account=' + donor.classicAddress)).body;
    const refund = later.gifts.find((x) => x.escrow.id === manualGift.escrowId).refund;
    assert.equal(refund.available, true);
    assert.deepEqual(refund.unsigned_escrow_cancel, {
      TransactionType: 'EscrowCancel', Account: donor.classicAddress, Owner: donor.classicAddress, OfferSequence: g.escrow.sequence,
    });
    const viaXaman = await call('POST', `/v1/donor/escrows/${manualGift.escrowId}/refund-xaman`, { body: {} });
    assert.equal(viaXaman.status, 201);
    assert.equal(xaman.last().body.txjson.TransactionType, 'EscrowCancel');
    assert.equal(xaman.last().body.custom_meta.blob.verichar.kind, 'donor_escrow_cancel');
  });

  it('Xaman two-memo release keys: register, GET /v1/donor/needs, and verifyPartyKeys with the stored payload UUID', async () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const keypairs = require(require.resolve('ripple-keypairs', { paths: [require.resolve('xrpl')] }));
    const { verifySignedMemoBlob } = require('../../src/xamanSignIn');
    const mobileKit = require('../../../mobile/src/crypto/shared/releaseKit.js');
    const realHex = fs.readFileSync(path.join(__dirname, '..', 'fixtures', 'xaman-signin-brianne-2memo.hex'), 'utf8').trim();
    const real = xrpl.decode(realHex);
    const realUuid = Buffer.from(real.Memos[1].Memo.MemoData, 'hex').toString('utf8');
    const h = (s) => Buffer.from(s, 'utf8').toString('hex').toUpperCase();
    walletToken = await newWalletSession();
    const listed = async (need) => (await call('GET', '/v1/donor/needs')).body.needs.find((n) => n.id === need.id);
    const verifyBoth = async (need, row) => {
      for (const lib of [kitLib, mobileKit]) {
        await lib.verifyPartyKeys(row.releaseKeys, { need: { id: need.id, vendorAddress: row.vendor.address }, network: 'testnet' });
      }
    };
    const addCharity = async (need) => {
      const c = await call('POST', `/v1/custody/needs/${need.id}/release-keys`, { body: keyBody(need.id, 'charity', charityKey, charity) });
      assert.equal(c.status, 201, JSON.stringify(c.body));
      assert.equal(c.body.key.payloadUuid, undefined);
    };
    const startVendor = async (need) => {
      const pair = await kitLib.generateHybridPartyKeyPair();
      const start = await call('POST', `/v1/custody/needs/${need.id}/release-keys`, {
        body: { role: 'vendor', ...pub(pair), keyProtection: 'zk_vault', via: 'xaman' },
      });
      assert.equal(start.status, 201, JSON.stringify(start.body));
      const payload = xaman.payloads.get(xaman.last().uuid);
      return { pair, start, payload, finish: (body = {}) => call('POST', `/v1/custody/release-key-requests/${start.body.requestId}/finish`, { body: { requestSecret: start.body.requestSecret, ...body } }) };
    };
    const signed = (wallet, memos) => {
      const tx = { Account: wallet.classicAddress, SigningPubKey: wallet.publicKey, Memos: memos.map((Memo) => ({ Memo })) };
      return xrpl.encode({ ...tx, TxnSignature: keypairs.sign(xrpl.encodeForSigning(tx), wallet.privateKey) });
    };
    const setSigned = (payload, hex, account) => {
      Object.assign(payload.meta, { resolved: true, signed: true, app_opened: true });
      payload.response = { hex, account, txid: null };
    };

    const need = await publishNeed({}, { keys: false });
    await addCharity(need);
    let req = await startVendor(need);
    // Brianne signed an account-link statement, so her real blob cannot register a release key.
    setSigned(req.payload, realHex, real.Account);
    const wrongPurpose = await req.finish();
    assert.equal(wrongPurpose.status, 400, JSON.stringify(wrongPurpose.body));

    // Same memo order and fields as the real Xaman blob, signing this need's release-key statement.
    // An invalid signature ends its request, and each new attempt starts a new request.
    const memosFor = () => {
      const first = { ...real.Memos[0].Memo, MemoType: req.payload.payload.request_json.Memos[0].Memo.MemoType, MemoData: h(kitLib.canonicalize(req.start.body.statement)) };
      const second = { ...real.Memos[1].Memo, MemoData: h(req.payload.meta.uuid) };
      return { first, second };
    };
    req = await startVendor(need);
    const { first, second } = memosFor();
    assert.deepEqual(Object.keys(second).sort(), ['MemoData', 'MemoType']);
    const badCases = [
      (f, q) => [q, q],
      (f, q) => [f, { ...q, MemoFormat: h('text/plain') }],
      (f, q) => [{ ...q, MemoFormat: h('text/plain') }, f],
    ];
    for (const bad of badCases) {
      const m = memosFor();
      setSigned(req.payload, signed(vendor, bad(m.first, m.second)), vendor.classicAddress);
      const refused = await req.finish();
      assert.deepEqual([refused.status, refused.body.error, refused.body.reason], [400, 'key_statement_invalid', 'challenge_mismatch']);
      req = await startVendor(need);
    }
    const good = memosFor();
    setSigned(req.payload, signed(vendor, [good.first, good.second]), vendor.classicAddress);
    const done = await req.finish();
    assert.equal(done.status, 201, JSON.stringify(done.body));
    assert.equal(done.body.key.payloadUuid, req.payload.meta.uuid);
    const row = await listed(need);
    assert.equal(row.releaseKeys.vendor.attestation, 'xaman_signin_memo');
    assert.equal(row.releaseKeys.vendor.payloadUuid, req.payload.meta.uuid);
    await verifyBoth(need, row);
    const custody = await call('GET', `/v1/custody/needs/${need.id}/release-keys`);
    assert.equal(custody.body.vendor.payloadUuid, req.payload.meta.uuid);

    // A key registered before this change keeps no stored UUID. Nothing derives it from the signed blob.
    const noUuid = structuredClone(row.releaseKeys);
    delete noUuid.vendor.payloadUuid;
    await assert.rejects(kitLib.verifyPartyKeys(noUuid, { need: { id: need.id, vendorAddress: row.vendor.address }, network: 'testnet' }), /release_key_unverified: vendor challenge_mismatch/);
    const otherUuid = structuredClone(row.releaseKeys);
    otherUuid.vendor.payloadUuid = '00000000-0000-4000-8000-000000000000';
    await assert.rejects(kitLib.verifyPartyKeys(otherUuid, { need: { id: need.id, vendorAddress: row.vendor.address }, network: 'testnet' }), /release_key_unverified/);

    const legacyNeed = await publishNeed({}, { keys: false });
    await addCharity(legacyNeed);
    const legacyPair = await kitLib.generatePartyKeyPair();
    const legacyStatement = partyKeys.keyStatement({ needId: legacyNeed.id, role: 'vendor', address: vendor.classicAddress, publicKeyJwk: legacyPair.publicKeyJwk });
    const legacyHex = signed(vendor, [{ ...first, MemoData: h(kitLib.canonicalize(legacyStatement)) }]);
    const legacyTx = xrpl.decode(legacyHex);
    await backend.donorStore.registerReleaseKey({
      needId: legacyNeed.id, role: 'vendor', keyId: legacyStatement.keyId, publicKeyJwk: legacyPair.publicKeyJwk,
      signerAddress: vendor.classicAddress, signerPublicKey: legacyTx.SigningPubKey, signature: legacyTx.TxnSignature,
      signedBlob: legacyHex.toUpperCase(), attestation: 'xaman_signin_memo', keyProtection: 'zk_vault',
    }, clock);
    const legacyRow = await listed(legacyNeed);
    assert.equal('payloadUuid' in legacyRow.releaseKeys.vendor, false);
    await verifyBoth(legacyNeed, legacyRow);

    // A previously stored two-memo key without a UUID is served without one and fails closed.
    const unboundNeed = await publishNeed({}, { keys: false });
    await addCharity(unboundNeed);
    const unboundPair = await kitLib.generatePartyKeyPair();
    const unboundStatement = partyKeys.keyStatement({ needId: unboundNeed.id, role: 'vendor', address: vendor.classicAddress, publicKeyJwk: unboundPair.publicKeyJwk });
    const unboundHex = signed(vendor, [{ ...first, MemoData: h(kitLib.canonicalize(unboundStatement)) }, second]);
    const unboundTx = xrpl.decode(unboundHex);
    await backend.donorStore.registerReleaseKey({
      needId: unboundNeed.id, role: 'vendor', keyId: unboundStatement.keyId, publicKeyJwk: unboundPair.publicKeyJwk,
      signerAddress: vendor.classicAddress, signerPublicKey: unboundTx.SigningPubKey, signature: unboundTx.TxnSignature,
      signedBlob: unboundHex.toUpperCase(), attestation: 'xaman_signin_memo', keyProtection: 'zk_vault',
    }, clock);
    const unboundRow = await listed(unboundNeed);
    assert.equal('payloadUuid' in unboundRow.releaseKeys.vendor, false);
    await assert.rejects(kitLib.verifyPartyKeys(unboundRow.releaseKeys, { need: { id: unboundNeed.id, vendorAddress: unboundRow.vendor.address }, network: 'testnet' }), /release_key_unverified: vendor challenge_mismatch/);

    // The real signed blob round-trips through storage and the donor listing with its UUID.
    const realNeed = await publishNeed({ vendorAddress: real.Account }, { keys: false });
    await addCharity(realNeed);
    const realPair = await kitLib.generatePartyKeyPair();
    await backend.donorStore.registerReleaseKey({
      needId: realNeed.id, role: 'vendor', keyId: realPair.keyId, publicKeyJwk: realPair.publicKeyJwk,
      signerAddress: real.Account, signerPublicKey: real.SigningPubKey, signature: real.TxnSignature,
      signedBlob: realHex, payloadUuid: realUuid, attestation: 'xaman_signin_memo', keyProtection: 'zk_vault',
    }, clock);
    const realRow = await listed(realNeed);
    assert.equal(realRow.releaseKeys.vendor.signedBlob, realHex);
    assert.equal(realRow.releaseKeys.vendor.payloadUuid, realUuid);
    const realMessage = Buffer.from(real.Memos[0].Memo.MemoData, 'hex').toString('utf8');
    assert.equal(verifySignedMemoBlob(realRow.releaseKeys.vendor.signedBlob, { message: realMessage, address: real.Account, payloadUuid: realRow.releaseKeys.vendor.payloadUuid }).valid, true);
    await assert.rejects(kitLib.verifyPartyKeys(realRow.releaseKeys, { need: { id: realNeed.id, vendorAddress: real.Account }, network: 'testnet' }), /release_key_unverified: vendor challenge_mismatch/);
  });

  it('vendor web page: the vendor key is made in the browser and confirmed in Xaman (no command line), and the payout opens on that device', async () => {
    walletToken = await newWalletSession();
    const need = await publishNeed({}, { keys: false });
    const keysUrl = `/v1/custody/needs/${need.id}/release-keys`;
    const legacyVendorDevice = await kitLib.generateDeviceKeyPair(); // what vendorDevice.setup() made in vendor.html before
    const vendorDevice = await kitLib.generateHybridPartyKeyPair(); // new vendor keys come from the account vault, hybrid
    await assert.rejects(globalThis.crypto.subtle.exportKey('jwk', legacyVendorDevice.privateKey), 'the vendor device key cannot be exported');
    const xBody = { role: 'vendor', publicKeyJwk: vendorDevice.publicKeyJwk, mlKemPublicKey: vendorDevice.mlKemPublicKey, keyProtection: 'zk_vault', via: 'xaman' };
    assert.equal((await call('POST', keysUrl, { body: { ...xBody, role: 'donor' } })).body.error, 'invalid_role', 'only vendor or charity keys');
    assert.equal((await call('POST', keysUrl, { body: { ...xBody, signature: 'AB' } })).body.error, 'unknown_field');
    assert.equal((await call('POST', keysUrl, { body: { ...xBody, keyProtection: 'cloud' } })).body.error, 'invalid_key_protection');
    for (const kp of ['device_webauthn', 'software', undefined]) assert.equal((await call('POST', keysUrl, { body: { ...xBody, keyProtection: kp } })).body.error, 'invalid_key_protection', 'new keys must be vault keys: ' + kp);
    assert.equal((await call('POST', keysUrl, { body: { ...xBody, publicKeyJwk: vendorKey.privateKeyJwk } })).body.error, 'public_key_only');
    const start = await call('POST', keysUrl, { body: xBody });
    assert.equal(start.status, 201, JSON.stringify(start.body));
    assert.match(start.body.xaman.websocketUrl, /^wss:\/\/xumm\.app\//);
    const statement = partyKeys.keyStatement({ needId: need.id, role: 'vendor', address: vendor.classicAddress, publicKeyJwk: vendorDevice.publicKeyJwk, mlKemPublicKey: vendorDevice.mlKemPublicKey });
    assert.deepEqual(start.body.statement, statement);
    let created = xaman.last();
    assert.equal(Buffer.from(created.body.txjson.Memos[0].Memo.MemoData, 'hex').toString('utf8'), kitLib.canonicalize(statement), 'Xaman signs exactly the key statement');
    assert.equal(created.body.options.submit, false, 'an off-ledger SignIn: nothing is submitted');
    let finishUrl = `/v1/custody/release-key-requests/${start.body.requestId}/finish`;
    let finishSecret = start.body.requestSecret;
    assert.equal((await call('POST', finishUrl, { body: { requestSecret: finishSecret } })).status, 202, 'not signed yet');
    assert.equal((await call('POST', finishUrl, { body: { requestSecret: 'f'.repeat(64) } })).status, 403);
    xaman.sign(created.uuid, stranger);
    assert.deepEqual((await call('POST', finishUrl, { body: { requestSecret: start.body.requestSecret } })).body, { error: 'wrong_wallet' }, 'only the wallet this order pays');
    // A wrong wallet ends that request; the vendor starts a new one.
    const restart = await call('POST', keysUrl, { body: xBody });
    assert.equal(restart.status, 201, JSON.stringify(restart.body));
    created = xaman.last();
    finishUrl = '/v1/custody/release-key-requests/' + restart.body.requestId + '/finish';
    finishSecret = restart.body.requestSecret;
    xaman.sign(created.uuid, vendor);
    const done = await call('POST', finishUrl, { body: { requestSecret: finishSecret } });
    assert.equal(done.status, 201, JSON.stringify(done.body));
    assert.deepEqual([done.body.key.attestation, done.body.key.keyProtection, done.body.key.signerAddress, done.body.key.keyId],
      ['xaman_signin_memo', 'zk_vault', vendor.classicAddress, statement.keyId]);
    const { verifySignedMemoBlob } = require('../../src/xamanSignIn');
    assert.equal(verifySignedMemoBlob(done.body.key.signedBlob, { message: kitLib.canonicalize(statement), address: vendor.classicAddress, payloadUuid: created.uuid }).valid, true, 'anyone can re-check the registration with its payload UUID');
    assert.equal(verifySignedMemoBlob(done.body.key.signedBlob, { message: kitLib.canonicalize(statement), address: vendor.classicAddress }).valid, false, 'extra xaman-signin memo is rejected when payloadUuid is omitted');
    assert.equal((await call('POST', finishUrl, { body: { requestSecret: finishSecret } })).status, 200, 'a repeat finish returns the registered key');
    assert.equal((await call('POST', keysUrl, { body: xBody })).body.alreadyRegistered, true);
    const other = await kitLib.generateDeviceKeyPair();
    assert.equal((await call('POST', keysUrl, { body: { ...xBody, publicKeyJwk: other.publicKeyJwk } })).body.error, 'release_key_already_registered');

    // Charity: device-bound key from the portal. Donor gives; vendor proves; charity confirms and hands its half.
    const charityDevice = await kitLib.generateHybridPartyKeyPair();
    const cStatement = partyKeys.keyStatement({ needId: need.id, role: 'charity', address: charity.classicAddress, publicKeyJwk: charityDevice.publicKeyJwk, mlKemPublicKey: charityDevice.mlKemPublicKey });
    const c = await call('POST', keysUrl, { token: walletToken, body: { role: 'charity', publicKeyJwk: charityDevice.publicKeyJwk, mlKemPublicKey: charityDevice.mlKemPublicKey, keyProtection: 'zk_vault', ...partyKeys.signStatement(cStatement, charity) } });
    assert.equal(c.status, 201, JSON.stringify(c.body));
    const given = await give(need, { method: 'manual', account: donor.classicAddress },
      await kitFor(need, { vendor: pub(vendorDevice), charity: pub(charityDevice) }));
    assert.equal(given.status, 201, JSON.stringify(given.body));
    const landed = landOnLedger(given.body.unsignedTx);
    const linked = await call('POST', `/v1/donor/gifts/${given.body.gift.id}/finish`, { body: { txHash: landed.hash } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    const condition = given.kit.condition;
    const kitUrl = `/v1/custody/release-kits/${condition}`;
    clock += 2 * 3600_000;
    walletToken = await newWalletSession();
    // Delivery details (where, when, notes) travel only as a fingerprint ("other" record).
    const evidence = [{ kind: 'invoice', sha256: sha(`invoice-v-${condition}`) }, { kind: 'photo', sha256: sha(`photo-v-${condition}`) }, { kind: 'other', sha256: sha(`details-v-${condition}`) }];
    const p = await call('POST', `/v1/deliveries/escrows/${linked.body.gift.escrowId}/proofs`, { body: { evidence, deliveredAt: new Date(clock - 3600_000).toISOString(), location: locationBody(clock) } });
    assert.equal(p.status, 201, JSON.stringify(p.body));
    const vf = await call('POST', `/v1/deliveries/signatures/${p.body.requestId}/finish`, { body: { requestSecret: p.body.requestSecret, signature: signStatement(p.body.statement, vendor.seed) } });
    assert.equal(vf.status, 200, JSON.stringify(vf.body));
    const d = await call('POST', `/v1/charity/deliveries/${vf.body.proof.id}/decision`, { token: walletToken, body: { decision: 'confirm', location: locationBody(clock) } });
    const cf = await call('POST', `/v1/charity/deliveries/signatures/${d.body.requestId}/finish`, { token: walletToken, body: { requestSecret: d.body.requestSecret, signature: signStatement(d.body.statement, charity.seed) } });
    assert.equal(cf.status, 200, JSON.stringify(cf.body));
    const kit = (await call('GET', kitUrl)).body;
    const half = await kitLib.relockCharityHalf({ kit, charityPrivateKeyJwk: charityDevice.privateKeyJwk, vendorKey: pub(vendorDevice) });
    assert.equal((await call('POST', `${kitUrl}/charity-half`, { token: walletToken, body: { half } })).status, 201);

    // vendor.html "Your payouts": the queue shows it ready; the vendor's device opens it locally.
    const queue = await call('GET', `/v1/custody/release-queue?vendor=${vendor.classicAddress}`);
    const g = queue.body.gifts.find((x) => x.condition === condition);
    assert.equal(g.release.state, 'ready');
    const fulfillment = await kitLib.recoverFulfillmentAsVendor({ kit: g, charityHalf: g.charityHalf,
      vendorPrivateKeyJwk: vendorDevice.privateKeyJwk,
      expectedBinding: { condition, needId: g.gift.needId, destination: g.gift.destination, destinationTag: g.gift.destinationTag, amountDrops: g.gift.amountDrops } });
    assert.ok(validateFulfillment(fulfillment, condition));
    const base = g.release.releasePackage.unsigned_escrow_finish;
    const minFee = 10 * (33 + Math.floor(fulfillment.length / 2 / 16)); // same formula as vendor.html
    assert.equal(String(minFee), escrowFinishFeeDrops(fulfillment, '10'));
    const tx = { ...base, Fulfillment: fulfillment.toUpperCase(), Fee: String(Math.max(minFee, Number(base.Fee) || 0)) };
    assert.deepEqual([tx.TransactionType, tx.Condition, tx.Owner], ['EscrowFinish', condition, donor.classicAddress]);
    xrpl.validate(tx);
    assert.doesNotMatch(JSON.stringify(queue.body), new RegExp(fulfillment, 'i'), 'VeriChar never serves the fulfillment');
  });

  it('charity page: the bio, QR page link, and Google Maps link, with area-only that never stores or shows a street address', async () => {
    walletToken = await newWalletSession();
    const me = await call('GET', '/v1/charity/session', { token: walletToken });
    const id = me.body.charity.id;
    assert.equal(me.body.charity.bioPagePath, `/donate?charity=${id}`);
    const save = (bio, token = walletToken) => call('POST', '/v1/charity/bio', { token, body: { bio } });
    assert.equal((await save({ city: 'Waukegan', region: 'IL' }, 'nope')).status, 401);
    assert.equal((await save({ city: '', region: 'IL' })).body.error, 'bio_city_required');
    assert.equal((await save({ city: 'Waukegan', region: 'IL', website: 'http://example.org' })).body.error, 'invalid_bio_website');
    assert.equal((await save({ city: 'Waukegan', region: 'IL', phone: '1' })).body.error, 'invalid_bio_field');
    assert.equal((await save({ city: '<b>x</b>', region: 'IL' })).body.error, 'invalid_bio_city');
    assert.equal((await call('GET', '/v1/charity/bio', { token: walletToken })).status, 405);

    // Full address: shown, and the map link points at it.
    let r = await save({ about: 'Meals and beds for families.', street: '100 Harbor Rd', city: 'Waukegan', region: 'IL', postalCode: '60085', website: 'https://example.org' });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    let pub = await call('GET', `/v1/public/charities/${id}`);
    assert.equal(pub.status, 200, JSON.stringify(pub.body));
    assert.equal(pub.body.charity.location.place, '100 Harbor Rd, Waukegan, IL 60085');
    assert.equal(pub.body.charity.mapsUrl, 'https://www.google.com/maps/search/?api=1&query=' + encodeURIComponent('100 Harbor Rd, Waukegan, IL 60085'));
    assert.equal(pub.body.charity.pagePath, `/donate?charity=${id}`);

    // Area only (for example a domestic violence shelter): the street is dropped before saving.
    r = await save({ about: 'Safe housing.', street: '100 Harbor Rd', city: 'Waukegan', region: 'IL', postalCode: '60085', areaOnly: true });
    assert.equal(r.status, 200, JSON.stringify(r.body));
    assert.deepEqual([r.body.bio.street, r.body.bio.postalCode, r.body.bio.areaOnly], ['', '', true]);
    pub = await call('GET', `/v1/public/charities/${id}`);
    assert.equal(pub.body.charity.location.place, 'Within the Waukegan, IL area');
    assert.equal(pub.body.charity.location.areaOnly, true);
    assert.equal(pub.body.charity.mapsUrl, null);
    assert.doesNotMatch(JSON.stringify(pub.body), /Harbor Rd|60085/, 'no street address or ZIP anywhere in the public answer');
    const again = await call('GET', '/v1/charity/session', { token: walletToken });
    assert.doesNotMatch(JSON.stringify(again.body.charity.bio), /Harbor Rd|60085/, 'and none stored');
    assert.doesNotMatch(JSON.stringify(pub.body), /"account"|rippl|seed|secret/i, 'a bio page carries no wallet or key details');

    assert.equal((await call('GET', '/v1/public/charities/00000000-0000-4000-8000-000000000000')).status, 404);
    assert.equal((await call('POST', `/v1/public/charities/${id}`, { body: {} })).status, 405);
  });

  it('ACCOUNT_SECURITY_ENFORCED: charity, vendor and enterprise routes need a full account session; donor giving stays ungated', async () => {
    // A second server on the same stores, with mandatory passcode + 2FA switched on.
    const gated = createApiServer({
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: backend.applicationStore, applicationDataKey: DATA_KEY,
      verifyApplication: async () => true, walletProofNonces: backend.walletProofNonces, charityPortalStore: backend.charityPortalStore,
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => backend.applicationStore.getForReview(id),
      xamanClient: xaman, emailSender: { name: 'test', send: async () => {} }, verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity', now: () => clock, codeHash: 'c'.repeat(40), vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: backend.deliveryStore, deliveryLedger: ledger, donorStore: backend.donorStore,
      accountSecurityStore: createMemoryAccountSecurityStore(), accountSecurityEnforced: true,
    });
    await new Promise((resolve) => gated.listen(0, '127.0.0.1', resolve));
    const g = 'http://127.0.0.1:' + gated.address().port;
    try {
      const need = await publishNeed({}, { keys: false });
      const keysPath = '/v1/custody/needs/' + need.id + '/release-keys';
      // Vendor (custody) route: refused without the header, refused for the wrong role, accepted with a full vendor session.
      const vBody = keyBody(need.id, 'vendor', vendorKey, vendor);
      const noHeader = await jsonCall(g, 'POST', keysPath, { body: vBody });
      assert.deepEqual([noHeader.status, noHeader.body.error], [403, 'account_security_required']);
      const vendorFull = await fullSession(g, 'vendor', vendor, () => clock);
      const charityFull = await fullSession(g, 'charity', charity, () => clock);
      const wrongRole = await jsonCall(g, 'POST', keysPath, { body: vBody, headers: { 'x-verichar-account-session': charityFull.token } });
      assert.deepEqual([wrongRole.status, wrongRole.body.error], [403, 'account_mismatch']);
      const vendorHalf = await walletSession(g, 'vendor', vendor); // wallet only: no passcode / 2FA yet in this session
      assert.equal((await jsonCall(g, 'POST', keysPath, { body: vBody, headers: { 'x-verichar-account-session': vendorHalf.token } })).body.error, 'second_factor_required');
      const vOk = await jsonCall(g, 'POST', keysPath, { body: vBody, headers: { 'x-verichar-account-session': vendorFull.token } });
      assert.equal(vOk.status, 201, JSON.stringify(vOk.body));
      // Charity route: same gate.
      const cBody = keyBody(need.id, 'charity', charityKey, charity);
      assert.equal((await jsonCall(g, 'POST', keysPath, { body: cBody })).body.error, 'account_security_required');
      assert.equal((await jsonCall(g, 'POST', keysPath, { body: cBody, headers: { 'x-verichar-account-session': charityFull.token } })).status, 201);

      // Enterprise portal actions: gated; the public read-only specs are not.
      const ent = xrpl.Wallet.generate();
      const policy = { name: 'Gated policy' };
      for (const path of ['/v1/enterprise/policy/validate', '/v1/enterprise/charity-matcher']) {
        const none = await jsonCall(g, 'POST', path, { body: policy });
        assert.deepEqual([none.status, none.body.error], [403, 'account_security_required'], path);
        assert.equal((await jsonCall(g, 'POST', path, { body: policy, headers: { 'x-verichar-account-session': vendorFull.token } })).body.error, 'account_mismatch', path);
      }
      const entHalf = await walletSession(g, 'enterprise', ent);
      assert.equal(entHalf.secondFactor.required, true, 'enterprise accounts must turn on 2-step verification');
      assert.equal((await jsonCall(g, 'POST', '/v1/enterprise/policy/validate', { body: policy, headers: { 'x-verichar-account-session': entHalf.token } })).body.error, 'second_factor_required');
      const entFull = await fullSession(g, 'enterprise', ent, () => clock);
      const valid = await jsonCall(g, 'POST', '/v1/enterprise/policy/validate', { body: policy, headers: { 'x-verichar-account-session': entFull.token } });
      assert.ok([200, 422].includes(valid.status), JSON.stringify(valid.body));
      assert.ok(!['account_security_required', 'second_factor_required', 'account_mismatch'].includes(valid.body && valid.body.error));
      const match = await jsonCall(g, 'POST', '/v1/enterprise/charity-matcher', { body: {}, headers: { 'x-verichar-account-session': entFull.token } });
      assert.equal(match.status, 200, JSON.stringify(match.body));
      for (const path of ['/v1/enterprise/portal-config', '/v1/enterprise/analytics-schema']) assert.equal((await jsonCall(g, 'GET', path)).status, 200, path);

      // Donor giving: no account, no header, no 2FA, ever.
      const listed = await jsonCall(g, 'GET', '/v1/donor/needs');
      assert.equal(listed.status, 200);
      assert.ok(listed.body.needs.some((n) => n.id === need.id && !n.givingPausedReason));
      const kit = await kitFor(need);
      const gift = await jsonCall(g, 'POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'manual', account: donor.classicAddress, ...kitBody(kit) } });
      assert.equal(gift.status, 201, JSON.stringify(gift.body));
      assert.equal((await jsonCall(g, 'GET', '/v1/donor/gifts?account=' + donor.classicAddress)).status, 200);
      assert.equal((await jsonCall(g, 'GET', keysPath)).status, 200, 'reading the registered keys stays public');
      const donorAcct = await walletSession(g, 'donor', donor);
      assert.equal(donorAcct.secondFactor.required, false, 'a donor account is optional and 2FA is not mandatory');
    } finally {
      await new Promise((resolve) => gated.close(resolve));
    }
    // With enforcement off (this suite's main server), enterprise actions need no account session.
    const open = await call('POST', '/v1/enterprise/charity-matcher', { body: {} });
    assert.equal(open.status, 200);
  });

  it('t56u: delivery GPS / photo metadata never appears on public, donor, custody, charity, or shelter (area-only) pages', async () => {
    const charityList = await call('GET', '/v1/charity/deliveries', { token: walletToken });
    const proofIds = charityList.body.needs.flatMap((n) => n.gifts).map((g) => g.proof && g.proof.id).filter(Boolean);
    let sealed = 0;
    for (const id of proofIds) sealed += (await backend.deliveryStore.listLocationEvidence(id)).length;
    assert.ok(sealed >= 2, 'the flows above stored vendor and charity location evidence (sealed)');
    const me = await call('GET', '/v1/charity/session', { token: walletToken });
    const charityId = me.body.charity.id;
    const shelter = await call('GET', `/v1/public/charities/${charityId}`);
    assert.equal(shelter.body.charity.location.areaOnly, true, 'the charity is an area-only (DV shelter style) listing');
    const queue = await call('GET', `/v1/custody/release-queue?vendor=${vendor.classicAddress}`);
    const reads = [
      ['charity deliveries', charityList],
      ['charity session', me],
      ['shelter page', shelter],
      ['public charities', await call('GET', '/v1/public/charities')],
      ['public needs', await call('GET', '/v1/public/needs')],
      ['public needs for the charity', await call('GET', `/v1/public/needs?charity=${charityId}`)],
      ['donor needs', await call('GET', '/v1/donor/needs')],
      ['donor gifts', await call('GET', `/v1/donor/gifts?account=${donor.classicAddress}`)],
      ['release queue', queue],
      ['release kit', await call('GET', `/v1/custody/release-kits/${manualGift.tx.Condition}`)],
      ['release keys', await call('GET', `/v1/custody/needs/${manualNeed.id}/release-keys`)],
      ['need view', await call('GET', `/v1/deliveries/needs/${manualNeed.id}`)],
    ];
    for (const [where, r] of reads) {
      assert.ok(r.status < 500, where + ' ' + r.status);
      assertNoLocationLeak(assert, r.body, where);
    }
  });

  it('C-5: gift finish binds Xaman payload, donorAccount, and rollover owner + CancelAfter', async () => {
    const need = await publishNeed({ item: 'Winter blankets', quantity: 2, unitPriceXrp: '5' });
    // 1. Xaman gift refuses a caller-supplied txHash
    const xGift = await give(need, { method: 'xaman', account: donor.classicAddress });
    assert.equal(xGift.status, 201, JSON.stringify(xGift.body));
    const landedX = landOnLedger(xGift.body.unsignedTx);
    const badTxHash = await call('POST', `/v1/donor/gifts/${xGift.body.gift.id}/finish`, { body: { txHash: landedX.hash } });
    assert.deepEqual([badTxHash.status, badTxHash.body.error], [400, 'xaman_tx_hash_not_allowed']);

    // 2. Manual gift enforces created.owner === reqRecord.donorAccount
    const need2 = await publishNeed({ item: 'Warm socks', quantity: 4, unitPriceXrp: '5' });
    const mGift = await give(need2, { method: 'manual', account: donor.classicAddress });
    assert.equal(mGift.status, 201, JSON.stringify(mGift.body));
    const wrongOwnerLanded = landOnLedger(mGift.body.unsignedTx, { owner: stranger.classicAddress });
    const wrongOwnerRes = await call('POST', `/v1/donor/gifts/${mGift.body.gift.id}/finish`, { body: { txHash: wrongOwnerLanded.hash } });
    assert.deepEqual([wrongOwnerRes.status, wrongOwnerRes.body.error], [409, 'donor_account_mismatch']);

    // Link the genuine gift from donor, then test rollover binding (same owner + strictly later CancelAfter)
    const rightOwnerLanded = landOnLedger(mGift.body.unsignedTx);
    const linked = await call('POST', `/v1/donor/gifts/${mGift.body.gift.id}/finish`, { body: { txHash: rightOwnerLanded.hash } });
    assert.equal(linked.status, 201, JSON.stringify(linked.body));
    const origCancelAfter = linked.body.escrow.cancelAfter;
    const rollKit = await kitFor(need2);
    const rollStart = await call('POST', `/v1/donor/gifts/${mGift.body.gift.id}/rollover`, {
      body: {
        method: 'manual',
        account: donor.classicAddress,
        newCancelAfter: origCancelAfter + 3 * 86400,
        condition: rollKit.condition,
        sealedEnvelope: rollKit.sealedEnvelope,
        oracleShares: rollKit.oracleShares,
      },
    });
    assert.equal(rollStart.status, 201, JSON.stringify(rollStart.body));

    // Rollover with CancelAfter <= original CancelAfter is refused
    const notExtended = landOnLedger({ ...rollStart.body.unsignedTx, CancelAfter: origCancelAfter });
    const notExtRes = await call('POST', `/v1/donor/gifts/${rollStart.body.gift.id}/finish`, { body: { txHash: notExtended.hash } });
    assert.deepEqual([notExtRes.status, notExtRes.body.error], [409, 'rollover_cancel_after_not_extended']);

    // Rollover with a different owner is refused
    const otherOwnerRoll = landOnLedger(rollStart.body.unsignedTx, { owner: stranger.classicAddress });
    const otherOwnerRes = await call('POST', `/v1/donor/gifts/${rollStart.body.gift.id}/finish`, { body: { txHash: otherOwnerRoll.hash } });
    assert.deepEqual([otherOwnerRes.status, otherOwnerRes.body.error], [409, 'donor_account_mismatch']);
  });

  it('donor gift ownership: another caller cannot release a reservation, and the owner can release their own expired escrow', async () => {
    clock += 61 * 1000;
    walletToken = await newWalletSession();
    const raw = async (method, url, { body, cookie, csrf = false, token } = {}) => {
      const headers = {};
      if (body !== undefined) headers['content-type'] = 'application/json';
      if (cookie) headers.cookie = cookie;
      if (csrf) { headers['x-verichar-csrf'] = '1'; headers.origin = 'https://verichar.net'; }
      if (token) headers.authorization = 'Bearer ' + token;
      const res = await fetch(base + url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' });
      return { status: res.status, body: await res.json(), cookies: res.headers.getSetCookie() };
    };
    const giftCookie = (r) => {
      const c = r.cookies.find((x) => x.startsWith('vc_xaman_gift='));
      return c ? c.split(';')[0] : null;
    };
    const cleared = (r) => r.cookies.some((c) => c.startsWith('vc_xaman_gift=;') && c.includes('Max-Age=0'));
    const start = async (need, extra = {}) => {
      const kit = await kitFor(need);
      const r = await raw('POST', '/v1/donor/needs/' + need.id + '/gifts', {
        body: { method: 'manual', account: donor.classicAddress, ...kitBody(kit), ...extra },
      });
      assert.equal(r.status, 201, JSON.stringify(r.body));
      return { ...r, kit, id: r.body.gift.id, tx: r.body.unsignedTx };
    };
    const finish = (g, body = {}, opts = {}) => raw('POST', '/v1/donor/gifts/' + g.id + '/finish', { body, ...opts });
    const held = async (g) => {
      // Releasing sets expiry to at least one millisecond after creation.
      clock += 1;
      const rec = await backend.donorStore.getRequest(g.id);
      return rec.status === 'started' && Date.parse(rec.expiresAt) > clock;
    };
    const expired = () => ({ cancelAfter: xrpl.unixTimeToRippleTime(clock) - 60 });

    const need = await publishNeed();
    const victim = await start(need);
    const cookie = giftCookie(victim);
    assert.ok(cookie, JSON.stringify(victim.cookies));
    assert.ok(!cookie.includes(victim.body.requestSecret));
    assert.match(victim.body.requestSecret, /^[0-9a-f]{64}$/);

    const list = await raw('GET', '/v1/donor/gifts?account=' + donor.classicAddress);
    assert.equal(list.status, 200);
    assert.ok(!JSON.stringify(list.body.pending).includes(victim.id), 'public listing omits pending request ids');
    assert.ok(list.body.pending.some((p) => p.needId === need.id && p.heldUntil));
    const ownList = await raw('GET', '/v1/donor/gifts?account=' + donor.classicAddress, { cookie, csrf: true });
    assert.ok(ownList.body.pending.some((p) => p.id === victim.id));
    const noCsrfList = await raw('GET', '/v1/donor/gifts?account=' + donor.classicAddress, { cookie });
    assert.ok(!JSON.stringify(noCsrfList.body.pending).includes(victim.id));

    const otherKit = await kitFor(need);
    const unrelated = landOnLedger({ ...victim.tx, Condition: otherKit.condition }, { owner: stranger.classicAddress, hash: sha('unrelated-expired').toUpperCase(), ...expired() });
    const ownExpired = landOnLedger(victim.tx, { hash: sha('victim-expired').toUpperCase(), ...expired() });

    for (const attempt of [
      [{ txHash: unrelated.hash }, {}],
      [{ txHash: ownExpired.hash }, {}],
      [{ txHash: ownExpired.hash, requestSecret: 'f'.repeat(64) }, {}],
      [{ txHash: ownExpired.hash }, { cookie, csrf: false }],
    ]) {
      const r = await finish(victim, attempt[0], attempt[1]);
      assert.deepEqual([r.status, r.body.error], [404, 'gift_not_found']);
      assert.equal(await held(victim), true);
      assert.equal(cleared(r), false);
    }

    // Even with the owner's proof, an unrelated escrow does not free this reservation.
    let r = await finish(victim, { txHash: unrelated.hash }, { cookie, csrf: true });
    assert.deepEqual([r.status, r.body.error], [409, 'donor_account_mismatch']);
    assert.equal(await held(victim), true);

    const sameOwnerOther = landOnLedger({ ...victim.tx, Condition: otherKit.condition }, { hash: sha('same-owner-other').toUpperCase(), ...expired() });
    r = await finish(victim, { txHash: sameOwnerOther.hash, requestSecret: victim.body.requestSecret });
    assert.deepEqual([r.status, r.body.error], [409, 'escrow_cancel_after_passed']);
    assert.equal(await held(victim), true);

    const wrongDestination = landOnLedger(victim.tx, { hash: sha('wrong-destination').toUpperCase(), destination: stranger.classicAddress, ...expired() });
    r = await finish(victim, { txHash: wrongDestination.hash, requestSecret: victim.body.requestSecret });
    assert.equal(r.status, 409, JSON.stringify(r.body));
    assert.equal(await held(victim), true);
    const failedHash = sha('unrelated-failed').toUpperCase();
    ledger.inspectEscrowCreateTx = async (h) => (h === failedHash
      ? { status: 'failed', result: 'tecUNFUNDED', hash: h, owner: stranger.classicAddress, destination: victim.tx.Destination, destinationTag: victim.tx.DestinationTag, condition: otherKit.condition }
      : null);
    try {
      r = await finish(victim, { txHash: failedHash, requestSecret: victim.body.requestSecret });
      assert.deepEqual([r.status, r.body.error], [409, 'escrow_tx_failed']);
      assert.equal(await held(victim), true);
      const matching = { status: 'failed', result: 'tecUNFUNDED', hash: failedHash, owner: donor.classicAddress,
        destination: victim.tx.Destination, destinationTag: victim.tx.DestinationTag, condition: victim.tx.Condition,
        needMemo: { needId: need.id } };
      for (const change of [
        { owner: stranger.classicAddress },
        { destination: stranger.classicAddress },
        { condition: otherKit.condition },
        { destinationTag: victim.tx.DestinationTag + 1 },
        { needMemo: { needId: '0b6f3c1e-6a7d-4c55-9d0e-2f1a3b4c5d6e' } },
        { needMemo: { invalid: true } },
      ]) {
        ledger.inspectEscrowCreateTx = async () => ({ ...matching, ...change });
        r = await finish(victim, { txHash: failedHash, requestSecret: victim.body.requestSecret });
        assert.deepEqual([r.status, r.body.error], [409, 'escrow_tx_failed']);
        assert.equal(await held(victim), true, JSON.stringify(change));
      }
      ledger.inspectEscrowCreateTx = async () => matching;
      r = await finish(victim, { txHash: failedHash });
      assert.deepEqual([r.status, r.body.error], [404, 'gift_not_found']);
      assert.equal(await held(victim), true);
    } finally {
      delete ledger.inspectEscrowCreateTx;
    }

    // The donor's own expired escrow releases the donor's reservation.
    r = await finish(victim, { txHash: ownExpired.hash }, { cookie, csrf: true });
    assert.deepEqual([r.status, r.body.error], [409, 'escrow_cancel_after_passed']);
    assert.equal(await held(victim), false);
    assert.equal(cleared(r), true);

    // The donor's own failed transaction for this need releases the reservation.
    const ownFailed = await start(need);
    try {
      ledger.inspectEscrowCreateTx = async (h) => ({
        status: 'failed', result: 'tecUNFUNDED', hash: h, owner: donor.classicAddress,
        destination: ownFailed.tx.Destination, destinationTag: ownFailed.tx.DestinationTag,
        condition: ownFailed.tx.Condition, needMemo: { needId: need.id },
      });
      r = await finish(ownFailed, { txHash: failedHash }, { cookie: giftCookie(ownFailed), csrf: true });
      assert.deepEqual([r.status, r.body.error], [409, 'escrow_tx_failed']);
      assert.equal(await held(ownFailed), false);
      assert.equal(cleared(r), true);
    } finally {
      delete ledger.inspectEscrowCreateTx;
    }

    // Mobile: the body secret works without a cookie.
    const mobile = await start(need, { method: 'xaman', client: 'mobile' });
    assert.equal(giftCookie(mobile), null);
    assert.equal((await finish(mobile, { requestSecret: mobile.body.requestSecret })).body.state, 'waiting_for_signature');
    xaman.reject(xaman.last().uuid);
    r = await finish(mobile, { requestSecret: mobile.body.requestSecret });
    assert.deepEqual([r.status, r.body.state], [202, 'declined']);
    assert.equal(await held(mobile), false);

    // A signed-in account for the same wallet also proves ownership.
    const session = await fullSession(base, 'donor', donor, () => clock);
    const signedList = await raw('GET', '/v1/donor/gifts?account=' + donor.classicAddress, { token: session.token });
    assert.equal(signedList.status, 200);

    for (const outcome of ['declined', 'expired']) {
      clock += 61 * 1000;
      const g = await start(need, { method: 'xaman' });
      const c = giftCookie(g);
      r = await finish(g, {}, { cookie: c, csrf: true });
      assert.deepEqual([r.status, r.body.state], [202, 'waiting_for_signature']);
      assert.equal(cleared(r), false, 'pending keeps the cookie');
      const listed = await raw('GET', '/v1/donor/gifts?account=' + donor.classicAddress, { token: session.token });
      assert.ok(listed.body.pending.some((p) => p.id === g.id));
      if (outcome === 'declined') {
        xaman.reject(xaman.last().uuid);
        r = await finish(g, {}, { cookie: c, csrf: true });
      } else {
        xaman.expire(xaman.last().uuid);
        r = await finish(g, {}, { token: session.token, cookie: c, csrf: true });
      }
      assert.deepEqual([r.status, r.body.state], [202, outcome]);
      assert.equal(cleared(r), true);
      assert.equal(await held(g), false);
    }

    // Web resume: the real page code uses the cookie, and a terminal answer clears saved state once.
    const fs = require('node:fs');
    const path = require('node:path');
    const html = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'web', 'donate.html'), 'utf8');
    const apiCode = html.slice(html.indexOf('  async function api('), html.indexOf("  api('/healthz')"));
    const finishCode = html.slice(html.indexOf('  let finishingGift = false;'), html.indexOf('  // Bookkeeping CSV'));
    assert.ok(apiCode.length > 0 && finishCode.length > 0);

    clock += 61 * 1000;
    const web = await start(need, { method: 'xaman' });
    const webCookie = giftCookie(web);
    const sent = xaman.last().uuid;
    const data = new Map([['pending', { giftId: web.id, method: 'xaman' }]]);
    const saved = { del: (k) => data.delete(k), set: (k, v) => data.set(k, v), get: (k) => data.get(k) };
    const messages = [];
    const pageFetch = (url, opts) => fetch(url, { ...opts, headers: { ...opts.headers, origin: 'https://verichar.net', ...(data.has('done') ? {} : { cookie: webCookie }) } });
    const names = ['API', 'AbortController', 'setTimeout', 'clearTimeout', 'fetch', '$', 'HASH_RE', 'showMsg', 'ERRORS', 'store', 'PENDING_KEY',
      'STATE_TEXT', 'stopXamanWatch', 'errorText', 'sleep', 'document'];
    const webFinish = new Function(...names, apiCode + finishCode + '; return finish;')(
      base, AbortController, setTimeout, clearTimeout, pageFetch, () => null, /^[0-9A-Fa-f]{64}$/,
      (el, kind, text) => messages.push(text), {}, saved, 'pending',
      { declined: 'declined', expired: 'expired', waiting_for_signature: 'waiting' }, () => {}, (body) => body && body.error, async () => {}, {});
    // Pending: keep the saved gift.
    await webFinish(saved.get('pending'), { attempts: 1 });
    assert.ok(saved.get('pending'));
    xaman.reject(sent);
    await webFinish(saved.get('pending'), { attempts: 1 });
    assert.equal(saved.get('pending'), undefined);
    assert.equal(messages[messages.length - 1], 'declined');
  });

  it('release-key resume cookie stays while pending and clears on each terminal outcome', async () => {
    walletToken = await newWalletSession();
    const device = await kitLib.generateHybridPartyKeyPair(); // new release keys are hybrid on Testnet too
    const send = async (url, body, cookie, csrf = true) => {
      const headers = { 'content-type': 'application/json' };
      if (cookie) headers.cookie = cookie;
      if (csrf) headers['x-verichar-csrf'] = '1';
      const res = await fetch(base + url, { method: 'POST', headers, body: JSON.stringify(body), redirect: 'manual' });
      return { status: res.status, body: await res.json(), cookies: res.headers.getSetCookie() };
    };
    const clearsCookie = (r) => r.cookies.some((c) => c.startsWith('vc_xaman_release_key=;') && c.includes('Max-Age=0'));
    for (const outcome of ['declined', 'expired', 'wrong_wallet', 'invalid', 'stale', 'success']) {
      const need = await publishNeed({}, { keys: false });
      const start = await send('/v1/custody/needs/' + need.id + '/release-keys',
        { role: 'vendor', publicKeyJwk: device.publicKeyJwk, mlKemPublicKey: device.mlKemPublicKey, keyProtection: 'zk_vault', via: 'xaman' });
      assert.equal(start.status, 201, JSON.stringify(start.body));
      const set = start.cookies.find((c) => c.startsWith('vc_xaman_release_key='));
      assert.ok(set, JSON.stringify(start.cookies));
      const cookie = set.split(';')[0];
      const url = '/v1/custody/release-key-requests/' + start.body.requestId + '/finish';
      const uuid = xaman.last().uuid;
      let r = await send(url, {}, cookie);
      assert.equal(r.status, 202, outcome);
      assert.equal(clearsCookie(r), false, outcome);

      if (outcome === 'stale') {
        const stale = 'vc_xaman_release_key=' + start.body.requestId + '.' + 'f'.repeat(64);
        r = await send(url, {}, cookie, false);
        assert.equal(r.status, 403);
        assert.equal(clearsCookie(r), false);
        r = await send(url, {}, stale);
        assert.equal(r.status, 403);
        assert.equal(clearsCookie(r), true);
        continue;
      }
      if (outcome === 'declined') xaman.reject(uuid);
      else if (outcome === 'expired') xaman.expire(uuid);
      else if (outcome === 'wrong_wallet') xaman.sign(uuid, stranger);
      else if (outcome === 'invalid') xaman.sign(uuid, vendor, { memoText: 'different statement' });
      else xaman.sign(uuid, vendor);
      r = await send(url, {}, cookie);
      if (outcome === 'success') assert.equal(r.status, 201, JSON.stringify(r.body));
      else assert.ok(r.status >= 400 && r.status < 500, outcome + ' ' + JSON.stringify(r));
      assert.equal(clearsCookie(r), true, outcome + ' ' + JSON.stringify(r));
      if (outcome === 'declined' || outcome === 'expired' || outcome === 'success') {
        r = await send(url, {}, cookie);
        // A decline is kept, so a replay still says declined (409) instead of expired.
        // A registered request answers with its key again.
        assert.equal(r.status, { declined: 409, success: 200 }[outcome] ?? 410, outcome + ': replay');
        assert.equal(clearsCookie(r), true, outcome + ': replay clears');
      }
    }
  });

  it('two gifts open in one browser resume independently from the donor gift cookie', async () => {
    clock += 61 * 1000;
    walletToken = await newWalletSession();
    const raw = async (method, url, { body, cookie, csrf = false } = {}) => {
      const headers = {};
      if (body !== undefined) headers['content-type'] = 'application/json';
      if (cookie) headers.cookie = cookie;
      if (csrf) { headers['x-verichar-csrf'] = '1'; headers.origin = 'https://verichar.net'; }
      const res = await fetch(base + url, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), redirect: 'manual' });
      return { status: res.status, body: await res.json(), cookies: res.headers.getSetCookie() };
    };
    // Browser jar for the donor gift cookie.
    const jar = { value: null };
    const apply = (r) => {
      for (const c of r.cookies.filter((x) => x.startsWith('vc_xaman_gift='))) {
        jar.value = /Max-Age=0(;|$)/.test(c) ? null : c.split(';')[0];
      }
      return r;
    };
    const start = async (need) => {
      clock += 61 * 1000;
      const kit = await kitFor(need);
      const r = apply(await raw('POST', '/v1/donor/needs/' + need.id + '/gifts', {
        body: { method: 'xaman', account: donor.classicAddress, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, condition: kit.condition },
        cookie: jar.value,
      }));
      assert.equal(r.status, 201, JSON.stringify(r.body));
      return { id: r.body.gift.id, payload: xaman.last().uuid };
    };
    const finish = (g) => raw('POST', '/v1/donor/gifts/' + g.id + '/finish', { body: {}, cookie: jar.value, csrf: true });
    const listed = async (g) => {
      const r = await raw('GET', '/v1/donor/gifts?account=' + donor.classicAddress, { cookie: jar.value, csrf: true });
      return r.body.pending.some((p) => p.id === g.id);
    };

    const needA = await publishNeed();
    const needB = await publishNeed({ item: 'Blankets' });
    const a = await start(needA);
    const b = await start(needB);
    assert.equal(jar.value.split('~').length, 2, 'starting the second gift keeps the first gift proof');
    assert.equal(await listed(a), true, 'first gift still resumes after the second started');
    assert.equal(await listed(b), true);
    const noCsrf = await raw('GET', '/v1/donor/gifts?account=' + donor.classicAddress, { cookie: jar.value });
    assert.ok(!JSON.stringify(noCsrf.body.pending).includes(a.id) && !JSON.stringify(noCsrf.body.pending).includes(b.id), 'CSRF header still required');

    // Both are still waiting for a signature: pending answers, and both proofs stay.
    for (const g of [a, b, a]) {
      const r = apply(await finish(g));
      assert.deepEqual([r.status, r.body.state], [202, 'waiting_for_signature'], JSON.stringify(r.body));
    }
    assert.equal(jar.value.split('~').length, 2);

    // The second gift is declined: only its proof is removed, and the first gift still resumes.
    xaman.reject(b.payload);
    let r = apply(await finish(b));
    assert.deepEqual([r.status, r.body.state], [202, 'declined'], JSON.stringify(r.body));
    assert.ok(jar.value && !jar.value.includes(b.id), 'declined gift proof removed');
    assert.ok(jar.value.includes(a.id), 'first gift proof kept');
    r = apply(await finish(a));
    assert.deepEqual([r.status, r.body.state], [202, 'waiting_for_signature'], JSON.stringify(r.body));
    // Asking again about the ended gift is a clean answer, not a loop, and leaves the first gift alone.
    r = apply(await finish(b));
    assert.ok([202, 404, 409, 410].includes(r.status), JSON.stringify(r.body));
    assert.ok(jar.value && jar.value.includes(a.id));

    // The first gift is declined too: now the cookie is cleared.
    xaman.reject(a.payload);
    r = apply(await finish(a));
    assert.deepEqual([r.status, r.body.state], [202, 'declined'], JSON.stringify(r.body));
    assert.equal(jar.value, null, 'last gift ending clears the cookie');
  });

  it('Xaman gift signed by another wallet returns only wrong_wallet', async () => {
    clock += 61 * 1000;
    const n = await publishNeed();
    const kit = await kitFor(n);
    const g = await call('POST', `/v1/donor/needs/${n.id}/gifts`, {
      body: { method: 'xaman', account: donor.classicAddress, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, condition: kit.condition },
    });
    assert.equal(g.status, 201, JSON.stringify(g.body));
    xaman.signTx(xaman.last().uuid, { txid: 'AB'.repeat(32), account: stranger.classicAddress });
    const r = await call('POST', `/v1/donor/gifts/${g.body.gift.id}/finish`, { body: { requestSecret: g.body.requestSecret } });
    assert.deepEqual([r.status, r.body], [409, { error: 'wrong_wallet' }]);
  });

  it('answers only the methods each route supports', async () => {
    assert.equal((await call('POST', '/v1/donor/needs', { body: {} })).status, 405);
    assert.equal((await call('GET', `/v1/donor/gifts/${manualGift.id}/finish`)).status, 405);
    assert.equal((await call('DELETE', `/v1/custody/needs/${manualNeed.id}/release-keys`)).status, 405);
    assert.equal((await call('GET', `/v1/custody/release-kits/${manualGift.tx.Condition}/charity-half`)).status, 405);
    assert.equal((await call('POST', `/v1/custody/release-queue?vendor=${vendor.classicAddress}`, { body: {} })).status, 405);
    assert.equal((await call('POST', `/v1/custody/release-kits/${manualGift.tx.Condition}`, { body: {} })).status, 405);
  });
});
}

module.exports = { donorApiSuite };
