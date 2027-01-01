'use strict';

/**
 * Runtime tests for the Xaman donor and escrow fixes from the full Xaman audit of main:
 * H-3 release-key requests survive a restart and keep a decline, M-1 donor refund is checked
 * by the server, M-2 a dropped signed EscrowCreate ends after its LastLedgerSequence,
 * M-4 rollover accepts client: 'mobile' and returns to the app, L-1 rails return_url shape.
 * HTTP level against the real API server with the in-memory stores, a fake ledger and a fake Xaman.
 */

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const kitLib = require('../src/releaseKit');
const partyKeys = require('../src/partyKeys');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const { createFakeLedger } = require('./helpers/deliveryApiSuite');
const rails = require('../src/donationRails');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const sha = (t) => createHash('sha256').update(t).digest('hex');

describe('Xaman donor and escrow flows finish cleanly', () => {
  let clock = Date.now();
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const donor = xrpl.Wallet.generate();
  let vendorKey;
  let charityKey;
  let walletToken;
  let seq = 500;
  const stores = {};
  const servers = [];

  async function startServer() {
    const server = createApiServer({
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: stores.applicationStore,
      applicationDataKey: DATA_KEY,
      verifyApplication: async () => true,
      walletProofNonces: stores.walletProofNonces,
      charityPortalStore: stores.charityPortalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: (id) => stores.applicationStore.getForReview(id),
      xamanClient: xaman,
      emailSender: { name: 'test', send: async () => {} },
      verifyEmailChallenge: async (t) => t === 'human',
      portalUrl: 'https://verichar.net/charity',
      now: () => clock,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore: stores.deliveryStore,
      deliveryLedger: ledger,
      donorStore: stores.donorStore,
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    servers.push(server);
    return { server, base: 'http://127.0.0.1:' + server.address().port };
  }
  let base;
  const callOn = (b) => async (method, path, { body, token } = {}) => {
    const response = await fetch(b + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };
  let call;

  before(async () => {
    vendorKey = await kitLib.generateHybridPartyKeyPair();
    charityKey = await kitLib.generateHybridPartyKeyPair();
    stores.applicationStore = createFakeApplicationStore();
    stores.charityPortalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => stores.applicationStore.getForReview(id) });
    stores.deliveryStore = createMemoryDeliveryStore();
    stores.donorStore = createMemoryDonorStore();
    stores.walletProofNonces = createMemoryNonceStore();
    ({ base } = await startServer());
    call = callOn(base);
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Harbor Family Shelter', contactName: 'Intake Coordinator', contactEmail: 'office@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true,
        publicSummary: 'Family shelter by the harbor.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    Object.assign(stores.applicationStore.rows.get(created.body.application.id), { status: 'verified', xrpl_account: charity.classicAddress });
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: '123456789' } });
    xaman.sign(xaman.last().uuid, charity);
    const f = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(f.status, 201, JSON.stringify(f.body));
    walletToken = f.body.session.token;
  });
  after(async () => {
    for (const s of servers) await new Promise((resolve) => s.close(resolve));
  });

  const keyBody = (needId, role, pair, wallet) => {
    const statement = partyKeys.keyStatement({ needId, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
    return { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, ...(pair.mlKemPublicKey ? { mlKemPublicKey: pair.mlKemPublicKey } : {}), ...partyKeys.signStatement(statement, wallet) };
  };
  async function publishNeed({ keys = true } = {}) {
    const r = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: {
        item: 'Winter coats', quantity: 6, unitPriceXrp: '5', vendorName: 'Harbor Outfitters',
        vendorAddress: vendor.classicAddress, description: 'Coats for the shelter.',
        listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    if (keys) {
      for (const [role, pair, wallet] of [['vendor', vendorKey, vendor], ['charity', charityKey, charity]]) {
        const k = await call('POST', '/v1/custody/needs/' + r.body.need.id + '/release-keys', { body: keyBody(r.body.need.id, role, pair, wallet) });
        assert.equal(k.status, 201, JSON.stringify(k.body));
      }
    }
    return r.body.need;
  }
  function land(tx, hash, owner = donor.classicAddress) {
    seq += 1;
    ledger.add({
      owner, sequence: seq, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null, amount: tx.Amount,
      condition: tx.Condition, cancelAfter: tx.CancelAfter, finishAfter: null, createTxHash: hash,
      createdAt: new Date(clock).toISOString(), needMemo: require('../src/needMemo').readNeedMemo(tx.Memos),
    });
    ledger.txs.set(hash, { owner, sequence: seq, hash, condition: tx.Condition, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null });
    return seq;
  }
  async function fundedGift() {
    const need = await publishNeed();
    const kit = await kitLib.createReleaseKit({ need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops }, keys: { vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } } });
    const start = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'manual', account: donor.classicAddress, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    assert.equal(start.status, 201, JSON.stringify(start.body));
    const hash = sha('manual' + seq + need.id).toUpperCase();
    land(start.body.unsignedTx, hash);
    const fin = await call('POST', '/v1/donor/gifts/' + start.body.gift.id + '/finish', { body: { txHash: hash, requestSecret: start.body.requestSecret } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    return { need, gift: fin.body.gift, escrow: fin.body.escrow, kit };
  }

  // ---------------------------------------------------------------- H-3
  async function startKeyRequest(need) {
    const pair = await kitLib.generateHybridPartyKeyPair();
    const start = await call('POST', '/v1/custody/needs/' + need.id + '/release-keys', {
      body: { role: 'vendor', publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey, keyProtection: 'zk_vault', via: 'xaman', client: 'mobile' },
    });
    assert.equal(start.status, 201, JSON.stringify(start.body));
    return { pair, start, uuid: xaman.last().uuid };
  }

  it('H-3: a declined release-key request stays declined on the mobile retry', async () => {
    const need = await publishNeed({ keys: false });
    const { start, uuid } = await startKeyRequest(need);
    const finish = (c = call) => c('POST', '/v1/custody/release-key-requests/' + start.body.requestId + '/finish', { body: { requestSecret: start.body.requestSecret } });
    assert.equal((await finish()).status, 202);
    xaman.reject(uuid);
    const first = await finish();
    assert.deepEqual([first.status, first.body.error], [409, 'signature_declined']);
    const retry = await finish();
    assert.deepEqual([retry.status, retry.body.error], [409, 'signature_declined'], 'the 800 ms retry still says declined');
  });

  it('H-3: a live release-key request survives a restart, and a signed one still registers', async () => {
    const need = await publishNeed({ keys: false });
    const { start, uuid } = await startKeyRequest(need);
    // Restart / second instance: a new server over the same store.
    const restarted = await startServer();
    const call2 = callOn(restarted.base);
    const finish2 = () => call2('POST', '/v1/custody/release-key-requests/' + start.body.requestId + '/finish', { body: { requestSecret: start.body.requestSecret } });
    const pending = await finish2();
    assert.equal(pending.status, 202, JSON.stringify(pending.body));
    xaman.sign(uuid, vendor);
    const done = await finish2();
    assert.equal(done.status, 201, JSON.stringify(done.body));
    const again = await call('POST', '/v1/custody/release-key-requests/' + start.body.requestId + '/finish', { body: { requestSecret: start.body.requestSecret } });
    assert.equal(again.status, 200, 'a repeat after success returns the registered key');
    assert.equal(again.body.key.keyId, done.body.key.keyId);
    // A decline recorded before a restart stays declined after it.
    const need2 = await publishNeed({ keys: false });
    const second = await startKeyRequest(need2);
    xaman.reject(second.uuid);
    const d1 = await call('POST', '/v1/custody/release-key-requests/' + second.start.body.requestId + '/finish', { body: { requestSecret: second.start.body.requestSecret } });
    assert.equal(d1.status, 409);
    const restarted2 = await startServer();
    const d2 = await callOn(restarted2.base)('POST', '/v1/custody/release-key-requests/' + second.start.body.requestId + '/finish', { body: { requestSecret: second.start.body.requestSecret } });
    assert.deepEqual([d2.status, d2.body.error], [409, 'signature_declined']);
    const wrongSecret = await call('POST', '/v1/custody/release-key-requests/' + second.start.body.requestId + '/finish', { body: { requestSecret: 'a'.repeat(64) } });
    assert.equal(wrongSecret.status, 403);
  });

  it('H-3: an expired release-key request ends as expired, and Xaman being down is retried, not lost', async () => {
    const need = await publishNeed({ keys: false });
    const { start, uuid } = await startKeyRequest(need);
    const finish = () => call('POST', '/v1/custody/release-key-requests/' + start.body.requestId + '/finish', { body: { requestSecret: start.body.requestSecret } });
    const realGet = xaman.getPayload;
    xaman.getPayload = async () => { throw new Error('offline'); };
    const down = await finish();
    xaman.getPayload = realGet;
    assert.deepEqual([down.status, down.body.error], [503, 'xaman_unavailable']);
    xaman.expire(uuid);
    const expired = await finish();
    assert.equal(expired.body.error, 'signature_request_expired');
    assert.ok([409, 410].includes(expired.status));
    const repeat = await finish();
    assert.equal(repeat.body.error, 'signature_request_expired');
    // Past the 10-minute window without Xaman saying anything: expired, and still expired later.
    const late = await startKeyRequest(await publishNeed({ keys: false }));
    clock += 11 * 60_000;
    const l1 = await call('POST', '/v1/custody/release-key-requests/' + late.start.body.requestId + '/finish', { body: { requestSecret: late.start.body.requestSecret } });
    assert.deepEqual([l1.status, l1.body.error], [410, 'signature_request_expired']);
    clock -= 11 * 60_000;
  });

  // ---------------------------------------------------------------- M-2
  function signedHex(txjson, { lastLedgerSequence } = {}) {
    const wallet = donor;
    const tx = { ...txjson, Account: wallet.classicAddress, Sequence: 77, Fee: '12', SigningPubKey: wallet.publicKey, ...(lastLedgerSequence ? { LastLedgerSequence: lastLedgerSequence } : {}) };
    wallet.sign;
    const signed = wallet.sign(tx);
    return signed.tx_blob;
  }

  async function droppedGift() {
    const need = await publishNeed();
    const kit = await kitLib.createReleaseKit({ need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops }, keys: { vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } } });
    const start = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    assert.equal(start.status, 201, JSON.stringify(start.body));
    const created = xaman.last();
    return { need, start, created, kit };
  }

  it('M-2: a signed EscrowCreate that never validates ends once its LastLedgerSequence has passed, and frees the need', async () => {
    const { need, start, created } = await droppedGift();
    const finish = () => call('POST', '/v1/donor/gifts/' + start.body.gift.id + '/finish', { body: { requestSecret: start.body.requestSecret } });
    const hash = sha('dropped' + need.id).toUpperCase();
    const p = xaman.payloads.get(created.uuid);
    xaman.signTx(created.uuid, { txid: hash, account: donor.classicAddress, dispatched: 'terQUEUED' });
    p.response.hex = signedHex(created.body.txjson, { lastLedgerSequence: ledger.ledgerIndex + 20 });
    const waiting = await finish();
    assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger']);
    ledger.ledgerIndex += 19;
    const beforeDeadline = await finish();
    assert.deepEqual([beforeDeadline.status, beforeDeadline.body.state], [202, 'waiting_for_ledger'], 'before LastLedgerSequence it can still validate');
    ledger.ledgerIndex += 1;
    // validated >= LastLedgerSequence and not found: final.
    const ended = await finish();
    assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
    const repeat = await finish();
    assert.equal(repeat.status, 409);
    // The reservation is released: the need can be given again.
    clock += 1000; // a released hold ends 1 ms after it was created at the latest
    const kit2 = await kitLib.createReleaseKit({ need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops }, keys: { vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } } });
    const again = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'xaman', condition: kit2.condition, sealedEnvelope: kit2.sealedEnvelope, oracleShares: kit2.oracleShares } });
    assert.equal(again.status, 201, JSON.stringify(again.body));
    ledger.ledgerIndex -= 20;
  });

  it('M-2: a signed transaction that validates before its LastLedgerSequence still links, and one without the field keeps waiting', async () => {
    const { start, created } = await droppedGift();
    const finish = () => call('POST', '/v1/donor/gifts/' + start.body.gift.id + '/finish', { body: { requestSecret: start.body.requestSecret } });
    const hash = sha('late' + start.body.gift.id).toUpperCase();
    xaman.signTx(created.uuid, { txid: hash, account: donor.classicAddress, dispatched: 'terQUEUED' });
    xaman.payloads.get(created.uuid).response.hex = signedHex(created.body.txjson, { lastLedgerSequence: ledger.ledgerIndex + 5 });
    ledger.ledgerIndex += 5;
    land(created.body.txjson, hash);
    const ok = await finish();
    assert.equal(ok.status, 201, JSON.stringify(ok.body));

    const second = await droppedGift();
    const hash2 = sha('nolls' + second.start.body.gift.id).toUpperCase();
    xaman.signTx(second.created.uuid, { txid: hash2, account: donor.classicAddress, dispatched: 'terQUEUED' });
    const w = await call('POST', '/v1/donor/gifts/' + second.start.body.gift.id + '/finish', { body: { requestSecret: second.start.body.requestSecret } });
    assert.deepEqual([w.status, w.body.state], [202, 'waiting_for_ledger'], 'no LastLedgerSequence in the blob: waits within the bounded limit');
    // ledger down while checking the deadline: 502, retryable, nothing released.
    xaman.payloads.get(second.created.uuid).response.hex = signedHex(second.created.body.txjson, { lastLedgerSequence: 1 });
    const realIndex = ledger.validatedLedgerIndex;
    ledger.validatedLedgerIndex = async () => { throw new Error('down'); };
    const down = await call('POST', '/v1/donor/gifts/' + second.start.body.gift.id + '/finish', { body: { requestSecret: second.start.body.requestSecret } });
    ledger.validatedLedgerIndex = realIndex;
    assert.deepEqual([down.status, down.body.error], [502, 'testnet_unavailable']);
  });

  it('H-3: wrong-wallet and invalid release-key signatures stay terminal on retry and after a restart', async () => {
    const need = await publishNeed({ keys: false });
    const cases = [
      { name: 'wrong wallet', change: (uuid) => xaman.sign(uuid, charity), status: 403, error: 'wrong_wallet' },
      { name: 'invalid signature', change: (uuid) => { xaman.sign(uuid, vendor, { memoText: 'a different statement' }); }, status: 400, error: 'key_statement_invalid' },
    ];
    for (const c of cases) {
      const { start, uuid } = await startKeyRequest(need);
      const path = '/v1/custody/release-key-requests/' + start.body.requestId + '/finish';
      const finish = (caller = call) => caller('POST', path, { body: { requestSecret: start.body.requestSecret } });
      c.change(uuid);
      const first = await finish();
      assert.deepEqual([first.status, first.body.error], [c.status, c.error], c.name + ': ' + JSON.stringify(first.body));
      if (c.status === 400) assert.equal(first.body.reason, 'challenge_mismatch');
      // Even if Xaman later shows a good signature, the ended request does not register it.
      xaman.sign(uuid, vendor);
      const retry = await finish();
      assert.deepEqual([retry.status, retry.body], [first.status, first.body], c.name);
      const restarted = callOn((await startServer()).base);
      const afterRestart = await finish(restarted);
      assert.deepEqual([afterRestart.status, afterRestart.body], [first.status, first.body], c.name);
    }
    const fresh = await startKeyRequest(need);
    xaman.sign(fresh.uuid, vendor);
    const done = await call('POST', '/v1/custody/release-key-requests/' + fresh.start.body.requestId + '/finish', { body: { requestSecret: fresh.start.body.requestSecret } });
    assert.equal(done.status, 201, JSON.stringify(done.body));
  });

  async function kitForNeed(need) {
    return kitLib.createReleaseKit({
      need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops },
      keys: { vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } },
    });
  }

  function signNoLls(created, { txid = null, ticketSequence = null, sequence = 77 } = {}) {
    xaman.signTx(created.uuid, { txid, account: donor.classicAddress, dispatched: 'terQUEUED' });
    const tx = { ...created.body.txjson, Account: donor.classicAddress, Sequence: ticketSequence ? 0 : sequence, Fee: '12', SigningPubKey: donor.publicKey };
    if (ticketSequence) tx.TicketSequence = ticketSequence;
    delete tx.LastLedgerSequence;
    const blob = donor.sign(tx).tx_blob;
    xaman.payloads.get(created.uuid).response.hex = blob;
    return { blob, hash: xrpl.hashes.hashSignedTx(blob).toUpperCase(), tx };
  }

  function ledgerProofs({ sequence = 77, ticket = true, closeTime = 1 } = {}) {
    ledger.validatedAccountSequence = async () => sequence;
    ledger.ticketExists = async () => ticket;
    ledger.validatedCloseTime = async () => closeTime;
  }

  it('no-LLS: a second gift is not reserved while the signed original is still pending, and the original links later', async () => {
    const g = await droppedGift();
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    const signed = signNoLls(g.created, { txid: null });
    ledgerProofs({ sequence: 77 });
    const waiting = await finish();
    assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger'], JSON.stringify(waiting.body));
    const initial = ledger.ledgerIndex;
    ledger.ledgerIndex = initial + 1001;
    clock += 16 * 60_000;
    try {
      const still = await finish();
      assert.deepEqual([still.status, still.body.state], [202, 'waiting_for_ledger'], JSON.stringify(still.body));
      const kit = await kitForNeed(g.need);
      const second = await call('POST', '/v1/donor/needs/' + g.need.id + '/gifts', { body: { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
      assert.equal(second.status, 409, JSON.stringify(second.body));
      assert.equal(second.body.error, 'need_reserved');
      land(g.created.body.txjson, signed.hash);
      const done = await finish();
      assert.equal(done.status, 201, JSON.stringify(done.body));
    } finally {
      ledger.ledgerIndex = initial;
      clock -= 16 * 60_000;
    }
  });

  it('no-LLS: Sequence already used in a validated ledger is a final failure and releases the reservation', async () => {
    const g = await droppedGift();
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    signNoLls(g.created, { txid: sha('seq' + g.need.id).toUpperCase() });
    ledgerProofs({ sequence: 77 });
    assert.equal((await finish()).status, 202);
    ledger.validatedAccountSequence = async () => 78;
    const ended = await finish();
    assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
    clock += 1000;
    const kit = await kitForNeed(g.need);
    const again = await call('POST', '/v1/donor/needs/' + g.need.id + '/gifts', { body: { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    assert.equal(again.status, 201, JSON.stringify(again.body));
  });

  it('no-LLS: a consumed Ticket is a final failure', async () => {
    const g = await droppedGift();
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    signNoLls(g.created, { ticketSequence: 12 });
    ledgerProofs({ ticket: true, sequence: 1 });
    assert.equal((await finish()).status, 202);
    ledger.ticketExists = async () => false;
    const ended = await finish();
    assert.deepEqual([ended.status, ended.body.error, ended.body.txResult], [409, 'escrow_tx_failed', 'Ticket consumed'], JSON.stringify(ended.body));
  });

  it('no-LLS: a validated close time strictly after CancelAfter is a final failure', async () => {
    const g = await droppedGift();
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    const signed = signNoLls(g.created);
    const cancelAfter = xrpl.decode(signed.blob).CancelAfter;
    assert.ok(Number.isInteger(cancelAfter));
    ledgerProofs({ sequence: 77, closeTime: cancelAfter });
    assert.equal((await finish()).status, 202, 'equal to CancelAfter can still succeed');
    ledger.validatedCloseTime = async () => cancelAfter + 1;
    const ended = await finish();
    assert.deepEqual([ended.status, ended.body.error, ended.body.txResult], [409, 'escrow_tx_failed', 'tecNO_PERMISSION'], JSON.stringify(ended.body));
  });

  it('no-LLS: reconcile links a landed transaction and releases a proven failure', async () => {
    const g = await droppedGift();
    const signed = signNoLls(g.created);
    ledgerProofs({ sequence: 77 });
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    assert.equal((await finish()).status, 202);
    land(g.created.body.txjson, signed.hash);
    const servers = await startServer();
    const linked = await servers.server.noLlsReconcile.runOnce();
    assert.equal(linked.linked, 1, JSON.stringify(linked));
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    assert.equal(stored.status, 'linked');

    const g2 = await droppedGift();
    signNoLls(g2.created);
    ledgerProofs({ sequence: 77 });
    const finish2 = () => call('POST', '/v1/donor/gifts/' + g2.start.body.gift.id + '/finish', { body: { requestSecret: g2.start.body.requestSecret } });
    assert.equal((await finish2()).status, 202);
    ledger.validatedAccountSequence = async () => 90;
    const released = await servers.server.noLlsReconcile.runOnce();
    assert.ok(released.released >= 1, JSON.stringify(released));
    clock += 1000;
    const kit = await kitForNeed(g2.need);
    const again = await call('POST', '/v1/donor/needs/' + g2.need.id + '/gifts', { body: { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    assert.equal(again.status, 201, JSON.stringify(again.body));
  });

  it('no-LLS: a rollover stays pending past 1000 ledgers and ends only when failure is proven', async () => {
    const g = await fundedGift();
    const newCancelAfter = g.escrow.cancelAfter + 10 * 86400;
    const startRoll = async () => {
      const kit = await kitForNeed(g.need);
      return call('POST', '/v1/donor/gifts/' + g.gift.id + '/rollover', { body: { method: 'xaman', condition: kit.condition, newCancelAfter, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, client: 'mobile' } });
    };
    const r = await startRoll();
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const created = xaman.last();
    const finish = () => call('POST', '/v1/donor/gifts/' + r.body.gift.id + '/finish', { body: { requestSecret: r.body.requestSecret } });
    signNoLls(created);
    ledgerProofs({ sequence: 77 });
    assert.equal((await finish()).status, 202);
    const initial = ledger.ledgerIndex;
    ledger.ledgerIndex = initial + 1001;
    try {
      const still = await finish();
      assert.deepEqual([still.status, still.body.state], [202, 'waiting_for_ledger'], JSON.stringify(still.body));
      ledger.validatedAccountSequence = async () => 78;
      const ended = await finish();
      assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
    } finally {
      ledger.ledgerIndex = initial;
    }
  });

  // ---------------------------------------------------------------- M-4
  it('M-4: rollover accepts client mobile and returns straight to the app', async () => {
    const g = await fundedGift();
    const kit = await kitLib.createReleaseKit({ need: { id: g.need.id, vendorAddress: g.need.vendorAddress || vendor.classicAddress, destinationTag: g.need.destinationTag, totalDrops: g.need.totalDrops }, keys: { vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } } });
    const newCancelAfter = g.escrow.cancelAfter + 10 * 86400;
    const r = await call('POST', '/v1/donor/gifts/' + g.gift.id + '/rollover', { body: { method: 'xaman', condition: kit.condition, newCancelAfter, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, client: 'mobile' } });
    if (r.status === 201) {
      const sent = xaman.last().body;
      assert.deepEqual(sent.options.return_url, { app: 'verichar://xaman/return?k=gift&r=' + r.body.gift.id });
    } else {
      assert.notEqual(r.body.error, 'unknown_field', JSON.stringify(r.body));
      assert.fail('rollover refused: ' + JSON.stringify(r.body));
    }
    const bad = await call('POST', '/v1/donor/gifts/' + g.gift.id + '/rollover', { body: { method: 'xaman', condition: kit.condition, newCancelAfter, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, client: 'ios' } });
    assert.equal(bad.status, 400);
  });

  // ---------------------------------------------------------------- M-1
  it('M-1: refund-xaman returns a requestId, and the server reports Xaman and ledger results', async () => {
    const g = await fundedGift();
    clock += 22 * DAY;
    const started = await call('POST', '/v1/donor/escrows/' + g.gift.escrowId + '/refund-xaman', { body: {} });
    assert.equal(started.status, 201, JSON.stringify(started.body));
    assert.match(started.body.requestId, /^[0-9a-f-]{36}$/);
    const uuid = xaman.last().uuid;
    assert.equal(xaman.last().body.txjson.TransactionType, 'EscrowCancel');
    const status = (c = call) => c('POST', '/v1/donor/refund-requests/' + started.body.requestId + '/status', { body: {} });
    const pending = await status();
    assert.deepEqual([pending.status, pending.body.state], [202, 'waiting_for_signature']);
    // Restart: the request is still known.
    const restarted = await startServer();
    assert.equal((await status(callOn(restarted.base))).status, 202);
    // Xaman down: 503, retryable.
    const realGet = xaman.getPayload;
    xaman.getPayload = async () => { throw new Error('offline'); };
    assert.equal((await status()).status, 503);
    xaman.getPayload = realGet;
    // Signed, not yet on the ledger.
    const hash = sha('cancel' + g.gift.escrowId).toUpperCase();
    xaman.signTx(uuid, { txid: hash, account: donor.classicAddress });
    const signed = await status();
    assert.deepEqual([signed.status, signed.body.state], [202, 'waiting_for_ledger']);
    // Ledger shows the cancel.
    ledger.close(donor.classicAddress, g.escrow.sequence, { state: 'refunded', txHash: hash, account: donor.classicAddress, closedAt: new Date(clock).toISOString() });
    const done = await status();
    assert.deepEqual([done.status, done.body.state], [200, 'refunded'], JSON.stringify(done.body));
    const mine = await call('GET', '/v1/donor/gifts?account=' + donor.classicAddress);
    assert.equal(mine.body.gifts.find((x) => x.escrow.id === g.gift.escrowId).escrow.status, 'refunded');
    clock -= 22 * DAY;
  });

  it('M-1: a declined refund says declined, and an expired one ends', async () => {
    const g = await fundedGift();
    clock += 22 * DAY;
    const started = await call('POST', '/v1/donor/escrows/' + g.gift.escrowId + '/refund-xaman', { body: {} });
    assert.equal(started.status, 201);
    xaman.reject(xaman.last().uuid);
    const d = await call('POST', '/v1/donor/refund-requests/' + started.body.requestId + '/status', { body: {} });
    assert.deepEqual([d.status, d.body.error], [409, 'signature_declined']);
    const again = await call('POST', '/v1/donor/escrows/' + g.gift.escrowId + '/refund-xaman', { body: {} });
    assert.equal(again.status, 201, 'the donor can start the refund again');
    clock += 11 * 60_000;
    const e = await call('POST', '/v1/donor/refund-requests/' + again.body.requestId + '/status', { body: {} });
    assert.deepEqual([e.status, e.body.error], [410, 'signature_request_expired']);
    clock -= 33 * DAY;
    const unknown = await call('POST', '/v1/donor/refund-requests/00000000-0000-4000-8000-000000000000/status', { body: {} });
    assert.equal(unknown.status, 410);
  });

  // ---------------------------------------------------------------- L-1
  it('L-1: the rails payload builder shapes return_url like every other Xaman payload', () => {
    const { condition } = require('../src/condition').generateConditionPair();
    const base = {
      account: donor.classicAddress, destination: vendor.classicAddress, amountDrops: '25000000', condition,
      cancelAfter: xrpl.unixTimeToRippleTime(clock) + 7 * 86400, destinationTag: 4242, nowMs: clock,
    };
    const web = rails.buildXamanEscrowPayload({ ...base, returnUrl: 'https://verichar.net/donors?id={id}' });
    assert.deepEqual(web.options.return_url, { app: 'https://verichar.net/donors?id={id}', web: 'https://verichar.net/donors?id={id}' });
    const none = rails.buildXamanEscrowPayload(base);
    assert.equal(none.options.return_url, undefined);
  });
});
