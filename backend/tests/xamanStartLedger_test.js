'use strict';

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
const { fromXrplTime } = require('../src/xrplEpoch');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const sha = (t) => createHash('sha256').update(t).digest('hex');

describe('Xaman starts always store a ledger lower bound', () => {
  let clock = Date.now();
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const donor = xrpl.Wallet.generate();
  let vendorKey;
  let charityKey;
  let walletToken;
  let seq = 800;
  let base;
  let server;
  let serverOptions;
  const stores = {};

  const call = async (method, path, { body, token } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };

  before(async () => {
    vendorKey = await kitLib.generateHybridPartyKeyPair();
    charityKey = await kitLib.generateHybridPartyKeyPair();
    stores.applicationStore = createFakeApplicationStore();
    stores.charityPortalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => stores.applicationStore.getForReview(id) });
    stores.deliveryStore = createMemoryDeliveryStore();
    stores.donorStore = createMemoryDonorStore();
    stores.walletProofNonces = createMemoryNonceStore();
    serverOptions = {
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
    };
    server = createApiServer(serverOptions);
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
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
    ledger.validatedCloseTime = async () => 1;
    ledger.historyCovers = async () => ledger.historyComplete !== false;
  });

  after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
  });

  const keyBody = (needId, role, pair, wallet) => {
    const statement = partyKeys.keyStatement({ needId, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
    return { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, ...(pair.mlKemPublicKey ? { mlKemPublicKey: pair.mlKemPublicKey } : {}), ...partyKeys.signStatement(statement, wallet) };
  };

  async function publishNeed() {
    const r = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: {
        item: 'Winter coats', quantity: 6, unitPriceXrp: '5', vendorName: 'Harbor Outfitters',
        vendorAddress: vendor.classicAddress, description: 'Coats for the shelter.',
        listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    for (const [role, pair, wallet] of [['vendor', vendorKey, vendor], ['charity', charityKey, charity]]) {
      const k = await call('POST', '/v1/custody/needs/' + r.body.need.id + '/release-keys', { body: keyBody(r.body.need.id, role, pair, wallet) });
      assert.equal(k.status, 201, JSON.stringify(k.body));
    }
    return r.body.need;
  }

  async function kitForNeed(need) {
    return kitLib.createReleaseKit({
      need: { id: need.id, vendorAddress: need.vendorAddress || vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: need.totalDrops },
      keys: { vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } },
    });
  }

  async function startGift(need) {
    const kit = await kitForNeed(need);
    const start = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    return { start, created: xaman.last(), kit };
  }

  function signNoLls(created, { sequence = 77 } = {}) {
    xaman.signTx(created.uuid, { txid: null, account: donor.classicAddress, dispatched: 'terQUEUED' });
    const tx = { ...created.body.txjson, Account: donor.classicAddress, Sequence: sequence, Fee: '12', SigningPubKey: donor.publicKey };
    delete tx.LastLedgerSequence;
    const blob = donor.sign(tx).tx_blob;
    xaman.payloads.get(created.uuid).response.hex = blob;
    return { blob, hash: xrpl.hashes.hashSignedTx(blob).toUpperCase(), tx };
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


  const { createDeliveryLedger } = require('../src/deliveryLedger');
  let real;
  let indexDown = true;
  let currentIndex = 2000;
  let storedStarts = 0;

  function setReal() {
    real = createDeliveryLedger({
      openClient: async () => ({
        async request(req) {
          if (req.command === 'ledger') {
            if (indexDown) throw new Error('down');
            return { result: { validated: true, ledger_index: currentIndex, ledger: { close_time: 1 } } };
          }
          if (req.command === 'account_info') {
            return { result: { validated: true, ledger_index: currentIndex, account_data: { Flags: 0, Sequence: 77 } } };
          }
          if (req.command === 'server_info') {
            return { result: { info: { complete_ledgers: '1-' + currentIndex, validated_ledger: { seq: currentIndex } } } };
          }
          throw new Error('unexpected command ' + req.command);
        },
        isConnected() { return true; },
        async disconnect() {},
      }),
    });
    ledger.validatedLedgerIndex = () => real.validatedLedgerIndex();
    ledger.lastKnownValidatedLedgerIndex = () => (typeof real.lastKnownValidatedLedgerIndex === 'function' ? real.lastKnownValidatedLedgerIndex() : null);
  }

  it('start with no cached ledger index reserves nothing and the same request succeeds on retry', async () => {
    setReal();
    const originalStart = stores.donorStore.startRequest;
    stores.donorStore.startRequest = async (...args) => {
      const result = await originalStart.apply(stores.donorStore, args);
      if (!result.conflict) storedStarts += 1;
      return result;
    };
    const need = await publishNeed();
    const kit = await kitForNeed(need);
    const body = { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares };
    const beforePayload = xaman.last();
    const failed = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body });
    assert.deepEqual([failed.status, failed.body], [502, { error: 'testnet_unavailable' }], JSON.stringify(failed.body));
    assert.equal(storedStarts, 0);
    assert.equal(xaman.last(), beforePayload);

    indexDown = false;
    const retried = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body });
    assert.equal(retried.status, 201, JSON.stringify(retried.body));
    assert.equal(storedStarts, 1);
    assert.equal((await stores.donorStore.getRequest(retried.body.gift.id)).startLedgerIndex, 2000);
  });

  it('start uses an earlier validated ledger read when the index cannot be read, and the gift still ends', async () => {
    setReal();
    currentIndex = 3000;
    indexDown = true;
    // A different successful read populates the cache.
    await real.accountSettings(vendor.classicAddress);
    const need = await publishNeed();
    const g = await startGift(need);
    assert.equal(g.start.status, 201, JSON.stringify(g.start.body));
    const stored = await stores.donorStore.getRequest(g.start.body.gift.id);
    assert.equal(stored.startLedgerIndex, 3000);

    signNoLls(g.created);
    ledger.validatedAccountSequence = async () => 77;
    ledger.ticketExists = async () => true;
    ledger.validatedCloseTime = async () => 1;
    const coveredFrom = [];
    indexDown = false;
    currentIndex = 3010;
    ledger.historyCovers = async (from) => { coveredFrom.push(from); return real.historyCovers(from); };
    const finish = () => call('POST', '/v1/donor/gifts/' + g.start.body.gift.id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
    assert.equal((await finish()).status, 202);
    ledger.validatedAccountSequence = async () => 78;
    const ended = await finish();
    assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
    assert.ok(coveredFrom.length > 0 && coveredFrom.every((from) => from === 3000), JSON.stringify(coveredFrom));
  });

  it('rollover uses the cached ledger index, and with no bound it reserves nothing until retried', async () => {
    setReal();
    indexDown = false;
    currentIndex = 4000;
    const need = await publishNeed();
    const kit = await kitForNeed(need);
    const start = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'manual', account: donor.classicAddress, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
    assert.equal(start.status, 201, JSON.stringify(start.body));
    const hash = sha('manual' + need.id).toUpperCase();
    land(start.body.unsignedTx, hash);
    const fin = await call('POST', '/v1/donor/gifts/' + start.body.gift.id + '/finish', { body: { txHash: hash, requestSecret: start.body.requestSecret } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));

    const next = await kitForNeed(need);
    const body = { method: 'xaman', condition: next.condition, newCancelAfter: fin.body.escrow.cancelAfter + 10 * 86400, sealedEnvelope: next.sealedEnvelope, oracleShares: next.oracleShares, client: 'mobile' };
    const path = '/v1/donor/gifts/' + fin.body.gift.id + '/rollover';
    indexDown = true;
    const cached = await call('POST', path, { body });
    assert.equal(cached.status, 201, JSON.stringify(cached.body));
    assert.equal((await stores.donorStore.getRequest(cached.body.gift.id)).startLedgerIndex, 4000);
    await stores.donorStore.releaseReservation(cached.body.gift.id, clock);
    clock += 1000;

    setReal();
    const again = await kitForNeed(need);
    const body2 = { ...body, condition: again.condition, sealedEnvelope: again.sealedEnvelope, oracleShares: again.oracleShares };
    // A restarted server with a fresh ledger reader has no cached index.
    const freshLedger = Object.create(ledger);
    const freshServer = createApiServer({ ...serverOptions, deliveryLedger: freshLedger });
    await new Promise((resolve) => freshServer.listen(0, '127.0.0.1', resolve));
    const freshCall = async () => {
      const response = await fetch('http://127.0.0.1:' + freshServer.address().port + path, {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body2),
      });
      return { status: response.status, body: await response.json() };
    };
    try {
      const failed = await freshCall();
      assert.deepEqual([failed.status, failed.body], [502, { error: 'testnet_unavailable' }], JSON.stringify(failed.body));
      indexDown = false;
      const retried = await freshCall();
      assert.equal(retried.status, 201, JSON.stringify(retried.body));
      assert.equal((await stores.donorStore.getRequest(retried.body.gift.id)).startLedgerIndex, 4000);
    } finally {
      await new Promise((resolve) => freshServer.close(resolve));
    }
  });
});

it('delivery ledger caches only validated ledger indexes', async () => {
  const { createDeliveryLedger } = require('../src/deliveryLedger');
  let result = { validated: false, ledger_index: 9000, account_data: { Flags: 0 } };
  const ledger = createDeliveryLedger({ openClient: async () => ({
    async request() { return { result }; },
    isConnected() { return false; },
  }) });
  assert.equal(typeof ledger.lastKnownValidatedLedgerIndex, 'function');
  await ledger.accountSettings('rVendor');
  assert.equal(ledger.lastKnownValidatedLedgerIndex(), null);
  result = { validated: true, ledger_index: 8000, account_data: { Flags: 0 } };
  await ledger.accountSettings('rVendor');
  assert.equal(ledger.lastKnownValidatedLedgerIndex(), 8000);
  result = { validated: true, ledger_index: 7900, account_data: { Flags: 0 } };
  await ledger.accountSettings('rVendor');
  assert.equal(ledger.lastKnownValidatedLedgerIndex(), 8000);
});
