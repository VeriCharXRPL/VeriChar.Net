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

describe('Xaman reconcile race and ledger history', () => {
  let clock = Date.now();
  const baseClock = clock;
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
  const stores = {};

  const call = async (method, path, { body, token } = {}) => {
    const response = await fetch(base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, body: await response.json() };
  };

  const { afterEach } = require('node:test');
  afterEach(() => { clock = baseClock; });

  before(async () => {
    vendorKey = await kitLib.generateHybridPartyKeyPair();
    charityKey = await kitLib.generateHybridPartyKeyPair();
    stores.applicationStore = createFakeApplicationStore();
    stores.charityPortalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => stores.applicationStore.getForReview(id) });
    stores.deliveryStore = createMemoryDeliveryStore();
    stores.donorStore = createMemoryDonorStore();
    stores.walletProofNonces = createMemoryNonceStore();
    server = createApiServer({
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


  async function secondGift(need) {
    clock += 1000;
    const kit = await kitForNeed(need);
    return call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
  }


  function signWithLls(g) {
    const tx = { ...g.created.body.txjson, Account: donor.classicAddress, Sequence: 77, Fee: '12', SigningPubKey: donor.publicKey, LastLedgerSequence: ledger.ledgerIndex + 5 };
    const signed = donor.sign(tx);
    const hash = xrpl.hashes.hashSignedTx(signed.tx_blob).toUpperCase();
    xaman.signTx(g.created.uuid, { txid: hash, account: donor.classicAddress, dispatched: 'terQUEUED' });
    xaman.payloads.get(g.created.uuid).response.hex = signed.tx_blob;
    return { tx, hash };
  }

  for (const kind of ['no LastLedgerSequence', 'LastLedgerSequence', 'LastLedgerSequence without a transaction hash']) {
    it('keeps the hold when the donor signs and finishes after reconcile reads an unsigned payload at +16m: ' + kind, async () => {
      const need = await publishNeed();
      const g = await startGift(need);
      assert.equal(g.start.status, 201, JSON.stringify(g.start.body));
      const id = g.start.body.gift.id;
      const original = xaman.getPayload;
      let finished = null;
      clock += 16 * 60_000;
      xaman.getPayload = async (uuid) => {
        const snapshot = await original(uuid);
        if (uuid === g.created.uuid && !finished) {
          assert.equal(snapshot.meta.signed, false);
          finished = { inProgress: true };
          if (kind === 'no LastLedgerSequence') signNoLls(g.created);
          else {
            signWithLls(g);
            if (kind === 'LastLedgerSequence without a transaction hash') xaman.payloads.get(uuid).response.txid = null;
          }
          finished = await call('POST', '/v1/donor/gifts/' + id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
        }
        return snapshot;
      };
      let summary;
      try {
        summary = await server.noLlsReconcile.runOnce();
      } finally {
        xaman.getPayload = original;
      }
      assert.equal(finished && finished.status, 202, JSON.stringify(finished));
      const stored = await stores.donorStore.getRequest(id);
      assert.equal(stored.xamanHold, true, JSON.stringify(stored));
      if (kind === 'no LastLedgerSequence') assert.equal(stored.noLlsPending, true);
      else assert.equal(Number.isInteger(stored.lastLedgerSequence), true);
      assert.equal(finished.body.signedPendingHold, true);
      assert.equal(summary.released, 0, JSON.stringify(summary));
      const again = await secondGift(need);
      assert.equal(again.status, 409, JSON.stringify(again.body));
      assert.equal(again.body.error, 'need_reserved');
    });
  }

  it('keeps a LastLedgerSequence hold until complete_ledgers covers the range through that ledger', async () => {
    const need = await publishNeed();
    const g = await startGift(need);
    assert.equal(g.start.status, 201, JSON.stringify(g.start.body));
    const id = g.start.body.gift.id;
    const signed = signWithLls(g);
    const originalHistory = ledger.historyCovers;
    const start = (await stores.donorStore.getRequest(id)).startLedgerIndex;
    const lls = signed.tx.LastLedgerSequence;
    let complete = start + '-' + (lls - 1);
    const { createDeliveryLedger } = require('../src/deliveryLedger');
    const real = createDeliveryLedger({
      openClient: async () => ({
        isConnected: () => false,
        async request(q) {
          if (q.command === 'server_info') return { result: { info: { complete_ledgers: complete } } };
          if (q.command === 'ledger') return { result: { ledger_index: ledger.ledgerIndex } };
          throw new Error('unexpected ' + q.command);
        },
      }),
    });
    ledger.historyCovers = (...args) => real.historyCovers(...args);
    ledger.ledgerIndex = lls + 2;
    try {
      for (const history of [start + '-' + (lls - 1), (start + 1) + '-' + (lls + 2), start + '-' + (start + 1) + ',' + (start + 3) + '-' + (lls + 2), 'empty']) {
        complete = history;
        clock += 31_000;
        await server.noLlsReconcile.runOnce();
        assert.equal((await stores.donorStore.getRequest(id)).xamanHold, true, history);
      }
      const blocked = await secondGift(need);
      assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
      complete = start + '-' + lls;
      clock += 31_000;
      await server.noLlsReconcile.runOnce();
      assert.equal((await stores.donorStore.getRequest(id)).xamanHold, false);
      const again = await secondGift(need);
      assert.equal(again.status, 201, JSON.stringify(again.body));
    } finally {
      ledger.historyCovers = originalHistory;
    }
  });
});
