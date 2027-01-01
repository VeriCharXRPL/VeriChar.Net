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

describe('Xaman donor finish checks ledger history', () => {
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


  function historyLedger() {
    const { createDeliveryLedger } = require('../src/deliveryLedger');
    const state = { complete: 'empty', fail: false, reads: 0 };
    const real = createDeliveryLedger({
      openClient: async () => ({
        isConnected: () => false,
        async request(q) {
          if (q.command === 'server_info') {
            state.reads += 1;
            if (state.fail) throw new Error('history unavailable');
            return { result: { info: { complete_ledgers: state.complete } } };
          }
          if (q.command === 'ledger') return { result: { ledger_index: ledger.ledgerIndex } };
          throw new Error('unexpected ' + q.command);
        },
      }),
    });
    state.read = (...args) => real.historyCovers(...args);
    return state;
  }

  for (const withHash of [true, false]) {
    it('donor finish keeps a passed LastLedgerSequence pending until ledger history is complete' + (withHash ? '' : ', without a transaction hash'), async () => {
      const need = await publishNeed();
      const g = await startGift(need);
      assert.equal(g.start.status, 201, JSON.stringify(g.start.body));
      const id = g.start.body.gift.id;
      const lls = ledger.ledgerIndex + 5;
      const tx = { ...g.created.body.txjson, Account: donor.classicAddress, Sequence: 77, Fee: '12', SigningPubKey: donor.publicKey, LastLedgerSequence: lls };
      const blob = donor.sign(tx).tx_blob;
      const hash = xrpl.hashes.hashSignedTx(blob).toUpperCase();
      xaman.signTx(g.created.uuid, { txid: withHash ? hash : null, account: donor.classicAddress, dispatched: 'terQUEUED' });
      xaman.payloads.get(g.created.uuid).response.hex = blob;
      const start = (await stores.donorStore.getRequest(id)).startLedgerIndex;
      const history = historyLedger();
      const original = ledger.historyCovers;
      ledger.historyCovers = history.read;
      ledger.ledgerIndex = lls + 1;
      const finish = () => call('POST', '/v1/donor/gifts/' + id + '/finish', { body: { requestSecret: g.start.body.requestSecret } });
      try {
        for (const complete of [start + '-' + (lls - 1), (start + 1) + '-' + (lls + 1), start + '-' + (start + 1) + ',' + (start + 3) + '-' + (lls + 1), 'empty']) {
          history.complete = complete;
          const waiting = await finish();
          assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger'], complete + ': ' + JSON.stringify(waiting.body));
          assert.equal((await stores.donorStore.getRequest(id)).xamanHold, true);
        }
        history.fail = true;
        const unavailable = await finish();
        assert.deepEqual([unavailable.status, unavailable.body.state], [202, 'waiting_for_ledger'], JSON.stringify(unavailable.body));
        history.fail = false;
        const kit = await kitForNeed(need);
        const blocked = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', { body: { method: 'xaman', condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares } });
        assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
        assert.ok(history.reads > 0);

        history.complete = start + '-' + lls;
        const ended = await finish();
        assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
        assert.equal((await stores.donorStore.getRequest(id)).xamanHold, false);
        const again = await secondGift(need);
        assert.equal(again.status, 201, JSON.stringify(again.body));
      } finally {
        ledger.historyCovers = original;
      }
    });
  }
});
