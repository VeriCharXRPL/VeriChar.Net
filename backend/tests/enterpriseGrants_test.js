'use strict';

// Enterprise Xaman: link the company wallet once from Xaman without typing an address, then fund a
// verified need from that wallet. Checks the gates (session, screening, dual sign-off, policy
// CancelAfter, Testnet only) and that a funded grant lands in that company's own audit trail only.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const xrpl = require('xrpl');
const { createApiServer } = require('../src/api');
const { createCheckoutQuoteService } = require('../src/checkoutQuote');
const kitLib = require('../src/releaseKit');
const partyKeys = require('../src/partyKeys');
const sec = require('../src/accountSecurity');
const Vault = require('../src/keyVault');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createFakeApplicationStore } = require('./helpers/fakeApplicationStore');
const { createFakeXamanClient } = require('./helpers/xamanFake');
const { createFakeLedger } = require('./helpers/deliveryApiSuite');
const { readNeedMemo } = require('../src/needMemo');

const DATA_KEY = Buffer.alloc(32, 9).toString('hex');
const DAY = 86400 * 1000;
const EIN = '123456789';
const PASS = 'correct horse 42';
const sha = (t) => createHash('sha256').update(t).digest('hex');

const POLICY = {
  policy_name: 'FY2027 Community Giving',
  caps: { annual_usd: 250000, monthly_usd: 25000, per_grant_usd: 10000, per_vendor_usd: 60000, per_charity_pct: 12 },
  dual_approval_threshold_usd: 5000,
  cadence: 'monthly',
  cancel_after_days: 14,
  eligibility: { require_irs_501c3: true, require_pub78: true, require_ofac_clean: true },
  random_chooser: { enabled: true, picks_per_cycle: 3, exclude_funded_within_days: 90, seed_mode: 'published_per_cycle' },
};

describe('Enterprise wallet link and grants with Xaman', () => {
  let server; let base; let clock = Date.now();
  const xaman = createFakeXamanClient();
  const ledger = createFakeLedger();
  const apps = createFakeApplicationStore();
  const portalStore = createMemoryCharityPortalStore({ resolveCharity: (id) => apps.getForReview(id) });
  const deliveryStore = createMemoryDeliveryStore();
  const donorStore = createMemoryDonorStore();
  const accountStore = createMemoryAccountSecurityStore();
  const emails = [];
  const charity = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const vendor = xrpl.Wallet.generate(xrpl.ECDSA.secp256k1);
  const company = xrpl.Wallet.generate();
  const otherCompany = xrpl.Wallet.generate();
  let vendorKey; let charityKey; let walletToken; let charityAppId; let seq = 500;
  let gate = { ok: true };
  const screeningGate = { check: async () => gate };

  const call = async (method, path, { body, token } = {}) => {
    const res = await fetch(base + path, {
      method,
      headers: { ...(body !== undefined ? { 'content-type': 'application/json' } : {}), ...(token ? { authorization: 'Bearer ' + token, 'x-verichar-account-session': token } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let json = null; try { json = await res.json(); } catch { json = null; }
    return { status: res.status, body: json };
  };

  async function enterpriseAccount(email) {
    const start = await call('POST', '/v1/account/contact/start', { body: { role: 'enterprise', method: 'email', email } });
    assert.equal(start.status, 202, JSON.stringify(start.body));
    const code = /(\d{6})/.exec(emails[emails.length - 1].text)[1];
    const fin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code } });
    assert.equal(fin.status, 201, JSON.stringify(fin.body));
    let token = fin.body.token;
    const kdf = Vault.newKdf();
    const { authVerifier } = await Vault.deriveSecrets(PASS, kdf);
    const sp = await call('POST', '/v1/account/passcode', { token, body: { authVerifier, kdf } });
    assert.equal(sp.status, 200); if (sp.body.sessionToken) token = sp.body.sessionToken;
    const en = await call('POST', '/v1/account/2fa/totp/enroll', { token, body: {} });
    const cf = await call('POST', '/v1/account/2fa/totp/confirm', { token, body: { code: sec.totpCode(en.body.secret, clock) } });
    assert.equal(cf.status, 200); if (cf.body.sessionToken) token = cf.body.sessionToken;
    return { token, id: fin.body.account.id, authVerifier };
  }

  const keyBody = (needId, role, pair, wallet) => {
    const statement = partyKeys.keyStatement({ needId, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
    return { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, ...(pair.mlKemPublicKey ? { mlKemPublicKey: pair.mlKemPublicKey } : {}), ...partyKeys.signStatement(statement, wallet) };
  };
  async function publishNeed(o = {}) {
    const r = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: {
        item: 'Winter coats', quantity: 6, unitPriceXrp: '5', vendorName: 'Harbor Outfitters', amountUsd: '300',
        vendorAddress: vendor.classicAddress, description: 'Coats for the shelter.',
        listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21, ...o,
      },
    });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    for (const [role, pair, wallet] of [['vendor', vendorKey, vendor], ['charity', charityKey, charity]]) {
      const k = await call('POST', '/v1/custody/needs/' + r.body.need.id + '/release-keys', { body: keyBody(r.body.need.id, role, pair, wallet) });
      assert.equal(k.status, 201, JSON.stringify(k.body));
    }
    return r.body.need;
  }
  const kitFor = async (need, dropsOverride = null) => kitLib.createReleaseKit({
    need: { id: need.id, vendorAddress: vendor.classicAddress, destinationTag: need.destinationTag, totalDrops: dropsOverride || need.totalDrops },
    keys: { vendor: { publicKeyJwk: vendorKey.publicKeyJwk, mlKemPublicKey: vendorKey.mlKemPublicKey }, charity: { publicKeyJwk: charityKey.publicKeyJwk, mlKemPublicKey: charityKey.mlKemPublicKey } },
  });
  async function startGrant(token, need, policy = POLICY) {
    let quote = null;
    if (need.amountUsd) {
      const qr = await call('POST', '/v1/donor/needs/' + need.id + '/quote', { token, body: {} });
      if (qr.status === 200 && qr.body && qr.body.quote) quote = qr.body.quote;
    }
    const kit = await kitFor(need, quote ? quote.amountDrops : null);
    const r = await call('POST', '/v1/enterprise/needs/' + need.id + '/grants', { token, body: { condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, policy, ...(quote ? { quote } : {}) } });
    return { ...r, kit };
  }
  function landOnLedger(tx, owner) {
    seq += 1;
    const hash = sha('ent' + seq).toUpperCase();
    ledger.add({
      owner, sequence: seq, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null, amount: tx.Amount,
      condition: tx.Condition, cancelAfter: tx.CancelAfter, finishAfter: null, createTxHash: hash,
      createdAt: new Date(clock).toISOString(), needMemo: tx.Memos ? readNeedMemo(tx.Memos) : null,
    });
    ledger.txs.set(hash, { owner, sequence: seq, hash });
    return hash;
  }

  let ent; let ent2;
  before(async () => {
    vendorKey = await kitLib.generateHybridPartyKeyPair();
    charityKey = await kitLib.generateHybridPartyKeyPair();
    server = createApiServer({
      verifyContactStartChallenge: async () => true,
      tokenRecords: [], corsOrigins: ['https://verichar.net'], applicationStore: apps, applicationDataKey: DATA_KEY,
      verifyApplication: async () => true, walletProofNonces: createMemoryNonceStore(), charityPortalStore: portalStore,
      rateLimiter: null, railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: (id) => apps.getForReview(id),
      xamanClient: xaman, emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      verifyEmailChallenge: async (t) => t === 'human', portalUrl: 'https://verichar.net/charity', now: () => clock,
      codeHash: 'c'.repeat(40), vendorTrust: { trustedReceivers: new Set() }, deliveryStore, deliveryLedger: ledger,
      donorStore, accountSecurityStore: accountStore, screeningGate,
      checkoutQuote: createCheckoutQuoteService({ signingSecret: DATA_KEY.toString('hex'), now: () => clock, rateProvider: async () => ({ rateUsdPerXrp: '10', source: 'test_feed' }) }),
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    base = 'http://127.0.0.1:' + server.address().port;
    const created = await call('POST', '/v1/applications', {
      body: {
        kind: 'charity', organizationName: 'Harbor Family Shelter', contactName: 'Intake Coordinator', contactEmail: 'office@example.org',
        taxId: '12-3456789', xrplAccount: charity.classicAddress, publicListing: true, publicSummary: 'Family shelter.', privacyConsent: true, challengeToken: 'ok',
      },
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    charityAppId = created.body.application.id;
    Object.assign(apps.rows.get(charityAppId), { status: 'verified', xrpl_account: charity.classicAddress });
    const s = await call('POST', '/v1/charity/xaman/start', { body: { ein: EIN } });
    xaman.sign(xaman.last().uuid, charity);
    const f = await call('POST', '/v1/charity/xaman/finalize', { body: { requestId: s.body.requestId, requestSecret: s.body.requestSecret } });
    assert.equal(f.status, 201, JSON.stringify(f.body));
    walletToken = f.body.session.token;
    ent = await enterpriseAccount('giving@example.com');
    ent2 = await enterpriseAccount('other@example.com');
  });
  after(async () => { if (server) await new Promise((resolve) => server.close(resolve)); });

  it('grants need a full enterprise session with a linked wallet', async () => {
    const need = await publishNeed();
    const anon = await startGrant(undefined, need);
    assert.equal(anon.status, 403);
    const unlinked = await startGrant(ent.token, need);
    assert.deepEqual([unlinked.status, unlinked.body.error], [403, 'wallet_link_required']);
  });

  it('links the company wallet from Xaman without an address, and returns to the enterprise page', async () => {
    const noVia = await call('POST', '/v1/account/wallet/link/challenge', { token: ent.token, body: {} });
    assert.equal(noVia.body.error, 'invalid_address');
    const ch = await call('POST', '/v1/account/wallet/link/challenge', { token: ent.token, body: { via: 'xaman', returnPortal: 'enterprise' } });
    assert.equal(ch.status, 201, JSON.stringify(ch.body));
    assert.equal(ch.body.statement.address, undefined);
    assert.equal(ch.body.statement.account, ent.id);
    assert.equal(xaman.last().body.options.return_url.web, 'https://verichar.net/enterprise?xaman=link&challenge=' + ch.body.challengeId);
    // Not signed yet: waiting, never "declined".
    const waiting = await call('POST', '/v1/account/wallet/link/finish', { token: ent.token, body: { challengeId: ch.body.challengeId } });
    assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_signature']);
    xaman.sign(xaman.last().uuid, company);
    const fin = await call('POST', '/v1/account/wallet/link/finish', { token: ent.token, body: { challengeId: ch.body.challengeId } });
    assert.equal(fin.status, 200, JSON.stringify(fin.body));
    assert.equal(fin.body.account.address, company.classicAddress);
    // Once only.
    const again = await call('POST', '/v1/account/wallet/link/challenge', { token: ent.token, body: { via: 'xaman', returnPortal: 'enterprise' } });
    assert.equal(again.body.error, 'already_linked');
  });

  it('discover linking is enterprise-only, and a wallet another enterprise account holds is refused', async () => {
    const vendorAcct = await call('POST', '/v1/account/contact/start', { body: { role: 'vendor', method: 'email', email: 'v@example.com' } });
    assert.equal(vendorAcct.status, 202);
    const bad = await call('POST', '/v1/account/wallet/link/challenge', { token: ent2.token, body: { via: 'xaman', returnPortal: 'account' } });
    assert.equal(bad.body.error, 'invalid_return_portal');
    const ch = await call('POST', '/v1/account/wallet/link/challenge', { token: ent2.token, body: { via: 'xaman', returnPortal: 'enterprise' } });
    assert.equal(ch.status, 201, JSON.stringify(ch.body));
    xaman.sign(xaman.last().uuid, company); // already linked to ent
    const fin = await call('POST', '/v1/account/wallet/link/finish', { token: ent2.token, body: { challengeId: ch.body.challengeId } });
    assert.deepEqual([fin.status, fin.body.error], [409, 'address_unavailable']);
    const ch2 = await call('POST', '/v1/account/wallet/link/challenge', { token: ent2.token, body: { via: 'xaman' } });
    xaman.sign(xaman.last().uuid, otherCompany);
    const fin2 = await call('POST', '/v1/account/wallet/link/finish', { token: ent2.token, body: { challengeId: ch2.body.challengeId } });
    assert.equal(fin2.status, 200, JSON.stringify(fin2.body));
    assert.equal(fin2.body.account.address, otherCompany.classicAddress);
  });

  it('non-enterprise accounts still must give an address to link', async () => {
    const start = await call('POST', '/v1/account/contact/start', { body: { role: 'charity', method: 'email', email: 'c@example.com' } });
    const code = /(\d{6})/.exec(emails[emails.length - 1].text)[1];
    const fin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: start.body.challengeId, code } });
    const r = await call('POST', '/v1/account/wallet/link/challenge', { token: fin.body.token, body: { via: 'xaman' } });
    assert.notEqual(r.status, 201);
  });

  it('returns need_not_claimed when an enterprise grants to a need no professional has claimed', async () => {
    const created = await call('POST', '/v1/charity/needs', {
      token: walletToken,
      body: {
        item: 'Unclaimed winter coats', quantity: 6, unitPriceXrp: '5', amountUsd: '300',
        description: 'Coats for the shelter.',
        listingExpiresAt: new Date(clock + 20 * DAY).toISOString(), cancelAfterDays: 21,
      },
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    const claimed = await publishNeed();
    const kit = await kitFor(claimed);
    const r = await call('POST', '/v1/enterprise/needs/' + created.body.need.id + '/grants', {
      token: ent.token,
      body: { condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, policy: POLICY },
    });
    assert.deepEqual([r.status, r.body.error], [409, 'need_not_claimed']);
  });

  it('blocks a grant at or above the dual sign-off threshold, and stale screening pauses giving', async () => {
    const big = await publishNeed({ amountUsd: '5000' });
    const r = await startGrant(ent.token, big);
    assert.deepEqual([r.status, r.body.error], [409, 'dual_signoff_required']);
    const need = await publishNeed();
    gate = { ok: false, status: 503, error: 'screening_stale', datasets: ['ofac_sdn'] };
    try {
      const s = await startGrant(ent.token, need);
      assert.deepEqual([s.status, s.body.error], [503, 'screening_stale']);
    } finally { gate = { ok: true }; }
    const bad = await startGrant(ent.token, need, { ...POLICY, cancel_after_days: 0 });
    assert.equal(bad.body.error, 'invalid_policy');
    const long = await startGrant(ent.token, need, { ...POLICY, cancel_after_days: 365 });
    assert.equal(long.body.error, 'policy_cancel_after_beyond_need_terms');
  });

  it('prepares an EscrowCreate from the linked wallet with the policy CancelAfter, then links it into this company trail only', async () => {
    const need = await publishNeed();
    const r = await startGrant(ent.token, need);
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const tx = r.body.unsignedTx;
    assert.equal(tx.TransactionType, 'EscrowCreate');
    assert.equal(tx.Account, company.classicAddress);
    assert.equal(tx.Destination, vendor.classicAddress);
    assert.equal(tx.DestinationTag, need.destinationTag);
    assert.equal(tx.Amount, String(need.totalDrops));
    assert.equal(tx.Condition, r.kit.condition);
    assert.equal(tx.CancelAfter, xrpl.unixTimeToRippleTime(clock) + POLICY.cancel_after_days * 86400);
    assert.equal(r.body.grant.account, company.classicAddress);
    const payload = xaman.last();
    assert.equal(payload.body.options.return_url.web, 'https://verichar.net/enterprise?xaman=grant&challenge=' + r.body.grant.id);
    assert.equal(payload.body.options.submit, true);

    const waiting = await call('POST', '/v1/enterprise/grants/' + r.body.grant.id + '/finish', { token: ent.token, body: {} });
    assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_signature']);
    // Another company cannot finish this grant.
    const foreign = await call('POST', '/v1/enterprise/grants/' + r.body.grant.id + '/finish', { token: ent2.token, body: {} });
    assert.equal(foreign.status, 404);

    const hash = landOnLedger(tx, company.classicAddress);
    xaman.signTx(payload.uuid, { txid: hash, account: company.classicAddress });
    const done = await call('POST', '/v1/enterprise/grants/' + r.body.grant.id + '/finish', { token: ent.token, body: {} });
    assert.equal(done.status, 201, JSON.stringify(done.body));
    assert.equal(done.body.state, 'linked');

    const mine = await call('GET', '/v1/enterprise/trail/search', { token: ent.token });
    assert.equal(mine.status, 200, JSON.stringify(mine.body));
    assert.equal(mine.body.organizationAccount, company.classicAddress);
    assert.ok(mine.body.results.some((row) => row.need && row.need.id === need.id), JSON.stringify(mine.body.results));
    const theirs = await call('GET', '/v1/enterprise/trail/search', { token: ent2.token });
    assert.equal(theirs.status, 200);
    assert.ok(!theirs.body.results.some((row) => row.need && row.need.id === need.id));
  });

  it('refuses to link a grant whose ledger owner is not the linked company wallet', async () => {
    const need = await publishNeed();
    const r = await startGrant(ent.token, need);
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const hash = landOnLedger(r.body.unsignedTx, otherCompany.classicAddress);
    xaman.signTx(xaman.last().uuid, { txid: hash, account: otherCompany.classicAddress });
    const done = await call('POST', '/v1/enterprise/grants/' + r.body.grant.id + '/finish', { token: ent.token, body: {} });
    assert.deepEqual([done.status, done.body], [409, { error: 'grant_wrong_owner' }]);
  });
  it('M-2: a signed grant EscrowCreate that never validates ends once its LastLedgerSequence has passed', async () => {
    const need = await publishNeed();
    const r = await startGrant(ent.token, need);
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const payload = xaman.last();
    const finish = () => call('POST', '/v1/enterprise/grants/' + r.body.grant.id + '/finish', { token: ent.token, body: {} });
    const hash = sha('ent-dropped' + need.id).toUpperCase();
    xaman.signTx(payload.uuid, { txid: hash, account: company.classicAddress, dispatched: 'terQUEUED' });
    const tx = { ...payload.body.txjson, Account: company.classicAddress, Sequence: 91, Fee: '12', SigningPubKey: company.publicKey, LastLedgerSequence: ledger.ledgerIndex + 10 };
    xaman.payloads.get(payload.uuid).response.hex = company.sign(tx).tx_blob;
    const waiting = await finish();
    assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger'], JSON.stringify(waiting.body));
    ledger.ledgerIndex += 10;
    const ended = await finish();
    assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
    ledger.ledgerIndex -= 10;
    clock += 1000;
    const again = await startGrant(ent.token, need);
    assert.equal(again.status, 201, 'the reservation is released: ' + JSON.stringify(again.body));
  });
  for (const withHash of [true, false]) {
    it('enterprise finish keeps a passed LastLedgerSequence pending until ledger history is complete' + (withHash ? '' : ', without a transaction hash'), async () => {
      const need = await publishNeed();
      const r = await startGrant(ent.token, need);
      assert.equal(r.status, 201, JSON.stringify(r.body));
      const id = r.body.grant.id;
      const payload = xaman.last();
      const finish = () => call('POST', '/v1/enterprise/grants/' + id + '/finish', { token: ent.token, body: {} });
      const lls = ledger.ledgerIndex + 10;
      const tx = { ...payload.body.txjson, Account: company.classicAddress, Sequence: 91, Fee: '12', SigningPubKey: company.publicKey, LastLedgerSequence: lls };
      const blob = company.sign(tx).tx_blob;
      xaman.signTx(payload.uuid, { txid: withHash ? require('xrpl').hashes.hashSignedTx(blob).toUpperCase() : null, account: company.classicAddress, dispatched: 'terQUEUED' });
      xaman.payloads.get(payload.uuid).response.hex = blob;

      const start = (await donorStore.getRequest(id)).startLedgerIndex;
      let complete = 'empty';
      let fail = false;
      const real = require('../src/deliveryLedger').createDeliveryLedger({
        openClient: async () => ({
          isConnected: () => false,
          async request(q) {
            if (q.command === 'server_info') {
              if (fail) throw new Error('history unavailable');
              return { result: { info: { complete_ledgers: complete } } };
            }
            if (q.command === 'ledger') return { result: { ledger_index: ledger.ledgerIndex } };
            throw new Error('unexpected ' + q.command);
          },
        }),
      });
      const original = ledger.historyCovers;
      const initial = ledger.ledgerIndex;
      ledger.historyCovers = (...args) => real.historyCovers(...args);
      ledger.ledgerIndex = lls + 1;
      try {
        for (const history of [start + '-' + (lls - 1), (start + 1) + '-' + (lls + 1), start + '-' + (start + 1) + ',' + (start + 3) + '-' + (lls + 1), 'empty']) {
          complete = history;
          const waiting = await finish();
          assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger'], history + ': ' + JSON.stringify(waiting.body));
          assert.equal((await donorStore.getRequest(id)).xamanHold, true);
        }
        fail = true;
        const unavailable = await finish();
        assert.deepEqual([unavailable.status, unavailable.body.state], [202, 'waiting_for_ledger'], JSON.stringify(unavailable.body));
        fail = false;
        const blocked = await startGrant(ent.token, need);
        assert.equal(blocked.status, 409, JSON.stringify(blocked.body));
        assert.equal(blocked.body.error, 'need_reserved');

        complete = start + '-' + lls;
        const ended = await finish();
        assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
        assert.equal((await donorStore.getRequest(id)).xamanHold, false);
        clock += 1000;
        const again = await startGrant(ent.token, need);
        assert.equal(again.status, 201, JSON.stringify(again.body));
      } finally {
        ledger.historyCovers = original;
        ledger.ledgerIndex = initial;
      }
    });
  }
  it('no-LLS: an enterprise grant stays pending past 1000 ledgers and ends when its Sequence is used', async () => {
    const need = await publishNeed();
    const r = await startGrant(ent.token, need);
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const payload = xaman.last();
    const finish = () => call('POST', '/v1/enterprise/grants/' + r.body.grant.id + '/finish', { token: ent.token, body: {} });
    xaman.signTx(payload.uuid, { txid: null, account: company.classicAddress, dispatched: 'terQUEUED' });
    const tx = { ...payload.body.txjson, Account: company.classicAddress, Sequence: 92, Fee: '12', SigningPubKey: company.publicKey };
    delete tx.LastLedgerSequence;
    xaman.payloads.get(payload.uuid).response.hex = company.sign(tx).tx_blob;
    ledger.validatedAccountSequence = async () => 92;
    ledger.validatedCloseTime = async () => 1;
    const initial = ledger.ledgerIndex;
    try {
      const waiting = await finish();
      assert.deepEqual([waiting.status, waiting.body.state], [202, 'waiting_for_ledger'], JSON.stringify(waiting.body));
      ledger.ledgerIndex = initial + 1001;
      const still = await finish();
      assert.deepEqual([still.status, still.body.state], [202, 'waiting_for_ledger'], JSON.stringify(still.body));
      const againPending = await startGrant(ent.token, need);
      assert.equal(againPending.status, 409, JSON.stringify(againPending.body));
      ledger.validatedAccountSequence = async () => 93;
      const ended = await finish();
      assert.deepEqual([ended.status, ended.body.error], [409, 'escrow_tx_failed'], JSON.stringify(ended.body));
    } finally {
      ledger.ledgerIndex = initial;
    }
    clock += 1000;
    const again = await startGrant(ent.token, need);
    assert.equal(again.status, 201, 'the reservation is released: ' + JSON.stringify(again.body));
  });

  it('M-a enterprise: an unseen Xaman grant stays reserved after 15 minutes until stored CancelAfter', async () => {
    const need = await publishNeed();
    const g = await startGrant(ent.token, need);
    assert.equal(g.status, 201, JSON.stringify(g.body));
    xaman.payloads.get(xaman.last().uuid).meta.exists = false;
    const stored = await donorStore.getRequest(g.body.grant.id);
    clock += 16 * 60_000;
    ledger.validatedCloseTime = async () => stored.cancelAfter;
    const held = await server.noLlsReconcile.runOnce();
    const still = await donorStore.getRequest(g.body.grant.id);
    assert.equal(still.status, 'started', JSON.stringify(held));
    assert.equal(still.xamanHold, true);
    const second = await startGrant(ent.token, need);
    assert.equal(second.status, 409, JSON.stringify(second.body));
    assert.equal(second.body.error, 'need_reserved');
    ledger.validatedCloseTime = async () => stored.cancelAfter + 1;
    clock += 31_000;
    const released = await server.noLlsReconcile.runOnce();
    assert.ok(released.released >= 1, JSON.stringify(released));
    clock += 1000;
    const third = await startGrant(ent.token, need);
    assert.equal(third.status, 201, JSON.stringify(third.body));
  });

  it('M-b enterprise: finish uses stored no-LLS facts when Xaman no longer has the payload', async () => {
    const need = await publishNeed();
    const g = await startGrant(ent.token, need);
    assert.equal(g.status, 201, JSON.stringify(g.body));
    const created = xaman.last();
    xaman.signTx(created.uuid, { txid: null, account: company.classicAddress, dispatched: 'terQUEUED' });
    const tx = { ...created.body.txjson, Account: company.classicAddress, Sequence: 77, Fee: '12', SigningPubKey: company.publicKey };
    delete tx.LastLedgerSequence;
    xaman.payloads.get(created.uuid).response.hex = company.sign(tx).tx_blob;
    ledger.validatedAccountSequence = async () => 77;
    ledger.validatedCloseTime = async () => 1;
    ledger.historyCovers = async () => true;
    const finish = () => call('POST', '/v1/enterprise/grants/' + g.body.grant.id + '/finish', { token: ent.token, body: {} });
    const waiting = await finish();
    assert.equal(waiting.status, 202, JSON.stringify(waiting.body));
    xaman.payloads.delete(created.uuid);
    const again = await finish();
    assert.equal(again.status, 202, JSON.stringify(again.body));
    assert.equal(again.body.state, 'waiting_for_ledger');
  });

  it('enterprise start uses the cached ledger index when the current index cannot be read', async () => {
    const original = ledger.validatedLedgerIndex;
    try {
      const need = await publishNeed();
      const first = await startGrant(ent.token, need);
      assert.equal(first.status, 201, JSON.stringify(first.body));
      const cachedIndex = (await donorStore.getRequest(first.body.grant.id)).startLedgerIndex;
      assert.equal(cachedIndex, ledger.ledgerIndex);

      ledger.validatedLedgerIndex = async () => { throw new Error('down'); };
      const secondNeed = await publishNeed();
      const cached = await startGrant(ent.token, secondNeed);
      assert.equal(cached.status, 201, JSON.stringify(cached.body));
      assert.ok(Number.isInteger((await donorStore.getRequest(cached.body.grant.id)).startLedgerIndex));
    } finally {
      ledger.validatedLedgerIndex = original;
    }
  });
});
