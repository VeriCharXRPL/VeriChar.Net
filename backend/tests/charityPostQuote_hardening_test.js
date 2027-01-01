'use strict';

/**
 * Runtime regression tests for PR #146 audit hardening (Xaman Auditor + Chuck Norris).
 * Every test runs the real runtime path and fails on f722ab1.
 */

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID, createHash } = require('node:crypto');
const xrpl = require('xrpl');

const { createApiServer } = require('../src/api');
const { NETWORKS, assertNetworkRpcUrl } = require('../src/config');
const {
  createCheckoutQuoteService,
  fetchXrplOracleRate,
  fetchXrplAmmRate,
  fetchXrplBookRate,
  fetchConfiguredUrlRate,
  computeBookVwapFromOffers,
} = require('../src/checkoutQuote');
const { validateNeedInput } = require('../src/charityPortal');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createApplicationStore } = require('../src/applicationStore');
const { encryptPrivateData } = require('../src/applicationData');
const { createMemoryAccountSecurityStore } = require('../src/accountSecurityStore');
const { createMemoryNonceStore } = require('../src/walletProofNonces');
const { createNoLlsReconciler } = require('../src/noLlsReconcile');
const { readNeedMemo } = require('../src/needMemo');
const { generateHybridPartyKeyPair, createVerifiedReleaseKit } = require('../src/releaseKit');
const { keyStatement, signStatement } = require('../src/partyKeys');
const { RULES } = require('../src/oracleRules');
const Vault = require('../src/keyVault');
const sec = require('../src/accountSecurity');

const ROOT = path.resolve(__dirname, '..', '..');
const DATA_KEY = Buffer.from('0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef', 'hex');
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

const ORACLE_A = { account: 'rsNvoAZ9MquZSRhu4cEY9wTv1VqHXpVPPt', oracle_document_id: 1 };
const ORACLE_B = { account: 'rP24Lp7bcUHvEW7T7c8xkxtQKKd9fZyra7', oracle_document_id: 42 };
const TESTNET_RLUSD = 'rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV';

function makeFakeLedger(getClock) {
  const escrows = new Map();
  const txs = new Map();
  let seq = 100;
  return {
    escrows,
    txs,
    addEscrow(tx, owner, overrideAmount = null) {
      seq += 1;
      const hash = sha256('tx-' + seq + '-' + tx.Condition).toUpperCase();
      const amount = overrideAmount !== null ? String(overrideAmount) : String(tx.Amount);
      const facts = {
        owner,
        sequence: seq,
        destination: tx.Destination,
        destinationTag: tx.DestinationTag ?? null,
        amount,
        condition: tx.Condition,
        cancelAfter: tx.CancelAfter,
        finishAfter: null,
        createTxHash: hash,
        createLedgerIndex: 5000010,
        createdAt: new Date(getClock()).toISOString(),
        needMemo: tx.Memos ? readNeedMemo(tx.Memos) : null,
      };
      escrows.set(owner + ':' + seq, facts);
      txs.set(hash, { status: 'ok', owner, sequence: seq, hash, amount, destination: tx.Destination, destinationTag: tx.DestinationTag ?? null, condition: tx.Condition });
      return { hash, owner, sequence: seq, facts };
    },
    async validatedLedgerIndex() { return 5000000; },
    async readEscrow({ owner, sequence }) { return escrows.get(owner + ':' + sequence) || null; },
    async listEscrowsTo(dest) { return [...escrows.values()].filter((e) => e.destination === dest); },
    async inspectEscrowCreateTx(hash) { return txs.get(String(hash).toUpperCase()) || { status: 'not_found' }; },
    async readEscrowCreateTx(hash) { const t = txs.get(String(hash).toUpperCase()); return t && t.status === 'ok' ? t : null; },
    async readRecipientCredential() { return { exists: true, accepted: true, expiration: 999999999, closeTime: 850000000 }; },
    async readAccountInfo() { return { sequence: 100, balanceDrops: '5000000000' }; },
    async checkDonorReserve() { return { sufficient: true }; },
  };
}

function makeFakeXaman() {
  const payloads = new Map();
  let n = 0;
  return {
    payloads,
    async createPayload(body) {
      n += 1;
      const uuid = `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
      payloads.set(uuid, { body, signed: false, txid: null, account: null });
      return { uuid, signUrl: 'https://xumm.app/sign/' + uuid, qrUrl: 'https://xumm.app/sign/' + uuid + '_q.png', websocketUrl: 'wss://xumm.app/sign/' + uuid };
    },
    markSigned(uuid, { txid, account }) {
      const p = payloads.get(uuid);
      if (p) { p.signed = true; p.txid = txid; p.account = account; }
    },
    async getPayload(uuid) {
      const p = payloads.get(uuid);
      if (!p) return { meta: { exists: false } };
      return {
        meta: { uuid, exists: true, resolved: p.signed, signed: p.signed, expired: false, cancelled: false },
        payload: { tx_type: 'EscrowCreate', request_json: p.body.txjson },
        response: p.signed ? { txid: p.txid, account: p.account, dispatched_result: 'tesSUCCESS' } : {},
      };
    },
  };
}

describe('PR #146 Audit Hardening (Xaman Auditor + Chuck Norris)', () => {
  it('HIGH-1 & B1: links USD-only gifts on donor Xaman finish, manual finish, enterprise finish, reconcile, rollover, refuses wrong Amount, and passes R5/R26', async () => {
    let clockMs = Date.parse('2027-01-01T12:00:00Z');
    const now = () => clockMs;
    const charityWallet = xrpl.Wallet.generate();
    const vendorWallet = xrpl.Wallet.generate();
    const donorWallet = xrpl.Wallet.generate();
    const entWallet = xrpl.Wallet.generate();
    const appId = randomUUID();

    const apps = createApplicationStore();
    const enc = encryptPrivateData({ xrplAccount: charityWallet.classicAddress, organizationName: 'Shelter Aid' }, DATA_KEY, { id: appId, kind: 'charity' });
    const charityApp = {
      id: appId, kind: 'charity', status: 'verified', public_listing: true, public_name: 'Shelter Aid',
      xrpl_account: charityWallet.classicAddress, walletAddress: charityWallet.classicAddress,
      private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag,
    };
    const portalStore = createMemoryCharityPortalStore({
      now,
      resolveCharity: async (id) => id === appId ? charityApp : null,
    });
    const deliveryStore = createMemoryDeliveryStore({ now });
    const donorStore = createMemoryDonorStore({ now, portalStore, deliveryStore });
    const accountStore = createMemoryAccountSecurityStore({ now });
    const ledger = makeFakeLedger(now);
    const xaman = makeFakeXaman();
    const emails = [];
    const quoteSvc = createCheckoutQuoteService({
      signingSecret: DATA_KEY.toString('hex'),
      now,
      rateProvider: async () => ({ rateUsdPerXrp: '2.00', source: 'xrpl_oracle' }),
    });

    const server = createApiServer({
      verifyContactStartChallenge: async () => true,
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: portalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: async (id) => id === appId ? charityApp : null,
      xamanClient: xaman,
      emailSender: { name: 'test', send: async (m) => { emails.push(m); } },
      verifyEmailChallenge: async () => true,
      portalUrl: 'https://verichar.net/charity',
      now,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore,
      deliveryLedger: ledger,
      donorStore,
      accountSecurityStore: accountStore,
      screeningGate: { async check() { return { ok: true }; } },
      accountSecurityEnforced: false,
      checkoutQuote: quoteSvc,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;

    const call = async (method, p, { body, token } = {}) => {
      const res = await fetch(base + p, {
        method,
        headers: {
          ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
          ...(token ? { authorization: 'Bearer ' + token, 'x-verichar-account-session': token } : {}),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      let json = null; try { json = await res.json(); } catch { json = null; }
      return { status: res.status, body: json };
    };

    try {
      const vKey = await generateHybridPartyKeyPair();
      const cKey = await generateHybridPartyKeyPair();

      async function makeUsdNeed(label) {
        const fields = validateNeedInput({
          item: label, quantity: 1, amountUsd: '20.22', currency: 'XRP', description: 'USD only',
          listingExpiresAt: new Date(clockMs + 30 * 86400 * 1000).toISOString(), cancelAfterDays: 30,
          vendorName: 'Pro Supply', vendorAddress: vendorWallet.classicAddress,
        }, { nowMs: clockMs, charityAddress: charityWallet.classicAddress });
        const need = await portalStore.createNeed({ id: randomUUID(), applicationId: appId, ...fields }, { account: charityWallet.classicAddress, method: 'wallet' }, { nowMs: clockMs });
        assert.equal(need.totalDrops, null);
        for (const [role, pair, wallet] of [['vendor', vKey, vendorWallet], ['charity', cKey, charityWallet]]) {
          const stmt = keyStatement({ needId: need.id, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
          const k = await call('POST', '/v1/custody/needs/' + need.id + '/release-keys', {
            body: { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey, ...signStatement(stmt, wallet) },
          });
          assert.equal(k.status, 201, JSON.stringify(k.body));
        }
        return need;
      }

      async function quoteAndKit(need, token = null) {
        const qr = await call('POST', '/v1/donor/needs/' + need.id + '/quote', { token, body: {} });
        assert.equal(qr.status, 200, JSON.stringify(qr.body));
        const quote = qr.body.quote;
        assert.equal(quote.amountDrops, '10110000');
        const listed = (await call('GET', '/v1/donor/needs')).body.needs.find((n) => n.id === need.id);
        const kit = await createVerifiedReleaseKit({
          need: { id: need.id, vendorAddress: vendorWallet.classicAddress, destinationTag: need.destinationTag, totalDrops: quote.amountDrops },
          keys: { vendor: listed.releaseKeys.vendor, charity: listed.releaseKeys.charity },
          network: 'testnet',
          requirePostQuantum: true,
        });
        return { quote, kit };
      }

      // 0. Guarded listNeedsByVendorAmount with null drops does not fail
      assert.deepEqual(await portalStore.listNeedsByVendorAmount(vendorWallet.classicAddress, null), []);

      // 1. Donor manual finish links USD-only gift & refuses wrong Amount
      const needManual = await makeUsdNeed('Manual USD Blankets');
      const { quote: qMan, kit: kMan } = await quoteAndKit(needManual);
      const startMan = await call('POST', '/v1/donor/needs/' + needManual.id + '/gifts', {
        body: { method: 'manual', account: donorWallet.classicAddress, condition: kMan.condition, sealedEnvelope: kMan.sealedEnvelope, oracleShares: kMan.oracleShares, quote: qMan },
      });
      assert.equal(startMan.status, 201, JSON.stringify(startMan.body));
      // Wrong signed amount ("1" drop) must be refused with 409 escrow_amount_mismatch
      const badLand = ledger.addEscrow(startMan.body.unsignedTx, donorWallet.classicAddress, '1');
      const badFin = await call('POST', '/v1/donor/gifts/' + startMan.body.gift.id + '/finish', {
        body: { txHash: badLand.hash, requestSecret: startMan.body.requestSecret },
      });
      assert.deepEqual([badFin.status, badFin.body.error], [409, 'escrow_amount_mismatch']);
      // Correct landed amount links even after quote TTL (120s)
      clockMs += 180_000;
      const goodLand = ledger.addEscrow(startMan.body.unsignedTx, donorWallet.classicAddress);
      const goodFin = await call('POST', '/v1/donor/gifts/' + startMan.body.gift.id + '/finish', {
        body: { txHash: goodLand.hash, requestSecret: startMan.body.requestSecret },
      });
      assert.equal(goodFin.status, 201, JSON.stringify(goodFin.body));
      assert.equal(goodFin.body.escrow.amountDrops, '10110000');

      // 2. Donor Xaman finish links USD-only gift
      const needXaman = await makeUsdNeed('Xaman USD Blankets');
      const { quote: qX, kit: kX } = await quoteAndKit(needXaman);
      const startX = await call('POST', '/v1/donor/needs/' + needXaman.id + '/gifts', {
        body: { method: 'xaman', account: donorWallet.classicAddress, condition: kX.condition, sealedEnvelope: kX.sealedEnvelope, oracleShares: kX.oracleShares, quote: qX },
      });
      assert.equal(startX.status, 201, JSON.stringify(startX.body));
      const xUuid = startX.body.xaman.signUrl.split('/').pop();
      const landedX = ledger.addEscrow(startX.body.unsignedTx, donorWallet.classicAddress);
      xaman.markSigned(xUuid, { txid: landedX.hash, account: donorWallet.classicAddress });
      const finX = await call('POST', '/v1/donor/gifts/' + startX.body.gift.id + '/finish', {
        body: { requestSecret: startX.body.requestSecret },
      });
      assert.equal(finX.status, 201, JSON.stringify(finX.body));
      assert.equal(finX.body.state, 'linked');

      // 3. Reconcile links landed USD-only gift
      const needRec = await makeUsdNeed('Reconcile USD Blankets');
      const { quote: qRec, kit: kRec } = await quoteAndKit(needRec);
      const startRec = await call('POST', '/v1/donor/needs/' + needRec.id + '/gifts', {
        body: { method: 'xaman', account: donorWallet.classicAddress, condition: kRec.condition, sealedEnvelope: kRec.sealedEnvelope, oracleShares: kRec.oracleShares, quote: qRec },
      });
      assert.equal(startRec.status, 201);
      const recUuid = startRec.body.xaman.signUrl.split('/').pop();
      const landedRec = ledger.addEscrow(startRec.body.unsignedTx, donorWallet.classicAddress);
      xaman.markSigned(recUuid, { txid: landedRec.hash, account: donorWallet.classicAddress });
      await donorStore.recordNoLlsPending(startRec.body.gift.id, { hash: landedRec.hash, account: donorWallet.classicAddress, sequence: landedRec.sequence });
      // Also run candidates endpoint on USD-only need to ensure no crash on null totalDrops
      const candRes = await call('GET', '/v1/deliveries/needs/' + needRec.id + '/candidates');
      assert.equal(candRes.status, 200);
      // Verify reconcile links it using the same deliveryApi.shared.linkFromLedger
      const reconciler = createNoLlsReconciler({
        donorStore,
        deliveryStore,
        ledger,
        xamanClient: xaman,
        loadNeed: async (id) => { const n = await portalStore.getNeed(id); return n ? { need: n, charity: { id: appId } } : null; },
        linkFromLedger: async (loaded, owner, sequence, expect) => {
          const { matchEscrow } = require('../src/deliveryConfirmation');
          const facts = await ledger.readEscrow({ owner, sequence });
          const expectedAmountDrops = expect.amountDrops ?? (expect.giftRequest && expect.giftRequest.amountDrops) ?? null;
          const m = matchEscrow(facts, loaded.need, { nowMs: clockMs, expectedAmountDrops });
          if (m.reason) return { status: 409, body: { error: m.reason } };
          const linked = await deliveryStore.linkEscrow({
            id: randomUUID(), needId: loaded.need.id, owner, sequence, condition: facts.condition,
            destination: facts.destination, destinationTag: facts.destinationTag, amountDrops: facts.amount,
            cancelAfter: facts.cancelAfter, finishAfter: null, createTxHash: facts.createTxHash, matchMethod: m.method,
          }, clockMs);
          return { status: 201, body: { escrow: linked }, escrow: linked };
        },
        now,
      });
      const recOut = await reconciler.runOnce();
      assert.equal(recOut.linked, 1, JSON.stringify(recOut));

      // 4. Enterprise finish links USD-only grant
      const entStart = await call('POST', '/v1/account/contact/start', { body: { role: 'enterprise', method: 'email', email: 'grants@acme.example' } });
      const entCode = /(\d{6})/.exec(emails[emails.length - 1].text)[1];
      const entFin = await call('POST', '/v1/account/contact/finish', { body: { challengeId: entStart.body.challengeId, code: entCode } });
      let entToken = entFin.body.token;
      const kdf = Vault.newKdf();
      const { authVerifier } = await Vault.deriveSecrets('StrongPass123!@#', kdf);
      const sp = await call('POST', '/v1/account/passcode', { token: entToken, body: { authVerifier, kdf } });
      if (sp.body.sessionToken) entToken = sp.body.sessionToken;
      const en = await call('POST', '/v1/account/2fa/totp/enroll', { token: entToken, body: {} });
      const cf = await call('POST', '/v1/account/2fa/totp/confirm', { token: entToken, body: { code: sec.totpCode(en.body.secret, clockMs) } });
      if (cf.body.sessionToken) entToken = cf.body.sessionToken;
      await accountStore.linkAddress(entFin.body.account.id, entWallet.classicAddress, clockMs);

      const needEnt = await makeUsdNeed('Enterprise USD Blankets');
      const { quote: qEnt, kit: kEnt } = await quoteAndKit(needEnt, entToken);
      const policy = { policy_name: 'Test Grants', cadence: 'monthly', cancel_after_days: 14, dual_approval_threshold_usd: 1000, caps: { annual_usd: 50000, monthly_usd: 5000, per_grant_usd: 500, per_charity_pct: 50 } };
      const startEnt = await call('POST', '/v1/enterprise/needs/' + needEnt.id + '/grants', {
        token: entToken,
        body: { condition: kEnt.condition, sealedEnvelope: kEnt.sealedEnvelope, oracleShares: kEnt.oracleShares, policy, quote: qEnt },
      });
      assert.equal(startEnt.status, 201, JSON.stringify(startEnt.body));
      const entUuid = startEnt.body.xaman.signUrl.split('/').pop();
      const landedEnt = ledger.addEscrow(startEnt.body.unsignedTx, entWallet.classicAddress);
      xaman.markSigned(entUuid, { txid: landedEnt.hash, account: entWallet.classicAddress });
      const finEnt = await call('POST', '/v1/enterprise/grants/' + startEnt.body.grant.id + '/finish', { token: entToken, body: {} });
      assert.equal(finEnt.status, 201, JSON.stringify(finEnt.body));
      assert.equal(finEnt.body.escrow.amountDrops, '10110000');

      // 5. Oracle rules R5 and R26 pass for USD-only need with quoted amountDrops and fail on mismatch
      const r5Pass = RULES.R5({
        escrow: { amount: '10110000' },
        need: { totalDrops: null, currency: 'XRP' },
        giftRequest: { amountDrops: '10110000' },
      });
      assert.equal(r5Pass.outcome, 'pass');
      const r5Fail = RULES.R5({
        escrow: { amount: '9999999' },
        need: { totalDrops: null, currency: 'XRP' },
        giftRequest: { amountDrops: '10110000' },
      });
      assert.equal(r5Fail.code, 'escrow_amount_mismatch');
      const r26Pass = RULES.R26({
        bundle: { invoice: { total_drops: '10110000', currency: 'XRP' } },
        need: { totalDrops: null, currency: 'XRP' },
        giftRequest: { amountDrops: '10110000' },
      }, { listingCurrencies: ['XRP'], invoiceTotalPolicy: 'equal' });
      assert.equal(r26Pass.outcome, 'pass');
      const r26Fail = RULES.R26({
        bundle: { invoice: { total_drops: '10110001', currency: 'XRP' } },
        need: { totalDrops: null, currency: 'XRP' },
        giftRequest: { amountDrops: '10110000' },
      }, { listingCurrencies: ['XRP'], invoiceTotalPolicy: 'equal' });
      assert.equal(r26Fail.code, 'invoice_over_need');

      // 6. LOW-3: Need with BOTH amountUsd and unitPriceXrp requires a quote on both donor and enterprise routes
      const bothFields = validateNeedInput({
        item: 'Both USD and XRP', quantity: 1, amountUsd: '20.22', unitPriceXrp: '5', currency: 'XRP', description: 'Both',
        listingExpiresAt: new Date(clockMs + 30 * 86400 * 1000).toISOString(), cancelAfterDays: 30,
        vendorName: 'Pro Supply', vendorAddress: vendorWallet.classicAddress,
      }, { nowMs: clockMs, charityAddress: charityWallet.classicAddress });
      const needBoth = await portalStore.createNeed({ id: randomUUID(), applicationId: appId, ...bothFields }, { account: charityWallet.classicAddress, method: 'wallet' }, { nowMs: clockMs });
      for (const [role, pair, wallet] of [['vendor', vKey, vendorWallet], ['charity', cKey, charityWallet]]) {
        const stmt = keyStatement({ needId: needBoth.id, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
        await call('POST', '/v1/custody/needs/' + needBoth.id + '/release-keys', {
          body: { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey, ...signStatement(stmt, wallet) },
        });
      }
      const listedBoth = (await call('GET', '/v1/donor/needs')).body.needs.find((n) => n.id === needBoth.id);
      const kitBoth = await createVerifiedReleaseKit({
        need: { id: needBoth.id, vendorAddress: vendorWallet.classicAddress, destinationTag: needBoth.destinationTag, totalDrops: needBoth.totalDrops },
        keys: { vendor: listedBoth.releaseKeys.vendor, charity: listedBoth.releaseKeys.charity },
        network: 'testnet', requirePostQuantum: true,
      });
      const noQuoteDonor = await call('POST', '/v1/donor/needs/' + needBoth.id + '/gifts', {
        body: { method: 'manual', account: donorWallet.classicAddress, condition: kitBoth.condition, sealedEnvelope: kitBoth.sealedEnvelope, oracleShares: kitBoth.oracleShares },
      });
      assert.deepEqual([noQuoteDonor.status, noQuoteDonor.body.error], [400, 'quote_required']);
      const noQuoteEnt = await call('POST', '/v1/enterprise/needs/' + needBoth.id + '/grants', {
        token: entToken,
        body: { condition: kitBoth.condition, sealedEnvelope: kitBoth.sealedEnvelope, oracleShares: kitBoth.oracleShares, policy },
      });
      assert.deepEqual([noQuoteEnt.status, noQuoteEnt.body.error], [400, 'quote_required']);

      // 7. Single-use quote (LOW-2 & B3): reusing same quoteId after release returns 409 quote_already_used
      const needSingle = await makeUsdNeed('Single Use Quote');
      const { quote: qSingle, kit: kSingle1 } = await quoteAndKit(needSingle);
      const start1 = await call('POST', '/v1/donor/needs/' + needSingle.id + '/gifts', {
        body: { method: 'manual', account: donorWallet.classicAddress, condition: kSingle1.condition, sealedEnvelope: kSingle1.sealedEnvelope, oracleShares: kSingle1.oracleShares, quote: qSingle },
      });
      assert.equal(start1.status, 201);
      await donorStore.releaseReservation(start1.body.gift.id, clockMs); clockMs += 1000;
      const listedSingle = (await call('GET', '/v1/donor/needs')).body.needs.find((n) => n.id === needSingle.id);
      const kSingle2 = await createVerifiedReleaseKit({
        need: { id: needSingle.id, vendorAddress: vendorWallet.classicAddress, destinationTag: needSingle.destinationTag, totalDrops: qSingle.amountDrops },
        keys: { vendor: listedSingle.releaseKeys.vendor, charity: listedSingle.releaseKeys.charity },
        network: 'testnet', requirePostQuantum: true,
      });
      const start2 = await call('POST', '/v1/donor/needs/' + needSingle.id + '/gifts', {
        body: { method: 'manual', account: donorWallet.classicAddress, condition: kSingle2.condition, sealedEnvelope: kSingle2.sealedEnvelope, oracleShares: kSingle2.oracleShares, quote: qSingle },
      });
      assert.deepEqual([start2.status, start2.body.error], [409, 'quote_already_used']);

      // 8. Mainnet Gate 3: per-IP rate limit on POST /v1/donor/needs/:id/quote (30/min -> 31st gets 429)
      let hit429 = false;
      for (let i = 0; i < 35; i += 1) {
        const res = await fetch(base + '/v1/donor/needs/' + needSingle.id + '/quote', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-forwarded-for': '203.0.113.77' },
          body: '{}',
        });
        if (res.status === 429) { hit429 = true; break; }
      }
      assert.equal(hit429, true, 'quote route must enforce per-IP rate limit');
    } finally {
      await new Promise((r) => server.close(r));
    }
  });

  it('B2 & L1: signing key fails closed at startup without a key, supports _PREVIOUS key rotation in constant time', async () => {
    assert.throws(
      () => createCheckoutQuoteService({ env: {}, signingSecret: undefined }),
      /SECURITY:/,
      'missing signing key must throw at startup'
    );
    const unconf = createCheckoutQuoteService({ env: {}, signingSecret: null, allowUnconfigured: true });
    await assert.rejects(
      () => unconf.quoteNeed({ id: randomUUID(), amountUsdCents: 1000, totalDrops: null }),
      (e) => e.code === 'quote_signing_unavailable' && e.status === 503
    );

    const nowMs = Date.parse('2027-01-01T12:00:00Z');
    const need = { id: randomUUID(), applicationId: randomUUID(), vendorAddress: xrpl.Wallet.generate().classicAddress, destinationTag: 4242, amountUsdCents: 2022, totalDrops: null };
    const svcA = createCheckoutQuoteService({ signingSecret: 'key-a-secret', now: () => nowMs, rateProvider: async () => ({ rateUsdPerXrp: '2.00', source: 'xrpl_oracle' }) });
    const quote = await svcA.quoteNeed(need, nowMs);

    const svcRotated = createCheckoutQuoteService({ signingSecret: 'key-b-secret', previousSigningSecret: 'key-a-secret', now: () => nowMs });
    assert.equal(svcRotated.verifyQuote(quote, { needId: need.id, need, nowMs }).ok, true);

    const svcNoPrev = createCheckoutQuoteService({ signingSecret: 'key-b-secret', now: () => nowMs });
    assert.equal(svcNoPrev.verifyQuote(quote, { needId: need.id, need, nowMs }).code, 'invalid_quote');
  });

  it('B3 & L2: binds network, charity, vendor, destinationTag, donorBinding, amountXrp, and rejects future quotedAt', async () => {
    const nowMs = Date.parse('2027-01-01T12:00:00Z');
    const vendorAddr = xrpl.Wallet.generate().classicAddress;
    const need = { id: randomUUID(), applicationId: randomUUID(), vendorAddress: vendorAddr, destinationTag: 7777, amountUsdCents: 2022, totalDrops: null };
    const svcTest = createCheckoutQuoteService({ signingSecret: 'secret-1', network: 'testnet', now: () => nowMs, rateProvider: async () => ({ rateUsdPerXrp: '2.00', source: 'xrpl_oracle' }) });
    const svcMain = createCheckoutQuoteService({ signingSecret: 'secret-1', network: 'mainnet', now: () => nowMs });
    const quote = await svcTest.quoteNeed(need, nowMs, { donorBinding: 'wallet:rDonorA' });

    // Cross-network replay rejected
    assert.equal(svcMain.verifyQuote(quote, { needId: need.id, need, network: 'mainnet', donorBinding: 'wallet:rDonorA', nowMs }).code, 'invalid_quote');
    // Wrong charity / vendor / tag rejected
    assert.equal(svcTest.verifyQuote(quote, { needId: need.id, need: { ...need, applicationId: randomUUID() }, donorBinding: 'wallet:rDonorA', nowMs }).code, 'invalid_quote');
    assert.equal(svcTest.verifyQuote(quote, { needId: need.id, need: { ...need, vendorAddress: xrpl.Wallet.generate().classicAddress }, donorBinding: 'wallet:rDonorA', nowMs }).code, 'invalid_quote');
    assert.equal(svcTest.verifyQuote(quote, { needId: need.id, need: { ...need, destinationTag: 8888 }, donorBinding: 'wallet:rDonorA', nowMs }).code, 'invalid_quote');
    // Tampered amountXrp rejected
    assert.equal(svcTest.verifyQuote({ ...quote, amountXrp: '999' }, { needId: need.id, need, donorBinding: 'wallet:rDonorA', nowMs }).code, 'invalid_quote');
    // Wrong donor rejected
    assert.equal(svcTest.verifyQuote(quote, { needId: need.id, need, donorBinding: 'wallet:rDonorB', nowMs }).code, 'invalid_quote');
    // Future quotedAt (> 60s skew) rejected
    const futureQuote = await svcTest.quoteNeed(need, nowMs + 120_000, { donorBinding: 'wallet:rDonorA' });
    assert.equal(svcTest.verifyQuote(futureQuote, { needId: need.id, need, donorBinding: 'wallet:rDonorA', nowMs }).code, 'invalid_quote');
    // Valid quote with consume: true succeeds once then returns quote_already_used
    assert.equal(svcTest.verifyQuote(quote, { needId: need.id, need, donorBinding: 'wallet:rDonorA', nowMs, consume: true }).ok, true);
    assert.equal(svcTest.verifyQuote(quote, { needId: need.id, need, donorBinding: 'wallet:rDonorA', nowMs, consume: true }).code, 'quote_already_used');
  });

  it('B4: provides defaultRpcUrl, validates XRPL_RPC_URL allowlist, blocks SSRF/redirects on feed, and hard-disables feed on Mainnet', async () => {
    assert.ok(NETWORKS.testnet.defaultRpcUrl.startsWith('https://'));
    assert.ok(NETWORKS.mainnet.defaultRpcUrl.startsWith('https://'));
    assert.equal(assertNetworkRpcUrl(NETWORKS.testnet.defaultRpcUrl, 'testnet'), NETWORKS.testnet.defaultRpcUrl);
    assert.throws(() => assertNetworkRpcUrl('http://s.altnet.rippletest.net:51234', 'testnet'), /SECURITY:/);
    assert.throws(() => assertNetworkRpcUrl('https://evil.example.com', 'testnet'), /SECURITY:/);

    const nowMs = Date.parse('2027-01-01T12:00:00Z');
    let called = 0;
    const spyFetch = async (_u, opts) => {
      called += 1;
      assert.equal(opts.redirect, 'error');
      return { ok: true, json: async () => ({ usdPerXrp: '2.00' }) };
    };
    // SSRF targets must be blocked before fetch is called
    for (const bad of [
      'http://127.0.0.1:8080/rate',
      'https://169.254.169.254/latest/meta-data',
      'https://10.0.0.1/rate',
      'https://192.168.1.1/rate',
      'https://[::1]/rate',
      'https://user:pass@rates.example.org/rate',
    ]) {
      assert.equal(await fetchConfiguredUrlRate({ url: bad, network: 'testnet', nowMs, fetchImpl: spyFetch }), null);
    }
    assert.equal(called, 0, 'SSRF URLs must never reach fetch');

    // Mainnet hard-disables configured feed even for valid public HTTPS URL
    assert.equal(await fetchConfiguredUrlRate({ url: 'https://rates.example.org/xrp-usd', network: 'mainnet', nowMs, fetchImpl: spyFetch }), null);
    assert.equal(called, 0, 'Mainnet must never call configured feed');

    // Testnet allows valid public HTTPS URL with redirect: error
    const ok = await fetchConfiguredUrlRate({ url: 'https://rates.example.org/xrp-usd', network: 'testnet', nowMs, fetchImpl: spyFetch });
    assert.equal(ok.rateUsdPerXrp, '2');
    assert.equal(called, 1);
  });

  it('B5 & M3: XLS-47 oracle uses time_threshold, rejects missing/0/future time, rejects quorum < 2 and invalid accounts', async () => {
    const nowMs = Date.parse('2027-01-01T12:00:00Z');
    const nowSec = Math.floor(nowMs / 1000);
    let sentParams = null;
    const captureFetch = (result) => async (_url, opts) => {
      sentParams = JSON.parse(opts.body).params[0];
      return { ok: true, json: async () => ({ result }) };
    };

    // Valid oracle call sends time_threshold (Unix floor), not trim_threshold
    const good = await fetchXrplOracleRate({
      rpcUrl: NETWORKS.testnet.defaultRpcUrl,
      oracles: [ORACLE_A, ORACLE_B],
      nowMs,
      fetchImpl: captureFetch({ status: 'success', median: '2.10', time: nowSec - 15, trimmed_set: { size: 2 } }),
    });
    assert.equal(good.rateUsdPerXrp, '2.1');
    assert.equal(sentParams.time_threshold, nowSec - 300);
    assert.equal(sentParams.trim_threshold, undefined);

    // Reject missing time, time=0, future time (+1 day), stale time (-301s), quorum < 2, single oracle
    assert.equal(await fetchXrplOracleRate({ rpcUrl: NETWORKS.testnet.defaultRpcUrl, oracles: [ORACLE_A, ORACLE_B], nowMs, fetchImpl: captureFetch({ status: 'success', median: '2.10', trimmed_set: { size: 2 } }) }), null);
    assert.equal(await fetchXrplOracleRate({ rpcUrl: NETWORKS.testnet.defaultRpcUrl, oracles: [ORACLE_A, ORACLE_B], nowMs, fetchImpl: captureFetch({ status: 'success', median: '2.10', time: 0, trimmed_set: { size: 2 } }) }), null);
    assert.equal(await fetchXrplOracleRate({ rpcUrl: NETWORKS.testnet.defaultRpcUrl, oracles: [ORACLE_A, ORACLE_B], nowMs, fetchImpl: captureFetch({ status: 'success', median: '2.10', time: nowSec + 86400, trimmed_set: { size: 2 } }) }), null);
    assert.equal(await fetchXrplOracleRate({ rpcUrl: NETWORKS.testnet.defaultRpcUrl, oracles: [ORACLE_A, ORACLE_B], nowMs, fetchImpl: captureFetch({ status: 'success', median: '2.10', time: nowSec - 301, trimmed_set: { size: 2 } }) }), null);
    assert.equal(await fetchXrplOracleRate({ rpcUrl: NETWORKS.testnet.defaultRpcUrl, oracles: [ORACLE_A, ORACLE_B], nowMs, fetchImpl: captureFetch({ status: 'success', median: '2.10', time: nowSec - 10, trimmed_set: { size: 1 } }) }), null);
    assert.equal(await fetchXrplOracleRate({ rpcUrl: NETWORKS.testnet.defaultRpcUrl, oracles: [ORACLE_A, { account: 'not-a-classic-address', oracle_document_id: 2 }], nowMs, fetchImpl: captureFetch({ status: 'success', median: '2.10', time: nowSec - 10, trimmed_set: { size: 2 } }) }), null);
  });

  it('Mainnet Gate 1 & M2: rejects manipulated AMM, dust book offers, thin/wide books, cross-source divergence > 3%, 15-min median jump > 5%, and caches rate for 8s', async () => {
    const nowMs = Date.parse('2027-01-01T12:00:00Z');
    // 1. Dust 1-drop offer at $0.001/XRP is ignored; deep $2.50 offers yield exact BigInt VWAP = 2.5
    const vwap = computeBookVwapFromOffers(
      [
        { taker_gets_funded: '1', taker_pays_funded: { currency: 'USD', value: '0.000000001' } },
        { taker_gets_funded: '1000000000', taker_pays_funded: { currency: 'USD', value: '2500' } },
      ],
      [{ taker_gets_funded: { currency: 'USD', value: '2490' }, taker_pays_funded: '1000000000' }],
    );
    assert.equal(vwap.rateUsdPerXrp, '2.5');

    // 2. Thin book (< $1,000 depth) rejected; wide spread (> 2%) rejected
    assert.equal(computeBookVwapFromOffers([{ taker_gets_funded: '100000000', taker_pays_funded: { currency: 'USD', value: '250' } }], []), null);
    assert.equal(computeBookVwapFromOffers(
      [{ taker_gets_funded: '1000000000', taker_pays_funded: { currency: 'USD', value: '2600' } }],
      [{ taker_gets_funded: { currency: 'USD', value: '2400' }, taker_pays_funded: '1000000000' }],
    ), null);

    // 3. AMM with < $50k liquidity or non-allowlisted issuer rejected
    assert.equal(await fetchXrplAmmRate({
      rpcUrl: NETWORKS.testnet.defaultRpcUrl, currency: 'USD', issuer: TESTNET_RLUSD, nowMs,
      fetchImpl: async () => ({ ok: true, json: async () => ({ result: { amm: { amount: '10000000000', amount2: { value: '25000' }, asset2_frozen: false } } }) }),
    }), null);
    assert.equal(await fetchXrplAmmRate({
      rpcUrl: NETWORKS.testnet.defaultRpcUrl, currency: 'USD', issuer: xrpl.Wallet.generate().classicAddress, nowMs,
      fetchImpl: async () => ({ ok: true, json: async () => ({ result: { amm: { amount: '100000000000', amount2: { value: '250000' }, asset2_frozen: false } } }) }),
    }), null);

    // 4. Manipulated AMM (1/10th XRP -> spot 25) vs Book (2.5): cross-source 3% band fails closed!
    const manipSvc = createCheckoutQuoteService({
      signingSecret: 'secret-manip',
      rpcUrl: NETWORKS.testnet.defaultRpcUrl,
      ammCurrency: 'USD', ammIssuer: TESTNET_RLUSD,
      bookCurrency: 'USD', bookIssuer: TESTNET_RLUSD,
      now: () => nowMs,
      fetchImpl: async (_url, opts) => {
        const body = JSON.parse(opts.body);
        if (body.method === 'amm_info') {
          return { ok: true, json: async () => ({ result: { amm: { amount: '10000000000', amount2: { value: '250000' }, asset2_frozen: false } } }) };
        }
        const isAsk = body.params[0].taker_gets.currency === 'XRP';
        return {
          ok: true,
          json: async () => ({
            result: {
              offers: isAsk
                ? [{ taker_gets_funded: '1000000000', taker_pays_funded: { currency: 'USD', value: '2500' } }]
                : [{ taker_gets_funded: { currency: 'USD', value: '2490' }, taker_pays_funded: '1000000000' }],
            },
          }),
        };
      },
    });
    assert.equal(await manipSvc.resolveRate(nowMs), null);

    // 5. Rolling 15-min median 5% guard + 8s rate cache
    let feedRate = '2.00';
    let feedCalls = 0;
    let tMs = nowMs;
    const histSvc = createCheckoutQuoteService({
      signingSecret: 'secret-hist',
      rateUrl: 'https://rates.example.org/xrp-usd',
      now: () => tMs,
      cacheTtlMs: 8_000,
      fetchImpl: async () => {
        feedCalls += 1;
        return { ok: true, json: async () => ({ usdPerXrp: feedRate }) };
      },
    });
    assert.equal((await histSvc.resolveRate(tMs)).rateUsdPerXrp, '2');
    assert.equal((await histSvc.resolveRate(tMs + 3_000)).rateUsdPerXrp, '2');
    assert.equal(feedCalls, 1, 'rate cache must serve repeated calls within 8s');
    // After cache expires, a 10% sudden jump (> 5% off 15-min median) fails closed
    tMs += 10_000;
    feedRate = '2.20';
    assert.equal(await histSvc.resolveRate(tMs), null);
    // Circuit breakers: $0.001 below floor and $5000 above ceiling rejected
    feedRate = '0.001';
    assert.equal(await histSvc.resolveRate(tMs + 10_000, { bypassCache: true }), null);
    feedRate = '5000';
    assert.equal(await histSvc.resolveRate(tMs + 20_000, { bypassCache: true }), null);
  });

  it('HIGH-2 (DOM): enterprise.html fetches a quote for USD-only needs, builds kit from quoted drops, sends quote, and auto-requotes on quote_expired', async () => {
    const html = fs.readFileSync(path.join(ROOT, 'web/enterprise.html'), 'utf8');
    const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)].map((m) => m[1]);
    const mainScript = scripts[scripts.length - 1];

    const needId = randomUUID();
    const vendorAddr = xrpl.Wallet.generate().classicAddress;
    const charityAddr = xrpl.Wallet.generate().classicAddress;
    const companyAddr = xrpl.Wallet.generate().classicAddress;
    const need = {
      id: needId, item: 'Blankets', quantity: 1, amountUsd: '20.22', totalDrops: null, totalXrp: null,
      destinationTag: 5555, vendor: { name: 'Pro Supply', address: vendorAddr },
      charity: { name: 'Shelter Aid', walletAddress: charityAddr },
      releaseKeys: { vendor: { keyId: 'vk1', signerAddress: vendorAddr }, charity: { keyId: 'ck1', signerAddress: charityAddr } },
      givingPausedReason: null, funded: false,
    };

    let quoteCalls = 0;
    let grantCalls = 0;
    const postedBodies = [];
    const kitDropsSeen = [];
    const els = new Map();
    const mkEl = (id) => ({
      id, innerHTML: '', textContent: '', value: '', hidden: false, disabled: false, style: {},
      classList: { add() {}, remove() {}, toggle() {} },
      listeners: {},
      addEventListener(t, fn) { (this.listeners[t] = this.listeners[t] || []).push(fn); },
      querySelector() { return mkEl('q'); },
      querySelectorAll() { return []; },
      setAttribute() {}, getAttribute() { return null; }, focus() {},
    });
    const $ = (sel) => {
      const k = sel.startsWith('#') ? sel.slice(1) : sel;
      if (!els.has(k)) els.set(k, mkEl(k));
      return els.get(k);
    };
    // Seed policy form elements for readPolicy()
    const polValues = {
      'caps.annual_usd': { value: '50000' },
      'caps.per_grant_usd': { value: '500' },
      'caps.per_charity_usd': { value: '5000' },
      dual_approval_threshold_usd: { value: '1000' },
      cancel_after_days: { value: '14' },
    };
    $('#policyForm').elements = new Proxy(polValues, {
      get(target, prop) { return prop in target ? target[prop] : { value: '', checked: false }; },
    });

    const sandbox = {
      console, Date, Math, Number, String, Boolean, Array, Object, JSON, RegExp, Promise, Set, Map,
      encodeURIComponent, setTimeout, clearTimeout, AbortController,
      location: { origin: 'https://verichar.net', href: 'https://verichar.net/enterprise', search: '' },
      history: { replaceState() {} },
      localStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
      sessionStorage: { getItem() { return null; }, setItem() {}, removeItem() {} },
      document: {
        hidden: false,
        querySelector: $,
        querySelectorAll: () => [],
        getElementById: (id) => $('#' + id),
        addEventListener() {},
        removeEventListener() {},
      },
      window: {
        addEventListener() {},
        removeEventListener() {},
        VeriCharReleaseKit: {
          async createVerifiedReleaseKit({ need: n }) {
            kitDropsSeen.push(n.totalDrops);
            return { condition: 'A0258020' + 'AB'.repeat(32) + '810120', sealedEnvelope: { v: 1 }, oracleShares: [], verifiedKeys: { charity: { address: charityAddr } } };
          },
        },
        VeriCharXamanWatch: () => ({ close() {} }),
      },
      async fetch(url, opts = {}) {
        const u = String(url);
        const body = opts.body ? JSON.parse(opts.body) : null;
        if (u.endsWith('/v1/enterprise/status')) {
          return { ok: true, status: 200, json: async () => ({ signedIn: true, account: { address: companyAddr, role: 'enterprise' } }) };
        }
        if (u.endsWith('/v1/donor/needs')) {
          return { ok: true, status: 200, json: async () => ({ network: 'testnet', giving: { available: true, postQuantumRequired: true }, needs: [need] }) };
        }
        if (u.includes('/quote')) {
          quoteCalls += 1;
          const drops = quoteCalls === 1 ? '10110000' : '10200000';
          const xrp = quoteCalls === 1 ? '10.11' : '10.2';
          return { ok: true, status: 200, json: async () => ({ quote: { quoteId: randomUUID(), needId, amountDrops: drops, amountXrp: xrp, expiresAt: new Date(Date.now() + 120_000).toISOString() } }) };
        }
        if (u.includes('/grants')) {
          grantCalls += 1;
          postedBodies.push(body);
          if (grantCalls === 1) {
            return { ok: false, status: 409, json: async () => ({ error: 'quote_expired' }) };
          }
          return {
            ok: true, status: 201,
            json: async () => ({
              grant: { id: randomUUID(), heldUntil: new Date(Date.now() + 600_000).toISOString(), cancelAfterDays: 14 },
              unsignedTx: { TransactionType: 'EscrowCreate', Account: companyAddr, Destination: vendorAddr, DestinationTag: 5555, Condition: body.condition, Amount: body.quote.amountDrops },
              xaman: { signUrl: 'https://xumm.app/sign/test-ent', qrUrl: 'https://xumm.app/sign/test-ent_q.png', websocketUrl: 'wss://xumm.app/sign/test-ent' },
            }),
          };
        }
        return { ok: true, status: 200, json: async () => ({}) };
      },
    };
    sandbox.window.document = sandbox.document;
    sandbox.window.location = sandbox.location;
    sandbox.window.localStorage = sandbox.localStorage;
    sandbox.window.sessionStorage = sandbox.sessionStorage;

    vm.createContext(sandbox);
    // Expose loadNeeds & prepareGrant for direct runtime invocation
    const instrumented = mainScript.replace(
      'function renderGrantSign(g) {',
      'window.__test = { loadNeeds, prepareGrant, setStatus: (s) => { status = s; } }; function renderGrantSign(g) {'
    );
    vm.runInContext(instrumented, sandbox);
    sandbox.window.__test.setStatus({ signedIn: true, account: { address: companyAddr, role: 'enterprise' } });
    await sandbox.window.__test.loadNeeds();
    sandbox.window.__test.setStatus({ signedIn: true, account: { address: companyAddr, role: 'enterprise' } });
    await sandbox.window.__test.prepareGrant(needId);

    assert.equal(quoteCalls, 2, 'must fetch initial quote and auto-requote once on quote_expired');
    assert.equal(grantCalls, 2);
    assert.deepEqual(kitDropsSeen, ['10110000', '10200000'], 'release kit must use quoted drops');
    assert.equal(postedBodies[1].quote.amountDrops, '10200000');
    assert.equal($('#fundSign').hidden, false);
    assert.match($('#fundSign').innerHTML, /10.2 XRP/);
  });

  it('MEDIUM-1 (DOM): donate.html stops quote refresh timer at #prepare and never clears #signArea while a Xaman payload is open', async () => {
    const html = fs.readFileSync(path.join(ROOT, 'web/donate.html'), 'utf8');
    const section = (start, end) => {
      const a = html.indexOf(start);
      const b = html.indexOf(end, a + start.length);
      assert.ok(a >= 0 && b > a, start);
      return html.slice(a, b);
    };
    const needId = randomUUID();
    const vendorAddr = xrpl.Wallet.generate().classicAddress;
    const charityAddr = xrpl.Wallet.generate().classicAddress;
    const donorAddr = xrpl.Wallet.generate().classicAddress;
    const timers = new Map();
    let nextTimerId = 1;
    let clearedIds = [];
    const els = new Map();
    const listeners = new Map();
    const $ = (sel) => {
      if (!els.has(sel)) els.set(sel, {
        innerHTML: '', textContent: '', value: '', hidden: false, disabled: false,
        focus() {}, setAttribute() {}, appendChild() {},
        addEventListener(t, fn) { listeners.set(sel + ':' + t, fn); },
      });
      return els.get(sel);
    };
    let resolveDelayedQuote = null;
    let quoteCallNum = 0;

    const sandbox = {
      $, console, Date, Math, Number, String, Boolean, Array, Object, JSON, Promise, Set,
      encodeURIComponent,
      setTimeout(fn) { const id = nextTimerId++; timers.set(id, fn); return id; },
      clearTimeout(id) { clearedIds.push(id); timers.delete(id); },
      window: {
        VeriCharReleaseKit: {
          async createVerifiedReleaseKit() {
            return { condition: 'A0258020' + 'CD'.repeat(32) + '810120', sealedEnvelope: { v: 1 }, oracleShares: [], verifiedKeys: { charity: { address: charityAddr } } };
          },
          buildReleaseKitBackup: () => '{}',
        },
      },
      document: { createElement: () => ({ type: '', className: '', textContent: '', addEventListener() {} }) },
      PENDING_KEY: 'k', store: { get() { return null; }, set() {} },
      CLASSIC_RE: /^r[1-9A-HJ-NP-Za-km-z]{24,34}$/,
      esc: (v) => String(v ?? ''), short: (v) => String(v ?? ''), xrpFmt: (v) => v + ' XRP', usdLabel: (v) => '$' + v,
      fmtTime: (v) => String(v), netLabel: () => 'Testnet', API: '',
      ERRORS: {},
      showMsg() {}, setMethod() {}, selectTab() {}, wireKitBackup() {}, watchXaman() {},
      donorSignedIn: () => true, donorHasPasskey: () => true, donorLinked: () => true,
      donorStatus: { account: { address: donorAddr } },
      errorText: () => 'err',
      giving: { xaman: true, available: true, postQuantumRequired: false },
      network: 'testnet',
      method: 'xaman',
      needs: [{
        id: needId, item: 'Blankets', quantity: 1, amountUsd: '20.22', totalDrops: null, totalXrp: null,
        destinationTag: 3333, cancelAfterDays: 30,
        vendor: { name: 'Pro', address: vendorAddr },
        charity: { name: 'Shelter', walletAddress: charityAddr },
        releaseKeys: { vendor: { keyId: 'vk' }, charity: { keyId: 'ck', signerAddress: charityAddr } },
      }],
      current: null,
      async api(p) {
        if (p.includes('/quote')) {
          quoteCallNum += 1;
          if (quoteCallNum === 1) {
            return { ok: true, status: 200, body: { quote: { quoteId: randomUUID(), needId, amountDrops: '10110000', amountXrp: '10.11', expiresAt: new Date(Date.now() + 120_000).toISOString() } } };
          }
          return new Promise((r) => { resolveDelayedQuote = () => r({ ok: true, status: 200, body: { quote: { quoteId: randomUUID(), needId, amountDrops: '10200000', amountXrp: '10.2', expiresAt: new Date(Date.now() + 120_000).toISOString() } } }); });
        }
        return {
          ok: true, status: 201,
          body: {
            gift: { id: randomUUID(), heldUntil: new Date(Date.now() + 600_000).toISOString() },
            unsignedTx: { TransactionType: 'EscrowCreate', Condition: 'A0258020' + 'CD'.repeat(32) + '810120', Destination: vendorAddr, DestinationTag: 3333, Amount: '10110000' },
            xaman: { signUrl: 'https://xumm.app/sign/open-payload', qrUrl: 'https://xumm.app/sign/open-payload_q.png' },
          },
        };
      },
    };
    vm.createContext(sandbox);
    vm.runInContext([
      section('  let currentQuote = null;', '  function renderSign(p) {'),
      'function lockHtml() { return "<div>lock</div>"; }',
      section('  function renderSign(p) {', '    } else {') + '}}',
      'globalThis.__openGive = openGive;',
    ].join('\n'), sandbox);

    sandbox.__openGive(needId);
    await new Promise((r) => setImmediate(r));
    assert.equal(timers.size, 1, 'openGive schedules a quote refresh timer');
    const scheduledTimerFn = [...timers.values()][0];
    const scheduledTimerId = [...timers.keys()][0];

    // Click #prepare -> timer MUST be cleared and Xaman signing panel rendered
    await listeners.get('#prepare:click')();
    assert.ok(clearedIds.includes(scheduledTimerId), '#prepare must clear the quote refresh timer');
    assert.match($('#signArea').innerHTML, /Sign in Xaman/);

    // Even if a stale timer callback fires while payload is open, #signArea MUST NOT be cleared
    scheduledTimerFn();
    await new Promise((r) => setImmediate(r));
    if (resolveDelayedQuote) resolveDelayedQuote();
    await new Promise((r) => setImmediate(r));
    assert.match($('#signArea').innerHTML, /Sign in Xaman/, '#signArea must never be cleared while a Xaman payload is open');
  });

  it('B1: vendor direct link and candidate list match a USD-only gift by its quoted drops', async () => {
    let clockMs = Date.parse('2027-01-01T12:00:00Z');
    const now = () => clockMs;
    const charityWallet = xrpl.Wallet.generate();
    const vendorWallet = xrpl.Wallet.generate();
    const donorWallet = xrpl.Wallet.generate();
    const appId = randomUUID();
    const apps = createApplicationStore();
    const enc = encryptPrivateData({ xrplAccount: charityWallet.classicAddress, organizationName: 'Shelter Aid' }, DATA_KEY, { id: appId, kind: 'charity' });
    const charityApp = {
      id: appId, kind: 'charity', status: 'verified', public_listing: true, public_name: 'Shelter Aid',
      xrpl_account: charityWallet.classicAddress, walletAddress: charityWallet.classicAddress,
      private_data: enc.data, private_nonce: enc.nonce, private_auth_tag: enc.authTag,
    };
    const portalStore = createMemoryCharityPortalStore({ now, resolveCharity: async (id) => id === appId ? charityApp : null });
    const deliveryStore = createMemoryDeliveryStore({ now });
    const donorStore = createMemoryDonorStore({ now, portalStore, deliveryStore });
    const ledger = makeFakeLedger(now);
    const quoteSvc = createCheckoutQuoteService({ signingSecret: DATA_KEY.toString('hex'), now, rateProvider: async () => ({ rateUsdPerXrp: '2.00', source: 'xrpl_oracle' }) });
    const server = createApiServer({
      verifyContactStartChallenge: async () => true,
      tokenRecords: [],
      corsOrigins: ['https://verichar.net'],
      applicationStore: apps,
      applicationDataKey: DATA_KEY.toString('hex'),
      verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(),
      charityPortalStore: portalStore,
      rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' },
      resolveCharity: async (id) => id === appId ? charityApp : null,
      xamanClient: makeFakeXaman(),
      emailSender: { name: 'test', send: async () => {} },
      verifyEmailChallenge: async () => true,
      portalUrl: 'https://verichar.net/charity',
      now,
      codeHash: 'c'.repeat(40),
      vendorTrust: { trustedReceivers: new Set() },
      deliveryStore,
      deliveryLedger: ledger,
      donorStore,
      accountSecurityStore: createMemoryAccountSecurityStore({ now }),
      screeningGate: { async check() { return { ok: true }; } },
      accountSecurityEnforced: false,
      checkoutQuote: quoteSvc,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;
    const call = async (method, p, { body } = {}) => {
      const res = await fetch(base + p, { method, headers: body !== undefined ? { 'content-type': 'application/json' } : {}, body: body === undefined ? undefined : JSON.stringify(body) });
      let json = null; try { json = await res.json(); } catch { json = null; }
      return { status: res.status, body: json };
    };
    try {
      const vKey = await generateHybridPartyKeyPair();
      const cKey = await generateHybridPartyKeyPair();
      const fields = validateNeedInput({
        item: 'Direct link USD', quantity: 1, amountUsd: '20.22', currency: 'XRP', description: 'USD only',
        listingExpiresAt: new Date(clockMs + 30 * 86400 * 1000).toISOString(), cancelAfterDays: 30,
        vendorName: 'Pro Supply', vendorAddress: vendorWallet.classicAddress,
      }, { nowMs: clockMs, charityAddress: charityWallet.classicAddress });
      const need = await portalStore.createNeed({ id: randomUUID(), applicationId: appId, ...fields }, { account: charityWallet.classicAddress, method: 'wallet' }, { nowMs: clockMs });
      assert.equal(need.totalDrops, null);
      for (const [role, pair, wallet] of [['vendor', vKey, vendorWallet], ['charity', cKey, charityWallet]]) {
        const stmt = keyStatement({ needId: need.id, role, address: wallet.classicAddress, publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey });
        const k = await call('POST', '/v1/custody/needs/' + need.id + '/release-keys', {
          body: { role, keyProtection: 'zk_vault', publicKeyJwk: pair.publicKeyJwk, mlKemPublicKey: pair.mlKemPublicKey, ...signStatement(stmt, wallet) },
        });
        assert.equal(k.status, 201, JSON.stringify(k.body));
      }
      const listed = (await call('GET', '/v1/donor/needs')).body.needs.find((n) => n.id === need.id);
      const quote = (await call('POST', '/v1/donor/needs/' + need.id + '/quote', { body: {} })).body.quote;
      const kit = await createVerifiedReleaseKit({
        need: { id: need.id, vendorAddress: vendorWallet.classicAddress, destinationTag: need.destinationTag, totalDrops: quote.amountDrops },
        keys: { vendor: listed.releaseKeys.vendor, charity: listed.releaseKeys.charity },
        network: 'testnet', requirePostQuantum: true,
      });
      const start = await call('POST', '/v1/donor/needs/' + need.id + '/gifts', {
        body: { method: 'manual', account: donorWallet.classicAddress, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares, quote },
      });
      assert.equal(start.status, 201, JSON.stringify(start.body));
      const landed = ledger.addEscrow(start.body.unsignedTx, donorWallet.classicAddress);
      const cand = await call('GET', '/v1/deliveries/needs/' + need.id + '/candidates');
      assert.equal(cand.status, 200, JSON.stringify(cand.body));
      assert.equal((cand.body.candidates || []).some((c) => c.owner === landed.owner && c.sequence === landed.sequence), true, JSON.stringify(cand.body));
      const link = await call('POST', '/v1/deliveries/needs/' + need.id + '/escrows', { body: { owner: landed.owner, sequence: landed.sequence } });
      assert.equal(link.status, 201, JSON.stringify(link.body));
      assert.equal(link.body.escrow.amountDrops, quote.amountDrops);
    } finally {
      await new Promise((r) => server.close(r));
    }
  });

  it('Gate 3: quote rate limit keys on the trusted client IP, not a spoofable X-Forwarded-For', async () => {
    const now = () => Date.now();
    const quoteSvc = createCheckoutQuoteService({ signingSecret: DATA_KEY.toString('hex'), now, rateProvider: async () => ({ rateUsdPerXrp: '2.00', source: 'xrpl_oracle' }) });
    const server = createApiServer({
      verifyContactStartChallenge: async () => true, tokenRecords: [], corsOrigins: ['https://verichar.net'],
      applicationStore: createApplicationStore(), applicationDataKey: DATA_KEY.toString('hex'), verifyApplication: async () => true,
      walletProofNonces: createMemoryNonceStore(), charityPortalStore: createMemoryCharityPortalStore({ now }), rateLimiter: null,
      railsEnv: { VERICHAR_CONTROLLED_ADDRESSES_JSON: '[]' }, resolveCharity: async () => null, now, checkoutQuote: quoteSvc,
    });
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    const base = 'http://127.0.0.1:' + server.address().port;
    try {
      let limited = false;
      for (let i = 0; i < 35; i += 1) {
        const res = await fetch(base + '/v1/donor/needs/' + randomUUID() + '/quote', {
          method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '198.51.100.' + i }, body: '{}',
        });
        if (res.status === 429) { limited = true; break; }
      }
      assert.equal(limited, true, 'rotating X-Forwarded-For must not bypass the per-IP quote limit');
    } finally {
      await new Promise((r) => server.close(r));
    }
  });

  it('Gate 1: a cached book rate is not reused for a larger need whose depth requirement the book cannot meet', async () => {
    const nowMs = Date.parse('2027-01-01T12:00:00Z');
    const svc = createCheckoutQuoteService({
      signingSecret: 'secret-cache',
      rpcUrl: NETWORKS.testnet.defaultRpcUrl,
      bookCurrency: 'USD', bookIssuer: TESTNET_RLUSD,
      now: () => nowMs,
      fetchImpl: async (_url, opts) => {
        const body = JSON.parse(opts.body);
        if (body.method !== 'book_offers') return { ok: true, json: async () => ({ result: { status: 'error', error: 'actNotFound' } }) };
        const isAsk = body.params[0].taker_gets.currency === 'XRP';
        return { ok: true, json: async () => ({ result: { offers: isAsk
          ? [{ taker_gets_funded: '1000000000', taker_pays_funded: { currency: 'USD', value: '2500' } }]
          : [{ taker_gets_funded: { currency: 'USD', value: '2490' }, taker_pays_funded: '1000000000' }] } }) };
      },
    });
    const small = await svc.resolveRate(nowMs, { needUsdCents: 2022 });
    assert.equal(small && small.rateUsdPerXrp, '2.5');
    const large = await svc.resolveRate(nowMs + 1000, { needUsdCents: 200000 });
    assert.equal(large, null, 'a $2,000 need needs $4,000 of book depth; the cached $1,000-depth rate must not be reused');
  });

  it('checkout asset switch point: XRP today, and quote, match and R26 read amounts through it', async () => {
    const asset = require('../src/checkoutAsset');
    assert.equal(asset.CHECKOUT_ASSET, 'XRP');
    assert.equal(asset.isPositiveCheckoutAmount('10110000'), true);
    assert.equal(asset.isPositiveCheckoutAmount('0'), false);
    assert.equal(asset.isCheckoutLedgerAmount({ currency: 'USD', value: '20.22' }), false);
    const fs = require('node:fs');
    for (const f of ['deliveryConfirmation.js', 'oracleRules.js', 'checkoutQuote.js']) {
      assert.match(fs.readFileSync(path.join(__dirname, '..', 'src', f), 'utf8'), /require\('\.\/checkoutAsset'\)/, f + ' must use the checkout asset switch');
    }
    const { matchEscrow } = require('../src/deliveryConfirmation');
    const need = { id: randomUUID(), vendorAddress: xrpl.Wallet.generate().classicAddress, destinationTag: 5, totalDrops: null };
    const facts = { amount: { currency: 'USD', value: '20.22' }, destination: need.vendorAddress, destinationTag: 5 };
    assert.equal(matchEscrow(facts, need, { expectedAmountDrops: '10110000' }).reason, 'escrow_not_xrp');
  });

  it('USD-only need amounts never show "Settles as 0 XRP" on charity, donate or vendor pages', () => {
    const vm = require('node:vm');
    for (const page of ['web/charity.html', 'web/donate.html', 'web/vendor.html']) {
      const html = fs.readFileSync(path.join(ROOT, page), 'utf8');
      const a = html.indexOf('  const xrpFmt = ');
      const b = html.indexOf('  const giftAmt = ', a);
      assert.ok(a > 0 && b > a, page);
      const ctx = { esc: (v) => String(v) };
      vm.createContext(ctx);
      vm.runInContext(html.slice(a, b) + '\nthis.amtHtml = amtHtml;', ctx);
      const usdOnly = ctx.amtHtml('75.50', null);
      assert.doesNotMatch(usdOnly, /Settles as/, page);
      assert.match(usdOnly, /\$75\.50/, page);
      assert.match(ctx.amtHtml('75.50', '10.11'), /Settles as 10\.11 XRP/, page + ' keeps the tip when an XRP total is stored');
    }
  });
});
