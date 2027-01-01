'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { validateNeedInput, presentNeed } = require('../src/charityPortal');
const { createMemoryCharityPortalStore } = require('../src/charityPortalStore');
const { createMemoryDeliveryStore } = require('../src/deliveryStore');
const { createMemoryDonorStore } = require('../src/donorStore');
const { createDonorRoutes } = require('../src/donorApi');
const { createVerifiedReleaseKit, generatePartyKeyPair } = require('../src/releaseKit');
const { keyStatement, signStatement } = require('../src/partyKeys');
const {
  createCheckoutQuoteService,
  usdCentsToDrops,
  fetchXrplOracleRate,
  fetchXrplAmmRate,
  fetchXrplBookRate,
  fetchConfiguredUrlRate,
} = require('../src/checkoutQuote');

function mockRes() {
  const out = { status: null, body: null, headers: {}, headersSent: false };
  return out;
}
function sendJson(res, status, body) {
  res.status = status;
  res.body = body;
  res.headersSent = true;
}

describe('USD-only charity needs & checkout XRP quote locking', () => {
  it('accepts a USD-only charity need without unitPriceXrp and rejects a need with neither USD nor XRP', () => {
    const nowMs = Date.parse('2027-01-01T12:00:00Z');
    const valid = validateNeedInput({
      item: 'Blanket',
      quantity: 1,
      amountUsd: '20.22',
      currency: 'XRP',
      description: 'Shelter',
      listingExpiresAt: new Date(nowMs + 30 * 86400 * 1000).toISOString(),
      cancelAfterDays: 30,
      tradeCategory: 'emergency_equipment',
      postalCode: '60042',
      shippingTier: 'domestic_express',
    }, { nowMs });
    assert.equal(valid.unitPriceDrops, null);
    assert.equal(valid.totalDrops, null);
    assert.equal(valid.amountUsdCents, 2022);

    const view = presentNeed({
      id: randomUUID(), applicationId: randomUUID(), status: 'open', destinationTag: 12345,
      createdAt: new Date(nowMs).toISOString(), updatedAt: new Date(nowMs).toISOString(),
      ...valid,
    }, { nowMs });
    assert.equal(view.amountUsd, '20.22');
    assert.equal(view.unitPriceXrp, null);
    assert.equal(view.totalXrp, null);
    assert.equal(view.totalDrops, null);

    assert.throws(() => validateNeedInput({
      item: 'Blanket', quantity: 1, currency: 'XRP', description: 'Shelter',
      listingExpiresAt: new Date(nowMs + 30 * 86400 * 1000).toISOString(), cancelAfterDays: 30,
    }, { nowMs }), (e) => e.code === 'invalid_amount_usd');
  });

  it('computes exact drops from USD using XRPL XLS-47 oracle, AMM, book_offers, and configured feed, and fails closed when unavailable', async () => {
    const nowMs = Date.parse('2027-01-01T12:00:00Z');
    // Exact BigInt ceiling math: $20.22 at $2.00/XRP = 10.11 XRP = 10,110,000 drops
    assert.equal(usdCentsToDrops(2022, '2.00').amountDrops, '10110000');
    assert.equal(usdCentsToDrops(2022, '2.00').amountXrp, '10.11');
    // $20.22 at $2.15/XRP = 9.40465116... -> ceil to 9404652 drops
    assert.equal(usdCentsToDrops(2022, '2.15').amountDrops, '9404652');

    // 1. XLS-47 get_aggregate_price (requires >= 2 valid oracles and trimmed quorum >= 2)
    const oracleRate = await fetchXrplOracleRate({
      rpcUrl: 'https://s.altnet.rippletest.net:51234',
      oracles: [
        { account: 'rsNvoAZ9MquZSRhu4cEY9wTv1VqHXpVPPt', oracle_document_id: 1 },
        { account: 'rP24Lp7bcUHvEW7T7c8xkxtQKKd9fZyra7', oracle_document_id: 42 },
      ],
      nowMs,
      fetchImpl: async () => ({
        ok: true,
        json: async () => ({ result: { status: 'success', median: '2.15', time: Math.floor(nowMs / 1000) - 10, trimmed_set: { size: 2, mean: '2.15' } } }),
      }),
    });
    assert.equal(oracleRate.source, 'xrpl_oracle');
    assert.equal(oracleRate.rateUsdPerXrp, '2.15');

    // 2. XRPL amm_info (allowlisted issuer + >= $50k each side)
    const ammRate = await fetchXrplAmmRate({
      rpcUrl: 'https://s.altnet.rippletest.net:51234',
      currency: 'USD',
      issuer: 'rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV',
      nowMs,
      fetchImpl: async () => ({
        ok: true,
        json: async () => ({
          result: {
            status: 'success',
            amm: { amount: '1000000000000', amount2: { currency: 'USD', issuer: 'rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV', value: '2500000' }, asset2_frozen: false },
          },
        }),
      }),
    });
    assert.equal(ammRate.source, 'xrpl_amm');
    assert.equal(ammRate.rateUsdPerXrp, '2.5');

    // 3. XRPL book_offers (depth >= $1,000, spread <= 2%, allowlisted issuer)
    const bookRate = await fetchXrplBookRate({
      rpcUrl: 'https://s.altnet.rippletest.net:51234',
      currency: 'USD',
      issuer: 'rQhWct2fv4Vc4KRjRgMrxa8xPN9Zx9iLKV',
      nowMs,
      fetchImpl: async (_url, opts) => {
        const body = JSON.parse(opts.body);
        const isAsk = body.params[0].taker_gets.currency === 'XRP';
        return {
          ok: true,
          json: async () => ({
            result: {
              status: 'success',
              offers: isAsk
                ? [{ taker_gets_funded: '1000000000', taker_pays_funded: { currency: 'USD', value: '2200' } }]
                : [{ taker_gets_funded: { currency: 'USD', value: '2190' }, taker_pays_funded: '1000000000' }],
            },
          }),
        };
      },
    });
    assert.equal(bookRate.source, 'xrpl_book_offers');
    assert.equal(bookRate.rateUsdPerXrp, '2.2');

    // 4. Configured HTTPS feed
    const urlRate = await fetchConfiguredUrlRate({
      url: 'https://rates.example.org/xrp-usd',
      nowMs,
      fetchImpl: async () => ({ ok: true, json: async () => ({ ripple: { usd: 2.05 } }) }),
    });
    assert.equal(urlRate.source, 'configured_feed');
    assert.equal(urlRate.rateUsdPerXrp, '2.05');

    // 5. Fail closed when no source is configured / available
    const emptySvc = createCheckoutQuoteService({ signingSecret: 'test-secret', rpcUrl: null, oracles: [], ammIssuer: null, bookIssuer: null, rateUrl: null, now: () => nowMs });
    await assert.rejects(() => emptySvc.quoteNeed({ id: randomUUID(), amountUsdCents: 2022, totalDrops: null }, nowMs), (e) => e.code === 'rate_unavailable' && e.status === 503);
  });

  it('locks checkout quote with server signature, rejects missing/tampered/expired quotes and mismatched amounts, requotes cleanly, and stores quote audit metadata', async () => {
    let clockMs = Date.parse('2027-01-01T12:00:00Z');
    const now = () => clockMs;
    const charityWallet = xrpl.Wallet.generate();
    const vendorWallet = xrpl.Wallet.generate();
    const donorWallet = xrpl.Wallet.generate();

    const appId = randomUUID();
    const portalStore = createMemoryCharityPortalStore({
      now,
      resolveCharity: async () => ({ id: appId, kind: 'charity', status: 'verified', publicListing: true, public_listing: true, publicName: 'Shelter Aid', public_name: 'Shelter Aid', name: 'Shelter Aid', account: charityWallet.classicAddress, walletAddress: charityWallet.classicAddress, xrpl_account: charityWallet.classicAddress }),
    });
    const deliveryStore = createMemoryDeliveryStore({ now });
    const donorStore = createMemoryDonorStore({ now, portalStore });

    const validated = validateNeedInput({
      item: 'Blanket', quantity: 1, amountUsd: '20.22', currency: 'XRP', description: 'Shelter',
      listingExpiresAt: new Date(clockMs + 30 * 86400 * 1000).toISOString(), cancelAfterDays: 30,
      vendorName: 'Pro Supply', vendorAddress: vendorWallet.classicAddress,
    }, { nowMs: clockMs, charityAddress: charityWallet.classicAddress });
    const need = await portalStore.createNeed({ id: randomUUID(), applicationId: appId, ...validated }, { account: charityWallet.classicAddress, method: 'wallet' }, { nowMs: clockMs });


    // Register verified vendor & charity release keys
    const vPair = await generatePartyKeyPair();
    const cPair = await generatePartyKeyPair();
    const vStmt = keyStatement({ needId: need.id, role: 'vendor', address: vendorWallet.classicAddress, publicKeyJwk: vPair.publicKeyJwk });
    const cStmt = keyStatement({ needId: need.id, role: 'charity', address: charityWallet.classicAddress, publicKeyJwk: cPair.publicKeyJwk });
    const vSig = signStatement(vStmt, vendorWallet);
    const cSig = signStatement(cStmt, charityWallet);
    await donorStore.registerReleaseKey({ needId: need.id, role: 'vendor', keyId: vPair.keyId, publicKeyJwk: vPair.publicKeyJwk, signerAddress: vendorWallet.classicAddress, signerPublicKey: vSig.publicKey, signature: vSig.signature, keyProtection: 'zk_vault' }, clockMs);
    await donorStore.registerReleaseKey({ needId: need.id, role: 'charity', keyId: cPair.keyId, publicKeyJwk: cPair.publicKeyJwk, signerAddress: charityWallet.classicAddress, signerPublicKey: cSig.publicKey, signature: cSig.signature, keyProtection: 'zk_vault' }, clockMs);

    let liveRate = '2.00';
    let rateDown = false;
    const checkoutQuote = createCheckoutQuoteService({
      signingSecret: 'test-quote-secret-32-bytes-minimum',
      ttlSeconds: 60,
      now,
      rateProvider: async () => (rateDown ? null : { rateUsdPerXrp: liveRate, source: 'xrpl_oracle' }),
    });

    const handleDonor = createDonorRoutes({
      sendJson,
      readBody: async (req) => req._body,
      portalStore,
      deliveryStore,
      donorStore,
      resolveCharity: async () => ({ id: appId, status: 'verified', public_name: 'Shelter Aid', xrpl_account: charityWallet.classicAddress }),
      ledger: { validatedLedgerIndex: async () => 1000, getValidatedLedgerIndex: async () => 1000 },
      shared: {
        loadNeed: async (id) => {
          const row = await portalStore.getNeed(id);
          return row ? { need: row, charity: { id: appId, status: 'verified', public_name: 'Shelter Aid', xrpl_account: charityWallet.classicAddress } } : null;
        },
        linkFromLedger: async () => ({}),
        ledgerAllowed: () => true,
        readObjectBody: async (req) => req._body,
        methodNotAllowed: (res) => sendJson(res, 405, { error: 'method_not_allowed' }),
        charityWallet: () => charityWallet.classicAddress,
      },
      now,
      requirePostQuantum: false,
      checkoutQuote,
    });

    const call = async (method, pathname, body = {}) => {
      const res = mockRes();
      await handleDonor({ method, headers: {}, _body: body }, res, new URL('http://localhost' + pathname));
      return res;
    };

    // Fail closed when rate is unavailable
    rateDown = true;
    const rDown = await call('POST', `/v1/donor/needs/${need.id}/quote`, {});
    assert.equal(rDown.status, 503);
    assert.equal(rDown.body.error, 'rate_unavailable');
    rateDown = false;

    // Issue a live quote
    const rQuote = await call('POST', `/v1/donor/needs/${need.id}/quote`, {});
    assert.equal(rQuote.status, 200);
    const quote = rQuote.body.quote;
    assert.equal(quote.amountUsd, '20.22');
    assert.equal(quote.amountDrops, '10110000');
    assert.equal(quote.amountXrp, '10.11');
    assert.equal(quote.rateUsdPerXrp, '2');
    assert.equal(quote.rateSource, 'xrpl_oracle');

    const keys = await donorStore.getReleaseKeys(need.id);
    const kit = await createVerifiedReleaseKit({
      need: { id: need.id, vendorAddress: vendorWallet.classicAddress, destinationTag: need.destinationTag, totalDrops: quote.amountDrops },
      keys: { vendor: keys.vendor, charity: keys.charity },
      network: 'testnet',
      requirePostQuantum: false,
    });

    // Missing quote on USD-only need -> 400 quote_required
    const rNoQuote = await call('POST', `/v1/donor/needs/${need.id}/gifts`, {
      method: 'manual', account: donorWallet.classicAddress, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares,
    });
    assert.equal(rNoQuote.status, 400);
    assert.equal(rNoQuote.body.error, 'quote_required');

    // Tampered quote amount -> 400 invalid_quote
    const rTampered = await call('POST', `/v1/donor/needs/${need.id}/gifts`, {
      method: 'manual', account: donorWallet.classicAddress, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares,
      quote: { ...quote, amountDrops: '1000000' },
    });
    assert.equal(rTampered.status, 400);
    assert.equal(rTampered.body.error, 'invalid_quote');

    // Mismatched sealedEnvelope amount vs quote -> 400 release_kit_wrong_gift
    const wrongKit = await createVerifiedReleaseKit({
      need: { id: need.id, vendorAddress: vendorWallet.classicAddress, destinationTag: need.destinationTag, totalDrops: '9999999' },
      keys: { vendor: keys.vendor, charity: keys.charity },
      network: 'testnet',
      requirePostQuantum: false,
    });
    const rMismatch = await call('POST', `/v1/donor/needs/${need.id}/gifts`, {
      method: 'manual', account: donorWallet.classicAddress, condition: wrongKit.condition, sealedEnvelope: wrongKit.sealedEnvelope, oracleShares: wrongKit.oracleShares,
      quote,
    });
    assert.equal(rMismatch.status, 400);

    // Expired quote -> 409 quote_expired, then requote succeeds
    clockMs += 65_000;
    const rExpired = await call('POST', `/v1/donor/needs/${need.id}/gifts`, {
      method: 'manual', account: donorWallet.classicAddress, condition: kit.condition, sealedEnvelope: kit.sealedEnvelope, oracleShares: kit.oracleShares,
      quote,
    });
    assert.equal(rExpired.status, 409);
    assert.equal(rExpired.body.error, 'quote_expired');

    // Requote at updated rate $2.50/XRP -> 8.088 XRP = 8,088,000 drops
    liveRate = '2.50';
    const rQuote2 = await call('POST', `/v1/donor/needs/${need.id}/quote`, {});
    assert.equal(rQuote2.status, 200);
    const quote2 = rQuote2.body.quote;
    assert.equal(quote2.amountDrops, '8088000');

    const kit2 = await createVerifiedReleaseKit({
      need: { id: need.id, vendorAddress: vendorWallet.classicAddress, destinationTag: need.destinationTag, totalDrops: quote2.amountDrops },
      keys: { vendor: keys.vendor, charity: keys.charity },
      network: 'testnet',
      requirePostQuantum: false,
    });
    const rStart = await call('POST', `/v1/donor/needs/${need.id}/gifts`, {
      method: 'manual', account: donorWallet.classicAddress, condition: kit2.condition, sealedEnvelope: kit2.sealedEnvelope, oracleShares: kit2.oracleShares,
      quote: quote2,
    });
    assert.equal(rStart.status, 201);
    assert.equal(rStart.body.unsignedTx.Amount, '8088000');
    assert.equal(rStart.body.gift.quote.id, quote2.quoteId);
    assert.equal(rStart.body.gift.quote.rateUsdPerXrp, '2.5');
    assert.equal(rStart.body.gift.quote.source, 'xrpl_oracle');

    const stored = await donorStore.getRequest(rStart.body.gift.id);
    assert.equal(stored.amountDrops, '8088000');
    assert.equal(stored.quoteId, quote2.quoteId);
    assert.equal(stored.quoteRateUsdPerXrp, '2.5');
    assert.equal(stored.quoteSource, 'xrpl_oracle');
    assert.equal(stored.quotedAt, quote2.quotedAt);
  });
});
