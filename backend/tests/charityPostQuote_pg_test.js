'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { randomUUID } = require('node:crypto');
const xrpl = require('xrpl');
const { runMigrations } = require('../src/migrate');
const { createPgCharityPortalStore } = require('../src/charityPortalStore');
const { createPgDonorStore } = require('../src/donorStore');
const { validateNeedInput } = require('../src/charityPortal');
const { createPgReviewStore } = require('../src/reviewStore');

const DATABASE_URL = process.env.DATABASE_URL || '';

describe('Migration 049: USD-only needs and checkout quote audit trail (Postgres)', { skip: !DATABASE_URL }, () => {
  it('keeps existing XRP rows valid, allows USD-only needs, rejects rows with neither amount, and persists quote audit fields', async () => {
    await runMigrations(DATABASE_URL);
    // Idempotent second run
    await runMigrations(DATABASE_URL);

    const reviewStore = createPgReviewStore({ connectionString: DATABASE_URL });
    const pool = reviewStore.getPool();
    const portalStore = createPgCharityPortalStore({ pool });
    const donorStore = createPgDonorStore({ pool });
    const nowMs = Date.now();
    const charityWallet = xrpl.Wallet.generate();
    const vendorWallet = xrpl.Wallet.generate();
    const appId = randomUUID();

    try {
      await pool.query(
        `INSERT INTO applications (id, kind, status, private_data, private_nonce, private_auth_tag, public_name, xrpl_account)
         VALUES ($1, 'charity', 'verified', '00', '00', '00', 'PG Test Charity', $2)`,
        [appId, charityWallet.classicAddress]
      );

      // 1. Legacy XRP-only row (amount_usd_cents IS NULL, unit_price_drops > 0) stays valid
      const legacyFields = validateNeedInput({
        item: 'Legacy coats', quantity: 2, unitPriceXrp: '5', currency: 'XRP', description: 'Legacy',
        listingExpiresAt: new Date(nowMs + 30 * 86400 * 1000).toISOString(), cancelAfterDays: 30,
        vendorName: 'Legacy Vendor', vendorAddress: vendorWallet.classicAddress,
      }, { nowMs, charityAddress: charityWallet.classicAddress });
      const legacyNeed = await portalStore.createNeed({ id: randomUUID(), applicationId: appId, ...legacyFields }, { account: charityWallet.classicAddress, method: 'wallet' }, { nowMs });
      assert.equal(legacyNeed.totalDrops, '10000000');
      assert.equal(legacyNeed.amountUsdCents, null);

      // 2. New USD-only row (unit_price_drops IS NULL, total_drops IS NULL, amount_usd_cents = 2022)
      const usdFields = validateNeedInput({
        item: 'Blanket', quantity: 1, amountUsd: '20.22', currency: 'XRP', description: 'Shelter',
        listingExpiresAt: new Date(nowMs + 30 * 86400 * 1000).toISOString(), cancelAfterDays: 30,
        vendorName: 'Pro Vendor', vendorAddress: vendorWallet.classicAddress,
      }, { nowMs, charityAddress: charityWallet.classicAddress });
      const usdNeed = await portalStore.createNeed({ id: randomUUID(), applicationId: appId, ...usdFields }, { account: charityWallet.classicAddress, method: 'wallet' }, { nowMs });
      assert.equal(usdNeed.unitPriceDrops, null);
      assert.equal(usdNeed.totalDrops, null);
      assert.equal(usdNeed.amountUsdCents, 2022);

      // 3. DB CHECK refuses a row with neither USD nor XRP drops
      await assert.rejects(() => pool.query(
        `INSERT INTO charity_needs (id, application_id, status, item, quantity, unit_price_drops, total_drops, amount_usd_cents, currency, description, listing_expires_at, cancel_after_days, destination_tag, destination_tag_source)
         VALUES ($1, $2, 'open', 'Bad', 1, NULL, NULL, NULL, 'XRP', 'Bad', now() + interval '10 days', 30, 999888, 'assigned')`,
        [randomUUID(), appId]
      ));

      // 4. donor_gift_requests persists quote audit columns
      const quoteId = randomUUID();
      const quotedAt = new Date(nowMs).toISOString();
      const quoteExpiresAt = new Date(nowMs + 120_000).toISOString();
      const condition = 'A0258020' + 'A'.repeat(64) + '810120';
      const req = await donorStore.startRequest({
        id: randomUUID(),
        needId: usdNeed.id,
        condition,
        sealedEnvelope: { v: 1, condition: 'A0258020' + 'AA'.repeat(32) + '810120' },
        oracleShares: [{ role: 'vendor' }, { role: 'charity' }],
        destination: vendorWallet.classicAddress,
        destinationTag: usdNeed.destinationTag,
        amountDrops: '10110000',
        cancelAfter: 900000000,
        method: 'manual',
        donorAccount: null,
        expiresAt: nowMs + 900_000,
        quoteId,
        quoteRateUsdPerXrp: '2',
        quoteSource: 'xrpl_oracle',
        quotedAt,
        quoteExpiresAt,
      }, nowMs);
      assert.equal(req.quoteId, quoteId);
      assert.equal(req.quoteRateUsdPerXrp, '2');
      assert.equal(req.quoteSource, 'xrpl_oracle');
      assert.equal(req.quotedAt, quotedAt);

      // 5. B1: listNeedsByVendorAmount(vendor, null) returns [] on Postgres (never throws numeric syntax error)
      const nullLookup = await portalStore.listNeedsByVendorAmount(vendorWallet.classicAddress, null);
      assert.deepEqual(nullLookup, []);

      // 6. B3: partial unique index on donor_gift_requests(quote_id) rejects reuse even after release
      await donorStore.releaseReservation(req.id, nowMs + 1000);
      const reuse = await donorStore.startRequest({
        id: randomUUID(),
        needId: usdNeed.id,
        condition: 'A0258020' + 'B'.repeat(64) + '810120',
        sealedEnvelope: { v: 1, condition: 'A0258020' + 'BB'.repeat(32) + '810120' },
        oracleShares: [{ role: 'vendor' }, { role: 'charity' }],
        destination: vendorWallet.classicAddress,
        destinationTag: usdNeed.destinationTag,
        amountDrops: '10110000',
        cancelAfter: 900000000,
        method: 'manual',
        donorAccount: null,
        expiresAt: nowMs + 900_000,
        quoteId,
        quoteRateUsdPerXrp: '2',
        quoteSource: 'xrpl_oracle',
        quotedAt,
        quoteExpiresAt,
      }, nowMs + 2000);
      assert.equal(reuse.conflict, 'quote_already_used');
    } finally {
      await pool.query('DELETE FROM donor_gift_requests WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = $1)', [appId]);
      await pool.query('DELETE FROM charity_need_events WHERE need_id IN (SELECT id FROM charity_needs WHERE application_id = $1)', [appId]);
      await pool.query('DELETE FROM charity_needs WHERE application_id = $1', [appId]);
      await pool.query('DELETE FROM applications WHERE id = $1', [appId]);
      await pool.end();
      if (typeof portalStore.close === 'function') await portalStore.close();
      if (typeof donorStore.close === 'function') await donorStore.close();
    }
  });
});
