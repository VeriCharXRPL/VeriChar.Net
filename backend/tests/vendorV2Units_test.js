'use strict';

/**
 * Vendor Portal v2 + enterprise audit trail: pure units (shippingTracking.js, vendorProfile.js,
 * vendorAnalytics.js, enterpriseTrail.js, vendorStore.js memory) and the fail-closed carrier
 * paths of vendorPortalApi.js. The HTTP contract is tests/helpers/vendorCorpApiSuite.js.
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const shipping = require('../src/shippingTracking');
const profile = require('../src/vendorProfile');
const { summarizeVendor, humanDuration, dropsToXrp } = require('../src/vendorAnalytics');
const trail = require('../src/enterpriseTrail');
const { createMemoryVendorStore } = require('../src/vendorStore');
const { createVendorPortalRoutes } = require('../src/vendorPortalApi');
const { NETWORK_CONFIG } = require('../src/config');

const NOW = Date.parse('2026-12-12T07:00:00.000Z');

describe('shippingTracking: UPS / USPS / FedEx', () => {
  it('accepts each carrier\'s formats, normalized', () => {
    assert.deepEqual(shipping.validateTracking('UPS', '1z 999 aa1 01 2345 6784'), { carrier: 'ups', trackingNumber: '1Z999AA10123456784' });
    assert.equal(shipping.validateTracking('usps', '9400-1000-0000-0000-0000-00').trackingNumber, '9400100000000000000000');
    assert.equal(shipping.validateTracking('usps', '92055901755477000000000'.slice(0, 20)).trackingNumber.length, 20);
    assert.equal(shipping.validateTracking('usps', 'EC123456789US').trackingNumber, 'EC123456789US');
    for (const n of ['123456789012', '123456789012345', '12345678901234567890', '1234567890123456789012']) {
      assert.equal(shipping.validateTracking('fedex', n).trackingNumber, n);
    }
  });
  it('refuses unknown carriers and wrong formats', () => {
    const code = (c, n) => { try { shipping.validateTracking(c, n); return 'ok'; } catch (e) { return e.code; } };
    assert.equal(code('ontrac', '1Z999AA10123456784'), 'invalid_carrier');
    assert.equal(code('ups', '1Z999AA1012345678'), 'invalid_tracking_number');
    assert.equal(code('ups', '2Z999AA10123456784'), 'invalid_tracking_number');
    assert.equal(code('usps', '1234567890123456789'), 'invalid_tracking_number');
    assert.equal(code('usps', '12345678901234567890123'), 'invalid_tracking_number');
    assert.equal(code('fedex', '1234567890123'), 'invalid_tracking_number');
    assert.equal(code('fedex', '12345678901A'), 'invalid_tracking_number');
    assert.equal(code('ups', 42), 'invalid_tracking_number');
    assert.equal(code('ups', '1'.repeat(65)), 'invalid_tracking_number');
  });
  it('carrier updates: delivered needs a real past time, events are reduced to status + time', () => {
    const at = new Date(NOW - 60_000).toISOString();
    assert.deepEqual(shipping.parseCarrierUpdate({ status: 'delivered', deliveredAt: at, events: [{ status: 'delivered', at, signedBy: 'Jane', gps: [1, 2] }] }, { nowMs: NOW }),
      { status: 'delivered', deliveredAt: at, events: [{ status: 'delivered', at }] });
    const code = (u) => { try { shipping.parseCarrierUpdate(u, { nowMs: NOW }); return 'ok'; } catch (e) { return e.code; } };
    assert.equal(code({ status: 'delivered' }), 'carrier_delivery_time_required');
    assert.equal(code({ status: 'delivered', deliveredAt: 'yesterday' }), 'invalid_carrier_delivery_time');
    assert.equal(code({ status: 'delivered', deliveredAt: new Date(NOW + 3600_000).toISOString() }), 'carrier_delivery_time_in_future');
    assert.equal(code({ status: 'in_transit', deliveredAt: at }), 'delivery_time_only_when_delivered');
    assert.equal(code({ status: 'lost' }), 'invalid_carrier_status');
    assert.equal(code({ status: 'in_transit', events: [{ status: 'teleported', at }] }), 'invalid_carrier_events');
    const many = Array.from({ length: 30 }, (_, i) => ({ status: 'in_transit', at: new Date(NOW - (30 - i) * 60_000).toISOString() }));
    const kept = shipping.parseCarrierUpdate({ status: 'in_transit', events: many }, { nowMs: NOW }).events;
    assert.equal(kept.length, shipping.MAX_EVENTS);
    assert.equal(kept[kept.length - 1].at, many[29].at, 'newest kept');
  });
  it('delivered is final; masking; webhook HMAC over timestamp + canonical JSON', () => {
    assert.equal(shipping.transitionAllowed('in_transit', 'delivered'), true);
    assert.equal(shipping.transitionAllowed('delivered', 'in_transit'), false);
    assert.equal(shipping.transitionAllowed('delivered', 'delivered'), true);
    assert.equal(shipping.maskTracking('1Z999AA10123456784'), '••••6784');
    const secret = 's'.repeat(40);
    const body = { b: 1, a: 'x' };
    const ts = '1796000000';
    const sig = shipping.webhookSignature(secret, ts, body);
    assert.match(sig, /^sha256=[0-9a-f]{64}$/);
    assert.equal(sig, shipping.webhookSignature(secret, ts, { a: 'x', b: 1 }), 'key order does not matter');
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig, ts), true);
    assert.equal(shipping.verifyWebhookSignature(secret, { ...body, b: 2 }, sig, ts), false);
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig, '1796000001'), false, 'the timestamp is inside the signed input');
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig), false, 'no timestamp header: closed');
    assert.equal(shipping.verifyWebhookSignature('short', body, shipping.webhookSignature('short', ts, body), ts), false, 'weak secret is closed');
    assert.equal(shipping.verifyWebhookSignature(secret, body, 'sha256=zz', ts), false);
    const summary = shipping.presentShipmentSummary({ carrier: 'ups', trackingNumber: '1Z999AA10123456784', status: 'delivered', carrierDeliveredAt: 'x', attachedAt: 'y' });
    assert.ok(!JSON.stringify(summary).includes('1Z999AA10123456784'));
  });
});

describe('vendorProfile', () => {
  it('defaults to a no-crypto bank off-ramp; PATCH merges, PUT resets', () => {
    assert.deepEqual(profile.defaultProfile(), { catalog: [], serviceRadiusMiles: null, websiteUrl: null, preferredPayoutMethod: 'bank_offramp',
      partnerType: 'local_vendor', coverageScope: 'local', defaultShippingTier: null, businessName: null,
      usdotNumber: null, mcNumber: null, fulfillmentMode: null, supportedCarriers: [] });
    assert.deepEqual(profile.PAYOUT_METHODS, ['bank_offramp', 'paypal', 'xrp_wallet']);
    const a = profile.applyProfileUpdate(null, { serviceRadiusMiles: '25', websiteUrl: 'https://shop.example.com', catalog: [{ name: '  Pallet   jack ', kind: 'goods' }] });
    assert.deepEqual([a.serviceRadiusMiles, a.websiteUrl, a.catalog[0].name, a.preferredPayoutMethod], [25, 'https://shop.example.com/', 'Pallet jack', 'bank_offramp']);
    const b = profile.applyProfileUpdate(a, { preferredPayoutMethod: 'paypal' });
    assert.equal(b.serviceRadiusMiles, 25);
    const c = profile.applyProfileUpdate(b, { preferredPayoutMethod: 'paypal' }, { partial: false });
    assert.deepEqual([c.serviceRadiusMiles, c.catalog], [null, []]);
    assert.equal(profile.presentProfile('rX', c).cryptoRequired, false);
    assert.equal(profile.presentProfile('rX', { ...c, preferredPayoutMethod: 'xrp_wallet' }).cryptoRequired, true);
    assert.equal(profile.applyProfileUpdate(a, { websiteUrl: '' }).websiteUrl, null);
  });
  it('refuses bad values with the field named', () => {
    const err = (body) => { try { profile.applyProfileUpdate(null, body); return null; } catch (e) { return [e.code, e.field]; } };
    assert.deepEqual(err({ catalog: Array.from({ length: 201 }, (_, i) => ({ name: `i${i}`, kind: 'goods' })) }), ['invalid_catalog', 'catalog']);
    assert.deepEqual(err({ catalog: [{ name: 'x'.repeat(121), kind: 'goods' }] }), ['invalid_text', 'catalog[0].name']);
    assert.deepEqual(err({ catalog: [{ name: 'a\u0000b', kind: 'goods' }] }), ['invalid_text', 'catalog[0].name']);
    assert.deepEqual(err({ websiteUrl: 'https://localhost' }), ['invalid_website_url', 'websiteUrl']);
    assert.deepEqual(err({ serviceRadiusMiles: '1e3' }), ['invalid_service_radius', 'serviceRadiusMiles']);
    assert.deepEqual(err({ preferredPayoutMethod: 'cash' }), ['invalid_payout_method', 'preferredPayoutMethod']);
    assert.deepEqual(err([]), ['invalid_body', null]);
  });
});

describe('vendorAnalytics', () => {
  const vendor = 'rVendor';
  const esc = (id, status, extra = {}) => ({ id, destination: vendor, status, amountDrops: '1500000', linkedAt: '2026-12-01T00:00:00.000Z', closedAt: null, ...extra });
  it('empty state', () => {
    const a = summarizeVendor({ vendorAddress: vendor, escrows: [], proofs: [], nowMs: NOW });
    assert.deepEqual([a.totalDeliveries, a.pendingConfirmations, a.releasedPayouts.count, a.averageReleaseTime.label], [0, 0, 0, 'No payouts yet']);
  });
  it('counts, totals, and average release time; ignores other vendors', () => {
    const escrows = [
      esc('e1', 'released', { closedAt: '2026-12-02T02:00:00.000Z' }),
      esc('e2', 'released', { closedAt: '2026-12-03T00:00:00.000Z', amountDrops: '2500001' }),
      esc('e3', 'funded'), esc('e4', 'funded'), esc('e5', 'refunded'),
      { ...esc('e6', 'released', { closedAt: '2026-12-02T00:00:00.000Z' }), destination: 'rOther' },
    ];
    const proofs = [
      { escrowId: 'e1', status: 'confirmed', submittedAt: '2026-12-02T00:00:00.000Z', expiresAt: '2026-12-20T00:00:00.000Z' },
      { escrowId: 'e3', status: 'pending', submittedAt: '2026-12-10T00:00:00.000Z', expiresAt: '2026-12-20T00:00:00.000Z' },
      { escrowId: 'e4', status: 'disputed', submittedAt: '2026-12-10T00:00:00.000Z', expiresAt: '2026-12-20T00:00:00.000Z' },
    ];
    const a = summarizeVendor({ vendorAddress: vendor, escrows, proofs, nowMs: NOW });
    assert.deepEqual([a.totalGifts, a.totalDeliveries, a.pendingConfirmations, a.disputed, a.refundedToDonors], [5, 3, 1, 1, 1]);
    assert.deepEqual(a.releasedPayouts, { count: 2, totalDrops: '4000001', totalXrp: '4.000001' });
    // e1: 2h after its signed proof; e2: no proof, 48h after it was linked -> mean 25h.
    assert.deepEqual([a.averageReleaseTime.seconds, a.averageReleaseTime.hours, a.averageReleaseTime.label], [25 * 3600, 25, 'about 25 hours']);
  });
  it('plain-English durations and XRP formatting', () => {
    assert.equal(humanDuration(30), 'under a minute');
    assert.equal(humanDuration(60), 'about 1 minute');
    assert.equal(humanDuration(3 * 86400), 'about 3 days');
    assert.equal(dropsToXrp('1000000'), '1');
    assert.equal(dropsToXrp('1'), '0.000001');
  });
});

describe('enterpriseTrail', () => {
  const q = (s, o) => trail.parseTrailQuery(new URLSearchParams(s), o);
  it('CSV: RFC 4180 quoting and formula-injection prefixes (= + - @ TAB CR LF, even after spaces)', () => {
    assert.equal(trail.csvCell('plain'), 'plain');
    assert.equal(trail.csvCell(null), '');
    assert.equal(trail.csvCell('a,b'), '"a,b"');
    assert.equal(trail.csvCell('say "hi"'), '"say ""hi"""');
    assert.equal(trail.csvCell('line1\nline2'), '"line1\nline2"');
    for (const bad of ['=cmd|calc', '+1', '-2+3', '@SUM(A1)', '\tx', '\r=x']) assert.ok(trail.csvCell(bad).replace(/^"/, '').startsWith("'"), bad);
    assert.equal(trail.csvCell('=HYPERLINK("x")'), '"\'=HYPERLINK(""x"")"');
    assert.equal(trail.csvCell(' padded '), '" padded "');
    for (const bad of [' =HYPERLINK("x")', '  +1', '\t-2+3', '\n=cmd', '\r@SUM(A1)', '\u00a0=1+1', '\nplain']) {
      assert.ok(trail.csvCell(bad).replace(/^"/, '').startsWith("'"), JSON.stringify(bad));
    }
    assert.equal(trail.csvCell(' =1+1'), "\' =1+1");
    assert.equal(trail.csvCell('\nplain'), '"\'\nplain"');
  });
  it('IRS CSV has exactly the eleven substantiation columns and the notice', () => {
    assert.equal(trail.IRS_CSV_COLUMNS.length, 11);
    // Even with no rows the file carries the notice (header + one labelled notice row; see wave2Hardening_test.js).
    assert.ok(trail.toIrsCsv([]).startsWith(`${trail.IRS_CSV_COLUMNS.map(trail.csvCell).join(',')}\r\nNo gifts matched this export,`));
    assert.ok(trail.toIrsCsv([]).includes(trail.SUBSTANTIATION_NOTICE));
    assert.match(trail.SUBSTANTIATION_NOTICE, /tax advisor/);
    assert.match(trail.SUBSTANTIATION_NOTICE, /not tax advice/);
    assert.ok(trail.SUBSTANTIATION_NOTICE.includes('IRC §170(f)(8)'));
    assert.doesNotMatch(trail.SUBSTANTIATION_NOTICE, /`/);
    assert.match(trail.SUBSTANTIATION_NOTICE, /not a tax receipt/);
    assert.match(trail.SUBSTANTIATION_NOTICE, /contemporaneous written acknowledgment from the 501\(c\)\(3\) charity/);
    assert.match(trail.SUBSTANTIATION_NOTICE, /consult their CPA or tax advisor/);
  });
  it('query parsing: aliases, inclusive date-only ends, limits, unknown and repeated params', () => {
    const a = q('q=  Food   Bank &created_from=2026-12-01&to=2026-12-02&uploaded_from=2026-12-01T10:00:00Z&limit=10&offset=5&sort=amount_desc');
    assert.deepEqual(a.tokens, ['food', 'bank']);
    assert.equal(a.createdFrom, Date.parse('2026-12-01T00:00:00Z'));
    assert.equal(a.createdTo, Date.parse('2026-12-03T00:00:00Z') - 1);
    assert.deepEqual([a.limit, a.offset, a.sort, a.format], [10, 5, 'amount_desc', null]);
    assert.equal(q('format=irs_csv', { allowFormat: true }).format, 'irs_csv');
    assert.equal(q('', { allowFormat: true }).format, 'json');
    const code = (s, o) => { try { q(s, o); return null; } catch (e) { return e.code; } };
    assert.equal(code('q=a&q=b'), 'repeated_parameter');
    assert.equal(code('format=csv'), 'unknown_parameter');
    assert.equal(code('q=' + 'a '.repeat(9)), 'too_many_terms');
    assert.equal(code('from=12/01/2026'), 'invalid_date');
    assert.equal(code('uploaded_from=2026-12-05&uploaded_to=2026-12-01'), 'invalid_date_range');
    assert.equal(code('limit=abc'), 'invalid_limit');
  });
  it('filter + deterministic sort on synthetic records', () => {
    const rec = (seq, created, drops, up) => ({
      recordId: `00000000-0000-4000-8000-00000000000${seq}`, giftCreatedAt: created, uploadedAt: up, uploads: { giftRecordedAt: up },
      charity: { name: 'Food Bank', legalName: 'Food Bank Inc', ein: '88-8888888' }, vendor: { name: 'V', address: 'rV' },
      need: { id: 'n', item: 'Rice' }, amount: { currency: 'XRP', drops, xrp: dropsToXrp(drops) },
      escrow: { sequence: seq, status: 'funded', createTxHash: 'AB'.repeat(32), closeTxHash: null, destinationTag: 7 },
      delivery: { status: 'awaiting_vendor_proof', proofStatus: null, shipment: null },
    });
    const rs = [rec(3, '2026-12-01T00:00:00.000Z', '5', '2026-12-04T00:00:00.000Z'), rec(1, '2026-12-01T00:00:00.000Z', '5', '2026-12-02T00:00:00.000Z'), rec(2, '2026-12-03T00:00:00.000Z', '9', '2026-12-03T00:00:00.000Z')];
    assert.deepEqual(trail.sortTrail(rs, 'created_desc').map((r) => r.escrow.sequence), [2, 1, 3]);
    assert.deepEqual(trail.sortTrail(rs, 'created_asc').map((r) => r.escrow.sequence), [1, 3, 2]);
    assert.deepEqual(trail.sortTrail(rs, 'amount_desc').map((r) => r.escrow.sequence), [2, 1, 3]);
    assert.deepEqual(trail.searchTrail(rs, q('q=AB&sort=created_asc')).results.map((r) => r.escrow.sequence), [1, 3, 2], 'hex term matches hashes');
    assert.equal(trail.searchTrail(rs, q('q=7')).total, 3, 'destination tag');
    assert.equal(trail.searchTrail(rs, q('q=3')).total, 1, 'digits match the sequence exactly, not hash hex');
    assert.equal(trail.searchTrail(rs, q('uploaded_to=2026-12-02')).total, 1);
    const ex = trail.buildExport(rs, q('', { allowFormat: true }), { owner: 'rOwner', nowMs: NOW });
    assert.equal(ex.export_hash, trail.buildExport(rs, q('', { allowFormat: true }), { owner: 'rOwner', nowMs: NOW }).export_hash, 'deterministic');
    assert.equal(ex.network, NETWORK_CONFIG.name);
  });
  it('proof links come from NETWORK_CONFIG, never a hardcoded explorer', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'enterpriseTrail.js'), 'utf8');
    assert.ok(!/xrpl\.org\/transactions/.test(src));
    assert.match(src, /NETWORK_CONFIG\.explorer/);
    const analytics = fs.readFileSync(path.join(__dirname, '..', 'src', 'enterpriseAnalytics.js'), 'utf8');
    assert.ok(!analytics.includes('https://testnet.xrpl.org/transactions/'));
  });
});

describe('vendorStore (memory): one notification per gift, delivered is final', () => {
  it('queues once and refuses a later non-delivered scan', async () => {
    const store = createMemoryVendorStore({ now: () => NOW });
    const at = new Date(NOW - 60_000).toISOString();
    assert.equal(await store.recordCarrierUpdate('e1', { status: 'in_transit', events: [], source: 'carrier_verifier' }), null);
    await store.attachShipment({ escrowId: 'e1', needId: 'n1', vendorAddress: 'rV', carrier: 'ups', trackingNumber: '1Z999AA10123456784' });
    const one = await store.recordCarrierUpdate('e1', { status: 'delivered', deliveredAt: at, events: [], source: 'carrier_verifier' });
    const two = await store.recordCarrierUpdate('e1', { status: 'delivered', deliveredAt: new Date(NOW).toISOString(), events: [], source: 'carrier_webhook' });
    assert.deepEqual([one.queuedNow, two.queuedNow, two.shipment.carrierDeliveredAt], [true, false, at]);
    assert.equal((await store.recordCarrierUpdate('e1', { status: 'exception', events: [], source: 'carrier_webhook' })).conflict, 'shipment_already_delivered');
    assert.equal((await store.attachShipment({ escrowId: 'e1', needId: 'n1', vendorAddress: 'rV', carrier: 'usps', trackingNumber: '9400100000000000000000' })).conflict, 'shipment_already_delivered');
    assert.equal((await store.listNotificationsForNeeds(['n1'])).length, 1);
    assert.equal(await store.markNotificationSeen(one.notification.id, ['other-need']), null, 'scoped to the charity\'s needs');
  });
});

describe('vendorPortalApi fail-closed carrier paths', () => {
  function harness(opts) {
    const sent = [];
    const handle = createVendorPortalRoutes({
      sendJson: (res, status, body) => sent.push({ status, body }),
      readBody: async () => ({}),
      deliveryStore: { getEscrow: async () => ({ id: 'e1', destination: 'rVendor', status: 'funded', needId: 'n1' }) },
      vendorStore: { getShipment: async () => ({ escrowId: 'e1', carrier: 'ups', trackingNumber: '1Z999AA10123456784' }) },
      portalStore: {},
      charityAuth: {},
      requireRoleSession: async () => ({ account: { address: 'rVendor' } }),
      ...opts,
    });
    const req = (method, headers = {}) => ({ method, headers, resume() {} });
    const res = { setHeader() {} };
    return { handle, sent, req, res };
  }
  it('no carrier verifier configured: 503, nothing recorded', async () => {
    const h = harness({ carrierVerifier: null });
    await h.handle(h.req('POST'), h.res, new URL('http://x/v1/vendor/shipments/0f0f0f0f-0000-4000-8000-000000000000/verify'));
    assert.deepEqual([h.sent[0].status, h.sent[0].body.error], [503, 'carrier_verification_unavailable']);
  });
  it('no webhook secret (or a weak one): the adapter hook is closed', async () => {
    for (const secret of [null, 'too-short']) {
      const h = harness({ carrierWebhookSecret: secret });
      await h.handle(h.req('POST'), h.res, new URL('http://x/v1/shipping/carrier-events'));
      assert.deepEqual([h.sent[0].status, h.sent[0].body.error], [503, 'carrier_webhook_closed']);
    }
  });
  it('unrelated paths fall through', async () => {
    const h = harness({});
    assert.equal(await h.handle(h.req('GET'), h.res, new URL('http://x/v1/vendor/nope')), false);
  });
});

describe('deliveryLedger: ledger indexes for substantiation (read-only, xrpl.org fields)', () => {
  const xrpl = require('xrpl');
  const { readEscrow, findEscrowOutcome } = require('../src/deliveryLedger');
  const owner = xrpl.Wallet.generate().classicAddress;
  const vendor = xrpl.Wallet.generate().classicAddress;
  const H = 'A'.repeat(64);
  it('EscrowCreate ledger index = Escrow entry PreviousTxnLgrSeq when PreviousTxnID is the EscrowCreate', async () => {
    const node = {
      LedgerEntryType: 'Escrow', Account: owner, Destination: vendor, DestinationTag: 9, Amount: '1000000', Condition: 'A0258020' + 'C'.repeat(64) + '810120',
      CancelAfter: 900000000, PreviousTxnID: H, PreviousTxnLgrSeq: 777, index: xrpl.hashes.hashEscrow(owner, 5),
    };
    const client = { async request(req) {
      if (req.command === 'ledger_entry') return { result: { node } };
      return { result: { hash: H, validated: true, meta: { TransactionResult: 'tesSUCCESS' }, close_time_iso: '2026-12-10T10:00:00Z', tx_json: { TransactionType: 'EscrowCreate', Account: owner, Sequence: 5 } } };
    } };
    const facts = await readEscrow(client, { owner, sequence: 5 });
    assert.deepEqual([facts.createLedgerIndex, facts.createdAt, facts.destinationTag], [777, '2026-12-10T10:00:00Z', 9]);
    node.PreviousTxnID = 'B'.repeat(64);
    const other = { async request(req) { return req.command === 'ledger_entry' ? { result: { node } } : { result: { hash: H, validated: true, meta: { TransactionResult: 'tesSUCCESS' }, tx_json: { TransactionType: 'EscrowCreate', Account: owner, Sequence: 5 } } }; } };
    assert.equal((await readEscrow(other, { owner, sequence: 5 })).createLedgerIndex, null, 'never guessed');
  });
  it('EscrowFinish outcome carries its validated ledger_index', async () => {
    const client = { async request(req) {
      if (req.command === 'ledger_entry') { const e = new Error('entryNotFound'); e.data = { error: 'entryNotFound' }; throw e; }
      return { result: { validated: true, hash: H, ledger_index: 888, close_time_iso: '2026-12-11T10:00:00Z', meta: { TransactionResult: 'tesSUCCESS' },
        tx_json: { TransactionType: 'EscrowFinish', Owner: owner, OfferSequence: 5, Account: vendor } } };
    } };
    const out = await findEscrowOutcome(client, { owner, sequence: 5, txHash: H });
    assert.deepEqual([out.state, out.ledgerIndex, out.txHash], ['released', 888, H]);
  });
});
