'use strict';

/**
 * Wave 2 backend hardening (QA notes N2-N5), pure units:
 *   N2 carrier webhook timestamp / replay guard (shippingTracking.js, vendorStore.js memory)
 *   N3 one (carrier, tracking number) per gift (vendorStore.js memory)
 *   N4 public https-only vendor websiteUrl (publicHttpsUrl.js, vendorProfile.js)
 *   N5 0-row IRS CSV notice and the export hash (enterpriseTrail.js)
 * The HTTP contract is in tests/helpers/vendorCorpApiSuite.js (memory + Postgres 17).
 */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const shipping = require('../src/shippingTracking');
const profile = require('../src/vendorProfile');
const trail = require('../src/enterpriseTrail');
const { publicHttpsUrl } = require('../src/publicHttpsUrl');
const { createMemoryVendorStore } = require('../src/vendorStore');

const NOW = Date.parse('2026-12-12T07:00:00.000Z');
const UPS = '1Z999AA10123456784';
const USPS = '9400100000000000000000';

describe('N2: webhook timestamp freshness', () => {
  it('parses Unix seconds and zoned ISO-8601 only', () => {
    assert.equal(shipping.parseWebhookTimestamp('1796000000'), 1796000000000);
    assert.equal(shipping.parseWebhookTimestamp(' 2026-12-12T07:00:00Z '), NOW);
    assert.equal(shipping.parseWebhookTimestamp('2026-12-12T01:00:00-06:00'), NOW);
    assert.equal(shipping.parseWebhookTimestamp('2026-12-12T07:00:00.250+00:00'), NOW + 250);
    for (const bad of [undefined, null, 7, '', 'now', '1796000000000', '179600000', '2026-12-12', '2026-12-12T07:00:00', '2026-13-45T07:00:00Z', ['1796000000']]) {
      assert.equal(shipping.parseWebhookTimestamp(bad), null, String(bad));
    }
  });
  it('window is +/-300 s: edges pass, one second beyond fails, both directions', () => {
    const at = (deltaSec) => String(Math.floor(NOW / 1000) + deltaSec);
    assert.equal(shipping.webhookTimestampStatus(at(0), NOW), 'ok');
    assert.equal(shipping.webhookTimestampStatus(at(-300), NOW), 'ok');
    assert.equal(shipping.webhookTimestampStatus(at(300), NOW), 'ok');
    assert.equal(shipping.webhookTimestampStatus(at(-301), NOW), 'stale');
    assert.equal(shipping.webhookTimestampStatus(at(301), NOW), 'future');
    assert.equal(shipping.webhookTimestampStatus('nope', NOW), 'missing');
    assert.equal(shipping.WEBHOOK_TOLERANCE_SECONDS, 300);
    assert.ok(shipping.WEBHOOK_REPLAY_TTL_MS > 2 * 300 * 1000, 'a replay key outlives the whole acceptance window');
  });
  it('the timestamp is bound into the HMAC; replay keys are per signed request', () => {
    const secret = 'k'.repeat(40);
    const body = { carrier: 'ups', trackingNumber: UPS, status: 'in_transit' };
    const sig = shipping.webhookSignature(secret, '1796000000', body);
    assert.notEqual(sig, shipping.webhookSignature(secret, '1796000001', body));
    assert.notEqual(sig, shipping.webhookSignature(secret, '2026-12-12T07:00:00Z', body));
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig, '1796000000'), true);
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig, '1796000001'), false);
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig, 'garbage'), false);
    assert.equal(shipping.verifyWebhookSignature(secret, body, sig, undefined), false);
    const key = shipping.webhookReplayKey(sig);
    assert.match(key, /^[0-9a-f]{64}$/);
    assert.equal(key, shipping.webhookReplayKey(` ${sig.toUpperCase()} `), 'header case and spacing do not mint a new key');
    assert.notEqual(key, shipping.webhookReplayKey(shipping.webhookSignature(secret, '1796000001', body)));
  });
  it('memory replay guard: once per key, expires with the window, bounded (fails closed when full)', async () => {
    const store = createMemoryVendorStore({ now: () => NOW });
    const ttlMs = shipping.WEBHOOK_REPLAY_TTL_MS;
    const k = 'a'.repeat(64);
    assert.equal(await store.claimWebhookReplay(k, { nowMs: NOW, ttlMs }), 'claimed');
    assert.equal(await store.claimWebhookReplay(k, { nowMs: NOW + 1000, ttlMs }), 'replay');
    assert.equal(await store.claimWebhookReplay(k, { nowMs: NOW + ttlMs - 1, ttlMs }), 'replay');
    assert.equal(await store.claimWebhookReplay(k, { nowMs: NOW + ttlMs, ttlMs }), 'claimed', 'only after the window can the key be forgotten');
    const full = createMemoryVendorStore({ now: () => NOW });
    for (let i = 0; i < 10_000; i += 1) assert.equal(await full.claimWebhookReplay(i.toString(16).padStart(64, '0'), { nowMs: NOW, ttlMs }), 'claimed');
    assert.equal(await full.claimWebhookReplay('f'.repeat(64), { nowMs: NOW, ttlMs }), 'full');
    assert.equal(await full.claimWebhookReplay('f'.repeat(64), { nowMs: NOW + ttlMs, ttlMs }), 'claimed', 'expired keys are pruned, freeing room');
  });
});

describe('N3: one tracking number per gift (memory store)', () => {
  it('another gift is refused; the same gift may re-attach; case does not matter', async () => {
    const store = createMemoryVendorStore({ now: () => NOW });
    const a = { escrowId: 'e1', needId: 'n1', vendorAddress: 'rA', carrier: 'ups', trackingNumber: UPS };
    assert.ok((await store.attachShipment(a)).shipment);
    assert.deepEqual(await store.attachShipment({ ...a, escrowId: 'e2', needId: 'n2', vendorAddress: 'rB' }), { conflict: 'tracking_number_in_use' }, 'different vendor');
    assert.deepEqual(await store.attachShipment({ ...a, escrowId: 'e2', needId: 'n2' }), { conflict: 'tracking_number_in_use' }, 'same vendor, different gift');
    assert.deepEqual(await store.attachShipment({ ...a, escrowId: 'e2', needId: 'n2', carrier: 'UPS', trackingNumber: UPS.toLowerCase() }), { conflict: 'tracking_number_in_use' }, 'normalization');
    assert.equal(await store.getShipment('e2'), null, 'nothing was stored for the refused gift');
    const again = await store.attachShipment(a);
    assert.equal(again.shipment.trackingNumber, UPS);
    assert.ok((await store.attachShipment({ ...a, escrowId: 'e2', needId: 'n2', carrier: 'usps', trackingNumber: USPS })).shipment, 'a different parcel is fine');
    assert.ok((await store.attachShipment({ ...a, carrier: 'usps', trackingNumber: USPS.replace(/0$/, '1') })).shipment, 'replacing frees the old number');
    assert.ok((await store.attachShipment({ ...a, escrowId: 'e3', needId: 'n3' })).shipment, 'the freed number can be used by another gift');
  });
});

describe('N4: vendor websiteUrl is a public https URL', () => {
  it('accepts public https domains and normalizes them', () => {
    assert.equal(publicHttpsUrl('https://Shop.Example.com'), 'https://shop.example.com/');
    assert.equal(publicHttpsUrl('  https://lakeside-medical.org/shop?a=1#top '), 'https://lakeside-medical.org/shop?a=1#top');
    assert.equal(publicHttpsUrl('https://xn--bcher-kva.example/'), 'https://xn--bcher-kva.example/');
    assert.equal(publicHttpsUrl('https://www.example.co.uk./'), 'https://www.example.co.uk./');
    assert.equal(publicHttpsUrl('HTTPS://example.com:443/'), 'https://example.com/', 'default port normalizes away');
  });
  it('rejects everything that is not a public https site', () => {
    const bad = [
      'http://example.com', 'HTTP://example.com', 'javascript:alert(1)', 'data:text/html,<b>x</b>', 'file:///etc/passwd', 'ftp://example.com', 'mailto:a@example.com',
      '//example.com', 'example.com', 'https:example.com', 'https://', 'https:///etc',
      'https://user@example.com', 'https://user:pass@example.com', 'https://:pass@example.com',
      'https://example.com:8443/', 'https://example.com:80/',
      'https://localhost', 'https://localhost:3000', 'https://LOCALHOST/', 'https://localhost./', 'https://app.localhost', 'https://printer.local', 'https://nas.local./',
      'https://db.internal', 'https://host.localdomain', 'https://router.lan', 'https://router.home.arpa', 'https://x.corp', 'https://wiki.intranet', 'https://intranet',
      'https://127.0.0.1', 'https://127.1', 'https://127.255.255.254/', 'https://2130706433', 'https://0x7f.0.0.1', 'https://0177.0.0.1', 'https://0.0.0.0',
      'https://10.0.0.5', 'https://10.255.255.255', 'https://172.16.0.1', 'https://172.31.255.255', 'https://192.168.1.1', 'https://100.64.0.1',
      'https://169.254.169.254/latest/meta-data', 'https://8.8.8.8', 'https://93.184.216.34',
      'https://[::1]/', 'https://[::]/', 'https://[fe80::1]/', 'https://[fc00::1]/', 'https://[fd12:3456::1]/', 'https://[::ffff:127.0.0.1]/', 'https://[2001:db8::1]/',
      'https://exa mple.com', 'https://example.com/a b', 'https://exa\tmple.com', 'https://example.com/\u0000',
      'https://-bad.example.com', 'https://bad-.example.com', 'https://a..example.com', 'https://example.123',
      `https://${'a'.repeat(64)}.example.com`, `https://example.com/${'x'.repeat(2048)}`,
      '', '   ', null, undefined, 42, {}, [], true,
    ];
    for (const value of bad) assert.equal(publicHttpsUrl(value), null, String(value).slice(0, 60));
  });
  it('vendorProfile surfaces it as invalid_website_url on websiteUrl; empty or null clears', () => {
    const err = (websiteUrl) => { try { profile.applyProfileUpdate(null, { websiteUrl }); } catch (e) { return [e.code, e.field]; } return null; };
    for (const u of ['http://shop.example.com', 'https://127.0.0.1/', 'https://10.1.2.3', 'https://192.168.0.9', 'https://169.254.1.1', 'https://[fe80::1]/', 'https://shop.local', 'https://u:p@shop.example.com', 'data:,x', 'javascript:alert(1)']) {
      assert.deepEqual(err(u), ['invalid_website_url', 'websiteUrl'], u);
    }
    assert.equal(profile.applyProfileUpdate(null, { websiteUrl: 'https://shop.example.com' }).websiteUrl, 'https://shop.example.com/');
    assert.equal(profile.applyProfileUpdate(null, { websiteUrl: '' }).websiteUrl, null);
    assert.equal(profile.applyProfileUpdate(null, { websiteUrl: null }).websiteUrl, null);
  });
});

describe('N5: 0-row IRS CSV notice and export hash', () => {
  it('an empty IRS CSV is RFC 4180 clean: header, one labelled notice row, no data cells', () => {
    const csv = trail.toIrsCsv([]);
    const lines = csv.split('\r\n');
    assert.equal(lines.length, 3);
    assert.equal(lines[0].split(',').length, trail.IRS_CSV_COLUMNS.length);
    const parsed = lines[1].match(/^No gifts matched this export(,+)"(.*)"$/s);
    assert.ok(parsed, lines[1]);
    assert.equal(parsed[1].length, trail.IRS_CSV_COLUMNS.length - 1, 'one empty cell between the label and the notice per remaining column');
    assert.equal(parsed[2].replace(/""/g, '"'), trail.SUBSTANTIATION_NOTICE);
    assert.match(trail.SUBSTANTIATION_NOTICE, /IRC §170\(f\)\(8\)/);
    assert.match(trail.SUBSTANTIATION_NOTICE, /not a tax receipt/);
    assert.ok(!/^[=+\-@\t\r\n]/.test(lines[1]), 'no formula prefix');
    assert.equal(trail.toCsv([]).split('\r\n').length, 2, 'the plain CSV keeps header only');
  });
  it('csvHash is the SHA-256 of the exact bytes', () => {
    const csv = trail.toIrsCsv([]);
    assert.equal(trail.csvHash(csv), createHash('sha256').update(csv, 'utf8').digest('hex'));
    assert.notEqual(trail.csvHash(csv), trail.csvHash(`${csv} `));
  });
});

describe('migration 016 text', () => {
  const sql = fs.readFileSync(path.join(__dirname, '..', 'migrations', '016_shipping_hardening.sql'), 'utf8');
  it('is idempotent by construction and normalizes the unique pair', () => {
    assert.match(sql, /CREATE UNIQUE INDEX IF NOT EXISTS delivery_shipping_tracking_carrier_tracking_uidx\s+ON delivery_shipping_tracking \(lower\(carrier\), upper\(tracking_number\)\)/);
    assert.match(sql, /CREATE TABLE IF NOT EXISTS carrier_webhook_replays/);
    assert.match(sql, /NOT EXISTS \(\s*SELECT 1 FROM pg_constraint/);
    for (const line of sql.split('\n')) assert.ok(!/^\s*(DROP|DELETE|TRUNCATE)\b/i.test(line), line);
  });
});
