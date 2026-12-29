import test from 'node:test';
import assert from 'node:assert/strict';
import {
  MAX_JSON_IMPORT_BYTES,
  buildDeliveryDetailsFilename,
  buildDeliveryDetailsJson,
  buildReleaseKitBackupFilename,
  buildReleasePackageFilename,
  buildVendorEarningsJson,
  buildVendorProfileJson,
  extractNeedId,
  isValidTrackingNumber,
  normalizeTrackingNumber,
  parseCatalogImportJson,
  parseDeliveryDetailsImportJson,
} from '../src/shared/vendorJson.ts';
import {
  buildDeliveryReceiptPrintHtml,
  buildEarningsPrintHtml,
  buildOrderSummaryPrintHtml,
} from '../src/shared/vendorPrint.ts';
import { buildEarningsReport } from '../src/shared/earningsExport.ts';
import { assertCompanionRoute } from '../src/security/scopeGuard.ts';
import { authFor } from '../src/api/client.ts';

const UUID = '11111111-2222-3333-4444-555555555555';
const COND = 'a'.repeat(78);

test('vendorJson: parseCatalogImportJson accepts profile export, wrapper object, and plain array', () => {
  const exported = buildVendorProfileJson({
    catalog: [
      { name: 'Winter coats', kind: 'goods', unit: 'each', description: 'Insulated' },
      { name: 'Plumbing repair', kind: 'services', unit: 'hour', description: '' },
    ],
    serviceRadiusMiles: 50,
    websiteUrl: 'https://example.com',
    preferredPayoutMethod: 'bank_offramp',
    partnerType: 'local_vendor',
    coverageScope: 'local',
    businessName: null,
    usdotNumber: null,
    mcNumber: null,
  });
  const r1 = parseCatalogImportJson(exported);
  assert.equal(r1.ok, true);
  if (r1.ok) {
    assert.equal(r1.items.length, 2);
    assert.equal(r1.items[0]!.name, 'Winter coats');
    assert.equal(r1.items[1]!.kind, 'services');
  }

  const r2 = parseCatalogImportJson(JSON.stringify([{ name: 'Blankets', kind: 'goods' }]));
  assert.equal(r2.ok, true);
  if (r2.ok) assert.equal(r2.items[0]!.unit, '');
});

test('vendorJson: parseCatalogImportJson rejects invalid JSON, oversize, prototype pollution, secrets, and bad items', () => {
  assert.equal(parseCatalogImportJson('').ok, false);
  assert.equal(parseCatalogImportJson('{not-json').ok, false);
  assert.equal(parseCatalogImportJson('[' + ' '.repeat(MAX_JSON_IMPORT_BYTES + 10) + ']').ok, false);
  assert.equal(parseCatalogImportJson('{"__proto__":{"polluted":true},"catalog":[{"name":"Coats"}]}').ok, false);
  assert.equal(parseCatalogImportJson('{"catalog":[{"name":"Coats","description":"vcas_' + 'a'.repeat(64) + '"}]}').ok, false);
  assert.equal(parseCatalogImportJson('{"catalog":[{"name":"Coats","description":"sEd7rBGm5kxzauRTAV2hbsNz7N45wa9"}]}').ok, false);
  assert.equal(parseCatalogImportJson('{"catalog":[]}').ok, false);
  assert.equal(parseCatalogImportJson('{"catalog":[{"name":"","kind":"goods"}]}').ok, false);
  assert.equal(parseCatalogImportJson('{"catalog":[{"name":"Coats","kind":"invalid"}]}').ok, false);
  assert.equal(parseCatalogImportJson(JSON.stringify(Array.from({ length: 201 }, (_, i) => ({ name: 'Item ' + i, kind: 'goods' })))).ok, false);
});

test('vendorJson: delivery details v2 builds and round-trips through strict parser', () => {
  const json = buildDeliveryDetailsJson({
    needId: UUID,
    escrowOwner: 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh',
    escrowSequence: 42,
    deliveredAt: '2026-12-29T12:00:00Z',
    where: 'Front desk, 123 Main St',
    note: 'Signed by Jane',
    files: [{ kind: 'invoice', sha256: 'b'.repeat(64) }],
  });
  const parsed = parseDeliveryDetailsImportJson(json);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.equal(parsed.details.needId, UUID);
    assert.equal(parsed.details.where, 'Front desk, 123 Main St');
    assert.equal(parsed.details.note, 'Signed by Jane');
  }

  assert.equal(parseDeliveryDetailsImportJson(JSON.stringify({ kind: 'wrong', v: 2, deliveredAt: '2026-12-29T12:00:00Z' })).ok, false);
  assert.equal(parseDeliveryDetailsImportJson(JSON.stringify({ kind: 'verichar/delivery-details', v: 99, deliveredAt: '2026-12-29T12:00:00Z' })).ok, false);
  assert.equal(parseDeliveryDetailsImportJson(JSON.stringify({ kind: 'verichar/delivery-details', v: 2, deliveredAt: 'not-a-date' })).ok, false);
});

test('vendorJson: earnings JSON and filenames match web format', () => {
  const report = buildEarningsReport([
    {
      id: UUID,
      invoiceGroup: UUID,
      status: 'released',
      completedAt: '2026-12-20T15:00:00Z',
      description: 'Winter coats',
      quantity: 10,
      customer: 'Hope Shelter',
      invoiceUsd: '250.00',
      settlementAmount: '100',
      settlementCurrency: 'XRP',
      paymentReference: null,
    },
  ], { year: 2026, product: 'VeriChar' });
  const json = JSON.parse(buildVendorEarningsJson(report));
  assert.equal(json.kind, 'verichar/vendor-earnings');
  assert.equal(json.year, 2026);
  assert.equal(json.totalUsd, '$250.00');
  assert.equal(json.completedCount, 1);

  assert.equal(buildDeliveryDetailsFilename(UUID), 'verichar-delivery-details-11111111.json');
  assert.equal(buildReleasePackageFilename('rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh', 42), 'verichar-release-rHb9CJAW-42.json');
  assert.equal(buildReleaseKitBackupFilename(COND), 'verichar-release-kit-aaaaaaaaaaaa.json');
});

test('vendorJson: extractNeedId parses bare UUIDs and vendor URLs', () => {
  assert.equal(extractNeedId(UUID), UUID);
  assert.equal(extractNeedId('https://verichar.net/vendor?need=' + UUID + '&ref=sms'), UUID);
  assert.equal(extractNeedId('not a need'), null);
});

test('vendorJson: carrier tracking validation matches web formats', () => {
  assert.equal(normalizeTrackingNumber('1z 999 aa1 01-2345-6784'), '1Z999AA10123456784');
  assert.equal(isValidTrackingNumber('ups', '1Z999AA10123456784'), true);
  assert.equal(isValidTrackingNumber('ups', '12345'), false);
  assert.equal(isValidTrackingNumber('usps', '9400111899223344556677'), true);
  assert.equal(isValidTrackingNumber('fedex', '123456789012'), true);
  assert.equal(isValidTrackingNumber('amazon_logistics', 'TBA123456789012'), true);
  assert.equal(isValidTrackingNumber('ltl_freight', 'PRO123456'), true);
  assert.equal(isValidTrackingNumber('unknown', '123456789012'), false);
});

test('vendorPrint: printable HTML escapes dynamic input and includes Testnet & zero-custody notices', () => {
  const report = buildEarningsReport([
    {
      id: UUID,
      invoiceGroup: UUID,
      status: 'released',
      completedAt: '2026-12-20T15:00:00Z',
      description: '<script>alert(1)</script> Coats',
      quantity: 2,
      customer: 'Charity & Friends',
      invoiceUsd: '120.50',
      settlementAmount: '50',
      settlementCurrency: 'XRP',
      paymentReference: null,
    },
  ], { year: 2026, product: 'VeriChar' });

  const eHtml = buildEarningsPrintHtml(report, 'rVendorAddr');
  assert.match(eHtml, /Testnet only/);
  assert.match(eHtml, /0% VeriChar fee/);
  assert.ok(eHtml.includes('$120.50'));
  assert.ok(!eHtml.toLowerCase().includes('<script>'));
  assert.ok(eHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));

  const dHtml = buildDeliveryReceiptPrintHtml({
    needId: UUID,
    deliveredAt: '2026-12-29T12:00:00Z',
    where: '<b>Dock 2</b>',
    files: [{ kind: 'invoice', sha256: 'c'.repeat(64) }],
  });
  assert.ok(!dHtml.includes('<b>Dock 2</b>'));
  assert.ok(dHtml.includes('&lt;b&gt;Dock 2&lt;/b&gt;'));

  const oHtml = buildOrderSummaryPrintHtml({
    needId: UUID,
    item: 'Coats',
    quantity: 5,
    amountLabel: '$250.00',
    charityName: 'Hope Shelter',
    vendorName: 'Acme Supply',
    stage: 'Funded',
    visualCode: 'VC-4821',
  });
  assert.match(oHtml, /VC-4821/);
  assert.ok(oHtml.includes('$250.00'));
});

test('scopeGuard & client authFor: new vendor hub routes are allowlisted for vendor only', () => {
  const vendorRoutes: [string, string][] = [
    ['GET', '/v1/vendor/analytics'],
    ['GET', '/v1/vendor/profile'],
    ['PUT', '/v1/vendor/profile'],
    ['POST', '/v1/vendor/shipments/' + UUID],
    ['POST', '/v1/vendor/shipments/' + UUID + '/verify'],
    ['POST', '/v1/vendor/shipments/' + UUID + '/delay'],
    ['GET', '/v1/deliveries/needs/' + UUID + '/candidates'],
    ['POST', '/v1/deliveries/needs/' + UUID + '/escrows'],
    ['GET', '/v1/custody/needs/' + UUID + '/release-keys'],
    ['POST', '/v1/custody/needs/' + UUID + '/release-keys'],
    ['POST', '/v1/custody/release-key-requests/' + UUID + '/finish'],
    ['GET', '/v1/custody/release-kits/' + COND + '/backup'],
  ];

  for (const [m, p] of vendorRoutes) {
    assert.doesNotThrow(() => assertCompanionRoute('vendor', m, p), 'vendor allowed ' + m + ' ' + p);
    assert.throws(() => assertCompanionRoute('donor', m, p), 'donor refused ' + m + ' ' + p);
  }
  assert.throws(() => assertCompanionRoute('charity', 'GET', '/v1/vendor/analytics'));
  assert.throws(() => assertCompanionRoute('charity', 'PUT', '/v1/vendor/profile'));
  assert.throws(() => assertCompanionRoute('charity', 'POST', '/v1/vendor/shipments/' + UUID));

  assert.equal(authFor('GET', '/v1/vendor/analytics'), 'account-session');
  assert.equal(authFor('PUT', '/v1/vendor/profile'), 'account-session');
  assert.equal(authFor('POST', '/v1/vendor/shipments/' + UUID), 'account-session');
});
