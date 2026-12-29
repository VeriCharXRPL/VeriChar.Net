'use strict';

/**
 * Fortune 500 executive suite on enterprise.html (feature/enterprise-f500-portal): executive KPIs,
 * native SVG charts with tooltips and click-to-filter drill-downs, date-range + upload-date
 * filters, batch / policy uploads with exact timestamps, universal search + detail drawer,
 * audit-trail CSV / JSON and the 1-click IRS-ready CSV (strict formula-injection escaping and a
 * CPA substantiation note), the live enterprise trail API with in-browser fallback, OFAC / IRS /
 * SAM stamps, the printable board summary, the company profile editor (https-only website), the
 * mandatory enterprise passcode + 2-step gate, and the strict per-page CSP / zero external scripts.
 * Layout (feature/enterprise-sidepanel-tabs): a sidepanel + centered single-view workspace with five
 * primary views (Overview, Analytics, Audit Trail, Uploads, Profile), a mobile header with a slide-over
 * sidepanel drawer and a horizontal tab switcher, ARIA tablist / tabpanel semantics and URL hash sync.
 *
 * The page's pure helpers live in <script id="vc-suite"> and run here in a VM, exactly as in the browser.
 */

const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { createHash } = require('node:crypto');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { repoFile } = require('./helpers/repoFile');
const security = require('../scripts/update-page-security');

const ROOT = path.join(__dirname, '..', '..');
const PAGE = fs.readFileSync(repoFile('enterprise.html'), 'utf8');
const rawBlock = (id) => { const m = new RegExp('<script id="' + id + '">([\\s\\S]*?)<\/script>').exec(PAGE); assert.ok(m, id); return m[1]; };
const block = (id) => rawBlock(id).replace(/^\n/, '');

function loadSuite() {
  const ctx = { TextEncoder, crypto: globalThis.crypto, URL };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(block('vc-core'), ctx);
  vm.runInContext(rawBlock('vc-suite'), ctx);
  return { X: ctx.VeriCharEnterpriseSuite, C: ctx.VeriCharEnterpriseCore };
}
const { X, C } = loadSuite();
const APP = rawBlock('vc-app');
const deq = (a, b, m) => assert.deepEqual(JSON.parse(JSON.stringify(a)), b, m); // VM-realm values compare structurally
const HASH_A = 'A'.repeat(64);
const HASH_B = 'B'.repeat(64);
const rec = (o) => Object.assign({ id: 'r1', created: '2026-11-02T10:00:00.000Z', status: 'locked', amount_usd: 1000, charity: 'Acme Food Bank', ein: '12-3456789', vendor: 'Fresh Co', need: 'Produce pallet', category: 'food_security', state: 'IL', rail: 'XRP', amount_xrp: 500, irs_status: 'pub78_verified', ofac_status: 'clear', sam_status: 'clear', sandbox: false }, o);
function readCsv(text) {
  const rows = []; let row = []; let cell = ''; let q = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (q) { if (ch === '"') { if (text[i + 1] === '"') { cell += '"'; i += 1; } else q = false; } else cell += ch; }
    else if (ch === '"') q = true; else if (ch === ',') { row.push(cell); cell = ''; }
    else if (ch === '\r' && text[i + 1] === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; i += 1; }
    else cell += ch;
  }
  row.push(cell); rows.push(row);
  return rows;
}

describe('enterprise suite: CSV formula-injection escaping', () => {
  it('prefixes every formula-leading cell (= + - @, tab, CR, after spaces) and keeps plain numbers', () => {
    for (const bad of ['=1+1', '+SUM(A1)', '-2+3', '@cmd', '\t=x', '\r=x', '  =HYPERLINK("http://x")', ' @SUM(A1:A9)', "=cmd|' /C calc'!A0"]) {
      const parsed = readCsv(X.csvCell(bad))[0][0];
      assert.ok(parsed.startsWith("'"), JSON.stringify(bad));
    }
    for (const ok of ['-5', '1200', '-1.25', '0', 'Acme', 'A-1']) assert.equal(readCsv(X.csvCell(ok))[0][0], ok);
    assert.equal(X.csvCell('a,"b"'), '"a,""b"""');
    assert.equal(X.csvCell(null), '');
    assert.equal(X.toCsv([{ a: '=x', b: 2 }], ['a', 'b']), "a,b\r\n'=x,2");
  });
  it('the page script uses the strict suite escaping for every download', () => {
    assert.match(APP, /const csvCell = X\.csvCell;/);
    assert.match(APP, /const toCsv = X\.toCsv;/);
    assert.doesNotMatch(APP, /const csvCell = \(v\)/);
  });
});

describe('enterprise suite: 1-click Export IRS-Ready CSV', () => {
  it('has a prominent button beside the audit-trail exports with a CPA / tax-advisor note', () => {
    assert.match(PAGE, /<button class="btn gold" type="button" id="irsCsv">Export IRS-Ready CSV<\/button>/);
    const exportsBlock = /<div class="exports"[\s\S]*?<\/div>/.exec(PAGE)[0];
    for (const id of ['auditCsv', 'auditJson', 'irsCsv', 'boardPrint']) assert.match(exportsBlock, new RegExp('id="' + id + '"'));
    const note = /<p class="cpa" id="cpaNote">([\s\S]*?)<\/p>/.exec(PAGE)[1];
    assert.match(note, /CPA or tax advisor/);
    assert.match(note, /not tax advice/);
    assert.match(note, /does not determine deductibility/);
    assert.match(APP, /\$\('#irsCsv'\)\.addEventListener\('click', irsExport\)/);
  });

  it('writes the IRS substantiation columns with escaping and the note on every row', () => {
    const rows = [
      rec({ id: 'r-rel', status: 'released', settled: '2026-11-05T12:00:00.000Z', uploaded_at: '2026-11-01T15:00:00.000Z', create_tx: HASH_A, finish_tx: HASH_B, need: '=HYPERLINK("http://evil")' }),
      rec({ id: 'r-usd', rail: 'RLUSD-bridged', amount_usd: 250, ein: '00-0000001', irs_status: 'unverified', ofac_status: null, sam_status: null, charity: '@Evil', uploaded_at: '2026-11-02T15:00:00.000Z' }),
    ];
    const csv = X.irsReadyCsv(rows, { network: 'testnet', dataset: 'Imported: q4.csv', validateEin: C.validateEin });
    const t = readCsv(csv);
    deq(t[0], ['Charity Legal Name', 'Verified EIN', 'EIN Check', '501(c)(3) Status', 'Escrow Date (UTC)', 'Release Date (UTC)', 'Upload Date (UTC)', 'OFAC Stamp', 'IRS Stamp', 'SAM Stamp', 'XRPL EscrowCreate Tx', 'XRPL EscrowFinish Tx', 'Ledger Proof URL', 'Amount', 'Currency', 'Amount (USD equiv.)', 'Purpose / Need Reference', 'Record ID', 'Network', 'Dataset', 'Substantiation Note']);
    const col = (r, name) => t[r][t[0].indexOf(name)];
    assert.equal(col(1, 'Charity Legal Name'), 'Acme Food Bank');
    assert.equal(col(1, 'Verified EIN'), '12-3456789');
    assert.equal(col(1, '501(c)(3) Status'), '501(c)(3) — listed in IRS Pub 78');
    assert.equal(col(1, 'Escrow Date (UTC)'), '2026-11-02T10:00:00.000Z');
    assert.equal(col(1, 'Release Date (UTC)'), '2026-11-05T12:00:00.000Z');
    assert.equal(col(1, 'Upload Date (UTC)'), '2026-11-01T15:00:00.000Z');
    assert.equal(col(1, 'OFAC Stamp'), 'OFAC · clear');
    assert.equal(col(1, 'IRS Stamp'), 'IRS · Pub 78 501(c)(3)');
    assert.equal(col(1, 'SAM Stamp'), 'SAM · no exclusion');
    assert.equal(col(1, 'XRPL EscrowCreate Tx'), HASH_A);
    assert.equal(col(1, 'XRPL EscrowFinish Tx'), HASH_B);
    assert.equal(col(1, 'Ledger Proof URL'), 'https://testnet.xrpl.org/transactions/' + HASH_B);
    assert.equal(col(1, 'Amount'), '500');
    assert.equal(col(1, 'Currency'), 'XRP');
    assert.equal(col(1, 'Purpose / Need Reference'), '\'=HYPERLINK("http://evil")');
    assert.equal(col(2, 'Charity Legal Name'), "'@Evil");
    assert.equal(col(2, 'Release Date (UTC)'), '');
    assert.equal(col(2, 'Currency'), 'USD equiv. (RLUSD-bridged)');
    assert.equal(col(2, 'EIN Check'), 'sandbox EIN (never issued)');
    assert.equal(col(2, 'OFAC Stamp'), 'OFAC · not screened');
    for (const r of [1, 2]) assert.equal(col(r, 'Substantiation Note'), X.CPA_NOTE);
    assert.match(X.CPA_NOTE, /CPA or tax advisor/);
    assert.match(X.CPA_NOTE, /not tax advice/);
    for (const line of t) for (const cell of line) assert.doesNotMatch(cell, /^\s*[=+@\t\r]/, cell);
  });

  it('sandbox records never get ledger links', () => {
    const csv = X.irsReadyCsv([rec({ sandbox: true, create_tx: HASH_A })], { network: 'testnet' });
    assert.match(csv, /sandbox · not on ledger/);
    assert.doesNotMatch(csv, /xrpl\.org/);
  });
});

describe('enterprise suite: live trail API contract with in-browser fallback', () => {
  it('maps portal filters onto GET /v1/enterprise/trail/search and /trail/export parameters', () => {
    deq({ ...X.trailParams({ q: 'harbor', from: '2026-01-01', to: '2026-12-12', upFrom: '2026-06-01', upTo: '' }, { limit: '200' }) },
      { q: 'harbor', created_from: '2026-01-01', created_to: '2026-12-12', uploaded_from: '2026-06-01', limit: '200' });
    deq({ ...X.trailParams({ q: '' }, { format: 'irs_csv' }) }, { format: 'irs_csv' });
    deq([...X.TRAIL_FORMATS], ['json', 'csv', 'irs_csv']);
  });
  it('adapts API trail records into portal records (status, proof, screening, ledger hashes, upload date)', () => {
    const t = {
      recordId: 'esc_1', giftCreatedAt: '2026-11-01T00:00:00.000Z', completedAt: '2026-11-04T00:00:00.000Z', uploadedAt: '2026-11-03T12:00:00.000Z',
      uploads: { charityDecidedAt: '2026-11-03T12:00:00.000Z' },
      charity: { id: 'app1', name: 'Harbor Food', legalName: 'Harbor Food Bank Inc.', ein: '12-3456789' },
      need: { id: 'n1', item: 'Produce', destinationTag: 4242 }, vendor: { name: 'Fresh Co', address: 'rVendor' },
      amount: { currency: 'XRP', drops: '25000000', xrp: '25' },
      escrow: { status: 'released', destinationTag: 4242, cancelAfterAt: '2026-12-01T00:00:00.000Z', createTxHash: HASH_A, closeTxHash: HASH_B, closeTxType: 'EscrowFinish' },
      delivery: { status: 'released_after_charity_confirmation', proofBundleHash: 'ab'.repeat(32) },
      compliance: { charity: { pub78: 'listed', irsEoBmf: 'listed_501c3', autoRevocation: 'not_revoked', ofacSdn: 'clear' }, vendor: { status: 'hit_review' } },
      proofLinks: { createTx: 'https://testnet.xrpl.org/transactions/' + HASH_A },
    };
    const r = X.fromTrail(t, 2);
    assert.equal(r.id, 'esc_1'); assert.equal(r.status, 'released'); assert.equal(r.proof_status, 'confirmed');
    assert.equal(r.charity_legal_name, 'Harbor Food Bank Inc.'); assert.equal(r.irs_status, 'pub78_verified');
    assert.equal(r.amount_xrp, 25); assert.equal(r.amount_usd, 50); assert.equal(r.destination_tag, 4242);
    assert.equal(r.finish_tx, HASH_B); assert.equal(r.cancel_tx, null); assert.equal(r.uploaded_at, '2026-11-03T12:00:00.000Z');
    deq(X.compliance(r).map((c) => c.state), ['pass', 'pass', 'review']);
    const refunded = X.fromTrail({ ...t, escrow: { ...t.escrow, status: 'refunded', closeTxType: 'EscrowCancel' }, delivery: { status: 'refunded_to_donor' }, compliance: {} }, 2);
    assert.equal(refunded.status, 'canceled'); assert.equal(refunded.cancel_tx, HASH_B); assert.equal(X.lifecycle(refunded), 'refunded');
    const pending = X.fromTrail({ ...t, escrow: { ...t.escrow, status: 'funded', closeTxHash: null, closeTxType: null }, delivery: { status: 'awaiting_charity_confirmation' } }, 2);
    assert.equal(X.lifecycle(pending), 'pending');
  });
  it('calls the trail endpoints with the enterprise session header and falls back to in-browser search / export', () => {
    assert.match(APP, /credentials: 'include', headers: \{ accept: accept \|\| 'application\/json' \}/);
    assert.match(APP, /fetchTrail\('\/v1\/enterprise\/trail\/export', \{ format: 'json' \}\)/);
    assert.match(APP, /fetchTrail\('\/v1\/enterprise\/trail\/search', X\.trailParams\(S\.g, \{ limit: '200' \}\)\)/);
    assert.match(APP, /if \(await serverExport\('irs_csv'\)\) return;/);
    assert.match(APP, /if \(await serverExport\(kind === 'csv' \? 'csv' : 'json'\)\) return;/);
    assert.match(APP, /r\.status === 404 \? 'is not on this API build yet'/);
    assert.match(APP, /exported from this browser instead/);
    assert.match(APP, /searching in this browser instead/);
    assert.match(APP, /charts stay empty and nothing is invented/);
  });
});

describe('enterprise suite: audit-ready trail and ledger links', () => {
  it('explorer links follow NETWORK and are never Mainnet', () => {
    assert.equal(X.explorerTxUrl('testnet', HASH_A), 'https://testnet.xrpl.org/transactions/' + HASH_A);
    assert.equal(X.explorerTxUrl('devnet', HASH_A), 'https://devnet.xrpl.org/transactions/' + HASH_A);
    assert.equal(X.explorerBase('mainnet'), 'https://testnet.xrpl.org');
    assert.equal(X.explorerTxUrl('testnet', 'not-a-hash'), null);
    assert.doesNotMatch(PAGE, /livenet\.xrpl\.org|\/\/xrpl\.org\/transactions|xrpscan\.com|bithomp\.com/);
    assert.doesNotMatch(APP, /testnet\.xrpl\.org/, 'the app builds explorer links only through the suite');
    assert.match(PAGE, /<meta name="verichar-network" content="testnet">/);
  });
  it('audit rows carry lifecycle, proof status, compliance stamps, upload time and ledger URLs', () => {
    const [r] = X.auditRows([rec({ status: 'released', create_tx: HASH_A, finish_tx: HASH_B, uploaded_at: '2026-11-01T15:00:00.000Z', upload_batch: 'b1', destination_tag: 77 })], 'testnet');
    assert.equal(r.lifecycle, 'settled'); assert.equal(r.proof_status, 'confirmed'); assert.equal(r.ofac_stamp, 'OFAC · clear');
    assert.equal(r.finish_tx_url, 'https://testnet.xrpl.org/transactions/' + HASH_B);
    for (const c of ['uploaded_at', 'upload_batch', 'destination_tag', 'cancel_after', 'condition_hash', 'ofac_stamp', 'irs_stamp', 'sam_stamp', 'create_tx_url', 'finish_tx_url', 'network']) assert.ok(X.AUDIT_COLS.includes(c), c);
    assert.match(APP, /trail: 'verichar\/enterprise-audit-trail\/v1'/);
    assert.match(APP, /lines_hash: C\.hashCanonical\(lines\)/);
    assert.match(APP, /platform_fee_on_giving_pct: 0/);
  });
});

describe('enterprise suite: lifecycle, compliance and institutional metrics', () => {
  const set = [
    rec({ id: 'a', status: 'released', created: '2026-10-01T00:00:00.000Z', settled: '2026-10-03T00:00:00.000Z', amount_usd: 600, upload_batch: 'b1', uploaded_at: '2026-09-30T15:00:00.000Z' }),
    rec({ id: 'b', status: 'released', created: '2026-10-02T00:00:00.000Z', settled: '2026-10-06T00:00:00.000Z', amount_usd: 200, upload_batch: 'b1', uploaded_at: '2026-09-30T15:00:00.000Z' }),
    rec({ id: 'c', status: 'locked', proof_status: 'submitted', amount_usd: 100, upload_batch: 'b2', uploaded_at: '2026-11-01T15:00:00.000Z' }),
    rec({ id: 'd', status: 'locked', amount_usd: 50, upload_batch: 'b2', uploaded_at: '2026-11-01T15:00:00.000Z', irs_status: 'unverified' }),
    rec({ id: 'e', status: 'canceled', amount_usd: 50, upload_batch: 'b2', uploaded_at: '2026-11-01T15:00:00.000Z', sam_status: 'excluded' }),
  ];
  it('maps every escrow to one of four executive stages', () => {
    deq(set.map((r) => X.lifecycle(r)), ['settled', 'settled', 'pending', 'active', 'refunded']);
    const s = X.lifecycleSummary(set);
    deq(s.map((x) => x.key), ['settled', 'active', 'pending', 'refunded']);
    assert.equal(s[0].usd, 800);
    assert.equal(Math.round(s.reduce((t, x) => t + x.pct, 0)), 100);
  });
  it('stamps OFAC / IRS / SAM per record and computes screening pass rates', () => {
    deq(X.compliance(set[0]).map((c) => c.state), ['pass', 'pass', 'pass']);
    assert.equal(X.compliance(set[3])[1].text, 'IRS · unverified');
    assert.equal(X.compliance(set[4])[2].state, 'fail');
    assert.equal(X.compliance(rec({ irs_status: 'revoked', ofac_status: 'match' }))[0].state, 'fail');
    const rates = X.screeningRates(set);
    deq(rates.map((r) => r.agency), ['OFAC', 'IRS', 'SAM']);
    assert.equal(rates[0].pct, 100); assert.equal(rates[1].review, 1); assert.equal(rates[2].fail, 1);
  });
  it('computes time-to-release, verification rate and batch comparisons', () => {
    const t = X.timeToRelease(set);
    assert.equal(t.n, 2); assert.equal(t.avgHours, 72); assert.equal(t.medianHours, 72);
    const v = X.verificationRate(set);
    assert.equal(v.decided, 3); assert.equal(v.verified, 2);
    const b = X.batchComparison(set);
    deq(b.map((x) => x.batch), ['b1', 'b2']);
    assert.equal(b[0].usd, 800); assert.equal(b[0].verification_pct, 100); assert.equal(b[1].count, 3);
  });
  it('builds volume buckets (weekly for short ranges, monthly for long) and allocation with All other', () => {
    assert.equal(X.volumeSeries(set.slice(0, 2)).unit, 'week');
    const vs = X.volumeSeries([rec({ created: '2026-01-10T00:00:00.000Z' }), rec({ created: '2026-11-10T00:00:00.000Z', status: 'released' })]);
    assert.equal(vs.unit, 'month'); assert.equal(vs.buckets.length, 11); assert.equal(vs.buckets[10].released, 1000);
    const a = X.allocation(Array.from({ length: 10 }, (_, i) => rec({ charity: 'C' + i, amount_usd: 10 + i })), (r) => r.charity, 6);
    assert.equal(a.rows.length, 7); assert.equal(a.rows[6].other, true);
    assert.equal(Math.round(a.rows.reduce((t, r) => t + r.pct, 0)), 100);
    assert.match(X.arcPath(110, 110, 62, 100, 0, Math.PI), /^M[\d. ]+A100 100 0 0 1 [\d. ]+L[\d. ]+A62 62 0 0 0 [\d. ]+Z$/);
  });
});

describe('enterprise suite: universal search, date range and upload-date filters', () => {
  const recs = [
    rec({ id: 'esc-1', status: 'released', amount_usd: 5200, charity: 'Harbor Food Bank', ein: '12-3456789', create_tx: HASH_A, uploaded_at: '2026-11-01T15:00:00.000Z', created: '2026-11-03T00:00:00.000Z' }),
    rec({ id: 'esc-2', status: 'locked', proof_status: 'submitted', amount_usd: 300, charity: 'Riverside Shelter', ein: '98-7654321', vendor: 'MedLine', uploaded_at: '2026-06-01T15:00:00.000Z', created: '2026-06-04T00:00:00.000Z' }),
    rec({ id: 'esc-3', status: 'canceled', amount_usd: 900, charity: 'Harbor Youth', ein: '', vendor: 'Kennel Works', created: '2026-02-01T00:00:00.000Z' }),
  ];
  const q = (s) => recs.filter((r) => X.matchRecord(r, X.parseQuery(s), { food_security: 'Food security' })).map((r) => r.id);
  it('searches charities, EINs, vendors, IDs, tx hashes, proof status, upload dates and amounts', () => {
    deq(q('harbor'), ['esc-1', 'esc-3']);
    deq(q('123456789'), ['esc-1']);
    deq(q('ein:98-7654321'), ['esc-2']);
    deq(q('vendor:medline'), ['esc-2']);
    deq(q('esc-3'), ['esc-3']);
    deq(q('tx:' + HASH_A.slice(0, 10).toLowerCase()), ['esc-1']);
    deq(q('proof:submitted'), ['esc-2']);
    deq(q('uploaded:2026-06'), ['esc-2']);
    deq(q('amount>1000'), ['esc-1']);
    deq(q('amount<=900 harbor'), ['esc-3']);
    deq(q('status:released charity:"harbor food"'), ['esc-1']);
    deq(q('stage:refunded'), ['esc-3']);
    deq(q('$5,200'), ['esc-1']);
    deq(q(''), ['esc-1', 'esc-2', 'esc-3']);
  });
  it('filters by escrow date range, upload-date range and lifecycle stage', () => {
    const f = (g) => X.applyFilters(recs, Object.assign({ q: '', from: '', to: '', upFrom: '', upTo: '', stage: '' }, g)).map((r) => r.id);
    deq(f({ from: '2026-06-01', to: '2026-11-30' }), ['esc-1', 'esc-2']);
    deq(f({ upFrom: '2026-10-01' }), ['esc-1']);
    deq(f({ upTo: '2026-07-01' }), ['esc-2']);
    deq(f({ stage: 'pending' }), ['esc-2']);
  });
  it('date presets: 30D, 90D, YTD, All', () => {
    const now = Date.UTC(2026, 11, 12, 7);
    deq({ ...X.presetRange('30d', now) }, { from: '2026-11-13', to: '2026-12-12' });
    deq({ ...X.presetRange('90d', now) }, { from: '2026-09-14', to: '2026-12-12' });
    deq({ ...X.presetRange('ytd', now) }, { from: '2026-01-01', to: '2026-12-12' });
    deq({ ...X.presetRange('all', now) }, { from: '', to: '' });
    for (const p of ['30d', '90d', 'ytd', 'all']) assert.match(PAGE, new RegExp('data-preset="' + p + '"'));
  });
  it('page has the search bar, date and upload-date inputs, filter pills and the drill-down drawer', () => {
    assert.match(PAGE, /<input id="gq" type="search" role="searchbox" aria-describedby="gqHint"/);
    for (const id of ['gFrom', 'gTo', 'gUpFrom', 'gUpTo']) assert.match(PAGE, new RegExp('<input type="date" id="' + id + '">'));
    assert.match(PAGE, /<select id="gStage">/);
    assert.match(PAGE, /<div class="pills" id="gPills" aria-live="polite">/);
    assert.match(PAGE, /<aside id="drawer" role="dialog" aria-modal="true"/);
    for (const s of ['Escrow terms', 'Gift tag (DestinationTag)', 'Refund date (CancelAfter)', 'Charity &amp; vendor verification', 'Delivery proof', 'XRPL ledger proof', "'Uploaded'", 'badges(r)']) assert.ok(APP.includes(s), s);
    assert.match(APP, /data-unfilter="all">Reset all filters/);
  });
});

describe('enterprise suite: native SVG charts with tooltips and click-to-filter drill-downs', () => {
  it('renders giving velocity, allocation, lifecycle, screening and upload-batch charts in first-party SVG', () => {
    for (const id of ['chVolume', 'chAlloc', 'chLife', 'chScreen', 'chBatch', 'kpis2']) assert.match(PAGE, new RegExp('id="' + id + '"'));
    for (const fn of ['renderVolume', 'renderAlloc', 'renderLife', 'renderScreen', 'renderBatches', 'renderExecKpis']) assert.match(APP, new RegExp('function ' + fn + '\\('));
    for (const k of ['Avg time-to-release', 'Delivery verification rate', 'Screening pass']) assert.ok(APP.includes(k), k);
    assert.match(PAGE, /data-alloc="category"[\s\S]*data-alloc="state"[\s\S]*data-alloc="charity"/);
  });
  it('chart marks have hover/focus tooltips; drill-down marks are keyboard operable and show a reset pill', () => {
    assert.match(PAGE, /<div class="vtip" id="vtip" role="tooltip" aria-hidden="true"><\/div>/);
    assert.ok(APP.includes('data-drill="${esc(key)}" data-value="${esc(value)}" data-label="${esc(label)}" role="button" tabindex="0"'));
    assert.match(APP, /document\.addEventListener\('focusin'/);
    assert.match(APP, /document\.addEventListener\('mouseover'/);
    assert.match(APP, /e\.key === 'Enter' \|\| e\.key === ' '/);
    assert.doesNotMatch(APP, /<title>/);
    assert.ok(APP.includes('data-unfilter="${p.id}"'));
    for (const d of ["drillAttrs('period'", "drillAttrs('batch'", "drillAttrs('screen'", 'drillAttrs(dim', 'data-drill="stage"']) assert.ok(APP.includes(d), d);
  });
});

describe('enterprise suite: batch / policy uploads with exact upload timestamps', () => {
  it('detects batches vs policies and validates rows', () => {
    assert.equal(X.detectUploadKind('{"policy_name":"x","caps":{}}'), 'policy');
    assert.equal(X.detectUploadKind('{"records":[]}'), 'batch');
    assert.equal(X.detectUploadKind('id,amount\n1,2'), 'batch');
    assert.equal(X.detectUploadKind('{not json'), 'invalid');
    assert.equal(X.detectUploadKind('  '), 'empty');
    const issues = X.validateBatchRecords([rec({}), rec({ amount_usd: -5, charity: '', ein: '', created: null }), rec({ ein: '123' })], C.validateEin);
    deq(issues.map((i) => i.row + ':' + i.field), ['2:amount_usd', '2:charity', '2:created', '3:ein']);
  });
  it('stamps ISO and local upload times and keeps an existing upload date', () => {
    const s = X.uploadStamp(Date.UTC(2026, 11, 12, 7, 28, 41), 'America/Chicago');
    assert.equal(s.iso, '2026-12-12T07:28:41.000Z');
    assert.match(s.local, /Dec 12, 2026, 1:28:41\s?AM CST/);
    const out = X.stampRecords([rec({}), rec({ uploaded_at: '2026-01-01T00:00:00.000Z' })], s.iso, 'upl-1');
    assert.equal(out[0].uploaded_at, s.iso); assert.equal(out[0].upload_batch, 'upl-1');
    assert.equal(out[1].uploaded_at, '2026-01-01T00:00:00.000Z');
  });
  it('page offers the upload UI, keeps metadata-only history, and confirms policies against the existing endpoint', () => {
    assert.match(PAGE, /data-tab="uploads"/);
    assert.match(PAGE, /<input class="sr" type="file" id="upFile" accept="\.json,\.csv,application\/json,text\/csv">/);
    assert.match(PAGE, /<th scope="col">Uploaded \(local\)<\/th><th scope="col">Uploaded \(ISO, UTC\)<\/th>/);
    assert.match(APP, /const UP_KEY = 'vc-ent-uploads\.v1';/);
    assert.match(APP, /fetchJson\('\/v1\/enterprise\/policy\/validate', \{ method: 'POST'/);
    assert.match(APP, /C\.validatePolicy\(raw\)/);
    assert.match(APP, /sha256: C\.sha256\(text\)/);
  });
});

describe('enterprise suite: company profile editor (https-only website)', () => {
  it('accepts only public https URLs', () => {
    for (const bad of ['javascript:alert(1)', 'JAVASCRIPT:alert(1)', ' javascript:alert(1)', 'data:text/html,<script>', 'http://acme.com', 'https://user:pw@acme.com', 'https://127.0.0.1/', 'https://localhost/', 'https://acme.com/a b', 'vbscript:x', '//acme.com', 'https://acme.com\u0000.evil']) {
      assert.equal(X.safeHttpsUrl(bad).ok, false, bad);
    }
    deq({ ...X.safeHttpsUrl('https://acme.example.com/giving') }, { ok: true, value: 'https://acme.example.com/giving' });
    deq({ ...X.safeHttpsUrl('') }, { ok: true, value: '' });
  });
  it('validates the profile and limits field lengths', () => {
    const ok = X.validateProfile({ company_name: ' Acme Corp ', website: 'https://acme.com', bio: 'We fund food banks.', contact_email: 'giving@acme.com', visibility: 'public' });
    assert.equal(ok.valid, true); assert.equal(ok.profile.company_name, 'Acme Corp'); assert.equal(ok.profile.website, 'https://acme.com/'); assert.equal(ok.profile.visibility, 'public');
    const bad = X.validateProfile({ company_name: '', website: 'javascript:alert(1)', contact_email: 'nope', bio: 'x'.repeat(1201), visibility: 'everyone' });
    assert.equal(bad.valid, false);
    deq(bad.errors.map((e) => e.field).sort(), ['bio', 'company_name', 'contact_email', 'website']);
    assert.equal(bad.profile.visibility, 'partners');
  });
  it('page has the inline editor with field errors, live preview and honest save feedback', () => {
    assert.match(PAGE, /data-tab="profile"/);
    assert.match(PAGE, /<input name="website" type="url" inputmode="url"/);
    assert.match(PAGE, /<div id="profileMsg" role="status" aria-live="polite">/);
    assert.match(APP, /rel="noopener noreferrer nofollow"/);
    assert.match(APP, /X\.safeHttpsUrl\(p\.website\)/);
    assert.match(APP, /there is no enterprise profile API yet, so nothing is sent to VeriChar/);
  });
});

describe('enterprise suite: printable board summary', () => {
  it('has a one-click print action and a print stylesheet that shows only the board summary', () => {
    assert.match(PAGE, /<button class="btn" type="button" id="boardPrint">Print board summary<\/button>/);
    assert.match(PAGE, /<section id="boardSummary" aria-label="Board summary \(print\)"><\/section>/);
    assert.match(PAGE, /@media print\{[\s\S]*body>\*:not\(#boardSummary\)\{display:none!important\}[\s\S]*#boardSummary\{display:block!important/);
    assert.match(APP, /\$\('#boardPrint'\)\.addEventListener\('click', \(\) => \{ renderBoard\(\); window\.print\(\); \}\)/);
    assert.match(APP, /window\.addEventListener\('beforeprint', renderBoard\)/);
    for (const s of ['Escrow lifecycle', 'Allocation by cause', 'Screening', 'Upload batches', 'Mainnet grants disabled', '0% platform fee on giving', 'X.CPA_NOTE']) assert.ok(APP.includes(s), s);
  });
});

describe('enterprise suite: mandatory gate, Plan v8 wording, CSP and zero CDNs', () => {
  it('keeps the enterprise passcode + 2-step session gate intact and shows its status', () => {
    assert.match(APP, /sessionStorage\.getItem\('verichar\.accountSession\.v1'\)/);
    assert.match(APP, /credentials: 'include'/);
    assert.match(APP, /'x-verichar-csrf': '1'/);
    assert.match(APP, /const ACCOUNT_GATE = \{ account_security_required: 1, second_factor_required: 1, account_mismatch: 1 \};/);
    assert.match(PAGE, /<a class="health" id="sess" href="\/account"/);
    assert.match(APP, /function renderSession\(\)/);
  });
  it('uses Plan v8 own-oracle wording and keeps zero-custody / 0% fee claims', () => {
    for (const f of ['enterprise.html', 'index.html']) assert.doesNotMatch(fs.readFileSync(repoFile(f), 'utf8'), /two registered delivery oracles|dual oracle/i, f);
    assert.match(PAGE, /own oracle, Plan v8/);
    assert.match(fs.readFileSync(repoFile('index.html'), 'utf8'), /release needs no third-party oracle/);
    assert.match(PAGE, /Tier 1 · enterprise vendor proof/);
    assert.match(PAGE, /VeriChar custody · none/);
    assert.match(PAGE, /0% fee on giving/);
    assert.doesNotMatch(PAGE, /pool refill/i);
  });
  it('has no inline event handlers, javascript: URLs, external scripts, or eval', () => {
    assert.doesNotMatch(PAGE, /\son[a-z]+\s*=\s*["']/i);
    assert.doesNotMatch(PAGE, /href=["']\s*javascript:/i);
    assert.deepEqual([...PAGE.matchAll(/<script[^>]*\bsrc=["']([^"']+)/g)].map((m) => m[1]), ['/assets/verichar-pq.js', '/assets/verichar-release-kit.js', '/assets/verichar-key-vault.js', '/assets/verichar-xaman-watch.js'], 'only the first-party release-kit, post-quantum, and key-vault files');
    assert.doesNotMatch(PAGE, /\beval\(|new Function\(/);
    assert.doesNotMatch(PAGE, /cdn\.|unpkg|jsdelivr|cdnjs|chart\.js|highcharts/i);
  });
  it('per-page CSP pins every inline script (including vc-suite) with no unsafe-inline for scripts, and is up to date', () => {
    deq(security.run({ check: true }), []);
    const yaml = fs.readFileSync(path.join(ROOT, 'render.yaml'), 'utf8');
    const m = /- path: \/enterprise\n\s+name: Content-Security-Policy\n\s+value: "([^"]+)"/.exec(yaml);
    assert.ok(m, 'enterprise CSP present');
    const scriptSrc = m[1].split('; ').find((d) => d.startsWith('script-src '));
    assert.doesNotMatch(scriptSrc, /unsafe-inline|unsafe-eval|https?:/);
    assert.match(m[1], /script-src-attr 'none'/);
    const suiteHash = "'sha256-" + createHash('sha256').update(rawBlock('vc-suite'), 'utf8').digest('base64') + "'";
    assert.ok(scriptSrc.includes(suiteHash), 'vc-suite hash pinned');
    for (const hsh of security.inlineScriptHashes(PAGE)) assert.ok(scriptSrc.includes(hsh));
    assert.match(m[1], /connect-src 'self' https:\/\/api\.verichar\.net/);
    const pp = /- path: \/enterprise\n\s+name: Permissions-Policy\n\s+value: "([^"]+)"/.exec(yaml)[1];
    assert.match(pp, /camera=\(\), geolocation=\(\)/);
  });
});

describe('enterprise suite: sidepanel + centered single-view layout (no long scrolling)', () => {
  const PRIMARY = ['overview', 'analytics', 'audit', 'uploads', 'profile'];
  const TOOLS = ['fund', 'rules', 'chooser', 'irs', 'method'];
  const tag = (re) => { const m = re.exec(PAGE); assert.ok(m, String(re)); return m[0]; };
  const sideList = tag(/<div class="snav" role="tablist" aria-orientation="vertical" aria-label="Portal views" id="snav">[\s\S]*?\n <\/div>/);
  const mobileList = tag(/<div class="mtabs" role="tablist" aria-label="Portal views" id="mtabs">[\s\S]*?\n <\/div>/);
  const tabsIn = (html) => [...html.matchAll(/<button role="tab" type="button" id="([a-z-]+)" data-tab="([a-z]+)" aria-controls="tab-([a-z]+)" aria-selected="(true|false)" tabindex="(0|-1)">/g)];

  it('sidepanel has the five primary views in order, then the program and compliance tools', () => {
    const t = tabsIn(sideList);
    deq(t.map((m) => m[2]), PRIMARY.concat(TOOLS));
    for (const m of t) { assert.equal(m[1], 't-' + m[2]); assert.equal(m[3], m[2]); }
    deq(t.map((m) => m[4]), ['true'].concat(Array(9).fill('false')));
    deq(t.map((m) => m[5]), ['0'].concat(Array(9).fill('-1')), 'roving tabindex');
    for (const l of ['Overview', 'Analytics', 'Audit Trail', 'Uploads', 'Profile']) assert.match(sideList, new RegExp('<span class="tl">' + l + '</span>'));
    assert.match(sideList, /<div class="snavsep" role="presentation" aria-hidden="true">Programs &amp; compliance<\/div>/);
    assert.match(sideList, /id="nbAudit" aria-hidden="true"/);
    assert.match(sideList, /id="nbUploads" aria-hidden="true"/);
  });
  it('mobile header has a menu button, a mode pill and a horizontal switcher for the five primary views', () => {
    assert.match(PAGE, /<header class="mhead" id="mhead">\n <button class="iconbtn" type="button" id="navOpen" aria-label="Open navigation" aria-controls="side" aria-expanded="false">/);
    assert.match(PAGE, /<span class="mpill" id="mMode">/);
    deq(tabsIn(mobileList).map((m) => m[2]), PRIMARY);
    for (const m of tabsIn(mobileList)) assert.equal(m[1], 'mt-' + m[2]);
    assert.match(PAGE, /<button class="more" type="button" id="navMore" aria-label="All views and settings" aria-controls="side" aria-expanded="false">/);
    assert.match(PAGE, /<div class="navscrim" id="navScrim" hidden><\/div>/);
    assert.match(PAGE, /<button class="iconbtn" type="button" id="navClose" aria-label="Close navigation">/);
  });
  it('every view is a labelled tabpanel and only Overview is visible on load', () => {
    for (const k of PRIMARY.concat(TOOLS)) {
      const m = new RegExp('<section class="tab" id="tab-' + k + '" role="tabpanel" aria-labelledby="t-' + k + '" tabindex="-1"( hidden)?>').exec(PAGE);
      assert.ok(m, k);
      assert.equal(Boolean(m[1]), k !== 'overview', k + ' hidden state');
    }
    assert.equal([...PAGE.matchAll(/<section class="tab" /g)].length, 10);
    assert.doesNotMatch(PAGE, /id="tab-explorer" role="tabpanel"/, 'the explorer is folded into the Audit Trail view');
    assert.doesNotMatch(PAGE, /<nav class="tabs"|<header class="top"|class="hero"/, 'no stacked hero + top-tab layout');
  });
  it('mode, network, health and session status sit in the sidepanel footer', () => {
    const foot = tag(/<div class="sidefoot">[\s\S]*?<\/aside>/);
    for (const s of ['data-mode="live"', 'data-mode="sandbox"', 'data-mode="import"', 'XRPL Testnet', 'Mainnet off', 'id="health"', 'id="sess" href="/account"', 'href="/index.html"']) assert.ok(foot.includes(s), s);
  });
  it('places each Wave 2 feature in its view', () => {
    const view = (k) => { const a = PAGE.indexOf('<section class="tab" id="tab-' + k + '"'); const next = PAGE.indexOf('<section class="tab" ', a + 10); return PAGE.slice(a, next < 0 ? PAGE.indexOf('</main>') : next); };
    const ov = view('overview'); const an = view('analytics'); const au = view('audit'); const up = view('uploads'); const pr = view('profile');
    for (const id of ['kpis', 'compSnap', 'irsCsv', 'auditCsv', 'auditJson', 'boardPrint', 'cpaNote', 'oBanner', 'guards']) assert.match(ov, new RegExp('id="' + id + '"'), 'overview ' + id);
    for (const id of ['kpis2', 'aBanner', 'chVolume', 'chAlloc', 'chLife', 'chScreen', 'chBatch', 'chMoney', 'chTime', 'chDist', 'assump']) assert.match(an, new RegExp('id="' + id + '"'), 'analytics ' + id);
    for (const id of ['gq', 'gqHint', 'presets', 'gFrom', 'gTo', 'gUpFrom', 'gUpTo', 'gStage', 'gPills', 'gResults', 'xWrap', 'xBody', 'xCols']) assert.match(au, new RegExp('id="' + id + '"'), 'audit ' + id);
    for (const id of ['upFile', 'upDrop', 'upRows', 'upTemplate', 'importPanel']) assert.match(up, new RegExp('id="' + id + '"'), 'uploads ' + id);
    for (const n of ['company_name', 'tagline', 'website', 'contact_email', 'headquarters', 'giving_focus', 'bio', 'visibility']) assert.match(pr, new RegExp('name="' + n + '"'), 'profile ' + n);
    assert.match(pr, /id="bioCount"/);
    for (const k of ['status:', 'stage:', 'charity:', 'vendor:', 'ein:', 'tx:', 'proof:', 'uploaded:']) assert.ok(au.includes('<code>' + k), k);
  });
  it('switches views with ARIA state, roving focus, arrow / Home / End keys and URL hash sync', () => {
    assert.match(APP, /\$\$\('\[role="tab"\]\[data-tab\]'\)\.forEach\(\(x\) => \{ const on = x\.dataset\.tab === key; x\.setAttribute\('aria-selected', String\(on\)\); x\.tabIndex = on \? 0 : -1; \}\);/);
    assert.match(APP, /\$\$\('section\.tab'\)\.forEach\(\(s\) => \{ const on = s === panel; s\.hidden = !on; s\.setAttribute\('aria-hidden', String\(!on\)\); \}\);/);
    assert.match(APP, /history\.replaceState\(null, '', `#\$\{key\}`\)/);
    assert.match(APP, /window\.addEventListener\('hashchange'/);
    for (const k of ["'ArrowDown'", "'ArrowUp'", "'ArrowLeft'", "'ArrowRight'", "e.key === 'Home'", "e.key === 'End'"]) assert.ok(APP.includes(k), k);
    assert.match(APP, /const TAB_ALIAS = \{ explorer: 'audit'/);
    assert.match(APP, /selectTab\(location\.hash\.slice\(1\) \|\| 'overview'/);
  });
  it('mobile drawer opens and closes cleanly: backdrop, Escape, close button, focus trap and focus return', () => {
    for (const s of ['function openNav(', 'function closeNav(', "$('#navOpen').addEventListener('click'", "$('#navMore').addEventListener('click'", "$('#navClose').addEventListener('click', () => closeNav())", "$('#navScrim').addEventListener('click', () => closeNav())", "sd.setAttribute('aria-modal', 'true')", "document.body.classList.add('navlock')", "if ($('#drawer').classList.contains('open')) closeDrawer(); else closeNav();", 'navReturn.focus()']) assert.ok(APP.includes(s), s);
    assert.match(PAGE, /\.side\{position:fixed;top:0;left:0;bottom:0;z-index:60;[^}]*transform:translateX\(-105%\);visibility:hidden;/);
    assert.match(PAGE, /\.side\.open\{transform:none;visibility:visible;/);
  });
  it('mobile CSS keeps one centered column, 44px touch targets and a card ledger that never overflows', () => {
    const mob = tag(/@media \(max-width:960px\)\{[\s\S]*?\n\}/);
    for (const s of ['.app{display:block}', '.mhead{display:flex;position:sticky', '.mtabs{display:flex;gap:6px;overflow-x:auto', '.mtabs [role=tab]{flex:none;min-height:44px', 'button.btn,a.btn,label.btn,button.btn.sm{min-height:44px}', '.ledger thead{display:none}', '.ledger td::before{content:attr(data-label)', '.vhead{margin-bottom:16px;padding-bottom:14px;text-align:center', '.main{max-width:680px']) assert.ok(mob.includes(s), s);
    assert.match(PAGE, /\.main\{min-width:0;width:100%;max-width:1100px;margin:0 auto;/);
    assert.match(PAGE, /\.app\{display:grid;grid-template-columns:244px minmax\(0,1fr\)/);
    assert.match(APP, /data-label="Compliance">\$\{badges\(r\)\}/);
  });
  it('Analytics and Overview show the active drill-down filter with reset and a jump to the Audit Trail', () => {
    assert.ok(APP.includes('data-goto-tab="audit">View matching records in Audit Trail →</button>'));
    assert.ok(APP.includes("['#oBanner', '#aBanner'].forEach"));
    assert.ok(APP.includes('<button class="btn sm" type="button" data-unfilter="all">Reset filters</button>'));
    assert.match(APP, /selectTab\(gt\.dataset\.gotoTab, \{ focus: true \}\)/);
  });
  it('the audit ledger pages through every record in view and exports from the same view', () => {
    assert.match(APP, /function renderResults\(\) \{\n    const box = \$\('#gResults'\); const v = V\(\); const per = 12;/);
    assert.ok(APP.includes('data-lpage="-1"') && APP.includes('data-lpage="1"'));
    assert.ok(APP.includes("if (ex.dataset.export === 'irs') irsExport(); else auditExport(ex.dataset.export);"));
  });
  it('the compliance health snapshot summarises OFAC / IRS / SAM for the records in view', () => {
    assert.match(APP, /function renderCompSnap\(\) \{/);
    assert.match(APP, /function renderOverview\(\) \{ renderLiveNet\(\); renderKpis\(\); renderCompSnap\(\);/);
    assert.ok(APP.includes('All three checks passed'));
  });
  it('print still renders only the board summary whichever view is active', () => {
    assert.match(PAGE, /<\/main>\n<\/div>\n\n<div id="scrim"><\/div>/);
    assert.match(PAGE, /<section id="boardSummary" aria-label="Board summary \(print\)"><\/section>/);
    const body = PAGE.slice(PAGE.indexOf('<body>'));
    assert.ok(body.indexOf('<section id="boardSummary"') > body.indexOf('</main>'), 'board summary is a direct child of body');
  });
});
