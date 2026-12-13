'use strict';

/** Phase 2 care vouchers: pure units (careGuard, careVouchers, careScreening, the care screening gate). */

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const xrpl = require('xrpl');
const guard = require('../src/careGuard');
const care = require('../src/careVouchers');
const scr = require('../src/careScreening');
const { createCareScreeningGate } = require('../src/screeningGate');
const { DATASET_KEYS } = require('../src/registryDatasets');
const { parseArgs } = require('../src/runLeieSync');

const KEY = Buffer.alloc(32, 7);
const MIGRATION = fs.readFileSync(path.join(__dirname, '..', 'migrations', '017_medical_care_vouchers.sql'), 'utf8');

describe('careGuard: layer 1 PHI rejection', () => {
  it('uses byte-for-byte the same key pattern as migration 017 (layer 2)', () => {
    const m = /verichar_phi_key_pattern\(\) RETURNS TEXT\s+LANGUAGE sql IMMUTABLE AS \$fn\$\s+SELECT '([^']+)'::TEXT/.exec(MIGRATION);
    assert.ok(m, 'pattern found in the migration');
    assert.equal(m[1], guard.PHI_KEY_PATTERN);
  });

  it('flags PHI keys in any spelling and never the XRPL fields the proof path needs', () => {
    for (const k of ['patient_name', 'PatientName', 'Date-Of-Birth', 'dob', 'SSN', 'mrn', 'diagnosis_code', 'icd10', 'cpt', 'insurance_id',
      'memberId', 'notes', 'visit_date', 'appointmentTime', 'latitude', 'gps', 'address', 'zip', 'email', 'phone', 'photo_url', 'tooth_number',
      'medical_condition', 'conditions', 'beneficiary', 'client_id', 'first_name', 'name']) assert.ok(guard.isPhiKey(k), k);
    for (const k of ['condition', 'evidence_hashes', 'vendor_address', 'receiver_address', 'escrow_owner', 'displayName', 'legalName', 'npi',
      'voucherId', 'code', 'commitment', 'serviceCategory', 'serviceState', 'signature', 'public_key', 'publicKeyJwk', 'mlKemPublicKey']) assert.ok(!guard.isPhiKey(k), k);
    for (const k of ['attachment', 'file', 'upload_id', 'exif', 'coordinates', 'base64Data', 'mimeType']) assert.ok(guard.isUploadKey(k), k);
  });

  it('scans nested objects and arrays and the query string; reports paths, never values', () => {
    assert.throws(() => guard.assertNoPhi({ a: [{ b: { patientDob: '2010-01-01' } }] }), (e) => e.code === 'phi_field_forbidden' && e.paths[0] === 'a[0].b.patientDob' && !JSON.stringify(e).includes('2010'));
    assert.throws(() => guard.assertNoPhi({}, new URLSearchParams('name=x')), (e) => e.code === 'phi_field_forbidden');
    assert.throws(() => guard.assertNoPhi({ files: [] }), (e) => e.code === 'upload_field_forbidden');
    let deep = {}; const root = deep; for (let i = 0; i < 40; i += 1) { deep.x = {}; deep = deep.x; }
    assert.throws(() => guard.assertNoPhi(root), (e) => e.code === 'invalid_json_depth');
    assert.doesNotThrow(() => guard.assertNoPhi({ vouchers: [{ voucherId: 'x', code: 'y' }] }));
  });

  it('refuses non-JSON bodies on medical routes (uploads, photos, multipart)', () => {
    const req = (type, method = 'POST', length = '10') => ({ method, headers: { 'content-type': type, 'content-length': length } });
    assert.doesNotThrow(() => guard.assertJsonOnly(req('application/json; charset=utf-8')));
    for (const t of ['multipart/form-data; boundary=x', 'image/jpeg', 'application/octet-stream', 'application/x-www-form-urlencoded', 'text/plain']) {
      assert.throws(() => guard.assertJsonOnly(req(t)), (e) => e.code === 'uploads_forbidden' && e.status === 415, t);
    }
    assert.doesNotThrow(() => guard.assertJsonOnly(req('image/jpeg', 'GET')));
  });

  it('display text refuses dates, SSNs, e-mail, phone numbers, ICD-10 and CPT codes', () => {
    for (const t of ['seen 03/14/2026', '2026-03-14', '123-45-6789', 'a@b.org', '(512) 555-0100', 'E11.9', 'code 99213', 'Mar 14, 2026']) assert.ok(guard.textHasPhiPattern(t), t);
    for (const t of ['Harbor Kids Dental', 'Ada Lovelace DDS', 'Clinic 7']) assert.ok(!guard.textHasPhiPattern(t), t);
    assert.throws(() => guard.safeDisplayText('<b>x</b>', 'displayName'), (e) => e.code === 'invalid_field');
  });
});

describe('careVouchers: ids, commitments, weeks, template text', () => {
  it('NPI check digit (CMS Luhn with prefix 80840), same as verichar_npi_luhn_ok', () => {
    assert.equal(care.npiLuhnOk('1234567893'), true);
    assert.equal(care.npiLuhnOk('1234567890'), false);
    assert.equal(care.npiLuhnOk('123456789'), false);
    assert.match(MIGRATION, /s := '80840' \|\| npi;/);
  });

  it('ISO weeks: Monday starts, year boundaries, never a day', () => {
    assert.equal(care.isoWeekStart(Date.UTC(2026, 11, 12)), '2026-12-07');
    assert.equal(care.isoWeekStart(Date.UTC(2026, 11, 7)), '2026-12-07');
    assert.equal(care.isoWeekLabel(Date.UTC(2021, 0, 3)), '2020-W53');
    assert.equal(care.isoWeekLabel(Date.UTC(2026, 0, 1)), '2026-W01');
    assert.equal(care.isoWeekLabel(Date.UTC(2024, 11, 30)), '2025-W01');
  });

  it('salted SHA-256 commitments: domain-separated, constant-time, dashes and case tolerated', () => {
    const id = '0b7a4f3e-6d0c-4a5b-9e1f-2c3d4e5f6a7b';
    const code = '00112233445566778899aabbccddeeff';
    const c = care.commitmentFor(id, code);
    const expected = require('node:crypto').createHash('sha256').update(Buffer.concat([Buffer.from('verichar/care-voucher/v1'), Buffer.from([0]), Buffer.from(id), Buffer.from([0]), Buffer.from(code, 'hex')])).digest('hex');
    assert.equal(c, expected);
    assert.ok(care.verifyCommitment(id, '00112233-44556677-8899AABB-CCDDEEFF', c));
    assert.ok(!care.verifyCommitment(id, 'ff112233445566778899aabbccddeeff', c));
    assert.ok(!care.verifyCommitment('1b7a4f3e-6d0c-4a5b-9e1f-2c3d4e5f6a7b', code, c));
    assert.throws(() => care.normalizeVoucherId('0b7a4f3e-6d0c-1a5b-9e1f-2c3d4e5f6a7b'), (e) => e.code === 'invalid_voucher_id', 'UUIDv4 only');
    assert.throws(() => care.normalizeCode('xyz'), (e) => e.code === 'invalid_voucher_code');
  });

  it('server-made voucher ids carry an HMAC token bound to the charity and 30 minutes', () => {
    const t0 = Date.UTC(2026, 11, 9);
    const out = care.issueVoucherIds({ count: 3, charityId: 'c1', applicationDataKey: KEY, nowMs: t0 });
    assert.equal(out.voucherIds.length, 3);
    for (const id of out.voucherIds) assert.match(id, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
    const args = { voucherIds: out.voucherIds, issuedAt: out.issuedAt, idsToken: out.idsToken, charityId: 'c1', applicationDataKey: KEY };
    assert.doesNotThrow(() => care.verifyVoucherIds({ ...args, nowMs: t0 + 60_000 }));
    assert.throws(() => care.verifyVoucherIds({ ...args, charityId: 'c2', nowMs: t0 }), (e) => e.code === 'voucher_ids_invalid');
    assert.throws(() => care.verifyVoucherIds({ ...args, voucherIds: [...out.voucherIds].reverse(), nowMs: t0 }), (e) => e.code === 'voucher_ids_invalid');
    assert.throws(() => care.verifyVoucherIds({ ...args, nowMs: t0 + 31 * 60_000 }), (e) => e.code === 'voucher_ids_expired');
    assert.throws(() => care.issueVoucherIds({ count: 0, charityId: 'c1', applicationDataKey: KEY, nowMs: t0 }), (e) => e.code === 'invalid_voucher_count');
  });

  it('closed categories, ceilings that match the migration, and taxonomy rules', () => {
    assert.equal(care.categoryOpen('behavioral_health_session'), false);
    assert.equal(care.categoryOpen('pediatric_dental_exam'), true);
    assert.equal(care.categoryOpen('substance_use_disorder_treatment'), false);
    for (const [code, c] of Object.entries(care.SERVICE_CATEGORIES)) assert.match(MIGRATION, new RegExp("WHEN '" + code + "' THEN " + c.ceilingUsdCents + '\\b'), code);
    assert.ok(care.taxonomyAllowed('1223P0221X', 'pediatric_dental_exam'));
    assert.ok(care.taxonomyAllowed('207QA0505X', 'primary_care_visit'), 'specialization of a broad code');
    assert.ok(!care.taxonomyAllowed('207Q00000X', 'pediatric_dental_exam'));
    assert.equal(care.templateItem('eyeglasses_pair'), 'Care voucher: eyeglasses pair');
    assert.match(MIGRATION, /NEW\.item := 'Care voucher: ' \|\| replace\(cat, '_', ' '\);/);
  });

  it('the attestation is fixed-template text, carries all three certifications, and fits the column', () => {
    const a = care.buildAttestation({
      need_id: '0b7a4f3e-6d0c-4a5b-9e1f-2c3d4e5f6a7b', escrow_owner: xrpl.Wallet.generate().classicAddress, escrow_sequence: 4294967295,
      condition: 'A0258020' + 'A'.repeat(64) + '810120', service_category: 'eyeglasses_pair', redeemed_count: 10,
      vouchers_sha256: 'b'.repeat(64), attested_week: '2026-W50', clinician_npi: '1234567893', payee_address: xrpl.Wallet.generate().classicAddress, salt: care.newSalt(),
    });
    assert.ok(a.text.startsWith('VeriChar care completion attestation v1\n'));
    assert.ok(a.text.length <= 2000, String(a.text.length));
    for (const k of care.CERTIFICATION_KEYS) assert.ok(a.text.includes('certify: ' + care.CERTIFICATIONS[k]), k);
    assert.throws(() => care.buildAttestation({ attested_week: '2026-12-09' }), /invalid/);
  });

  it('block input: closed allowlist, closed category, ceilings, 1-10 vouchers, unique ids and commitments', () => {
    const base = {
      clinicianId: '6f0c7a52-56c1-4f8e-9a2e-0d6f1c3b4a59', serviceCategory: 'vision_screening_exam', serviceState: 'TX', unitPriceXrp: '5',
      capUsdCentsPerVoucher: 5000, listingExpiresAt: '2027-01-01T00:00:00.000Z', cancelAfterDays: 30, issuedAt: 1, idsToken: 'x',
      vouchers: [{ voucherId: '0b7a4f3e-6d0c-4a5b-9e1f-2c3d4e5f6a7b', commitment: 'a'.repeat(64) }],
    };
    assert.equal(care.validateBlockInput(base).voucherCount, 1);
    const bad = (o, code) => assert.throws(() => care.validateBlockInput({ ...base, ...o }), (e) => e.code === code, code);
    bad({ notes: 'x' }, 'unknown_field');
    bad({ serviceCategory: 'behavioral_health_session' }, 'care_category_closed');
    bad({ serviceCategory: 'imaging' }, 'invalid_service_category');
    bad({ capUsdCentsPerVoucher: 20001 }, 'cap_above_category_ceiling');
    bad({ cancelAfterDays: 7 }, 'invalid_cancel_after_days');
    bad({ vouchers: [] }, 'invalid_voucher_count');
    bad({ vouchers: Array.from({ length: 11 }, () => base.vouchers[0]) }, 'invalid_voucher_count');
    bad({ vouchers: [base.vouchers[0], base.vouchers[0]] }, 'duplicate_voucher_id');
    bad({ vouchers: [{ ...base.vouchers[0], patient: 'x' }] }, 'invalid_voucher');
    bad({ serviceState: 'ZZ' }, 'invalid_service_state');
  });
});

describe('careScreening: LEIE, NPPES v2.1, licenses', () => {
  const HEADER = scr.LEIE_HEADER.join(',');
  it('parses RFC 4180 CSV and indexes LEIE by NPI (non-zero), name and business name with STATE', () => {
    assert.deepEqual(scr.parseCsv('a,"b ""q"", c",d\r\n1,2,3\n'), [['a', 'b "q", c', 'd'], ['1', '2', '3']]);
    const parsed = scr.parseLeieCsv(HEADER + '\nSMITH,JOHN,Q,,,,,1234567893,19700101,1 Main,Austin,TX,78701,1128a1,20200101,,,\n,,,"ACME CLINIC, LLC",,,,0000000000,,,,CA,,1128b4,20200101,,,\n');
    assert.equal(parsed.records, 2);
    const kinds = parsed.keys.map((k) => k.kind + ':' + k.value + ':' + k.state);
    assert.ok(kinds.includes('npi:1234567893:TX'));
    assert.ok(kinds.includes('name:JOHN SMITH:TX'));
    assert.ok(kinds.includes('name:JOHN Q SMITH:TX'));
    assert.ok(kinds.some((k) => k.startsWith('busname:') && k.endsWith(':CA')));
    assert.ok(!kinds.some((k) => k.includes('0000000000')), 'all-zero NPIs are not identifiers');
    assert.throws(() => scr.parseLeieCsv('LASTNAME,FIRSTNAME\nA,B\n'), (e) => e.code === 'leie_header_changed');
    assert.throws(() => scr.parseLeieCsv(HEADER + '\n'), (e) => e.code === 'leie_empty');
  });

  it('downloads only from the official HTTPS host, never through a redirect', async () => {
    await assert.rejects(scr.fetchLeie({ url: 'https://evil.example/UPDATED.csv', fetchImpl: async () => { throw new Error('no'); } }), (e) => e.code === 'leie_url_not_allowed');
    await assert.rejects(scr.fetchLeie({ url: 'http://oig.hhs.gov/exclusions/downloadables/UPDATED.csv' }), (e) => e.code === 'leie_url_not_allowed');
    await assert.rejects(scr.fetchLeie({ fetchImpl: async () => ({ status: 302, ok: false, headers: new Map() }) }), (e) => e.code === 'leie_redirect_not_allowed');
    const body = HEADER + '\nA,B,,,,,,1234567893,,,,TX,,,,,,\n';
    const got = await scr.fetchLeie({ fetchImpl: async (u, o) => { assert.equal(u, scr.LEIE_URL); assert.equal(o.redirect, 'manual'); return { status: 200, ok: true, headers: new Map(), arrayBuffer: async () => Buffer.from(body) }; } });
    assert.equal(got.parsed.records, 1);
    assert.match(got.sha256, /^[0-9a-f]{64}$/);
  });

  it('queries CMS NPPES with version=2.1 on the official host and evaluates the record', async () => {
    let seen;
    const client = scr.createNppesClient({ fetchImpl: async (u) => { seen = new URL(u); return { ok: true, json: async () => ({ result_count: 0, results: [] }) }; } });
    await client.lookup('1234567893');
    assert.deepEqual([seen.hostname, seen.searchParams.get('version'), seen.searchParams.get('number')], ['npiregistry.cms.hhs.gov', '2.1', '1234567893']);
    await assert.rejects(client.lookup('1234567890'), (e) => e.code === 'invalid_npi');
    await assert.rejects(scr.createNppesClient({ fetchImpl: async () => { throw new Error('x'); } }).lookup('1234567893'), (e) => e.code === 'nppes_unavailable');
    const rec = (o = {}) => ({ result_count: 1, results: [{ number: '1234567893', enumeration_type: 'NPI-1', basic: { first_name: 'ADA', last_name: 'LOVELACE', status: 'A' }, addresses: [{ address_purpose: 'LOCATION', state: 'TX' }], taxonomies: [{ code: '1223P0221X' }], ...o }] });
    const who = { npi: '1234567893', npiType: 'NPI-1', legalName: 'Ada King Lovelace', practiceState: 'TX' };
    assert.equal(scr.evaluateNppes(rec(), { ...who, category: 'pediatric_dental_exam' }).outcome, 'clear');
    assert.equal(scr.evaluateNppes({ result_count: 0, results: [] }, who).reason, 'npi_not_found');
    assert.equal(scr.evaluateNppes(rec({ basic: { first_name: 'ADA', last_name: 'LOVELACE', status: 'D' } }), who).reason, 'npi_inactive');
    assert.equal(scr.evaluateNppes(rec({ enumeration_type: 'NPI-2' }), who).reason, 'npi_type_mismatch');
    assert.equal(scr.evaluateNppes(rec(), { ...who, legalName: 'Grace Hopper' }).reason, 'npi_name_mismatch');
    assert.equal(scr.evaluateNppes(rec(), { ...who, practiceState: 'CA' }).reason, 'npi_practice_state_mismatch');
    assert.equal(scr.evaluateNppes(rec(), { ...who, category: 'vision_screening_exam' }).reason, 'npi_taxonomy_not_allowed');
  });

  it('licenses: missing / pending 503, expired 403, inactive 403, older than 90 days 503 stale', () => {
    const now = Date.UTC(2026, 11, 9);
    const l = (o = {}) => ({ state: 'TX', profession: 'dds_dmd', status: 'active', expiresOn: '2027-06-30', verifiedAt: new Date(now - 10 * 86400000).toISOString(), ...o });
    const q = { state: 'TX', category: 'pediatric_dental_exam', nowMs: now };
    assert.equal(scr.evaluateLicense([l()], q).ok, true);
    assert.deepEqual(scr.evaluateLicense([], q), { ok: false, status: 503, error: 'screening_unavailable', datasets: ['state_license'] });
    assert.equal(scr.evaluateLicense([l({ state: 'CA' })], q).status, 503, 'another state does not count');
    assert.equal(scr.evaluateLicense([l({ profession: 'od' })], q).status, 503, 'another profession does not count');
    assert.equal(scr.evaluateLicense([l({ status: 'pending_review' })], q).error, 'screening_unavailable');
    assert.equal(scr.evaluateLicense([l({ expiresOn: '2026-12-08' })], q).error, 'clinician_license_expired');
    assert.equal(scr.evaluateLicense([l({ status: 'disciplined' })], q).error, 'clinician_license_inactive');
    assert.equal(scr.evaluateLicense([l({ verifiedAt: new Date(now - 91 * 86400000).toISOString() })], q).error, 'screening_stale');
  });

  it('the LEIE CLI takes only --file', () => {
    assert.deepEqual(parseArgs(['--file', 'UPDATED.csv']), { file: 'UPDATED.csv' });
    assert.throws(() => parseArgs(['--url', 'x']), /unknown argument/);
  });
});

describe('createCareScreeningGate: fail closed', () => {
  const fresh = async () => ({ datasets: DATASET_KEYS.map((key) => ({ key, loaded: true, state: 'fresh' })) });
  const clear = {
    getStatus: fresh,
    getLeieStatus: async () => ({ key: 'leie', loaded: true, state: 'fresh' }),
    screenAddresses: async () => ({ loaded: true, hits: [] }),
    screenOfacNames: async () => ({ loaded: true, nameHits: [] }),
    screenSamExclusions: async () => ({ loaded: true, nameHits: [], ueiHits: [] }),
    screenLeie: async () => ({ loaded: true, npiHit: false, nameHit: false, syncId: 's' }),
    checkNppes: async () => ({ outcome: 'clear' }),
    checkLicense: async () => ({ ok: true }),
  };
  const who = { clinician: { payeeAddress: 'rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe', npi: '1234567893', legalName: 'Ada Lovelace', displayName: 'Kids Dental', practiceState: 'TX' }, serviceState: 'TX', category: 'pediatric_dental_exam' };
  const gate = (o) => createCareScreeningGate({ ...clear, ...o });

  it('passes only when every source is loaded, fresh and clear', async () => {
    assert.deepEqual(await gate({}).check(who), { ok: true });
  });
  it('refuses with the right status and code for each source', async () => {
    const cases = [
      [{ getLeieStatus: async () => ({ key: 'leie', loaded: false }) }, 503, 'screening_unavailable'],
      [{ getStatus: async () => ({ datasets: [] }) }, 503, 'screening_unavailable'],
      [{ getLeieStatus: async () => ({ key: 'leie', loaded: true, state: 'stale' }) }, 503, 'screening_stale'],
      [{ screenAddresses: async () => ({ loaded: true, hits: [who.clinician.payeeAddress] }) }, 403, 'clinician_screening_hit'],
      [{ screenOfacNames: async () => ({ loaded: true, nameHits: [3] }) }, 403, 'clinician_screening_review'],
      [{ screenSamExclusions: async () => ({ loaded: true, nameHits: ['ADA LOVELACE'], ueiHits: [] }) }, 403, 'clinician_screening_review'],
      [{ screenLeie: async () => ({ loaded: true, npiHit: true }) }, 403, 'clinician_screening_hit'],
      [{ screenLeie: async () => ({ loaded: true, nameHit: true, syncId: 's' }) }, 403, 'clinician_screening_review'],
      [{ screenLeie: async () => ({ loaded: false }) }, 503, 'screening_unavailable'],
      [{ checkNppes: async () => ({ outcome: 'unavailable' }) }, 503, 'screening_unavailable'],
      [{ checkNppes: async () => ({ outcome: 'hit', reason: 'npi_inactive' }) }, 403, 'clinician_npi_inactive'],
      [{ checkLicense: async () => ({ ok: false, status: 403, error: 'clinician_license_expired' }) }, 403, 'clinician_license_expired'],
      [{ checkLicense: async () => { throw new Error('db down'); } }, 503, 'screening_unavailable'],
    ];
    for (const [o, status, error] of cases) {
      const g = await gate(o).check(who);
      assert.deepEqual([g.ok, g.status, g.error], [false, status, error], JSON.stringify(Object.keys(o)));
    }
    const cleared = await gate({ screenLeie: async () => ({ loaded: true, nameHit: true, syncId: 's' }), leieReviewCleared: async (c, id) => id === 's' }).check(who);
    assert.deepEqual(cleared, { ok: true }, 'a reviewer-cleared LEIE name match for this file passes');
    const donorHit = await gate({ screenAddresses: async (a) => ({ loaded: true, hits: a.slice(1) }) }).check({ ...who, donorAccount: 'rMmTCjGFRWPz8S2zAUUoNVSQHxtRQD4eCx' });
    assert.equal(donorHit.error, 'donor_screening_hit');
    assert.throws(() => createCareScreeningGate({}), /needs getStatus/);
  });
});
