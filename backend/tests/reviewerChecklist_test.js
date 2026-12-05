'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const {
  CHECKLIST, MANUAL_KEYS, evaluateChecklist, validateManualCheck, validateNote,
} = require('../src/reviewerChecklist');
const { getVerificationStandards } = require('../src/verificationStandards');

const NOW = Date.parse('2026-12-05T21:00:00Z');
const ACCOUNT = 'rNu1tDurZbyUDWnSqVr4U9o3LJAV3nSgui';
const cleanScreen = (overrides = {}) => ({
  createdAt: new Date(NOW - 3600_000).toISOString(), reviewerId: 'reviewer-1', reasons: [], datasetProblems: [], ...overrides,
});
const allManual = () => Object.fromEntries(MANUAL_KEYS.map((k) => [k, {
  result: 'pass', evidenceUrl: 'https://example.gov/record', reviewerId: 'reviewer-1', createdAt: new Date(NOW - 60_000).toISOString(),
}]));
const wallet = { at: new Date(NOW - 7200_000).toISOString(), account: ACCOUNT };
const full = (overrides = {}) => evaluateChecklist({
  screening: cleanScreen(), walletProof: wallet, applicationAccount: ACCOUNT, manualChecks: allManual(), nowMs: NOW, ...overrides,
});

describe('VeriChar Verified checklist', () => {
  it('lists exactly the requirements the published standard and homepage document', () => {
    assert.deepEqual(CHECKLIST.map((i) => i.key), [
      'eo_bmf', 'pub78', 'auto_revocation', 'ofac', 'wallet',
      'legal_name', 'website_domain', 'state_ag_registration', 'sos_good_standing', 'form_990', 'officer_contact',
    ]);
    const std = getVerificationStandards().charity.verichar_verified;
    const ids = new Set([...std.requests, ...std.checks].map((i) => i.id));
    for (const ref of ['eo_bmf', 'pub78', 'auto_revocation', 'ofac', 'wallet', 'form_990', 'state', 'domain',
      'legal_name', 'website', 'state_registration', 'filings', 'contact', 'xrpl_account']) {
      assert.ok(ids.has(ref), `standard documents ${ref}`);
    }
    // Every registry reason code used here is a published charity reason code.
    for (const item of CHECKLIST.filter((i) => i.reasons)) {
      for (const r of item.reasons) assert.ok(std.reason_codes.includes(r), r);
    }
  });

  it('is complete only when every item has its evidence', () => {
    const result = full();
    assert.equal(result.complete, true);
    assert.deepEqual(result.missing, []);
    assert.ok(result.items.every((i) => i.status === 'complete'));
    assert.match(result.note, /Not an IRS determination/);
  });

  it('blocks on a missing, stale, or dataset-less screen, and on identity problems', () => {
    assert.equal(full({ screening: null }).screeningState, 'screening_required');
    const stale = full({ screening: cleanScreen({ createdAt: new Date(NOW - 8 * 86_400_000).toISOString() }) });
    assert.equal(stale.screeningState, 'screening_stale');
    assert.equal(stale.complete, false);
    const noData = full({ screening: cleanScreen({ reasons: ['dataset_missing:pub78'], datasetProblems: ['dataset_missing:pub78'] }) });
    assert.equal(noData.screeningState, 'datasets_not_loaded');
    assert.deepEqual(noData.missing, ['eo_bmf', 'pub78', 'auto_revocation', 'ofac']);
    assert.equal(full({ screening: cleanScreen({ reasons: ['invalid_ein'] }) }).screeningState, 'identity_data_invalid');
  });

  it('maps each failing registry reason to its own item', () => {
    const r = full({ screening: cleanScreen({ reasons: ['irs_auto_revoked', 'ofac_sdn_name_match'] }) });
    const byKey = Object.fromEntries(r.items.map((i) => [i.key, i]));
    assert.equal(byKey.auto_revocation.status, 'failed');
    assert.equal(byKey.ofac.status, 'failed');
    assert.equal(byKey.ofac.detail, 'ofac_sdn_name_match');
    assert.equal(byKey.eo_bmf.status, 'complete');
    assert.deepEqual(r.missing, ['auto_revocation', 'ofac']);
  });

  it('needs a wallet proof from the application\'s own account', () => {
    assert.ok(full({ walletProof: null }).missing.includes('wallet'));
    assert.ok(full({ walletProof: { ...wallet, account: 'rfMyBA1hE4kw67DknECuQgis7viyKNd1eR' } }).missing.includes('wallet'));
    assert.ok(full({ applicationAccount: null }).missing.includes('wallet'));
  });

  it('treats a failed or missing manual record as incomplete; exempt counts only for the state AG item', () => {
    const manual = allManual();
    manual.form_990 = { ...manual.form_990, result: 'fail' };
    delete manual.officer_contact;
    manual.state_ag_registration = { ...manual.state_ag_registration, result: 'exempt' };
    const r = full({ manualChecks: manual });
    const byKey = Object.fromEntries(r.items.map((i) => [i.key, i]));
    assert.equal(byKey.form_990.status, 'failed');
    assert.equal(byKey.officer_contact.status, 'incomplete');
    assert.equal(byKey.state_ag_registration.status, 'complete');
    manual.sos_good_standing = { ...manual.sos_good_standing, result: 'exempt' };
    assert.equal(full({ manualChecks: manual }).items.find((i) => i.key === 'sos_good_standing').status, 'incomplete');
  });

  it('validates manual records strictly', () => {
    const ok = validateManualCheck({ item: 'form_990', result: 'pass', evidenceUrl: 'https://projects.propublica.org/nonprofits/', note: 'FY2024 990 on file' });
    assert.equal(ok.item, 'form_990');
    const bad = (body, code) => assert.throws(() => validateManualCheck(body), (e) => e.code === code);
    const base = { item: 'form_990', result: 'pass', evidenceUrl: 'https://irs.gov/x', note: 'checked it' };
    bad({ ...base, item: 'eo_bmf' }, 'invalid_item');
    bad({ ...base, result: 'maybe' }, 'invalid_result');
    bad({ ...base, result: 'exempt' }, 'invalid_result');
    bad({ ...base, evidenceUrl: 'http://irs.gov/x' }, 'invalid_evidence_url');
    bad({ ...base, evidenceUrl: 'javascript:alert(1)' }, 'invalid_evidence_url');
    bad({ ...base, evidenceUrl: 'https://user:pw@irs.gov/' }, 'invalid_evidence_url');
    bad({ ...base, note: '' }, 'missing_field');
    bad({ ...base, note: 'x'.repeat(2001) }, 'field_too_long');
    bad({ ...base, note: 'bad\u0007bell' }, 'invalid_field');
    bad({ ...base, extra: 1 }, 'unknown_field');
    assert.equal(validateNote(undefined, { required: false }), '');
    assert.throws(() => validateNote('', { required: true }), (e) => e.code === 'missing_field');
  });
});
