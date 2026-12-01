'use strict';

const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const xrpl = require('xrpl');
const {
  POLICY, parseSamExclusionsCsv, evaluateVendorRegistries, TOKEN_PREFIX,
} = require('../src/vendorRegistryCheck');
const publicRegistryCheck = require('../src/publicRegistryCheck');
const { createOwnershipChallenge, signOwnershipChallenge } = require('../src/walletProof');
const { VENDOR_REASON_CODES } = require('../src/verificationStandards');

const NOW = Date.UTC(2026, 10, 30, 18, 0, 0);
const NONCE = 'cd'.repeat(32);
const SANCTIONED_XRP = 'rnXyVQzgxZe7TR1EPzTkGj2jxH4LMJYh66'; // published on OFAC's SDN list (CHATEX)

// Same official shapes as the charity fixtures: CRLF, -0- nulls, spillover remarks.
const SDN = '36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- \r\n'
  + '33854,"CHATEX",-0- ,"CYBER2",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"Website chatex.com; Digital Currency Address - XRP rnXyVQz"\r\n'
  + '59253,"SERVATI, Mohammadhossein","individual","SDGT] [IFSR",-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,-0- ,"DOB 06 Nov 1984."\r\n\u001a';
const ALT = '36,12,"aka","AERO-CARIBBEAN",-0- \r\n';
const COMMENTS = '33854,"gxZe7TR1EPzTkGj2jxH4LMJYh66 [CYBER2]."\r\n';

// Header exactly as GSA's file carries it (Creation_Date with an underscore).
const SAM_HEADER = '"Classification","Name","Prefix","First","Middle","Last","Suffix","Address 1","Address 2","Address 3","Address 4","City","State / Province","Country","Zip Code","Open Data Flag","Blank (Deprecated)","Unique Entity ID","Exclusion Program","Excluding Agency","CT Code","Exclusion Type","Additional Comments","Active Date","Termination Date","Record Status","Cross-Reference","SAM Number","CAGE","NPI","Creation_Date"';
const samRow = (o) => {
  const cols = ['Classification', 'Name', 'Prefix', 'First', 'Middle', 'Last', 'Suffix', 'A1', 'A2', 'A3', 'A4', 'City', 'State', 'Country', 'Zip', 'Open', 'Blank', 'UEI', 'Program', 'Agency', 'CT', 'Type', 'Comments', 'Active', 'Term', 'Status', 'XRef', 'SAMNo', 'CAGE', 'NPI', 'Created'];
  return cols.map((c) => `"${(o[c] || '').replace(/"/g, '""')}"`).join(',');
};
const SAM = [
  SAM_HEADER,
  samRow({ Classification: 'Firm', Name: 'Debarred Supply LLC', UEI: 'F847A1795DE4', Type: 'Ineligible (Proceedings Completed)', XRef: '(also DS Wholesale)', Status: 'Active', Comments: 'multi\nline comment' }),
  samRow({ Classification: 'Individual', First: 'John', Middle: 'Q', Last: 'Excluded', Type: 'Prohibition/Restriction', Status: 'Active' }),
].join('\r\n') + '\r\n';

const vendorWallet = xrpl.Wallet.generate(xrpl.ECDSA.ed25519);
const otherWallet = xrpl.Wallet.generate();
const EIN = '98-7654321';
const proofFor = (wallet = vendorWallet, ein = EIN, nowMs = NOW) => {
  const challenge = createOwnershipChallenge({ address: wallet.address, ein, nonce: NONCE, nowMs });
  return { challenge, ...signOwnershipChallenge(challenge, wallet) };
};
const TOKEN = 'tok_0123456789abcdef';
const base = (overrides = {}) => ({
  legalName: 'Metro Supply Co.',
  dbaNames: ['Metro Supply'],
  officerNames: ['Jane Vendor'],
  ein: EIN,
  payoutAddress: vendorWallet.address,
  tier: 'proof_of_delivery',
  stateRegistration: {
    jurisdiction: 'IL', entityStatus: 'Active', sourceUrl: 'https://apps.ilsos.gov/businessentitysearch/', retrievedAt: '2026-11-29T12:00:00.000Z',
  },
  domainProof: { domain: 'metrosupply.example', method: 'dns_txt', token: TOKEN, observedValues: ['v=spf1 -all', `${TOKEN_PREFIX}${TOKEN}`] },
  walletProof: proofFor(),
  datasets: { ofacSdn: SDN, ofacAlt: ALT, ofacSdnComments: COMMENTS, samExclusions: SAM },
  nowMs: NOW,
  ...overrides,
});

describe('SAM.gov Exclusions extract parser', () => {
  test('reads by header, handles multi-line quoted fields, indexes names, aliases, and UEIs', () => {
    const sam = parseSamExclusionsCsv(SAM);
    assert.equal(sam.rows, 2);
    assert.ok(sam.names.has(publicRegistryCheck.normalizeName('Debarred Supply LLC')));
    assert.ok(sam.names.has(publicRegistryCheck.normalizeName('DS Wholesale')));
    assert.ok(sam.names.has(publicRegistryCheck.normalizeName('Excluded, John')));
    assert.ok(sam.names.has(publicRegistryCheck.normalizeName('John Q Excluded')));
    assert.deepEqual([...sam.ueis.get('F847A1795DE4')], [1]);
  });

  test('fails closed on missing headers, empty files, or ragged rows', () => {
    assert.throws(() => parseSamExclusionsCsv(''), /empty/);
    assert.throws(() => parseSamExclusionsCsv(`${SAM_HEADER}\r\n`), /empty/);
    assert.throws(() => parseSamExclusionsCsv('"Name","Classification"\r\n"x","Firm"'), /header missing/);
    assert.throws(() => parseSamExclusionsCsv(`${SAM_HEADER}\r\n"Firm","x"\r\n`), /malformed/);
    assert.throws(() => parseSamExclusionsCsv({}), /raw snapshot/);
  });
});

describe('VeriChar Verified vendor public-registry check', () => {
  test('a clean vendor with every proof is eligible, with hashes only in audit data', () => {
    const r = evaluateVendorRegistries(base());
    assert.deepEqual(r.reasons, []);
    assert.equal(r.eligible, true);
    assert.equal(r.auditData.policy, POLICY);
    assert.deepEqual(Object.keys(r.datasetHashes), ['ofacAlt', 'ofacSdn', 'ofacSdnComments', 'samExclusions']);
    const serialized = JSON.stringify(r);
    for (const pii of ['987654321', '98-7654321', 'Jane Vendor', 'metrosupply.example']) {
      assert.ok(!serialized.includes(pii), `leaked ${pii}`);
    }
    assert.match(r.auditData.subjectHash, /^[a-f0-9]{64}$/);
  });

  test('is deterministic', () => {
    assert.deepEqual(evaluateVendorRegistries(base()).auditData, evaluateVendorRegistries(base()).auditData);
  });

  test('reuses the one OFAC parser from publicRegistryCheck.js', () => {
    const shared = publicRegistryCheck.loadOfacSnapshots({ ofacSdn: SDN, ofacAlt: ALT, ofacSdnComments: COMMENTS });
    assert.deepEqual(shared.problems, []);
    const r = evaluateVendorRegistries(base());
    assert.deepEqual(r.datasetHashes.ofacSdn, shared.hashes.ofacSdn);
  });

  test('OFAC hits on legal name, DBA, officer alias, or payout wallet are ineligible', () => {
    assert.ok(evaluateVendorRegistries(base({ legalName: 'Aero-Caribbean' })).reasons.includes('ofac_sdn_name_match'));
    assert.ok(evaluateVendorRegistries(base({ dbaNames: ['Chatex'] })).reasons.includes('ofac_sdn_name_match'));
    assert.ok(evaluateVendorRegistries(base({ officerNames: ['Mohammadhossein Servati'] })).reasons.includes('ofac_sdn_name_match'));
    const hit = evaluateVendorRegistries(base({ payoutAddress: SANCTIONED_XRP }));
    assert.ok(hit.reasons.includes('ofac_sdn_xrpl_address_match'));
    assert.equal(hit.eligible, false);
  });

  test('SAM.gov exclusions match by name, alias, individual, and UEI', () => {
    assert.ok(evaluateVendorRegistries(base({ legalName: 'Debarred Supply LLC' })).reasons.includes('sam_exclusion_name_match'));
    assert.ok(evaluateVendorRegistries(base({ dbaNames: ['DS Wholesale'] })).reasons.includes('sam_exclusion_name_match'));
    assert.ok(evaluateVendorRegistries(base({ officerNames: ['John Excluded'] })).reasons.includes('sam_exclusion_name_match'));
    const uei = evaluateVendorRegistries(base({ samRegistration: { uei: 'f847a1795de4', registrationStatus: 'Active', expirationDate: '2027-06-01' } }));
    assert.deepEqual(uei.reasons, ['sam_exclusion_uei_match']);
  });

  test('SAM.gov registration is optional but must be active and unexpired when supplied', () => {
    assert.equal(evaluateVendorRegistries(base()).checks.samRegistration.provided, false);
    const ok = evaluateVendorRegistries(base({ samRegistration: { uei: 'ABCDEF123456', registrationStatus: 'Active', expirationDate: '2027-06-01' } }));
    assert.deepEqual(ok.reasons, []);
    const bad = evaluateVendorRegistries(base({ samRegistration: { uei: 'short', registrationStatus: 'Inactive', expirationDate: '2025-01-01' } }));
    assert.deepEqual(bad.reasons, ['sam_registration_expired', 'sam_registration_inactive', 'sam_uei_invalid']);
  });

  test('Secretary of State record must be good standing, government-sourced, and fresh', () => {
    const reasonsFor = (stateRegistration) => evaluateVendorRegistries(base({ stateRegistration })).reasons;
    assert.deepEqual(reasonsFor(undefined), ['state_registration_missing']);
    assert.deepEqual(reasonsFor({ ...base().stateRegistration, entityStatus: 'Dissolved' }), ['state_not_good_standing']);
    assert.deepEqual(reasonsFor({ ...base().stateRegistration, entityStatus: 'Active - Good Standing' }), []);
    assert.deepEqual(reasonsFor({ ...base().stateRegistration, sourceUrl: 'https://opencorporates.com/x' }), ['state_source_not_government']);
    assert.deepEqual(reasonsFor({ ...base().stateRegistration, sourceUrl: 'http://apps.ilsos.gov/' }), ['state_source_not_government']);
    assert.deepEqual(reasonsFor({ ...base().stateRegistration, retrievedAt: '2026-09-01T00:00:00.000Z' }), ['state_record_stale']);
    assert.deepEqual(reasonsFor({ ...base().stateRegistration, jurisdiction: 'Illinois' }), ['state_jurisdiction_invalid']);
  });

  test('domain control needs the exact one-time token', () => {
    const reasonsFor = (domainProof) => evaluateVendorRegistries(base({ domainProof })).reasons;
    assert.deepEqual(reasonsFor(undefined), ['domain_proof_missing']);
    assert.deepEqual(reasonsFor({ ...base().domainProof, observedValues: [`${TOKEN_PREFIX}wrong-token-000000`] }), ['domain_token_not_found']);
    assert.deepEqual(reasonsFor({ ...base().domainProof, method: 'whois' }), ['domain_method_invalid']);
    assert.deepEqual(reasonsFor({ ...base().domainProof, domain: 'Not A Domain' }), ['domain_invalid']);
    assert.deepEqual(reasonsFor({ ...base().domainProof, token: 'x' }), ['domain_token_invalid']);
    assert.deepEqual(reasonsFor({ ...base().domainProof, method: 'well_known' }), []);
  });

  test('wallet proof must be valid, from the payout address, and bound to the same EIN', () => {
    const reasonsFor = (o) => evaluateVendorRegistries(base(o)).reasons;
    assert.deepEqual(reasonsFor({ walletProof: undefined }), ['wallet_proof_missing']);
    assert.deepEqual(reasonsFor({ walletProof: proofFor(otherWallet) }), ['wallet_proof_address_mismatch']);
    assert.deepEqual(reasonsFor({ walletProof: proofFor(vendorWallet, '11-1111111') }), ['wallet_proof_ein_mismatch']);
    assert.deepEqual(reasonsFor({ walletProof: proofFor(vendorWallet, EIN, NOW - 3600 * 1000) }), ['wallet_proof_expired']);
    const tampered = { ...proofFor(), signature: proofFor(otherWallet).signature };
    assert.deepEqual(reasonsFor({ walletProof: tampered }), ['wallet_proof_bad_signature']);
  });

  test('optional licenses must be active; tier and identity inputs are validated', () => {
    assert.deepEqual(evaluateVendorRegistries(base({ licenses: [{ kind: 'IL merchant license', status: 'Active' }] })).reasons, []);
    assert.deepEqual(evaluateVendorRegistries(base({ licenses: [{ kind: 'contractor', status: 'Expired' }] })).reasons, ['license_not_active']);
    assert.deepEqual(evaluateVendorRegistries(base({ licenses: 'yes' })).reasons, ['licenses_invalid']);
    assert.ok(evaluateVendorRegistries(base({ tier: 'gold' })).reasons.includes('invalid_vendor_tier'));
    assert.ok(evaluateVendorRegistries(base({ ein: '12' })).reasons.includes('invalid_ein'));
    assert.ok(evaluateVendorRegistries(base({ legalName: '' })).reasons.includes('invalid_legal_name'));
    assert.ok(evaluateVendorRegistries(base({ dbaNames: 'x' })).reasons.includes('invalid_dba_names'));
    assert.ok(evaluateVendorRegistries(base({ officerNames: [1] })).reasons.includes('invalid_officer_names'));
    assert.ok(evaluateVendorRegistries(base({ payoutAddress: 'nope' })).reasons.includes('invalid_payout_address'));
  });

  test('fails closed on missing or unreadable datasets', () => {
    const r = evaluateVendorRegistries(base({ datasets: {} }));
    assert.deepEqual(r.reasons, ['dataset_missing:ofacAlt', 'dataset_missing:ofacSdn', 'dataset_missing:ofacSdnComments', 'dataset_missing:samExclusions']);
    const bad = evaluateVendorRegistries(base({ datasets: { ofacSdn: 'garbage', ofacAlt: ALT, ofacSdnComments: COMMENTS, samExclusions: 'x' } }));
    assert.deepEqual(bad.reasons, ['dataset_invalid:ofacSdn', 'dataset_invalid:samExclusions']);
  });

  test('every reason code it can emit is documented in verificationStandards.js', () => {
    const documented = new Set(VENDOR_REASON_CODES);
    const emitted = new Set();
    const variants = [
      base({ datasets: {} }), base({ datasets: { ofacSdn: 'x', ofacAlt: 'x', ofacSdnComments: 'x', samExclusions: 'x' } }),
      base({ legalName: 'Chatex', payoutAddress: SANCTIONED_XRP }), base({ legalName: 'Debarred Supply LLC', samRegistration: { uei: 'F847A1795DE4', registrationStatus: 'x', expirationDate: 'x' } }),
      base({ samRegistration: { uei: 'x' } }), base({ stateRegistration: undefined, domainProof: undefined, walletProof: undefined }),
      base({ stateRegistration: { jurisdiction: 'x', entityStatus: 'x', sourceUrl: 'x', retrievedAt: 'x' } }),
      base({ domainProof: { domain: 'x', method: 'x', token: 'x' } }), base({ domainProof: { ...base().domainProof, observedValues: [] } }),
      base({ walletProof: proofFor(otherWallet, '11-1111111') }), base({ walletProof: { challenge: {} } }),
      base({ walletProof: { ...proofFor(), publicKey: 'zz' } }), base({ walletProof: { ...proofFor(), signature: 'zz' } }),
      base({ walletProof: proofFor(vendorWallet, EIN, NOW + 3600 * 1000) }), base({ walletProof: proofFor(vendorWallet, EIN, NOW - 3600 * 1000) }),
      base({ walletProof: { ...proofFor(), signature: proofFor(otherWallet).signature } }),
      base({ licenses: 'x' }), base({ licenses: [{}] }), base({ tier: 'x', ein: 'x', legalName: '', dbaNames: 'x', officerNames: 'x', payoutAddress: 'x' }),
    ];
    for (const v of variants) for (const reason of evaluateVendorRegistries(v).reasons) emitted.add(reason.replace(/:.*/, ':<dataset>'));
    for (const reason of emitted) assert.ok(documented.has(reason), `undocumented reason ${reason}`);
    for (const reason of documented) assert.ok(emitted.has(reason), `documented reason never emitted ${reason}`);
  });
});
