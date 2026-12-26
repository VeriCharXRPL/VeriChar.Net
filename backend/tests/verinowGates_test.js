'use strict';

// Offline checks for the VeriNow gate (verinowGates.js) and applicant verification
// (verinowVerification.js), mirroring backend/tests/vericareGates_test.js. No network, no database.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const gates = require('../src/verinowGates');
const ver = require('../src/verinowVerification');
const compliance = require('../src/compliance');
const readiness = require('../src/mainnetReadiness');
const careGates = require('../src/vericareGates');

const FORBIDDEN_HOST = new RegExp(['net', 'lify'].join(''), 'i');
const NOW = Date.parse('2026-12-17T12:00:00Z');
const SRC = path.join(__dirname, '..', 'src');

describe('VERINOW_CLOSED: closed in source, independent of every other flag', () => {
  it('is frozen and emergencyRelief is false', () => {
    assert.ok(Object.isFrozen(gates.VERINOW_CLOSED));
    assert.deepEqual({ ...gates.VERINOW_CLOSED }, { emergencyRelief: false });
    assert.throws(() => { 'use strict'; gates.VERINOW_CLOSED.emergencyRelief = true; }, TypeError);
    assert.equal(compliance.CLOSED.mainnet, false);
  });
});

describe('evaluateVeriNowGate (VERINOW_TESTNET) is dedicated and closed by default', () => {
  it('Testnet is closed (503 verinow_disabled) unless VERINOW_TESTNET is exactly "enabled"', () => {
    for (const v of [undefined, '', 'true', '1', 'ENABLED', 'yes', 'disabled']) {
      const g = gates.evaluateVeriNowGate({ VERINOW_TESTNET: v }, 'testnet');
      assert.deepEqual([g.allowed, g.code, g.reason], [false, 503, 'verinow_disabled'], String(v));
    }
    assert.equal(gates.evaluateVeriNowGate({}, 'testnet').allowed, false);
    assert.equal(gates.evaluateVeriNowGate(undefined, 'testnet').code, 503);
    const open = gates.evaluateVeriNowGate({ VERINOW_TESTNET: ' enabled ' }, 'testnet');
    assert.deepEqual([open.allowed, open.code, open.reason, open.wing], [true, 200, 'open', 'emergencyRelief']);
  });

  it('shares nothing with vendor, Care Vouchers or VeriCare flags', () => {
    const others = { CARE_VOUCHERS_TESTNET: 'enabled', VERICARE_DENTAL_TESTNET: 'enabled', VERICARE_VET_TESTNET: 'enabled', VENDOR_TESTNET: 'enabled', VERINOW_ENABLED: 'enabled' };
    assert.equal(gates.evaluateVeriNowGate(others, 'testnet').allowed, false);
    assert.equal(careGates.evaluateVeterinaryGate({ VERINOW_TESTNET: 'enabled' }, 'testnet').allowed, false);
    assert.equal(careGates.evaluateDentalCareGate({ VERINOW_TESTNET: 'enabled' }, 'testnet').allowed, false);
    assert.equal(careGates.evaluateClinicalCareGate({ VERINOW_TESTNET: 'enabled' }, 'testnet').allowed, false);
    const src = fs.readFileSync(path.join(SRC, 'verinowGates.js'), 'utf8');
    assert.doesNotMatch(src, /CARE_VOUCHERS_TESTNET|VERICARE_[A-Z_]*TESTNET|careVouchersDoor|CLOSED\.careVouchers/);
  });

  it('is closed off-Testnet (403 compliance_closed) while VERINOW_CLOSED.emergencyRelief is false, whatever the env says', () => {
    for (const network of ['mainnet', 'devnet', '', undefined, null, 'TESTNET']) {
      const g = gates.evaluateVeriNowGate({ VERINOW_TESTNET: 'enabled' }, network);
      assert.deepEqual([g.allowed, g.code, g.reason], [false, 403, 'compliance_closed'], String(network));
    }
  });
});

describe('Mainnet: the source flag alone never opens VeriNow (fail-closed Mainnet readiness)', () => {
  it('the source flag alone is necessary, not sufficient', () => {
    assert.equal(gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: true }).allowed, false);
    assert.equal(gates.evaluateVeriNowGate({}, 'devnet', { emergencyRelief: true }).allowed, false);
    assert.equal(gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: 'true' }).allowed, false);
    assert.equal(gates.evaluateVeriNowGate({}, 'mainnet').allowed, false);
  });

  it('names four VeriNow counsel gates, none of which is a row in mainnetReadiness.js yet (closed by construction)', () => {
    assert.equal(gates.VERINOW_COUNSEL_GATE_IDS.length, 4);
    for (const id of gates.VERINOW_COUNSEL_GATE_IDS) assert.ok(!readiness.MAINNET_GATES.some((g) => g.id === id), id);
    const b = gates.verinowMainnetBlockers();
    assert.ok(b.includes('compliance_mainnet_closed'));
    for (const id of gates.VERINOW_COUNSEL_GATE_IDS) assert.ok(b.includes(id), id);
  });

  const verified = (id) => ({ id, status: 'verified_testnet', category: 'legal_compliance', blocker_for_mainnet: true, evidence: 'counsel sign-off on file' });
  const readyGoods = () => readiness.MAINNET_GATES.map((g) => ({ ...g, status: 'verified_testnet', evidence: g.evidence || 'verified on Testnet' }));

  it('every condition is required: flag, compliance Mainnet, Goods readiness, every counsel gate', () => {
    const all = [...readyGoods(), ...gates.VERINOW_COUNSEL_GATE_IDS.map(verified)];
    assert.equal(readiness.evaluateMainnetReadiness({ gates: readyGoods() }).ready_for_mainnet, true, 'fixture: goods ready');
    const ok = gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: true }, { mainnetOpen: true, gates: all });
    assert.deepEqual([ok.allowed, ok.code, ok.reason], [true, 200, 'open']);
    assert.equal(gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: false }, { mainnetOpen: true, gates: all }).allowed, false);
    assert.equal(gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: true }, { mainnetOpen: false, gates: all }).allowed, false);
    assert.equal(gates.evaluateVeriNowGate({}, 'devnet', { emergencyRelief: true }, { mainnetOpen: true, gates: all }).allowed, false);
    for (const id of gates.VERINOW_COUNSEL_GATE_IDS) {
      const missing = all.filter((g) => g.id !== id);
      assert.equal(gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: true }, { mainnetOpen: true, gates: missing }).allowed, false, 'missing ' + id);
      const pending = all.map((g) => (g.id === id ? { ...g, status: 'pending_signoff' } : g));
      assert.equal(gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: true }, { mainnetOpen: true, gates: pending }).allowed, false, 'pending ' + id);
      const dup = [...all, verified(id)];
      assert.equal(gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: true }, { mainnetOpen: true, gates: dup }).allowed, false, 'duplicated ' + id);
    }
    const goodsPending = all.map((g, i) => (i === 0 && !gates.VERINOW_COUNSEL_GATE_IDS.includes(g.id) ? { ...g, status: 'pending_signoff' } : g));
    assert.equal(gates.evaluateVeriNowGate({}, 'mainnet', { emergencyRelief: true }, { mainnetOpen: true, gates: goodsPending }).allowed, false, 'goods pending');
  });

  it('Testnet behavior does not consult Mainnet readiness', () => {
    assert.equal(gates.evaluateVeriNowGate({ VERINOW_TESTNET: 'enabled' }, 'testnet', { emergencyRelief: false }, { mainnetOpen: false, gates: [] }).allowed, true);
  });
});

describe('applicant types and relief categories', () => {
  it('classifies government and charity applicants; unknown types fail closed', () => {
    for (const t of ['public_official', 'emergency_manager', 'fema_agency', 'state_emergency_agency', 'county_emergency_agency', 'municipal_emergency_agency']) assert.equal(ver.classifyApplicantKind(t), 'government', t);
    assert.equal(ver.classifyApplicantKind(' Relief_Charity '), 'charity');
    for (const t of ['vendor', 'donor', '', undefined, null, 7, 'constructor']) assert.equal(ver.classifyApplicantKind(t), null, String(t));
  });

  it('every applicant type may request every known relief category; unknown categories fail closed', () => {
    assert.deepEqual([...ver.RELIEF_CATEGORIES], ['linemen_power_restoration', 'debris_removal', 'temporary_housing_shelter', 'emergency_supplies', 'disaster_response_services', 'emergency_construction_skilled_trades']);
    for (const t of Object.values(ver.APPLICANT_TYPES)) for (const c of ver.RELIEF_CATEGORIES) assert.equal(ver.canApplicantRequestCategory(t, c).allowed, true, t + ' ' + c);
    assert.equal(ver.canApplicantRequestCategory('fema_agency', 'grooming').reason, 'unknown_relief_category');
    assert.equal(ver.canApplicantRequestCategory('nobody', 'debris_removal').reason, 'unknown_applicant_type');
  });
});

const screening = (o = {}) => ({ result: 'clear', screenedAt: '2026-12-16T00:00:00Z', ...o });
const gov = (o = {}) => ({
  applicantType: 'fema_agency',
  publicRecord: { source: 'fema_directory', matchResult: 'matched', recordId: 'FEMA-REGION-5', officialDomain: 'fema.gov' },
  officialEmail: { address: 'relief@fema.gov', verified: true, method: 'challenge_response' },
  onboarding: { status: 'complete' },
  sanctionsScreening: screening(),
  categories: ['linemen_power_restoration', 'debris_removal'],
  ...o,
});
const charity = (o = {}) => ({
  applicantType: 'relief_charity',
  publicRecord: { source: 'irs_exempt_organizations', matchResult: 'matched', recordId: '123456789', ein: '12-3456789', subsectionCode: '03', revoked: false, officialDomain: 'relieforg.org' },
  officialEmail: { address: 'aid@relief.relieforg.org', verified: true, method: 'challenge_response' },
  onboarding: { status: 'complete' },
  sanctionsScreening: screening(),
  categories: ['temporary_housing_shelter'],
  ...o,
});
const check = (r) => ver.validateReliefApplicant(r, { now: NOW });

describe('validateReliefApplicant: public records + official email, fail closed', () => {
  it('a FEMA agency matched in the FEMA directory with a verified fema.gov email is valid', () => {
    const r = check(gov());
    assert.equal(r.valid, true, r.errors.join(','));
    assert.equal(r.kind, 'government');
    assert.deepEqual(r.requirements, ['public_record_match', 'official_government_email', 'onboarding', 'ofac_sanctions_screening']);
  });

  it('every government applicant type is valid with a .gov or .mil official email', () => {
    for (const t of ['public_official', 'emergency_manager', 'state_emergency_agency', 'county_emergency_agency', 'municipal_emergency_agency']) {
      for (const source of ver.PUBLIC_RECORD_SOURCES.government) {
        const r = check(gov({ applicantType: t, publicRecord: { source, matchResult: 'matched', recordId: 'ROSTER-42', officialDomain: 'co.example.gov' }, officialEmail: { address: 'eoc@co.example.gov', verified: true, method: 'challenge_response' } }));
        assert.equal(r.valid, true, t + ' ' + source + ': ' + r.errors.join(','));
      }
    }
    assert.equal(check(gov({ publicRecord: { source: 'mil_public_roster', matchResult: 'matched', recordId: 'USACE-1', officialDomain: 'usace.army.mil' }, officialEmail: { address: 'ops@usace.army.mil', verified: true, method: 'challenge_response' } })).valid, true);
  });

  it('government applicants are refused without a public-record match or with a source not allowed for government', () => {
    assert.ok(check(gov({ publicRecord: undefined })).errors.includes('public_record_required'));
    assert.ok(check(gov({ publicRecord: { source: 'fema_directory', matchResult: 'not_found', recordId: 'X-1', officialDomain: 'fema.gov' } })).errors.includes('public_record_not_matched'));
    assert.ok(check(gov({ publicRecord: { source: 'irs_exempt_organizations', matchResult: 'matched', recordId: 'X-1', officialDomain: 'fema.gov' } })).errors.includes('public_record_source_not_allowed'));
    assert.ok(check(gov({ publicRecord: { source: 'social_media', matchResult: 'matched', recordId: 'X-1', officialDomain: 'fema.gov' } })).errors.includes('public_record_source_not_allowed'));
    assert.ok(check(gov({ publicRecord: { source: 'fema_directory', matchResult: 'matched', recordId: '', officialDomain: 'fema.gov' } })).errors.includes('public_record_id_invalid'));
  });

  it('government official email: must be verified, on .gov/.mil, never a free mailbox or look-alike domain', () => {
    assert.ok(check(gov({ officialEmail: { address: 'relief@fema.gov', verified: false, method: 'challenge_response' } })).errors.includes('official_email_not_verified'));
    assert.ok(check(gov({ officialEmail: undefined })).errors.includes('official_email_required'));
    for (const a of ['a@gmail.com', 'a@yahoo.com', 'a@proton.me']) assert.ok(check(gov({ officialEmail: { address: a, verified: true, method: 'challenge_response' } })).errors.includes('official_email_free_mailbox_forbidden'), a);
    for (const a of ['a@fema.gov.example.com', 'a@notgov.com', 'a@gov', 'a@example.us', 'not-an-email', 'a@@fema.gov']) assert.equal(check(gov({ officialEmail: { address: a, verified: true, method: 'challenge_response' } })).valid, false, a);
  });

  it('a disaster-relief 501(c)(3) matched in the IRS registry with its official organization email is valid', () => {
    const r = check(charity());
    assert.equal(r.valid, true, r.errors.join(','));
    assert.equal(r.kind, 'charity');
    assert.deepEqual(r.requirements, ['public_record_match', 'official_organization_email', 'onboarding', 'ofac_sanctions_screening']);
    assert.equal(check(charity({ officialEmail: { address: 'aid@relieforg.org', verified: true, method: 'challenge_response' } })).valid, true);
  });

  it('relief charities: EIN, 501(c)(3) subsection, revocation cleared, charity registry source', () => {
    const base = charity().publicRecord;
    assert.ok(check(charity({ publicRecord: { ...base, ein: 'abc' } })).errors.includes('relief_charity_ein_invalid'));
    assert.ok(check(charity({ publicRecord: { ...base, subsectionCode: '04' } })).errors.includes('relief_charity_not_501c3'));
    assert.ok(check(charity({ publicRecord: { ...base, revoked: true } })).errors.includes('relief_charity_revocation_not_cleared'));
    const { revoked, ...noRevoked } = base;
    assert.ok(check(charity({ publicRecord: noRevoked })).errors.includes('relief_charity_revocation_not_cleared'));
    assert.ok(check(charity({ publicRecord: { ...base, source: 'fema_directory' } })).errors.includes('public_record_source_not_allowed'));
  });

  it('relief charity official email must match the registry official domain, and the domain must be listed', () => {
    assert.ok(check(charity({ officialEmail: { address: 'aid@otherrelief.org', verified: true, method: 'challenge_response' } })).errors.includes('official_email_domain_mismatch'));
    assert.ok(check(charity({ officialEmail: { address: 'aid@relieforg.org.evil.com', verified: true, method: 'challenge_response' } })).errors.includes('official_email_domain_mismatch'));
    assert.ok(check(charity({ officialEmail: { address: 'aid@gmail.com', verified: true, method: 'challenge_response' } })).errors.includes('official_email_free_mailbox_forbidden'));
    const { officialDomain, ...noDomain } = charity().publicRecord;
    assert.ok(check(charity({ publicRecord: noDomain })).errors.includes('relief_charity_official_domain_missing'));
    assert.ok(check(charity({ publicRecord: { ...charity().publicRecord, officialDomain: 'gmail.com' }, officialEmail: { address: 'a@gmail.com', verified: true, method: 'challenge_response' } })).valid === false);
  });

  it('every applicant needs complete onboarding and clear, dated sanctions screening', () => {
    for (const rec of [gov, charity]) {
      assert.ok(check(rec({ onboarding: { status: 'pending' } })).errors.includes('onboarding_incomplete'));
      assert.ok(check(rec({ sanctionsScreening: screening({ result: 'hit' }) })).errors.includes('sanctions_screening_not_clear'));
      assert.ok(check(rec({ sanctionsScreening: screening({ screenedAt: '2027-01-01T00:00:00Z' }) })).errors.includes('sanctions_screening_date_invalid'));
      assert.ok(check(rec({ sanctionsScreening: undefined })).errors.includes('sanctions_screening_not_clear'));
    }
  });

  it('unknown fields, unknown applicant types, bad categories and non-objects fail closed', () => {
    assert.ok(check(gov({ extra: 1 })).errors.includes('unknown_field'));
    assert.ok(check(gov({ applicantType: 'vendor' })).errors.includes('unknown_applicant_type'));
    assert.ok(check(gov({ categories: ['grooming'] })).errors.includes('unknown_relief_category'));
    assert.ok(check(gov({ categories: 'debris_removal' })).errors.includes('categories_invalid'));
    for (const bad of [null, undefined, 'x', 3, []]) assert.deepEqual(ver.validateReliefApplicant(bad).errors, ['invalid_body']);
  });
});

describe('scaffold isolation and hosting', () => {
  it('VeriNow stays isolated from server.js, compliance.js and careApi.js, wired fail-closed in api.js, and never references the provider VeriChar does not use', () => {
    for (const f of ['server.js', 'compliance.js', 'careApi.js']) assert.doesNotMatch(fs.readFileSync(path.join(SRC, f), 'utf8'), /verinow/i, f);
    assert.match(fs.readFileSync(path.join(SRC, 'api.js'), 'utf8'), /createVeriNowRoutes/);
    for (const f of ['verinowGates.js', 'verinowVerification.js', 'verinowStore.js', 'verinowApi.js']) {
      const s = fs.readFileSync(path.join(SRC, f), 'utf8');
      assert.doesNotMatch(s, FORBIDDEN_HOST, f);
      assert.doesNotMatch(s, new RegExp('\\b(' + ['simul', 'ated'].join('') + '|' + ['proto', 'type'].join('') + ')\\b', 'i'), f);
    }
    assert.equal(require('../package.json').dependencies && Object.keys(require('../package.json').dependencies).length > 0, true);
  });
});

// Security-audit hardening (December 17, 2026): agency-bound official domains, challenge-response email
// proof, .us / look-alike / punycode refusal, charity shared-suffix refusal, authoritative source URLs,
// nested unknown fields, and fresh, strictly dated OFAC screening.
describe('VeriNow hardening: government official email is bound to the agency in the public record', () => {
  const govEmail = (address, officialDomain, o = {}) => gov({
    publicRecord: { source: 'fema_directory', matchResult: 'matched', recordId: 'FEMA-REGION-5', officialDomain },
    officialEmail: { address, verified: true, method: 'challenge_response' },
    ...o,
  });

  it('accepts the agency domain and its subdomains, case-insensitively', () => {
    assert.equal(check(govEmail('a@fema.gov', 'fema.gov')).valid, true);
    assert.equal(check(govEmail('a@region5.FEMA.gov', ' FEMA.GOV ')).valid, true);
  });

  it('refuses another agency\'s .gov / .mil mailbox and look-alike prefixes', () => {
    for (const [a, d] of [['a@irs.gov', 'fema.gov'], ['a@notfema.gov', 'fema.gov'], ['a@fema.gov.evil.gov', 'fema.gov'], ['a@fema.gov', 'region5.fema.gov'], ['a@army.mil', 'fema.gov']]) {
      const r = check(govEmail(a, d));
      assert.equal(r.valid, false, a + ' vs ' + d);
      assert.ok(r.errors.includes('official_email_agency_domain_mismatch'), a + ' vs ' + d + ': ' + r.errors.join(','));
    }
  });

  it('refuses a missing or non-government agency official domain in the public record', () => {
    const { officialDomain, ...noDomain } = gov().publicRecord;
    assert.ok(check(gov({ publicRecord: noDomain })).errors.includes('government_official_domain_missing'));
    for (const d of ['relief.org', 'fema.gov.evil.com', 'city.il.us', 'state.il.us', 'ci.springfield.il.us', 'relief.us', 'xn--fema-9za.gov', 'fema.gov.', '', 'gov']) {
      assert.ok(check(govEmail('a@fema.gov', d)).errors.includes('government_official_domain_missing'), JSON.stringify(d));
    }
  });

  it('.us is an open commercial TLD: no .us address is a government email, locality-looking or not', () => {
    for (const a of ['a@relief.us', 'a@city.us', 'a@myfiredept.il.us', 'a@city.il.us', 'a@ci.springfield.il.us', 'a@co.cook.il.us', 'a@state.il.us', 'a@fed.us', 'a@x.gov.us', 'a@city.il.us.']) {
      const r = check(govEmail(a, 'fema.gov'));
      assert.equal(r.valid, false, a);
    }
    assert.deepEqual([...ver.GOVERNMENT_EMAIL_SUFFIXES], ['.gov', '.mil']);
  });

  it('refuses suffix traps, userinfo / display-name tricks, punycode, non-ASCII, IP literals, ports and control characters', () => {
    for (const a of ['a@evil-gov.com', 'a@fema.gov.evil.com', 'a@gov', 'a@.gov', 'mayor@fema.gov@evil.com', 'Mayor <mayor@fema.gov>', 'Mayor <mayor@evil.com>',
      '"a@b"@fema.gov', 'a@xn--fema-9za.gov', 'a@fémа.gov', 'a@1.2.3.4', 'a@[fema.gov]', 'a@fema.gov:25', 'a@fema.gov\u0000', 'a@fe\tma.gov', 'a@fema..gov', 'a@-fema.gov', 'a@fema.gov.']) {
      const r = check(govEmail(a, 'fema.gov'));
      assert.equal(r.valid, false, JSON.stringify(a));
      assert.ok(r.errors.includes('official_email_invalid') || r.errors.includes('official_email_not_government_domain'), JSON.stringify(a) + ': ' + r.errors.join(','));
    }
  });
});

describe('VeriNow hardening: "verified" requires an outbound challenge-response', () => {
  it('a verified flag without method challenge_response is refused for government and charity applicants', () => {
    for (const rec of [gov, charity]) {
      const base = rec().officialEmail;
      for (const method of [undefined, '', 'self_asserted', 'typed', 'link_click', true]) {
        const { method: _m, ...noMethod } = base;
        const email = method === undefined ? noMethod : { ...base, method };
        assert.ok(check(rec({ officialEmail: email })).errors.includes('official_email_verification_method_insufficient'), String(method));
      }
      assert.equal(check(rec({ officialEmail: { ...base, method: ' Challenge_Response ' } })).valid, true);
    }
  });

  it('regional free mailboxes and disposable domains are never official', () => {
    for (const d of ['yahoo.co.uk', 'pm.me', 'protonmail.ch', 'outlook.co.uk', 'mailinator.com', 'yopmail.com']) {
      assert.equal(check(gov({ officialEmail: { address: 'a@' + d, verified: true, method: 'challenge_response' } })).valid, false, d);
      const c = charity();
      assert.equal(check(charity({ publicRecord: { ...c.publicRecord, officialDomain: d }, officialEmail: { address: 'a@' + d, verified: true, method: 'challenge_response' } })).valid, false, d);
    }
    assert.ok(check(gov({ officialEmail: { address: 'a@mail.gmail.com', verified: true, method: 'challenge_response' } })).errors.includes('official_email_free_mailbox_forbidden'));
  });
});

describe('VeriNow hardening: charity official domain must be controlled by the organization', () => {
  it('refuses bare public suffixes and shared-hosting / site-builder suffixes', () => {
    for (const d of ['co.uk', 'org.uk', 'com.au', 'github.io', 'wixsite.com', 'blogspot.com', 'wordpress.com', 'web.app', 'pages.dev', ['net', 'lify.app'].join('')]) {
      const c = charity();
      const r = check(charity({ publicRecord: { ...c.publicRecord, officialDomain: d }, officialEmail: { address: 'a@attacker.' + d, verified: true, method: 'challenge_response' } }));
      assert.ok(r.errors.includes('relief_charity_official_domain_missing'), d + ': ' + r.errors.join(','));
    }
  });

  it('still accepts an organization that lives on its own subdomain of a shared host', () => {
    const c = charity();
    assert.equal(check(charity({ publicRecord: { ...c.publicRecord, officialDomain: 'relieforg.github.io' }, officialEmail: { address: 'aid@relieforg.github.io', verified: true, method: 'challenge_response' } })).valid, true);
  });

  it('refuses punycode in the charity official domain', () => {
    const c = charity();
    assert.ok(check(charity({ publicRecord: { ...c.publicRecord, officialDomain: 'xn--reliefrg-9za.org' } })).errors.includes('relief_charity_official_domain_missing'));
  });
});

describe('VeriNow hardening: public-record source URLs and nested fields', () => {
  const withUrl = (sourceUrl, rec = gov) => { const r = rec(); return rec({ publicRecord: { ...r.publicRecord, sourceUrl } }); };

  it('accepts an authoritative https source URL', () => {
    assert.equal(check(withUrl('https://www.fema.gov/directory/1')).valid, true);
    assert.equal(check(withUrl('https://apps.irs.gov/eo/1', charity)).valid, true);
    const st = gov({ publicRecord: { source: 'state_emergency_management_directory', matchResult: 'matched', recordId: 'IEMA-7', officialDomain: 'illinois.gov' }, officialEmail: { address: 'eoc@illinois.gov', verified: true, method: 'challenge_response' } });
    assert.equal(check(withUrl('https://www.illinois.gov/iema/roster', () => st)).valid, true);
  });

  it('refuses non-https schemes, credentials, ports, IP literals, look-alike and non-authoritative hosts', () => {
    for (const u of ['http://www.fema.gov/x', 'javascript:alert(1)', 'data:text/html,x', 'https://fema.gov@evil.com/x', 'https://user:pw@fema.gov/x',
      'https://www.fema.gov:8443/x', 'https://127.0.0.1/x', 'https://[::1]/x', 'https://localhost/x', ' https://fema.gov/\u0000', 42]) {
      assert.ok(check(withUrl(u)).errors.includes('public_record_source_url_invalid'), JSON.stringify(u));
    }
    for (const u of ['https://fema.gov.evil.com/x', 'https://evil-fema.gov/x', 'https://irs.gov/x', 'https://city.il.us/roster', 'https://relief.us/x']) {
      assert.ok(check(withUrl(u)).errors.includes('public_record_source_url_not_authoritative'), u);
    }
    assert.ok(check(withUrl('https://www.fema.gov/x', charity)).errors.includes('public_record_source_url_not_authoritative'), 'FEMA is not a charity registry');
  });

  it('a URL smuggled in as the record id is refused', () => {
    for (const id of ['https://evil.example/x', 'javascript:alert']) {
      const g = gov();
      assert.ok(check(gov({ publicRecord: { ...g.publicRecord, recordId: id } })).errors.includes('public_record_id_invalid'), id);
    }
  });

  it('unknown nested fields fail closed', () => {
    const g = gov();
    assert.ok(check(gov({ publicRecord: { ...g.publicRecord, verifiedByApplicant: true } })).errors.includes('unknown_field'));
    assert.ok(check(gov({ officialEmail: { ...g.officialEmail, dkim: 'pass' } })).errors.includes('unknown_field'));
    assert.ok(check(gov({ onboarding: { status: 'complete', override: true } })).errors.includes('unknown_field'));
    assert.ok(check(gov({ sanctionsScreening: { ...g.sanctionsScreening, skip: true } })).errors.includes('unknown_field'));
  });
});

describe('VeriNow hardening: OFAC screening must be fresh and strictly dated', () => {
  it('refuses stale screening older than SCREENING_MAX_AGE_DAYS', () => {
    assert.equal(ver.SCREENING_MAX_AGE_DAYS, 31);
    assert.ok(check(gov({ sanctionsScreening: screening({ screenedAt: '2010-01-01' }) })).errors.includes('sanctions_screening_stale'));
    assert.ok(check(charity({ sanctionsScreening: screening({ screenedAt: '2026-11-01T00:00:00Z' }) })).errors.includes('sanctions_screening_stale'));
    assert.equal(check(gov({ sanctionsScreening: screening({ screenedAt: '2026-11-17T12:00:00Z' }) })).valid, true, 'exactly 30 days');
  });

  it('refuses loose or impossible dates, and an invalid now fails closed', () => {
    for (const d of ['December 2026', '2026-12-16 00:00', '2026-02-31T00:00:00Z', '2026-13-01', '12/16/2026', '2026-12-16T25:00:00Z', '2026-12-16T00:00:00']) {
      assert.ok(check(gov({ sanctionsScreening: screening({ screenedAt: d }) })).errors.includes('sanctions_screening_date_invalid'), d);
    }
    for (const now of ['bad', NaN]) {
      const r = ver.validateReliefApplicant(gov({ sanctionsScreening: screening({ screenedAt: '1990-01-01' }) }), { now });
      assert.equal(r.valid, false);
      assert.ok(r.errors.includes('sanctions_screening_date_invalid'), String(now));
    }
    assert.equal(ver.validateReliefApplicant(gov()).valid, true, 'default now is the clock');
  });
});
