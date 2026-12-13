'use strict';

// Offline checks for the VeriCare gates (vericareGates.js) and two-tier veterinary verification
// (vericareVerification.js): Brianne's four decisions of December 12, 2026. No network, no database.

const fs = require('node:fs');
const path = require('node:path');
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const gates = require('../src/vericareGates');
const ver = require('../src/vericareVerification');
const compliance = require('../src/compliance');
const careGuard = require('../src/careGuard');
const readiness = require('../src/mainnetReadiness');
const care = require('../src/careVouchers');

const FORBIDDEN_HOST = new RegExp(['net', 'lify'].join(''), 'i');
const NETWORKS = ['testnet', 'mainnet', 'devnet', '', undefined, null, 'TESTNET'];
const NOW = Date.parse('2026-12-12T12:00:00Z');

describe('VERICARE_CLOSED: closed in source, independent of careVouchers', () => {
  it('is frozen and every wing is false (fail-closed behind healthcare counsel / launch approval)', () => {
    assert.ok(Object.isFrozen(gates.VERICARE_CLOSED));
    assert.deepEqual({ ...gates.VERICARE_CLOSED }, { clinicalCare: false, dentalCare: false, veterinaryCare: false });
    assert.throws(() => { 'use strict'; gates.VERICARE_CLOSED.dentalCare = true; }, TypeError);
  });

  it('dentalCare is a separate key from compliance.js CLOSED.careVouchers, which stays false', () => {
    assert.equal(compliance.CLOSED.careVouchers, false);
    assert.equal(compliance.CLOSED.mainnet, false);
    assert.ok(!('dentalCare' in compliance.CLOSED), 'this branch does not edit compliance.js');
  });
});

describe('Decision 2: evaluateDentalCareGate is its own door', () => {
  it('is closed off-Testnet with 403 compliance_closed, whatever the env says', () => {
    for (const network of NETWORKS.filter((n) => n !== 'testnet')) {
      const g = gates.evaluateDentalCareGate({ VERICARE_DENTAL_TESTNET: 'enabled', CARE_VOUCHERS_TESTNET: 'enabled', VERICARE_VET_TESTNET: 'enabled' }, network);
      assert.equal(g.allowed, false, String(network));
      assert.equal(g.code, 403);
      assert.equal(g.reason, 'compliance_closed');
    }
  });

  it('on Testnet is closed (503 dental_care_disabled) unless VERICARE_DENTAL_TESTNET is exactly "enabled"', () => {
    for (const v of [undefined, '', 'true', '1', 'ENABLED', 'enable', 'disabled']) {
      const g = gates.evaluateDentalCareGate({ VERICARE_DENTAL_TESTNET: v }, 'testnet');
      assert.deepEqual([g.allowed, g.code, g.reason], [false, 503, 'dental_care_disabled'], String(v));
    }
    assert.deepEqual([gates.evaluateDentalCareGate({}, 'testnet').allowed, gates.evaluateDentalCareGate(undefined, 'testnet').code], [false, 503]);
    const open = gates.evaluateDentalCareGate({ VERICARE_DENTAL_TESTNET: ' enabled ' }, 'testnet');
    assert.deepEqual([open.allowed, open.code, open.reason], [true, 200, 'open']);
  });

  it('is independent of Clinical Services: CARE_VOUCHERS_TESTNET never opens dental, and the dental flag never opens clinical', () => {
    assert.equal(gates.evaluateDentalCareGate({ CARE_VOUCHERS_TESTNET: 'enabled' }, 'testnet').allowed, false);
    assert.equal(gates.evaluateClinicalCareGate({ VERICARE_DENTAL_TESTNET: 'enabled' }, 'testnet').allowed, false);
    assert.equal(gates.evaluateClinicalCareGate({ CARE_VOUCHERS_TESTNET: 'enabled' }, 'testnet').allowed, true);
    assert.equal(gates.evaluateDentalCareGate({ CARE_VOUCHERS_TESTNET: 'enabled', VERICARE_DENTAL_TESTNET: 'enabled' }, 'testnet').allowed, true);
  });

  it('clinical door is exactly Wave 4 careVouchersDoor (reused, not reinvented)', () => {
    for (const network of NETWORKS) {
      for (const env of [{}, { CARE_VOUCHERS_TESTNET: 'enabled' }]) {
        const wave4 = compliance.careVouchersDoor({ network, env });
        const g = gates.evaluateClinicalCareGate(env, network);
        assert.equal(g.allowed, wave4.open);
        if (!wave4.open) assert.deepEqual([g.code, g.reason], [wave4.status, wave4.error]);
      }
    }
  });
});

describe('Decision 3: evaluateVeterinaryGate (VERICARE_VET_TESTNET) is dedicated and closed by default', () => {
  it('Testnet is closed (503 veterinary_care_disabled) unless VERICARE_VET_TESTNET is exactly "enabled"', () => {
    for (const v of [undefined, '', 'true', '1', 'ENABLED', 'yes']) {
      const g = gates.evaluateVeterinaryGate({ VERICARE_VET_TESTNET: v }, 'testnet');
      assert.deepEqual([g.allowed, g.code, g.reason], [false, 503, 'veterinary_care_disabled'], String(v));
    }
    assert.deepEqual(gates.evaluateVeterinaryGate({}, 'testnet').allowed, false);
    const open = gates.evaluateVeterinaryGate({ VERICARE_VET_TESTNET: 'enabled' }, 'testnet');
    assert.deepEqual([open.allowed, open.code, open.reason], [true, 200, 'open']);
  });

  it('shares nothing with vendor Testnet gates or the healthcare counsel gates (in both directions)', () => {
    const everythingElse = { CARE_VOUCHERS_TESTNET: 'enabled', VERICARE_DENTAL_TESTNET: 'enabled', VENDOR_TESTNET: 'enabled', NETWORK: 'testnet', VERICARE_VET_TESTNET: 'disabled' };
    assert.equal(gates.evaluateVeterinaryGate(everythingElse, 'testnet').allowed, false);
    assert.equal(gates.evaluateClinicalCareGate({ VERICARE_VET_TESTNET: 'enabled' }, 'testnet').allowed, false);
    assert.equal(gates.evaluateDentalCareGate({ VERICARE_VET_TESTNET: 'enabled' }, 'testnet').allowed, false);
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'vericareGates.js'), 'utf8');
    const veterinary = src.slice(src.indexOf('function evaluateVeterinaryGate'), src.indexOf('module.exports'));
    assert.doesNotMatch(veterinary, /CARE_VOUCHERS_TESTNET|VERICARE_DENTAL_TESTNET|careVouchersDoor|CLOSED\.careVouchers|CLOSED\.dentalCare/);
  });

  it('is closed off-Testnet (403 compliance_closed) while VERICARE_CLOSED.veterinaryCare is false, whatever the env says', () => {
    for (const network of ['mainnet', 'devnet', '', undefined, null, 'TESTNET']) {
      const g = gates.evaluateVeterinaryGate({ VERICARE_VET_TESTNET: 'enabled' }, network);
      assert.deepEqual([g.allowed, g.code, g.reason], [false, 403, 'compliance_closed'], String(network));
    }
  });

  it('the source flag alone never opens Mainnet (BL-2): it is necessary, not sufficient', () => {
    assert.equal(gates.evaluateVeterinaryGate({}, 'mainnet', { veterinaryCare: true }).allowed, false);
    assert.equal(gates.evaluateVeterinaryGate({}, 'devnet', { veterinaryCare: true }).allowed, false);
    assert.equal(gates.evaluateVeterinaryGate({}, 'mainnet', { veterinaryCare: 'true' }).allowed, false);
    assert.equal(gates.evaluateVeterinaryGate({}, 'mainnet').allowed, false);
  });
});

describe('Zero-PHI is reused from careGuard.js, not reinvented', () => {
  it('re-exports the Wave 4 guard functions by identity', () => {
    assert.equal(gates.assertNoPhi, careGuard.assertNoPhi);
    assert.equal(gates.assertJsonOnly, careGuard.assertJsonOnly);
    assert.equal(gates.sendCareGuardError, careGuard.sendCareGuardError);
    assert.equal(gates.CareGuardError, careGuard.CareGuardError);
    assert.throws(() => gates.assertNoPhi({ patientName: 'x' }), /phi_field_forbidden/);
  });
});

const license = (o = {}) => ({ licenseNumber: 'VET-123456', issuingState: 'IL', status: 'active', expiresAt: '2027-06-30', ...o });
const clinic = (o = {}) => ({
  providerType: 'vet_clinic', vendorOnboarding: { status: 'complete' }, sanctionsScreening: { result: 'clear', screenedAt: '2026-12-01T00:00:00Z' },
  license: license(), services: ['vet_exam', 'vaccination_rabies', 'grooming'], ...o,
});
const groomer = (o = {}) => ({
  providerType: 'groomer', vendorOnboarding: { status: 'complete' }, sanctionsScreening: { result: 'clear', screenedAt: '2026-12-01T00:00:00Z' },
  services: ['grooming', 'nail_care'], ...o,
});

describe('Decision 4: classifyVetProviderTier', () => {
  it('vet_clinic is Tier 1, groomer is Tier 2, anything else fails closed (null)', () => {
    assert.equal(ver.classifyVetProviderTier('vet_clinic'), 1);
    assert.equal(ver.classifyVetProviderTier(' Vet_Clinic '), 1);
    assert.equal(ver.classifyVetProviderTier('groomer'), 2);
    for (const v of ['', 'veterinarian', 'hospital', 'pet_store', null, undefined, 7, {}]) assert.equal(ver.classifyVetProviderTier(v), null, String(v));
  });
});

describe('Decision 4: canProviderOfferService blocks groomers from medical and rabies services', () => {
  it('groomers may offer only grooming services (H-4: boarding and day care are a licensed facility type)', () => {
    for (const s of ver.GROOMING_SERVICES) assert.deepEqual(ver.canProviderOfferService('groomer', s), { allowed: true, tier: 2, reason: 'ok' }, s);
  });

  it('groomers are blocked from every medical service, and rabies has its own explicit reason', () => {
    for (const s of ver.MEDICAL_SERVICES) {
      const v = ver.canProviderOfferService('groomer', s);
      assert.equal(v.allowed, false, s);
      assert.equal(v.reason, s === 'vaccination_rabies' ? 'groomer_rabies_vaccination_forbidden' : 'groomer_medical_service_forbidden', s);
    }
    assert.ok(ver.MEDICAL_SERVICES.includes(ver.RABIES_SERVICE));
    for (const s of ver.VACCINATION_SERVICES) assert.ok(ver.MEDICAL_SERVICES.includes(s), s + ' is medical');
  });

  it('vet clinics may offer every known service (once their license verifies); unknown types and services fail closed', () => {
    for (const s of ver.KNOWN_SERVICES) assert.equal(ver.canProviderOfferService('vet_clinic', s).allowed, true, s);
    assert.deepEqual(ver.canProviderOfferService('vet_clinic', 'human_surgery'), { allowed: false, tier: 1, reason: 'unknown_service' });
    assert.deepEqual(ver.canProviderOfferService('pet_store', 'grooming'), { allowed: false, tier: null, reason: 'unknown_provider_type' });
  });
});

describe('Decision 4: validateVetProviderOnboarding', () => {
  const v = (input) => ver.validateVetProviderOnboarding(input, { now: NOW });

  it('Tier 1 vet clinic with a verified state license, onboarding and clear screening is valid', () => {
    const r = v(clinic());
    assert.deepEqual([r.valid, r.tier, r.errors], [true, 1, []]);
    assert.deepEqual(r.requirements, ['state_veterinary_license', 'vendor_onboarding', 'ofac_sanctions_screening', 'zero_phi_no_pet_owner_pii']);
  });

  it('Tier 1 requires the license: missing, malformed, wrong state, inactive and expired are all refused', () => {
    assert.deepEqual(v(clinic({ license: undefined })).errors, ['license_required']);
    assert.deepEqual(v(clinic({ license: license({ licenseNumber: '1' }) })).errors, ['license_number_invalid']);
    assert.deepEqual(v(clinic({ license: license({ issuingState: 'ZZ' }) })).errors, ['license_state_invalid']);
    assert.deepEqual(v(clinic({ license: license({ status: 'suspended' }) })).errors, ['license_not_active']);
    assert.deepEqual(v(clinic({ license: license({ status: 'expired' }) })).errors, ['license_not_active']);
    assert.deepEqual(v(clinic({ license: license({ expiresAt: '2026-12-11' }) })).errors, ['license_expired']);
    assert.deepEqual(v(clinic({ license: license({ expiresAt: 'next year' }) })).errors, ['license_expiry_invalid']);
    assert.equal(v(clinic({ license: license({ expiresAt: '2026-12-12' }) })).valid, true, 'a date-only expiry is valid through that day');
  });

  it('Tier 2 groomer needs standard onboarding + clear screening only, no state veterinary license', () => {
    const r = v(groomer());
    assert.deepEqual([r.valid, r.tier, r.errors], [true, 2, []]);
    assert.ok(!r.requirements.includes('state_veterinary_license'));
    assert.equal(v(groomer({ license: undefined })).valid, true);
  });

  it('both tiers require complete vendor onboarding and clear OFAC / sanctions screening', () => {
    for (const make of [clinic, groomer]) {
      assert.deepEqual(v(make({ vendorOnboarding: { status: 'pending' } })).errors, ['vendor_onboarding_incomplete']);
      assert.deepEqual(v(make({ vendorOnboarding: undefined })).errors, ['vendor_onboarding_incomplete']);
      assert.deepEqual(v(make({ sanctionsScreening: { result: 'hit', screenedAt: '2026-12-01T00:00:00Z' } })).errors, ['sanctions_screening_not_clear']);
      assert.deepEqual(v(make({ sanctionsScreening: { result: 'review', screenedAt: '2026-12-01T00:00:00Z' } })).errors, ['sanctions_screening_not_clear']);
      assert.deepEqual(v(make({ sanctionsScreening: undefined })).errors, ['sanctions_screening_not_clear']);
      assert.deepEqual(v(make({ sanctionsScreening: { result: 'clear', screenedAt: '2027-01-01T00:00:00Z' } })).errors, ['sanctions_screening_date_invalid']);
    }
  });

  it('a groomer listing or attesting any medical or rabies vaccination service is refused', () => {
    assert.deepEqual(v(groomer({ services: ['grooming', 'vaccination_rabies'] })).errors, ['groomer_rabies_vaccination_forbidden']);
    assert.deepEqual(v(groomer({ services: ['vet_exam', 'vaccination_core'] })).errors, ['groomer_medical_service_forbidden']);
    assert.equal(v(groomer({ services: ['vaccination_rabies'] })).valid, false);
    assert.deepEqual(v(groomer({ services: ['mystery'] })).errors, ['unknown_service']);
    assert.deepEqual(v(groomer({ services: 'grooming' })).errors, ['services_invalid']);
  });

  it('a vet clinic with no license cannot offer vaccinations, even though the service itself is allowed for the tier', () => {
    const r = v(clinic({ license: undefined, services: ['vaccination_rabies'] }));
    assert.equal(r.valid, false);
    assert.deepEqual(r.errors, ['license_required']);
  });

  it('Zero-PHI: pet-owner and patient identifiers, notes, uploads and location are refused with paths only', () => {
    const r = v(clinic({ ownerName: 'x', petOwner: { email: 'a@b.co' }, notes: 'n', photo: 'p' }));
    assert.equal(r.valid, false);
    assert.ok(r.errors.includes('phi_field_forbidden'));
    assert.ok(r.paths.includes('notes') && r.paths.includes('petOwner.email'));
    assert.ok(!JSON.stringify(r).includes('a@b.co'), 'values are never echoed');
    assert.ok(v(groomer({ address: '1 Main St' })).errors.includes('phi_field_forbidden'));
    assert.ok(v(groomer({ gps: { lat: 1 } })).errors.includes('phi_field_forbidden'));
  });

  it('unknown fields, unknown provider types and non-objects fail closed', () => {
    assert.ok(v(groomer({ extra: 1 })).errors.includes('unknown_field'));
    assert.deepEqual(v(groomer({ providerType: 'pet_store' })).errors, ['unknown_provider_type']);
    assert.deepEqual(v(null).errors, ['invalid_body']);
    assert.deepEqual(v([]).errors, ['invalid_body']);
    assert.equal(v({}).valid, false);
  });
});


describe('BL-2: the Veterinary door cannot open on Mainnet from one boolean (fail-closed Mainnet readiness gate)', () => {
  const verified = (g) => ({ ...g, status: 'verified_testnet' });
  const allCoreVerified = readiness.MAINNET_GATES.map(verified);
  const vetGate = (id, status = 'verified_testnet') => ({ id, category: 'legal_compliance', title: id, status, blocker_for_mainnet: true, evidence: 'counsel opinion on file' });
  const vetGates = (status) => gates.VET_COUNSEL_GATE_IDS.map((id) => vetGate(id, status));
  const OPEN = { veterinaryCare: true };
  const eligible = { mainnetOpen: true, gates: [...allCoreVerified, ...vetGates()] };
  const door = (over = {}, closed = OPEN) => gates.evaluateVeterinaryGate({ VERICARE_VET_TESTNET: 'enabled' }, 'mainnet', closed, { ...eligible, ...over });

  it('names four Veterinary counsel gates, none of which is a row in mainnetReadiness.js yet (so the real door is closed by construction)', () => {
    assert.deepEqual([...gates.VET_COUNSEL_GATE_IDS].sort(), ['vet_boarding_kennel_licensing_review', 'vet_charity_solicitation_platform_review', 'vet_irc170_charitable_gift_opinion', 'vet_state_practice_vcpr_review']);
    assert.ok(Object.isFrozen(gates.VET_COUNSEL_GATE_IDS));
    for (const id of gates.VET_COUNSEL_GATE_IDS) assert.ok(!readiness.MAINNET_GATES.some((g) => g.id === id), id);
  });

  it('the real source state is closed on Mainnet even with the flag flipped: compliance Mainnet closed, Goods not ready, every vet gate missing', () => {
    const g = gates.evaluateVeterinaryGate({}, 'mainnet', OPEN);
    assert.deepEqual([g.allowed, g.code, g.reason], [false, 403, 'compliance_closed']);
    assert.ok(g.blockers.includes('compliance_mainnet_closed'));
    assert.ok(g.blockers.includes('goods_mainnet_readiness_not_ready'));
    for (const id of gates.VET_COUNSEL_GATE_IDS) assert.ok(g.blockers.includes(id), id);
    assert.equal(compliance.CLOSED.mainnet, false);
    assert.equal(readiness.evaluateMainnetReadiness().ready_for_mainnet, false);
  });

  it('with the flag edited but compliance.js CLOSED.mainnet still false, Mainnet stays 403 (vet gates alone are not enough)', () => {
    const g = door({ mainnetOpen: false });
    assert.deepEqual([g.allowed, g.code, g.reason], [false, 403, 'compliance_closed']);
    assert.deepEqual(g.blockers, ['compliance_mainnet_closed']);
  });

  it('with the flag edited and Mainnet open but a Goods core gate pending, it stays 403', () => {
    const core = readiness.CORE_MAINNET_GATES[0];
    const g = door({ gates: [...allCoreVerified.map((x) => (x.id === core.id ? { ...x, status: 'pending_signoff' } : x)), ...vetGates()] });
    assert.equal(g.allowed, false);
    assert.deepEqual(g.blockers, ['goods_mainnet_readiness_not_ready']);
  });

  it('every Veterinary counsel gate is individually required: pending, missing, duplicated or malformed keeps it closed', () => {
    for (const id of gates.VET_COUNSEL_GATE_IDS) {
      const without = [...allCoreVerified, ...gates.VET_COUNSEL_GATE_IDS.filter((x) => x !== id).map((x) => vetGate(x))];
      assert.deepEqual(door({ gates: without }).blockers, [id], 'missing ' + id);
      const pending = [...allCoreVerified, ...gates.VET_COUNSEL_GATE_IDS.map((x) => vetGate(x, x === id ? 'pending_signoff' : 'verified_testnet'))];
      assert.deepEqual(door({ gates: pending }).blockers, [id], 'pending ' + id);
      const dup = [...allCoreVerified, ...gates.VET_COUNSEL_GATE_IDS.map((x) => vetGate(x)), vetGate(id, 'pending_signoff')];
      assert.deepEqual(door({ gates: dup }).blockers, [id], 'duplicate ' + id);
      const wrongCategory = [...allCoreVerified, ...gates.VET_COUNSEL_GATE_IDS.map((x) => ({ ...vetGate(x), ...(x === id ? { category: 'technical_xrpl' } : {}) }))];
      assert.deepEqual(door({ gates: wrongCategory }).blockers, [id], 'category ' + id);
      const noEvidence = [...allCoreVerified, ...gates.VET_COUNSEL_GATE_IDS.map((x) => ({ ...vetGate(x), ...(x === id ? { evidence: '' } : {}) }))];
      assert.deepEqual(door({ gates: noEvidence }).blockers, [id], 'evidence ' + id);
    }
    for (const bad of [undefined, null, [], 'x', {}]) assert.equal(door({ gates: bad }).allowed, false, JSON.stringify(bad));
  });

  it('opens only when ALL four conditions hold (flag, compliance Mainnet, Goods readiness, every vet gate) and only on exactly mainnet', () => {
    const g = door();
    assert.deepEqual([g.allowed, g.code, g.reason, g.wing], [true, 200, 'open', 'veterinaryCare']);
    for (const closed of [{ veterinaryCare: false }, { veterinaryCare: 'true' }, { veterinaryCare: 1 }, {}, null]) assert.equal(door({}, closed).allowed, false, JSON.stringify(closed));
    for (const network of ['devnet', 'MAINNET', ' mainnet', '', undefined, null]) {
      assert.equal(gates.evaluateVeterinaryGate({ VERICARE_VET_TESTNET: 'enabled' }, network, OPEN, eligible).allowed, false, String(network));
    }
    for (const mainnetOpen of ['true', 1, undefined, null]) assert.equal(door({ mainnetOpen }).allowed, false, String(mainnetOpen) + ' (undefined falls back to the real compliance.js value, false)');
  });

  it('Testnet behavior is unchanged: the env flag opens it, nothing about Mainnet readiness is consulted', () => {
    assert.equal(gates.evaluateVeterinaryGate({ VERICARE_VET_TESTNET: 'enabled' }, 'testnet', { veterinaryCare: false }, { mainnetOpen: false, gates: [] }).allowed, true);
    assert.equal(gates.evaluateVeterinaryGate({}, 'testnet', OPEN, eligible).allowed, false);
  });

  it('VERICARE_CLOSED stays false in source and Mainnet stays closed in compliance.js', () => {
    assert.equal(gates.VERICARE_CLOSED.veterinaryCare, false);
    assert.equal(compliance.CLOSED.mainnet, false);
    assert.equal(compliance.CLOSED.careVouchers, false);
  });
});

describe('BL-3: Dentistry cannot slip through the Clinical door (dental category bypass closed)', () => {
  const CLINICAL_ONLY = { CARE_VOUCHERS_TESTNET: 'enabled' };
  const DENTAL_ONLY = { VERICARE_DENTAL_TESTNET: 'enabled' };
  const BOTH = { CARE_VOUCHERS_TESTNET: 'enabled', VERICARE_DENTAL_TESTNET: 'enabled' };

  it('derives the dental categories from the Wave 4 table by profession (dds_dmd), not by a hand-typed list', () => {
    assert.deepEqual([...gates.DENTAL_CARE_CATEGORIES], ['pediatric_dental_exam']);
    assert.ok(Object.isFrozen(gates.DENTAL_CARE_CATEGORIES));
    for (const [code, c] of Object.entries(care.SERVICE_CATEGORIES)) assert.equal(gates.isDentalCareCategory(code), c.professions.includes('dds_dmd'), code);
    for (const v of [undefined, null, 7, {}, 'dental', 'PEDIATRIC_DENTAL_EXAM']) assert.equal(gates.isDentalCareCategory(v), false, String(v));
  });

  it('CARE_VOUCHERS_TESTNET=enabled alone does NOT open a dental category (503 dental_care_disabled) but still opens every other one', () => {
    const d = gates.evaluateCareCategoryGate('pediatric_dental_exam', CLINICAL_ONLY, 'testnet');
    assert.deepEqual([d.allowed, d.code, d.reason, d.wing], [false, 503, 'dental_care_disabled', 'dentalCare']);
    for (const code of care.CATEGORY_CODES.filter((c) => c !== 'pediatric_dental_exam')) {
      const g = gates.evaluateCareCategoryGate(code, CLINICAL_ONLY, 'testnet');
      assert.deepEqual([g.allowed, g.reason], [true, 'open'], code);
    }
  });

  it('VERICARE_DENTAL_TESTNET=enabled alone opens no Clinical category, and a dental category needs its own flag on Testnet', () => {
    assert.equal(gates.evaluateCareCategoryGate('pediatric_dental_exam', DENTAL_ONLY, 'testnet').allowed, true, 'the dental door itself; careApi also still needs the care-voucher door');
    assert.equal(gates.evaluateCareCategoryGate('primary_care_visit', DENTAL_ONLY, 'testnet').allowed, false);
    assert.equal(gates.evaluateCareCategoryGate('pediatric_dental_exam', BOTH, 'testnet').allowed, true);
  });

  it('every dental category is 403 compliance_closed on Mainnet and any non-testnet value, whatever the env says', () => {
    for (const network of ['mainnet', 'devnet', '', undefined, null, 'TESTNET']) {
      for (const env of [{}, CLINICAL_ONLY, DENTAL_ONLY, BOTH]) {
        const g = gates.evaluateCareCategoryGate('pediatric_dental_exam', env, network);
        assert.deepEqual([g.allowed, g.code, g.reason], [false, 403, 'compliance_closed'], String(network));
      }
    }
  });

  it('unknown, missing and prototype-key categories fail closed', () => {
    for (const c of [undefined, null, '', 'dental', 'laboratory_testing', 'imaging', '__proto__', 'constructor', 'toString', 7, {}]) {
      const g = gates.evaluateCareCategoryGate(c, BOTH, 'testnet');
      assert.deepEqual([g.allowed, g.code, g.reason], [false, 403, 'compliance_closed'], String(c));
    }
  });

  it('behavioral health stays closed in source on every network (unchanged by this fix)', () => {
    assert.equal(care.categoryOpen('behavioral_health_session'), false);
    assert.equal(compliance.CARE_CATEGORY_DOORS.behavioral_health_session, false);
  });

  it('careApi.js enforces it on every category-bearing route (gateOk, block creation, config), not only in this module', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'careApi.js'), 'utf8');
    assert.match(src, /require\('\.\/vericareGates'\)/);
    assert.match(src, /async function gateOk\([^)]*\) \{\n\s+if \(!categoryDoorOk\(response, category\)\) return false;/);
    assert.match(src, /const input = care\.validateBlockInput\(body\);\n\s+if \(!categoryDoorOk\(response, input\.serviceCategory\)\) return undefined;/);
    assert.match(src, /evaluateCareCategoryGate\(code, env, network\)\.allowed/);
  });
});

describe('H-4: Illinois boarding-license split (groomer vs boarding_facility, facility license required)', () => {
  const v = (input) => ver.validateVetProviderOnboarding(input, { now: NOW });
  const base = () => ({ vendorOnboarding: { status: 'complete' }, sanctionsScreening: { result: 'clear', screenedAt: '2026-12-01T00:00:00Z' } });
  const facility = (o = {}) => ({ licenseNumber: 'KO-20481', issuingState: 'IL', licenseType: 'kennel_operator', status: 'active', expiresAt: '2027-06-30', ...o });
  const boarder = (o = {}) => ({ ...base(), providerType: 'boarding_facility', services: ['boarding'], facilityLicense: facility(), ...o });

  it('groomers are limited to grooming services and can never list boarding or day care', () => {
    assert.deepEqual([...ver.GROOMING_SERVICES], ['grooming', 'bathing', 'coat_care', 'nail_care']);
    assert.deepEqual([...ver.FACILITY_SERVICES], ['boarding', 'day_care']);
    for (const s of ver.GROOMING_SERVICES) assert.deepEqual(ver.canProviderOfferService('groomer', s), { allowed: true, tier: 2, reason: 'ok' }, s);
    for (const s of ver.FACILITY_SERVICES) assert.deepEqual(ver.canProviderOfferService('groomer', s), { allowed: false, tier: 2, reason: 'groomer_boarding_requires_boarding_facility' }, s);
    for (const s of ['grooming', 'nail_care']) assert.equal(v({ ...base(), providerType: 'groomer', services: [s] }).valid, true, s);
    for (const s of ver.FACILITY_SERVICES) assert.deepEqual(v({ ...base(), providerType: 'groomer', services: ['grooming', s] }).errors, ['groomer_boarding_requires_boarding_facility'], s);
    assert.deepEqual(v({ ...base(), providerType: 'groomer', services: ['boarding'], facilityLicense: facility() }).errors, ['groomer_boarding_requires_boarding_facility'], 'a license does not turn a groomer into a boarding facility');
  });

  it('boarding_facility is its own Tier 2 provider type: non-medical, never rabies or any medical service', () => {
    assert.equal(ver.classifyVetProviderTier('boarding_facility'), 2);
    assert.equal(ver.classifyVetProviderTier(' Boarding_Facility '), 2);
    assert.ok(ver.NON_MEDICAL_SERVICES.includes('boarding') && ver.NON_MEDICAL_SERVICES.includes('day_care') && !ver.MEDICAL_SERVICES.includes('boarding'));
    for (const s of [...ver.FACILITY_SERVICES, ...ver.GROOMING_SERVICES]) assert.equal(ver.canProviderOfferService('boarding_facility', s).allowed, true, s);
    for (const s of ver.MEDICAL_SERVICES) {
      const r = ver.canProviderOfferService('boarding_facility', s);
      assert.equal(r.allowed, false, s);
      assert.equal(r.reason, s === 'vaccination_rabies' ? 'boarding_facility_rabies_vaccination_forbidden' : 'boarding_facility_medical_service_forbidden', s);
    }
  });

  it('Illinois: an active kennel operator license covers boarding, with the license in requirements', () => {
    const r = v(boarder());
    assert.deepEqual([r.valid, r.tier, r.errors], [true, 2, []]);
    assert.deepEqual(r.requirements, ['boarding_facility_license', 'vendor_onboarding', 'ofac_sanctions_screening', 'zero_phi_no_pet_owner_pii']);
    assert.ok(!r.requirements.includes('state_veterinary_license'), 'still no veterinary license for a boarding facility');
  });

  it('boarding and day care are refused with no facility license (the audit probe: unlicensed boarding used to validate)', () => {
    assert.deepEqual(v(boarder({ facilityLicense: undefined })).errors, ['facility_license_required']);
    assert.deepEqual(v(boarder({ facilityLicense: undefined, services: ['day_care'] })).errors, ['facility_license_required']);
    assert.deepEqual(v(boarder({ facilityLicense: 'KO-20481' })).errors, ['facility_license_required']);
    assert.deepEqual(v(boarder({ facilityLicense: null, services: [] })).errors, ['facility_license_required'], 'a boarding_facility always needs its license');
  });

  it('the facility license must be well formed, in a real state, active and unexpired', () => {
    assert.deepEqual(v(boarder({ facilityLicense: facility({ licenseNumber: '1' }) })).errors, ['facility_license_number_invalid']);
    assert.deepEqual(v(boarder({ facilityLicense: facility({ issuingState: 'ZZ' }) })).errors, ['facility_license_state_invalid']);
    assert.deepEqual(v(boarder({ facilityLicense: facility({ status: 'suspended' }) })).errors, ['facility_license_not_active']);
    assert.deepEqual(v(boarder({ facilityLicense: facility({ expiresAt: '2026-12-11' }) })).errors, ['facility_license_expired']);
    assert.deepEqual(v(boarder({ facilityLicense: facility({ expiresAt: 'soon' }) })).errors, ['facility_license_expiry_invalid']);
    assert.deepEqual(v(boarder({ facilityLicense: facility({ licenseType: 'groomer' }) })).errors, ['facility_license_type_invalid']);
    assert.equal(v(boarder({ facilityLicense: facility({ expiresAt: '2026-12-12' }) })).valid, true, 'a date-only expiry is valid through that day');
  });

  it('Illinois license types are matched to the service: boarding needs a kennel operator, day care needs a day care operator', () => {
    assert.deepEqual(ver.BOARDING_LICENSE_RULES.IL.types, { boarding: ['kennel_operator'], day_care: ['day_care_operator'] });
    assert.deepEqual(v(boarder({ services: ['day_care'] })).errors, ['facility_license_type_does_not_cover_day_care']);
    assert.deepEqual(v(boarder({ services: ['day_care'], facilityLicense: facility({ licenseType: 'day_care_operator' }) })).errors, []);
    assert.deepEqual(v(boarder({ services: ['boarding'], facilityLicense: facility({ licenseType: 'day_care_operator' }) })).errors, ['facility_license_type_does_not_cover_boarding']);
    assert.deepEqual(v(boarder({ services: ['boarding'], facilityLicense: facility({ licenseType: 'boarding_facility' }) })).errors, ['facility_license_type_does_not_cover_boarding'], 'IL names kennel_operator');
    assert.equal(v(boarder({ services: ['boarding', 'day_care', 'grooming'], facilityLicense: facility() })).valid, false, 'one license type cannot cover both IL categories');
  });

  it('a state counsel has not ruled on fails closed to a facility license of a generic type, with no vet-clinic exemption', () => {
    assert.equal(ver.BOARDING_LICENSE_RULES.TX, undefined);
    assert.equal(v(boarder({ facilityLicense: facility({ issuingState: 'TX', licenseType: 'boarding_facility' }) })).valid, true);
    assert.equal(v(boarder({ facilityLicense: facility({ issuingState: 'TX', licenseType: 'kennel_operator' }), services: ['day_care'] })).valid, true);
    assert.deepEqual(v(boarder({ facilityLicense: undefined, services: ['boarding'] })).errors, ['facility_license_required']);
    assert.ok(Object.isFrozen(ver.BOARDING_LICENSE_RULES) && Object.isFrozen(ver.BOARDING_LICENSE_RULES.IL));
  });

  it('a vet clinic that lists boarding: exempt only with an Illinois veterinary license (statutory carve-out); anywhere else it needs a facility license', () => {
    const clinic = (o = {}) => ({ ...base(), providerType: 'vet_clinic', license: { licenseNumber: 'VET-123456', issuingState: 'IL', status: 'active', expiresAt: '2027-06-30' }, services: ['vet_exam', 'boarding'], ...o });
    assert.equal(v(clinic()).valid, true, 'Illinois veterinary hospitals are outside the kennel definition');
    assert.ok(!v(clinic()).requirements.includes('boarding_facility_license'));
    const tx = clinic({ license: { licenseNumber: 'VET-123456', issuingState: 'TX', status: 'active', expiresAt: '2027-06-30' } });
    assert.deepEqual(v(tx).errors, ['facility_license_required']);
    assert.ok(v(tx).requirements.includes('boarding_facility_license'));
    assert.equal(v({ ...tx, facilityLicense: facility({ issuingState: 'TX', licenseType: 'boarding_facility' }) }).valid, true);
    assert.equal(v(clinic({ services: ['vet_exam', 'grooming'] })).valid, true, 'no facility service, no facility license');
    assert.deepEqual(v(clinic({ license: undefined })).errors, ['license_required', 'facility_license_required'], 'a missing veterinary license earns no exemption');
    assert.equal(v(clinic({ license: { licenseNumber: 'VET-123456', issuingState: 'IL', status: 'inactive', expiresAt: '2027-06-30' } })).valid, false);
  });

  it('Zero-PHI still applies to the new record: the facility license is an allowlisted field, not a place for pet-owner data', () => {
    const r = v(boarder({ facilityLicense: { ...facility(), ownerPhone: '5551234567', notes: 'x' } }));
    assert.equal(r.valid, false);
    assert.ok(r.errors.includes('phi_field_forbidden'));
    assert.ok(r.paths.includes('facilityLicense.notes'));
    assert.ok(!JSON.stringify(r).includes('5551234567'));
    assert.ok(v({ ...boarder(), extra: 1 }).errors.includes('unknown_field'));
  });
});

describe('hosting: VeriCare modules and tests never reference the provider VeriChar does not use', () => {
  for (const f of ['src/vericareGates.js', 'src/vericareVerification.js', 'tests/vericareGates_test.js']) {
    it(f, () => assert.doesNotMatch(fs.readFileSync(path.join(__dirname, '..', f), 'utf8'), FORBIDDEN_HOST));
  }
});
