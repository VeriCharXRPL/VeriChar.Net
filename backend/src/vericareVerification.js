'use strict';

/**
 * VeriCare Veterinary Services: two-tier provider verification (net-new, pure, no I/O, no
 * dependencies beyond Wave 4's careGuard.js for Zero-PHI). Approved by Brianne, December 12, 2026.
 *
 *   Tier 1  vet_clinic  Veterinary medical and vaccination providers (exams, treatment, emergency
 *                       stabilization, spay/neuter, veterinary dental, recovery care and every
 *                       vaccination including rabies). Requires: STATE VETERINARY LICENSE
 *                       (license number, issuing state, active, not expired) + standard vendor
 *                       onboarding + OFAC / sanctions screening (clear) + Zero-PHI / no pet-owner PII.
 *   Tier 2  groomer     Non-medical grooming providers (grooming, bathing, coat and nail care).
 *                       Requires: standard vendor onboarding + OFAC / sanctions screening (clear).
 *                       NO state veterinary license is required, and a groomer can never list or
 *                       attest any regulated medical or vaccination service (rabies especially),
 *                       and (H-4) can never list boarding or day care.
 *   Tier 2  boarding_facility  Boarding and day care (H-4, Chuck Norris audit). Non-medical, but NOT
 *                       unlicensed: Illinois requires an IDOA kennel operator license for boarding
 *                       (more than 12 hours or overnight) and a day care operator license for day
 *                       care (225 ILCS 605/2, 605/3(a)). Requires everything a groomer needs PLUS an
 *                       active, unexpired facilityLicense of the right type. Boarding and day care
 *                       can be listed ONLY with that license (a vet clinic in a state that exempts
 *                       veterinary hospitals is the one exception, see BOARDING_LICENSE_RULES).
 *
 * This module does not call a state board, OFAC or any registry: it validates the RESULTS that the
 * existing vendor onboarding and screening code (screeningGate.js / vendorStore.js) and a state
 * board lookup hand to it. Unknown provider types and unknown services fail closed.
 */

const careGuard = require('./careGuard');

const TIER_VET_CLINIC = 1;
const TIER_GROOMER = 2; // non-medical, no veterinary license: groomers and boarding facilities

const PROVIDER_TYPES = Object.freeze({ VET_CLINIC: 'vet_clinic', GROOMER: 'groomer', BOARDING_FACILITY: 'boarding_facility' });

/** Regulated medical services: Tier 1 only (veterinary practice is state-licensed). */
const MEDICAL_SERVICES = Object.freeze([
  'vet_exam', 'vet_treatment', 'emergency_stabilization', 'spay_neuter', 'veterinary_dental', 'recovery_care',
  'vaccination_rabies', 'vaccination_core', 'vaccination_lifestyle',
]);
/** Every vaccination service is medical; rabies is called out because states and localities set its rules. */
const VACCINATION_SERVICES = Object.freeze(['vaccination_rabies', 'vaccination_core', 'vaccination_lifestyle']);
const RABIES_SERVICE = 'vaccination_rabies';
/** Non-medical grooming: a groomer, a boarding facility and a vet clinic may all offer these. */
const GROOMING_SERVICES = Object.freeze(['grooming', 'bathing', 'coat_care', 'nail_care']);
/**
 * Non-medical but state-LICENSED facility services (H-4): boarding (more than 12 hours or overnight) and day
 * care (12 hours or less). Listed only with a facilityLicense; a groomer may never list them.
 */
const FACILITY_SERVICES = Object.freeze(['boarding', 'day_care']);
const NON_MEDICAL_SERVICES = Object.freeze([...GROOMING_SERVICES, ...FACILITY_SERVICES]);
const KNOWN_SERVICES = Object.freeze([...MEDICAL_SERVICES, ...NON_MEDICAL_SERVICES]);

const US_STATES = Object.freeze(new Set([
  'AL', 'AK', 'AZ', 'AR', 'CA', 'CO', 'CT', 'DE', 'FL', 'GA', 'HI', 'ID', 'IL', 'IN', 'IA', 'KS', 'KY', 'LA', 'ME', 'MD',
  'MA', 'MI', 'MN', 'MS', 'MO', 'MT', 'NE', 'NV', 'NH', 'NJ', 'NM', 'NY', 'NC', 'ND', 'OH', 'OK', 'OR', 'PA', 'RI', 'SC',
  'SD', 'TN', 'TX', 'UT', 'VT', 'VA', 'WA', 'WV', 'WI', 'WY', 'DC', 'PR', 'GU', 'VI', 'AS', 'MP',
]));

/**
 * Facility-license rules by state, OWNED BY COUNSEL (audit Q-V3): add a state only with counsel's per-state
 * answer. A state that is not in this table fails closed to a license for every facility service, with any
 * of GENERIC_FACILITY_LICENSE_TYPES, and no vet-clinic exemption.
 *   Illinois (verified on ilga.gov, 225 ILCS 605/2 and 605/3(a)): boarding -> kennel_operator,
 *   day_care -> day_care_operator; an Illinois veterinary hospital or clinic is carved out of the kennel
 *   definition, so a vet clinic whose veterinary license is Illinois needs no facility license.
 */
const BOARDING_LICENSE_RULES = Object.freeze({
  IL: Object.freeze({ types: Object.freeze({ boarding: Object.freeze(['kennel_operator']), day_care: Object.freeze(['day_care_operator']) }), vetClinicExempt: true }),
});
const GENERIC_FACILITY_LICENSE_TYPES = Object.freeze(['kennel_operator', 'day_care_operator', 'boarding_facility']);
const FACILITY_LICENSE_TYPES = Object.freeze([...new Set([...GENERIC_FACILITY_LICENSE_TYPES, ...Object.values(BOARDING_LICENSE_RULES).flatMap((r) => Object.values(r.types).flat())])]);

const LICENSE_NUMBER_RE = /^[A-Za-z0-9][A-Za-z0-9./-]{2,31}$/;
const ALLOWED_FIELDS = ['providerType', 'vendorOnboarding', 'sanctionsScreening', 'license', 'facilityLicense', 'services'];

const str = (v) => (typeof v === 'string' ? v.trim() : '');
const isPlainObject = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/**
 * Which tier a provider type belongs to.
 * @param {string} providerType  'vet_clinic' | 'groomer' | 'boarding_facility' (case and surrounding space ignored)
 * @returns {1|2|null}  1 = vet clinic (state license), 2 = groomer or boarding facility (no veterinary license), null = unknown (fail closed)
 */
function classifyVetProviderTier(providerType) {
  const t = str(providerType).toLowerCase();
  if (t === PROVIDER_TYPES.VET_CLINIC) return TIER_VET_CLINIC;
  if (t === PROVIDER_TYPES.GROOMER || t === PROVIDER_TYPES.BOARDING_FACILITY) return TIER_GROOMER;
  return null;
}

/**
 * Whether a provider type may list or attest a service. Pure and type-based: a vet clinic may
 * offer every known service once its license verifies; a groomer may offer only grooming services
 * and NEVER a medical or vaccination service (rabies included) or boarding or day care; a boarding
 * facility may offer boarding, day care and grooming, never a medical service. Type-based means the
 * facility LICENSE is not checked here: validateVetProviderOnboarding enforces it (H-4).
 * @param {string} providerType
 * @param {string} service  one of KNOWN_SERVICES
 * @returns {{ allowed: boolean, tier: 1|2|null, reason: string }}
 */
function canProviderOfferService(providerType, service) {
  const tier = classifyVetProviderTier(providerType);
  const s = str(service).toLowerCase();
  if (tier === null) return { allowed: false, tier, reason: 'unknown_provider_type' };
  if (!KNOWN_SERVICES.includes(s)) return { allowed: false, tier, reason: 'unknown_service' };
  const type = str(providerType).toLowerCase();
  const label = type === PROVIDER_TYPES.BOARDING_FACILITY ? 'boarding_facility' : 'groomer';
  if (tier === TIER_GROOMER && s === RABIES_SERVICE) return { allowed: false, tier, reason: label + '_rabies_vaccination_forbidden' };
  if (tier === TIER_GROOMER && MEDICAL_SERVICES.includes(s)) return { allowed: false, tier, reason: label + '_medical_service_forbidden' };
  // H-4: a groomer is not a kennel or day care operator, so it can never list boarding or day care.
  if (type === PROVIDER_TYPES.GROOMER && FACILITY_SERVICES.includes(s)) return { allowed: false, tier, reason: 'groomer_boarding_requires_boarding_facility' };
  return { allowed: true, tier, reason: 'ok' };
}

function parseExpiry(value) {
  const t = str(value);
  if (!/^\d{4}-\d{2}-\d{2}(T[\d:.]+(Z|[+-]\d{2}:\d{2}))?$/.test(t)) return null;
  const ms = Date.parse(t.length === 10 ? t + 'T23:59:59.999Z' : t); // a date-only expiry is valid through that UTC day
  return Number.isFinite(ms) ? ms : null;
}

function checkLicense(license, nowMs, errors) {
  if (!isPlainObject(license)) { errors.push('license_required'); return; }
  if (!LICENSE_NUMBER_RE.test(str(license.licenseNumber)) || careGuard.textHasPhiPattern(str(license.licenseNumber))) errors.push('license_number_invalid');
  if (!US_STATES.has(str(license.issuingState).toUpperCase())) errors.push('license_state_invalid');
  if (str(license.status).toLowerCase() !== 'active') errors.push('license_not_active');
  const exp = parseExpiry(license.expiresAt);
  if (exp === null) errors.push('license_expiry_invalid');
  else if (exp < nowMs) errors.push('license_expired');
}

/**
 * H-4: does a facility service need a facility license for this provider? A boarding_facility always does.
 * A vet clinic does whenever it lists boarding or day care, unless its veterinary license state is one where
 * counsel's table (BOARDING_LICENSE_RULES) exempts veterinary hospitals. A groomer never gets here with a
 * facility service (it is refused first).
 */
function facilityLicenseRequired(type, services, license) {
  if (type === PROVIDER_TYPES.BOARDING_FACILITY) return true;
  if (type !== PROVIDER_TYPES.VET_CLINIC || !services.some((s) => FACILITY_SERVICES.includes(str(s).toLowerCase()))) return false;
  const rule = isPlainObject(license) ? BOARDING_LICENSE_RULES[str(license.issuingState).toUpperCase()] : undefined;
  return !(rule && rule.vetClinicExempt === true);
}

function checkFacilityLicense(facility, services, nowMs, errors) {
  if (!isPlainObject(facility)) { errors.push('facility_license_required'); return; }
  if (!LICENSE_NUMBER_RE.test(str(facility.licenseNumber)) || careGuard.textHasPhiPattern(str(facility.licenseNumber))) errors.push('facility_license_number_invalid');
  const state = str(facility.issuingState).toUpperCase();
  if (!US_STATES.has(state)) errors.push('facility_license_state_invalid');
  if (str(facility.status).toLowerCase() !== 'active') errors.push('facility_license_not_active');
  const exp = parseExpiry(facility.expiresAt);
  if (exp === null) errors.push('facility_license_expiry_invalid');
  else if (exp < nowMs) errors.push('facility_license_expired');
  const type = str(facility.licenseType).toLowerCase();
  if (!FACILITY_LICENSE_TYPES.includes(type)) { errors.push('facility_license_type_invalid'); return; }
  const rule = BOARDING_LICENSE_RULES[state];
  const listed = services.map((x) => str(x).toLowerCase());
  for (const svc of FACILITY_SERVICES.filter((x) => listed.includes(x))) {
    const accepted = rule ? rule.types[svc] : GENERIC_FACILITY_LICENSE_TYPES;
    if (!accepted.includes(type)) errors.push('facility_license_type_does_not_cover_' + svc);
  }
}

function checkScreening(screening, nowMs, errors) {
  if (!isPlainObject(screening) || str(screening.result).toLowerCase() !== 'clear') { errors.push('sanctions_screening_not_clear'); return; }
  const at = Date.parse(str(screening.screenedAt));
  if (!Number.isFinite(at) || at > nowMs) errors.push('sanctions_screening_date_invalid');
}

/**
 * Validate a veterinary provider's onboarding record. Fail closed: valid is true only with no errors.
 * The record is an allowlisted JSON object; PHI-like, pet-owner and upload keys are refused by
 * careGuard.assertNoPhi (Zero-PHI), and unknown top-level fields are refused.
 *
 * @param {{providerType:string, facilityLicense?:{licenseNumber:string, issuingState:string, licenseType:string, status:string, expiresAt:string}, vendorOnboarding:{status:string}, sanctionsScreening:{result:string, screenedAt:string},
 *          license?:{licenseNumber:string, issuingState:string, status:string, expiresAt:string}, services?:string[]}} input
 * @param {{ now?: number|Date }} [options]
 * @returns {{ valid: boolean, tier: 1|2|null, errors: string[], requirements: string[], paths?: string[] }}
 */
function validateVetProviderOnboarding(input, { now = Date.now() } = {}) {
  const errors = [];
  const nowMs = now instanceof Date ? now.getTime() : Number(now);
  if (!isPlainObject(input)) return { valid: false, tier: null, errors: ['invalid_body'], requirements: [] };

  let paths;
  try { careGuard.assertNoPhi(input); } catch (e) {
    if (!(e instanceof careGuard.CareGuardError)) throw e;
    errors.push(e.code);
    paths = e.paths;
  }
  for (const k of Object.keys(input)) if (!ALLOWED_FIELDS.includes(k)) errors.push('unknown_field');

  const tier = classifyVetProviderTier(input.providerType);
  const type = str(input.providerType).toLowerCase();
  let needsFacility = false;
  if (tier === null) errors.push('unknown_provider_type');
  const requirements = tier === TIER_VET_CLINIC
    ? ['state_veterinary_license', 'vendor_onboarding', 'ofac_sanctions_screening', 'zero_phi_no_pet_owner_pii']
    : tier === TIER_GROOMER ? ['vendor_onboarding', 'ofac_sanctions_screening', 'zero_phi_no_pet_owner_pii'] : [];

  if (tier !== null) {
    if (!isPlainObject(input.vendorOnboarding) || str(input.vendorOnboarding.status).toLowerCase() !== 'complete') errors.push('vendor_onboarding_incomplete');
    checkScreening(input.sanctionsScreening, nowMs, errors);
    if (tier === TIER_VET_CLINIC) checkLicense(input.license, nowMs, errors); // Tier 2: no state veterinary license required
    const services = input.services === undefined ? [] : input.services;
    if (!Array.isArray(services)) errors.push('services_invalid');
    else {
      for (const s of services) {
        const verdict = canProviderOfferService(input.providerType, s);
        if (!verdict.allowed) errors.push(verdict.reason);
      }
      // H-4: boarding and day care are licensed facility services in Illinois (and counsel decides the rest).
      if (facilityLicenseRequired(type, services, input.license)) { checkFacilityLicense(input.facilityLicense, services, nowMs, errors); needsFacility = true; }
    }
  }
  if (needsFacility) requirements.splice(requirements.indexOf('vendor_onboarding'), 0, 'boarding_facility_license');
  const unique = [...new Set(errors)];
  return { valid: unique.length === 0, tier, errors: unique, requirements, ...(paths ? { paths } : {}) };
}

module.exports = {
  TIER_VET_CLINIC,
  TIER_GROOMER,
  PROVIDER_TYPES,
  MEDICAL_SERVICES,
  VACCINATION_SERVICES,
  RABIES_SERVICE,
  GROOMING_SERVICES,
  FACILITY_SERVICES,
  NON_MEDICAL_SERVICES,
  BOARDING_LICENSE_RULES,
  FACILITY_LICENSE_TYPES,
  KNOWN_SERVICES,
  classifyVetProviderTier,
  canProviderOfferService,
  validateVetProviderOnboarding,
};
