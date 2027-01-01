-- 017: Phase 2 Licensed Medical Professionals portal — zero-PHI care vouchers (XRPL Testnet only).
-- Idempotent: every statement can run twice on the same database (CI re-runs every migration).
--
-- Spec: /workspace/verichar-medical-portal-security-legal-spec.md §5.1 (numbered 016 there; 016 is
-- already the shipping hardening migration on main, so this is 017).
--
-- ZERO-PHI BY CONSTRUCTION. No table, column, view, trigger or function in this migration
-- describes a beneficiary/patient. VeriChar stores only: an opaque random voucher id (UUIDv4,
-- not derived from any person, the 45 CFR 164.514(c) model), a closed service-category enum, a
-- capped amount, the charity (through charity_needs), the vetted clinician (provider data, not
-- PHI), expiry, and a salted SHA-256 redemption commitment. Dates tied to care are kept at
-- ISO-week granularity only (redeemed_week / attested_week are Mondays).
--
-- Zero custody / 0% fee / no pool: a care block IS a charity need. It is funded by ONE donor
-- EscrowCreate (charity_need_escrows, existing), paid by the donor's own wallet to the
-- clinician's own payee account (Destination + DestinationTag, existing), released only by
-- the clinician's own engine after the charity confirms (existing own-oracle release), and
-- refunded by permissionless EscrowCancel after CancelAfter. Nothing here holds funds or keys.
--
-- Layer 2 of the 3-layer PHI rejection: CHECK constraints + triggers. Layer 1 (API,
-- careGuard.js FORBIDDEN_PHI_FIELDS) uses the SAME key pattern as verichar_jsonb_has_phi_key
-- below (careUnits_test.js asserts the two are byte-identical).

-- 0. Roles: clinicians are gated accounts (mandatory passcode + 2-step, accountSecurity.js).
ALTER TABLE account_security DROP CONSTRAINT IF EXISTS account_security_role_check;
ALTER TABLE account_security ADD CONSTRAINT account_security_role_check
  CHECK (role IN ('vendor', 'charity', 'enterprise', 'donor', 'clinician'));
-- Fix (found while testing care on Postgres): the 012 column CHECK used a {1579} repetition,
-- but Postgres regular expressions allow at most 255 repetitions, so EVERY hybrid ML-KEM-768
-- release key insert failed with SQLSTATE 2201B. Same rule (1,184 bytes base64url = 1,579
-- chars), valid syntax. Runs after 012 on every boot, so the working form always wins.
ALTER TABLE need_release_keys DROP CONSTRAINT IF EXISTS need_release_keys_ml_kem_public_key_check;
ALTER TABLE need_release_keys ADD CONSTRAINT need_release_keys_ml_kem_public_key_check
  CHECK (ml_kem_public_key IS NULL OR (char_length(ml_kem_public_key) = 1579 AND ml_kem_public_key ~ '^[A-Za-z0-9_-]+$'));
-- Forward-compatible only: clinician onboarding does not use the applications intake (the
-- clinician's provider record is clinician_profiles below); applicationData.js is unchanged.
-- Re-run safety: migrate.js re-runs every migration on each boot. Once a later
-- migration has widened applications_kind_check to allow 'verinow_relief', this
-- earlier rewrite must not narrow it again (that fails once relief anchor rows exist).
DO $kind$
DECLARE def TEXT;
BEGIN
  SELECT pg_get_constraintdef(c.oid) INTO def
    FROM pg_constraint c
   WHERE c.conname = 'applications_kind_check'
     AND c.conrelid = 'applications'::regclass;
  IF def IS NULL OR (position('verinow_relief' IN def) = 0 AND position('veripro_member' IN def) = 0) THEN
    ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check;
    ALTER TABLE applications ADD CONSTRAINT applications_kind_check
      CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor', 'clinician'));
  END IF;
END
$kind$;

-- 1. Helpers (IMMUTABLE, usable in CHECK constraints).
-- NPI check digit: Luhn over the prefix 80840 + the first 9 digits (CMS NPI standard).
CREATE OR REPLACE FUNCTION verichar_npi_luhn_ok(npi TEXT) RETURNS BOOLEAN
LANGUAGE plpgsql IMMUTABLE STRICT AS $fn$
DECLARE s TEXT; total INT := 0; d INT; i INT;
BEGIN
  IF npi !~ '^[0-9]{10}$' THEN RETURN false; END IF;
  s := '80840' || npi;
  FOR i IN 0 .. length(s) - 1 LOOP
    d := substr(s, length(s) - i, 1)::INT;
    IF i % 2 = 1 THEN d := d * 2; IF d > 9 THEN d := d - 9; END IF; END IF;
    total := total + d;
  END LOOP;
  RETURN total % 10 = 0;
END $fn$;

-- True when a JSON value carries a PHI-like key at ANY depth (objects inside arrays included).
-- Keys are compared lower-cased with every non-alphanumeric character removed, so
-- patient_name, patientName and "Patient-Name" are the same key. The XRPL escrow field
-- "condition" (a PREIMAGE-SHA-256 crypto-condition) is deliberately NOT matched; medical
-- conditions are (medicalcondition*, healthcondition*, conditions).
CREATE OR REPLACE FUNCTION verichar_phi_key_pattern() RETURNS TEXT
LANGUAGE sql IMMUTABLE AS $fn$
  SELECT '^(patient.*|beneficiar.*|client.*|name|firstname|lastname|middlename|fullname|givenname|familyname|surname|maidenname|dob|dateofbirth|birth.*|age|sex|gender|ssn|socialsecurity.*|mrn|medicalrecord.*|chart.*|diagnos.*|icd.*|cpt.*|hcpcs.*|cdt.*|procedure.*|medicalcondition.*|healthcondition.*|conditions|symptom.*|medication.*|rx|prescription.*|insurance.*|insurer.*|member(id|number)|policy.*|eob|superbill.*|intake.*|note|notes|clinicalnote.*|comment.*|freetext|treatment.*|tooth.*|photo.*|image.*|picture.*|selfie|xray|scan|lat|lng|lon|latitude|longitude|gps|geo.*|location|address|street|city|zip|zipcode|postal.*|phone|mobile|email|servicedate|dateofservice|visit(date|time)|appointment.*|admit.*|discharge.*)$'::TEXT
$fn$;

CREATE OR REPLACE FUNCTION verichar_jsonb_has_phi_key(j JSONB) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE AS $fn$
  SELECT CASE WHEN j IS NULL THEN false ELSE EXISTS (
    SELECT 1 FROM jsonb_path_query(j, 'lax $.**') v
    WHERE jsonb_typeof(v) = 'object' AND EXISTS (
      SELECT 1 FROM jsonb_object_keys(v) k
      WHERE lower(regexp_replace(k, '[^a-zA-Z0-9]', '', 'g')) ~ verichar_phi_key_pattern()
    )
  ) END
$fn$;

-- Defense in depth for the few display strings that must exist (clinician display name):
-- dates, SSNs, e-mail addresses and phone numbers are refused.
CREATE OR REPLACE FUNCTION verichar_text_has_phi_pattern(t TEXT) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE AS $fn$
  SELECT t IS NOT NULL AND (
    t ~ '[0-9]{1,2}/[0-9]{1,2}/[0-9]{2,4}'
    OR t ~ '[0-9]{4}-[0-9]{2}-[0-9]{2}'
    OR t ~ '[0-9]{3}-[0-9]{2}-[0-9]{4}'
    OR t ~* '[^[:space:]@]+@[^[:space:]@]+\.[a-z]{2,}'
    OR t ~ '\(?[0-9]{3}\)?[ .-]?[0-9]{3}[ .-]?[0-9]{4}'
  )
$fn$;

CREATE OR REPLACE FUNCTION verichar_is_iso_monday(d DATE) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE STRICT AS $fn$ SELECT extract(isodow FROM d) = 1 $fn$;

-- 2. Clinicians (provider identity; NOT PHI). One profile per gated clinician account; the
-- payee address is the account's own XRPL address (escrow Destination). Legal name and
-- license numbers are AES-256-GCM sealed (key derived from APPLICATION_DATA_KEY).
CREATE TABLE IF NOT EXISTS clinician_profiles (
  id UUID PRIMARY KEY,
  account_id UUID NOT NULL UNIQUE REFERENCES account_security(account_id),
  payee_address TEXT NOT NULL UNIQUE CHECK (payee_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  npi TEXT NOT NULL UNIQUE CHECK (verichar_npi_luhn_ok(npi)),
  npi_type TEXT NOT NULL CHECK (npi_type IN ('NPI-1', 'NPI-2')),
  display_name TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 120 AND NOT verichar_text_has_phi_pattern(display_name)),
  legal_name_enc JSONB NOT NULL CHECK (legal_name_enc ?& ARRAY['v', 'iv', 'ct', 'tag']),
  practice_state CHAR(2) NOT NULL CHECK (practice_state ~ '^[A-Z]{2}$'),
  taxonomy_codes TEXT[] NOT NULL CHECK (cardinality(taxonomy_codes) BETWEEN 1 AND 15
    AND array_to_string(taxonomy_codes, ',') ~ '^[0-9A-Z]{9}X(,[0-9A-Z]{9}X)*$'),
  preferred_payout_method TEXT NOT NULL DEFAULT 'bank_offramp'
    CHECK (preferred_payout_method IN ('bank_offramp', 'paypal', 'xrp_wallet')),
  related_party_attested_at TIMESTAMPTZ NOT NULL,
  no_double_billing_attested_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Primary-source license verification, recorded by a VeriChar reviewer (board lookup).
CREATE TABLE IF NOT EXISTS clinician_licenses (
  id UUID PRIMARY KEY,
  clinician_id UUID NOT NULL REFERENCES clinician_profiles(id),
  state CHAR(2) NOT NULL CHECK (state ~ '^[A-Z]{2}$'),
  profession TEXT NOT NULL CHECK (profession IN ('md_do', 'dds_dmd', 'od', 'rd_ldn', 'np_aprn', 'pa', 'lcsw', 'psychologist', 'lmhc')),
  license_number_enc JSONB NOT NULL CHECK (license_number_enc ?& ARRAY['v', 'iv', 'ct', 'tag']),
  license_number_hash TEXT NOT NULL CHECK (license_number_hash ~ '^[0-9a-f]{64}$'),
  status TEXT NOT NULL CHECK (status IN ('active', 'inactive', 'expired', 'disciplined', 'pending_review')),
  expires_on DATE NOT NULL,
  verified_by TEXT NOT NULL CHECK (char_length(verified_by) BETWEEN 1 AND 120),
  verified_at TIMESTAMPTZ NOT NULL,
  source_url TEXT NOT NULL CHECK (source_url ~ '^https://' AND char_length(source_url) <= 2048),
  evidence_sha256 TEXT NOT NULL CHECK (evidence_sha256 ~ '^[0-9a-f]{64}$'),
  UNIQUE (clinician_id, state, profession),
  CHECK (status <> 'active' OR expires_on > verified_at::date)
);

-- Eligibility is computed, never trusted from a flag: active, not expired, re-verified within 90 days.
CREATE OR REPLACE VIEW clinician_license_eligibility AS
  SELECT clinician_id, state, profession, status, expires_on, verified_at,
         (status = 'active' AND expires_on >= current_date
          AND verified_at > now() - interval '90 days') AS eligible
  FROM clinician_licenses;

-- 3. registry_sync_runs (migrations 005/013) learns the HHS-OIG LEIE dataset key.
ALTER TABLE registry_sync_runs DROP CONSTRAINT IF EXISTS registry_sync_runs_dataset_check;
ALTER TABLE registry_sync_runs ADD CONSTRAINT registry_sync_runs_dataset_check
  CHECK (dataset IN ('eo_bmf', 'pub78', 'auto_revocation', 'ofac_sdn', 'sam_exclusions', 'leie'));

-- Screening outcomes per clinician and dataset. Codes only, never prose or source rows.
CREATE TABLE IF NOT EXISTS clinician_screening_results (
  id UUID PRIMARY KEY,
  clinician_id UUID NOT NULL REFERENCES clinician_profiles(id),
  dataset TEXT NOT NULL CHECK (dataset IN ('nppes', 'leie', 'sam_exclusions', 'ofac_sdn', 'state_license')),
  outcome TEXT NOT NULL CHECK (outcome IN ('clear', 'hit', 'review', 'unavailable')),
  dataset_sync_id UUID REFERENCES registry_sync_runs(id),
  checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  reviewed_by TEXT CHECK (reviewed_by IS NULL OR char_length(reviewed_by) BETWEEN 1 AND 120),
  reason_code TEXT CHECK (reason_code IS NULL OR reason_code ~ '^[a-z_]{1,64}$')
);
CREATE INDEX IF NOT EXISTS clinician_screening_latest_idx
  ON clinician_screening_results (clinician_id, dataset, checked_at DESC);

-- HHS-OIG LEIE (UPDATED.csv), mirror of sam_exclusion_keys (migration 013). Normalized
-- individual names (token-sorted, publicRegistryCheck.normalizeName) and business names with
-- the row's STATE, and NPIs (all-zero NPIs are not identifiers and are never stored).
CREATE TABLE IF NOT EXISTS leie_exclusion_keys (
  kind TEXT NOT NULL CHECK (kind IN ('name', 'busname', 'npi')),
  value TEXT NOT NULL CHECK (char_length(value) BETWEEN 1 AND 400),
  state TEXT NOT NULL DEFAULT '' CHECK (state = '' OR state ~ '^[A-Z]{2}$'),
  row_no INTEGER NOT NULL CHECK (row_no >= 1),
  CHECK (kind <> 'npi' OR (value ~ '^[0-9]{10}$' AND value <> '0000000000')),
  PRIMARY KEY (kind, value, state, row_no)
);

-- 4. Care blocks: a 1:1 extension of a charity_needs row (a charity-defined capacity block of
-- 1-10 vouchers, IRC 170 charitable class: funded BEFORE any beneficiary is chosen, assigned
-- offline by the charity only). Per-category USD ceilings are published policy (counsel sets
-- the final numbers: mainnetReadiness gate aks_ekra_stark_opinion); careVouchers.js mirrors them.
CREATE TABLE IF NOT EXISTS care_voucher_blocks (
  need_id UUID PRIMARY KEY REFERENCES charity_needs(id),
  clinician_id UUID NOT NULL REFERENCES clinician_profiles(id),
  service_category TEXT NOT NULL CHECK (service_category IN
    ('pediatric_dental_exam', 'vision_screening_exam', 'eyeglasses_pair', 'primary_care_visit',
     'nutrition_consult', 'behavioral_health_session')),
  service_state CHAR(2) NOT NULL CHECK (service_state ~ '^[A-Z]{2}$'),
  voucher_count INTEGER NOT NULL CHECK (voucher_count BETWEEN 1 AND 10),
  cap_usd_cents_per_voucher INTEGER NOT NULL CHECK (cap_usd_cents_per_voucher BETWEEN 100 AND 500000),
  beneficiary_criteria_sha256 TEXT CHECK (beneficiary_criteria_sha256 IS NULL OR beneficiary_criteria_sha256 ~ '^[0-9a-f]{64}$'),
  created_week DATE NOT NULL CHECK (verichar_is_iso_monday(created_week)),
  CONSTRAINT care_voucher_blocks_category_ceiling CHECK (cap_usd_cents_per_voucher <= CASE service_category
    WHEN 'pediatric_dental_exam' THEN 30000
    WHEN 'vision_screening_exam' THEN 20000
    WHEN 'eyeglasses_pair' THEN 30000
    WHEN 'primary_care_visit' THEN 30000
    WHEN 'nutrition_consult' THEN 20000
    WHEN 'behavioral_health_session' THEN 25000
    ELSE 0 END)
);
CREATE INDEX IF NOT EXISTS care_voucher_blocks_clinician_idx ON care_voucher_blocks (clinician_id);

-- Public listing text is generated from the category, never typed (closes the item /
-- description free-text vector on /v1/public/needs), and a care block's payee and amount are
-- frozen once the block exists.
CREATE OR REPLACE FUNCTION verichar_care_need_template() RETURNS trigger LANGUAGE plpgsql AS $fn$
DECLARE cat TEXT;
BEGIN
  SELECT service_category INTO cat FROM care_voucher_blocks WHERE need_id = NEW.id;
  IF cat IS NOT NULL THEN
    IF TG_OP = 'UPDATE' AND (NEW.vendor_address IS DISTINCT FROM OLD.vendor_address
        OR NEW.total_drops IS DISTINCT FROM OLD.total_drops OR NEW.quantity IS DISTINCT FROM OLD.quantity) THEN
      RAISE EXCEPTION 'care_block_immutable';
    END IF;
    NEW.item := 'Care voucher: ' || replace(cat, '_', ' ');
    NEW.description := 'Charity-funded care vouchers (' || replace(cat, '_', ' ')
      || '). Beneficiaries are chosen privately by the charity. No patient information is collected by VeriChar.';
  END IF;
  RETURN NEW;
END $fn$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger
                  WHERE tgrelid = 'charity_needs'::regclass AND tgname = 'charity_needs_care_template') THEN
    CREATE TRIGGER charity_needs_care_template BEFORE INSERT OR UPDATE ON charity_needs
      FOR EACH ROW EXECUTE FUNCTION verichar_care_need_template();
  END IF;
END
$guard$;

-- Voucher commitments: c = SHA-256("verichar/care-voucher/v1" 0x00 voucher_id 0x00 r) where r
-- is a 128-bit secret made in the charity's browser. The plaintext code is never stored.
CREATE TABLE IF NOT EXISTS care_voucher_commitments (
  voucher_id UUID PRIMARY KEY CHECK (voucher_id::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
  need_id UUID NOT NULL REFERENCES care_voucher_blocks(need_id),
  commitment TEXT NOT NULL UNIQUE CHECK (commitment ~ '^[0-9a-f]{64}$'),
  status TEXT NOT NULL DEFAULT 'issued' CHECK (status IN ('issued', 'redeemed', 'void')),
  expires_at TIMESTAMPTZ NOT NULL,
  redeemed_week DATE CHECK (redeemed_week IS NULL OR verichar_is_iso_monday(redeemed_week)),
  CHECK ((status = 'redeemed') = (redeemed_week IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS care_voucher_commitments_need_idx ON care_voucher_commitments (need_id, status);

-- Wallet-signed, fixed-template, category-level completion attestations (one live per block).
CREATE TABLE IF NOT EXISTS care_completion_attestations (
  id UUID PRIMARY KEY,
  need_id UUID NOT NULL REFERENCES care_voucher_blocks(need_id),
  escrow_id UUID NOT NULL REFERENCES charity_need_escrows(id),
  proof_id UUID REFERENCES charity_delivery_proofs(id),
  status TEXT NOT NULL CHECK (status IN ('awaiting_signature', 'pending', 'confirmed', 'disputed', 'expired', 'abandoned')),
  statement_template TEXT NOT NULL CHECK (statement_template = 'verichar/care-attest/v1'),
  attestation_text TEXT NOT NULL CHECK (char_length(attestation_text) <= 2000
    AND attestation_text LIKE 'VeriChar care completion attestation v1%'),
  attestation_sha256 TEXT NOT NULL UNIQUE CHECK (attestation_sha256 ~ '^[0-9a-f]{64}$'),
  bundle JSONB NOT NULL CHECK (NOT verichar_jsonb_has_phi_key(bundle)),
  bundle_hash TEXT NOT NULL UNIQUE CHECK (bundle_hash ~ '^[0-9a-f]{64}$'),
  signer_address TEXT NOT NULL CHECK (signer_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  signature TEXT CHECK (signature IS NULL OR signature ~ '^([0-9A-F]{2}){8,72}$'),
  signer_public_key TEXT CHECK (signer_public_key IS NULL OR signer_public_key ~ '^(02|03|ED)[0-9A-F]{64}$'),
  redeemed_count INTEGER NOT NULL CHECK (redeemed_count BETWEEN 1 AND 10),
  attested_week DATE NOT NULL CHECK (verichar_is_iso_monday(attested_week)),
  signing_expires_at TIMESTAMPTZ NOT NULL,
  dispute_reason TEXT CHECK (dispute_reason IS NULL OR dispute_reason IN
    ('voucher_not_redeemed', 'wrong_clinician', 'service_not_in_category', 'duplicate_redemption', 'screening_lapse')),
  no_double_billing_certified BOOLEAN NOT NULL CHECK (no_double_billing_certified),
  no_related_party_certified BOOLEAN NOT NULL CHECK (no_related_party_certified),
  CHECK (status <> 'awaiting_signature' OR signature IS NULL),
  CHECK (status NOT IN ('pending', 'confirmed', 'disputed') OR (signature IS NOT NULL AND signer_public_key IS NOT NULL)),
  CHECK ((status = 'disputed') = (dispute_reason IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS care_completion_attestations_one_live_idx
  ON care_completion_attestations (need_id) WHERE status IN ('awaiting_signature', 'pending', 'confirmed', 'disputed');

-- 5. Belt and braces on the shared delivery tables, for care needs only (goods are unchanged):
--    a care proof bundle can carry no PHI-like key and no photo / receipt / invoice / signed
--    note / carrier evidence (care completion is the hash-only 'other' evidence of the
--    attestation), and no location evidence can ever attach to a care proof.
CREATE OR REPLACE FUNCTION verichar_reject_phi_bundle() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
  IF EXISTS (SELECT 1 FROM care_voucher_blocks b WHERE b.need_id = NEW.need_id) THEN
    IF verichar_jsonb_has_phi_key(NEW.bundle) THEN RAISE EXCEPTION 'phi_field_forbidden'; END IF;
    IF NEW.bundle::text ~* '"kind"[[:space:]]*:[[:space:]]*"(photo|receipt|invoice|signed_delivery_note|carrier_tracking)"' THEN
      RAISE EXCEPTION 'care_evidence_kind_forbidden';
    END IF;
  END IF;
  RETURN NEW;
END $fn$;
DROP TRIGGER IF EXISTS charity_delivery_proofs_no_phi ON charity_delivery_proofs;
CREATE TRIGGER charity_delivery_proofs_no_phi BEFORE INSERT OR UPDATE ON charity_delivery_proofs
  FOR EACH ROW EXECUTE FUNCTION verichar_reject_phi_bundle();

CREATE OR REPLACE FUNCTION verichar_no_location_for_care() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
  IF EXISTS (SELECT 1 FROM charity_delivery_proofs p JOIN care_voucher_blocks b ON b.need_id = p.need_id
             WHERE p.id = NEW.proof_id) THEN
    RAISE EXCEPTION 'care_location_forbidden';
  END IF;
  RETURN NEW;
END $fn$;
DROP TRIGGER IF EXISTS delivery_location_evidence_no_care ON delivery_location_evidence;
CREATE TRIGGER delivery_location_evidence_no_care BEFORE INSERT ON delivery_location_evidence
  FOR EACH ROW EXECUTE FUNCTION verichar_no_location_for_care();

-- Carrier tracking never attaches to a care gift either (medical care is not shipped goods).
CREATE OR REPLACE FUNCTION verichar_no_shipping_for_care() RETURNS trigger LANGUAGE plpgsql AS $fn$
BEGIN
  IF EXISTS (SELECT 1 FROM care_voucher_blocks b WHERE b.need_id = NEW.need_id) THEN
    RAISE EXCEPTION 'care_shipping_forbidden';
  END IF;
  RETURN NEW;
END $fn$;
DROP TRIGGER IF EXISTS delivery_shipping_tracking_no_care ON delivery_shipping_tracking;
CREATE TRIGGER delivery_shipping_tracking_no_care BEFORE INSERT OR UPDATE ON delivery_shipping_tracking
  FOR EACH ROW EXECUTE FUNCTION verichar_no_shipping_for_care();
