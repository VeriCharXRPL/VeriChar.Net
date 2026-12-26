-- Migration 030: VeriNow emergency relief applicants and relief needs (XRPL Testnet only).
-- Idempotent: migrate.js re-runs every migration file on boot.
-- 025 remains reserved for the shelved ML-DSA-65 work.
--
-- Zero custody: VeriNow reuses VeriChar's exact per-need zero-custody XRPL escrow,
-- off-ledger cryptographic fulfillment vault, delivery proof, shipping tiers (including
-- crew_dispatch), and pre-expiry rollover engine. No funds, keys, preimages, or
-- fulfillments are ever stored here.

-- Forward-compatible anchor kind so government / agency relief applicants can own
-- charity_needs rows (and therefore shared escrows, proofs, shipping, and rollover)
-- without appearing in the general charity public directory.
-- Re-run safety: once migration 031 has widened applications_kind_check to allow
-- 'veripro_member', this earlier rewrite must not narrow it again on Render reboots.
DO $kind$
DECLARE def TEXT;
BEGIN
  SELECT pg_get_constraintdef(c.oid) INTO def
    FROM pg_constraint c
   WHERE c.conname = 'applications_kind_check'
     AND c.conrelid = 'applications'::regclass;
  IF def IS NULL OR position('veripro_member' IN def) = 0 THEN
    ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check;
    ALTER TABLE applications ADD CONSTRAINT applications_kind_check
      CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor', 'clinician', 'verinow_relief'));
  END IF;
END
$kind$;

-- 1. Verified emergency relief applicants (public officials, emergency managers, FEMA,
--    state/county/municipal emergency agencies, and disaster-relief 501(c)(3) charities).
CREATE TABLE IF NOT EXISTS verinow_applicants (
  id UUID PRIMARY KEY,
  applicant_type TEXT NOT NULL CHECK (applicant_type IN (
    'public_official',
    'emergency_manager',
    'fema_agency',
    'state_emergency_agency',
    'county_emergency_agency',
    'municipal_emergency_agency',
    'relief_charity'
  )),
  applicant_kind TEXT NOT NULL CHECK (applicant_kind IN ('government', 'charity')),
  organization_name TEXT NOT NULL CHECK (char_length(organization_name) BETWEEN 1 AND 160),
  jurisdiction TEXT NOT NULL CHECK (char_length(jurisdiction) BETWEEN 1 AND 120),
  xrpl_address TEXT NOT NULL UNIQUE CHECK (xrpl_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  application_id UUID REFERENCES applications(id),
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'rejected', 'suspended')),

  -- Public-record cross-check result (validated by verinowVerification.js).
  public_record_source TEXT NOT NULL CHECK (public_record_source IN (
    'fema_directory',
    'state_emergency_management_directory',
    'gov_public_roster',
    'mil_public_roster',
    'municipal_public_roster',
    'irs_exempt_organizations',
    'public_charity_registry'
  )),
  public_record_match TEXT NOT NULL DEFAULT 'pending' CHECK (public_record_match IN ('pending', 'matched', 'no_match')),
  public_record_id TEXT NOT NULL CHECK (char_length(public_record_id) BETWEEN 2 AND 64),
  public_record_official_domain TEXT NOT NULL CHECK (char_length(public_record_official_domain) BETWEEN 4 AND 253),
  public_record_source_url TEXT,
  ein TEXT CHECK (ein IS NULL OR ein ~ '^\d{2}-?\d{7}$'),
  subsection_code TEXT CHECK (subsection_code IS NULL OR char_length(subsection_code) BETWEEN 1 AND 16),
  revoked BOOLEAN NOT NULL DEFAULT FALSE,

  -- Official-email challenge-response verification.
  official_email TEXT NOT NULL CHECK (char_length(official_email) BETWEEN 6 AND 254),
  official_email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  official_email_method TEXT CHECK (official_email_method IS NULL OR official_email_method IN ('challenge_response')),
  official_email_verified_at TIMESTAMPTZ,
  email_challenge_hash TEXT CHECK (email_challenge_hash IS NULL OR email_challenge_hash ~ '^[0-9a-f]{64}$'),
  email_challenge_expires_at TIMESTAMPTZ,

  -- Onboarding and OFAC / sanctions screening state.
  onboarding_status TEXT NOT NULL DEFAULT 'incomplete' CHECK (onboarding_status IN ('incomplete', 'complete')),
  sanctions_result TEXT NOT NULL DEFAULT 'pending' CHECK (sanctions_result IN ('pending', 'clear', 'hit', 'unavailable')),
  sanctions_screened_at TIMESTAMPTZ,

  -- Allowed relief categories for this applicant.
  allowed_categories TEXT[] NOT NULL DEFAULT ARRAY[
    'linemen_power_restoration',
    'debris_removal',
    'temporary_housing_shelter',
    'emergency_supplies',
    'disaster_response_services',
    'emergency_construction_skilled_trades'
  ]::TEXT[],

  -- Reviewer audit trail.
  verified_by TEXT CHECK (verified_by IS NULL OR char_length(verified_by) BETWEEN 1 AND 120),
  verified_at TIMESTAMPTZ,
  rejection_reason TEXT CHECK (rejection_reason IS NULL OR char_length(rejection_reason) BETWEEN 1 AND 280),

  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

  CHECK (
    (applicant_kind = 'government' AND applicant_type <> 'relief_charity')
    OR (applicant_kind = 'charity' AND applicant_type = 'relief_charity')
  )
);

CREATE INDEX IF NOT EXISTS verinow_applicants_status_idx
  ON verinow_applicants (status, created_at DESC);

CREATE INDEX IF NOT EXISTS verinow_applicants_application_idx
  ON verinow_applicants (application_id)
  WHERE application_id IS NOT NULL;

-- 2. Relief needs: 1:1 extension of charity_needs so every relief need inherits
--    VeriChar's per-need DestinationTag, CancelAfter, shipping tier snapshot
--    (including crew_dispatch), zero-custody XRPL escrow, delivery proof, and rollover.
CREATE TABLE IF NOT EXISTS verinow_relief_needs (
  need_id UUID PRIMARY KEY REFERENCES charity_needs(id) ON DELETE CASCADE,
  applicant_id UUID NOT NULL REFERENCES verinow_applicants(id),
  relief_category TEXT NOT NULL CHECK (relief_category IN (
    'linemen_power_restoration',
    'debris_removal',
    'temporary_housing_shelter',
    'emergency_supplies',
    'disaster_response_services',
    'emergency_construction_skilled_trades'
  )),
  incident_name TEXT NOT NULL CHECK (char_length(incident_name) BETWEEN 1 AND 160),
  incident_code TEXT CHECK (incident_code IS NULL OR char_length(incident_code) BETWEEN 1 AND 64),
  jurisdiction TEXT NOT NULL CHECK (char_length(jurisdiction) BETWEEN 1 AND 120),
  urgency TEXT NOT NULL DEFAULT 'immediate' CHECK (urgency IN ('immediate', 'urgent', 'recovery')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS verinow_relief_needs_applicant_idx
  ON verinow_relief_needs (applicant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS verinow_relief_needs_category_idx
  ON verinow_relief_needs (relief_category, created_at DESC);
