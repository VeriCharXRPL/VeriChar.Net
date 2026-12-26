-- Migration 031: VeriPro Job Connector members and jobs (XRPL Testnet only).
-- Idempotent: migrate.js re-runs every migration file on boot.
-- 025 remains reserved for the shelved ML-DSA-65 work.
--
-- Zero custody: VeriPro reuses VeriChar's exact per-need zero-custody XRPL
-- PREIMAGE-SHA-256 conditional escrow, off-ledger cryptographic fulfillment vault,
-- delivery proof, shipping tiers, and pre-expiry rollover engine.
-- 0% platform fee. EscrowCreate locks funds directly to the verified pro's XRPL
-- wallet only after that pro taps Accept.

-- Forward-compatible anchor kind so verified VeriPro members (posters and pros)
-- can own charity_needs rows and Xaman wallet sessions without appearing in the
-- general charity public directory.
ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check;
ALTER TABLE applications ADD CONSTRAINT applications_kind_check
  CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor', 'clinician', 'verinow_relief', 'veripro_member'));

-- 1. Public-records-verified VeriPro members (professionals, tradespeople, suppliers, clients).
CREATE TABLE IF NOT EXISTS veripro_members (
  id                       TEXT PRIMARY KEY,
  member_role              TEXT NOT NULL
    CHECK (member_role IN ('professional', 'tradesperson', 'supplier', 'client')),
  organization_name        TEXT NOT NULL,
  trade_category           TEXT NOT NULL
    CHECK (trade_category IN (
      'electrical', 'plumbing', 'hvac', 'roofing_structural', 'general_contracting',
      'medical_supplies', 'logistics_freight', 'emergency_equipment',
      'civil_infrastructure', 'specialized_services'
    )),
  jurisdiction             TEXT NOT NULL,
  xrpl_address             TEXT NOT NULL UNIQUE,
  application_id           UUID REFERENCES applications(id) ON DELETE SET NULL,
  status                   TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'verified', 'rejected', 'suspended')),

  public_record_source     TEXT NOT NULL
    CHECK (public_record_source IN (
      'state_contractor_license', 'state_business_registry', 'sam_gov',
      'secretary_of_state', 'irs_eo_bmf', 'nppes_registry'
    )),
  public_record_match      TEXT NOT NULL DEFAULT 'unverified'
    CHECK (public_record_match IN ('matched', 'unverified', 'mismatch', 'revoked')),
  public_record_id         TEXT NOT NULL,
  public_record_source_url TEXT,

  contact_email            TEXT NOT NULL,
  contact_email_verified   BOOLEAN NOT NULL DEFAULT FALSE,
  contact_email_verified_at TIMESTAMPTZ,
  email_challenge_hash     TEXT,
  email_challenge_expires_at TIMESTAMPTZ,

  sanctions_result         TEXT NOT NULL DEFAULT 'unscreened'
    CHECK (sanctions_result IN ('clear', 'hit', 'unscreened', 'unavailable')),
  sanctions_screened_at    TIMESTAMPTZ,

  verified_by              TEXT,
  verified_at              TIMESTAMPTZ,
  rejection_reason         TEXT,

  created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS veripro_members_status_idx
  ON veripro_members (status, created_at DESC);
CREATE INDEX IF NOT EXISTS veripro_members_trade_idx
  ON veripro_members (trade_category, status);

-- 2. VeriPro jobs, linked 1:1 to charity_needs so every job uses the shared
-- zero-custody XRPL conditional escrow, proof-of-delivery, and rollover engine.
-- Stores the real USD dollar amount directly on each job (amount_usd).
CREATE TABLE IF NOT EXISTS veripro_jobs (
  need_id                  UUID PRIMARY KEY REFERENCES charity_needs(id) ON DELETE CASCADE,
  poster_member_id         TEXT NOT NULL REFERENCES veripro_members(id) ON DELETE RESTRICT,
  accepted_pro_id          TEXT REFERENCES veripro_members(id) ON DELETE SET NULL,
  source_wing              TEXT NOT NULL DEFAULT 'veripro'
    CHECK (source_wing IN ('veripro', 'verichar', 'verinow', 'vericare')),
  trade_category           TEXT NOT NULL
    CHECK (trade_category IN (
      'electrical', 'plumbing', 'hvac', 'roofing_structural', 'general_contracting',
      'medical_supplies', 'logistics_freight', 'emergency_equipment',
      'civil_infrastructure', 'specialized_services'
    )),
  job_title                TEXT NOT NULL,
  jurisdiction             TEXT NOT NULL,
  scope_summary            TEXT NOT NULL,
  amount_usd               NUMERIC(12, 2) NOT NULL CHECK (amount_usd > 0),
  job_status               TEXT NOT NULL DEFAULT 'open'
    CHECK (job_status IN ('open', 'accepted', 'funded', 'completed', 'cancelled')),
  accepted_at              TIMESTAMPTZ,
  completed_at             TIMESTAMPTZ,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS veripro_jobs_status_idx
  ON veripro_jobs (job_status, created_at DESC);
CREATE INDEX IF NOT EXISTS veripro_jobs_trade_idx
  ON veripro_jobs (trade_category, job_status);
CREATE INDEX IF NOT EXISTS veripro_jobs_poster_idx
  ON veripro_jobs (poster_member_id, created_at DESC);
CREATE INDEX IF NOT EXISTS veripro_jobs_pro_idx
  ON veripro_jobs (accepted_pro_id, created_at DESC);
