-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Reviewer workflow: the VeriChar Verified checklist, an append-only review trail,
-- registry re-screening flags, and the IRS / OFAC public datasets kept in Postgres.

-- Re-screening raises a flag for reviewer attention; it never deletes or changes status.
-- A flagged charity is hidden from the public directory and public needs until cleared.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'applications'::regclass AND attname = 'flagged_at' AND NOT attisdropped) THEN
    ALTER TABLE applications ADD COLUMN IF NOT EXISTS flagged_at TIMESTAMPTZ;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'applications'::regclass AND attname = 'flag_reasons' AND NOT attisdropped) THEN
    ALTER TABLE applications ADD COLUMN IF NOT EXISTS flag_reasons JSONB;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'applications'::regclass AND attname = 'accepted_screening_reasons' AND NOT attisdropped) THEN
    ALTER TABLE applications ADD COLUMN IF NOT EXISTS accepted_screening_reasons JSONB;
  END IF;
END
$guard$;
-- Last successful Charity Portal wallet-ownership proof (address + EIN + one-time nonce).
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'applications'::regclass AND attname = 'wallet_proof_at' AND NOT attisdropped) THEN
    ALTER TABLE applications ADD COLUMN IF NOT EXISTS wallet_proof_at TIMESTAMPTZ;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'applications'::regclass AND attname = 'wallet_proof_account' AND NOT attisdropped) THEN
    ALTER TABLE applications ADD COLUMN IF NOT EXISTS wallet_proof_account TEXT
      CHECK (wallet_proof_account IS NULL OR wallet_proof_account ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$');
  END IF;
END
$guard$;

-- Append-only review trail. Reviewer notes are AES-256-GCM encrypted with
-- APPLICATION_DATA_KEY; details hold reason codes and check results, never EINs.
CREATE TABLE IF NOT EXISTS application_review_events (
  id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  application_id UUID NOT NULL REFERENCES applications(id),
  event_type TEXT NOT NULL
    CHECK (event_type IN ('status_change', 'manual_check', 'screening', 'flag_raised', 'flag_cleared')),
  item_key TEXT CHECK (item_key IS NULL OR item_key ~ '^[a-z0-9_]{1,40}$'),
  result TEXT CHECK (result IS NULL OR result ~ '^[a-z_]{1,32}$'),
  from_status TEXT,
  to_status TEXT,
  evidence_url TEXT
    CHECK (evidence_url IS NULL OR (char_length(evidence_url) <= 500 AND evidence_url ~ '^https://')),
  details JSONB NOT NULL DEFAULT '{}'::jsonb,
  note_data BYTEA,
  note_nonce BYTEA,
  note_auth_tag BYTEA,
  reviewer_id TEXT NOT NULL CHECK (char_length(reviewer_id) BETWEEN 1 AND 100),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS application_review_events_app_idx
  ON application_review_events (application_id, created_at, id);

-- One row per dataset download attempt (reviewer button or cron).
CREATE TABLE IF NOT EXISTS registry_sync_runs (
  id UUID PRIMARY KEY,
  dataset TEXT NOT NULL CHECK (dataset IN ('eo_bmf', 'pub78', 'auto_revocation', 'ofac_sdn')),
  trigger TEXT NOT NULL CHECK (trigger IN ('reviewer', 'cron', 'test')),
  status TEXT NOT NULL CHECK (status IN ('running', 'success', 'failed')),
  started_at TIMESTAMPTZ NOT NULL,
  finished_at TIMESTAMPTZ,
  record_count BIGINT CHECK (record_count IS NULL OR record_count >= 0),
  source_urls JSONB NOT NULL DEFAULT '{}'::jsonb,
  last_modified JSONB NOT NULL DEFAULT '{}'::jsonb,
  checksums JSONB NOT NULL DEFAULT '{}'::jsonb,
  error_code TEXT CHECK (error_code IS NULL OR char_length(error_code) <= 80)
);
CREATE INDEX IF NOT EXISTS registry_sync_runs_dataset_idx
  ON registry_sync_runs (dataset, started_at DESC);

-- IRS Publication 78 (EIN|Legal Name|City|State|Country|Deductibility Status).
-- Only the EIN and deductibility code are kept. EIN is stored as an integer to save space.
CREATE TABLE IF NOT EXISTS irs_pub78_records (
  ein INTEGER PRIMARY KEY CHECK (ein BETWEEN 0 AND 999999999),
  deductibility_status TEXT NOT NULL CHECK (char_length(deductibility_status) <= 40)
);

-- IRS Automatic Revocation of Exemption list: EIN, revocation and reinstatement dates.
CREATE TABLE IF NOT EXISTS irs_auto_revocation_records (
  ein INTEGER NOT NULL CHECK (ein BETWEEN 0 AND 999999999),
  revocation_date TEXT NOT NULL CHECK (char_length(revocation_date) <= 20),
  reinstatement_date TEXT CHECK (reinstatement_date IS NULL OR char_length(reinstatement_date) <= 20)
);
CREATE INDEX IF NOT EXISTS irs_auto_revocation_records_ein_idx
  ON irs_auto_revocation_records (ein);

-- The three OFAC SDN legacy files, exact bytes, latest snapshot only.
CREATE TABLE IF NOT EXISTS ofac_snapshot_files (
  name TEXT PRIMARY KEY CHECK (name IN ('ofacSdn', 'ofacAlt', 'ofacSdnComments')),
  raw BYTEA NOT NULL,
  sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
  bytes BIGINT NOT NULL CHECK (bytes > 0),
  source_url TEXT NOT NULL,
  fetched_at TIMESTAMPTZ NOT NULL,
  sync_id UUID NOT NULL REFERENCES registry_sync_runs(id)
);

-- Scheduled or reviewer-started re-screens of verified charities (counts only).
CREATE TABLE IF NOT EXISTS registry_rescreen_runs (
  id UUID PRIMARY KEY,
  trigger TEXT NOT NULL CHECK (trigger IN ('reviewer', 'cron', 'after_sync', 'test')),
  status TEXT NOT NULL CHECK (status IN ('clean', 'flagged', 'failed_closed')),
  run_at TIMESTAMPTZ NOT NULL,
  counts JSONB NOT NULL DEFAULT '{}'::jsonb,
  dataset_problems JSONB NOT NULL DEFAULT '[]'::jsonb
);
