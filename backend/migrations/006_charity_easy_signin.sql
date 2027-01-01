-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Charity Portal ease of use: one-tap Xaman sign-in, email sign-in codes, and draft needs.
-- Nothing here stores a key, seed, signature blob, email address, or code in plain text.

-- HMAC of the normalized contact email (emailLogin.js), so an email sign-in can find the
-- application without decrypting every row. Reveals nothing without the deployment key.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'applications'::regclass AND attname = 'contact_email_hash' AND NOT attisdropped) THEN
    ALTER TABLE applications ADD COLUMN IF NOT EXISTS contact_email_hash TEXT
      CHECK (contact_email_hash IS NULL OR contact_email_hash ~ '^[0-9a-f]{64}$');
  END IF;
END
$guard$;
CREATE INDEX IF NOT EXISTS applications_contact_email_hash_idx
  ON applications (contact_email_hash) WHERE contact_email_hash IS NOT NULL;

-- How a session was opened. Only wallet sessions can publish or edit a public need.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_sessions'::regclass AND attname = 'auth_method' AND NOT attisdropped) THEN
    ALTER TABLE charity_sessions ADD COLUMN IF NOT EXISTS auth_method TEXT NOT NULL DEFAULT 'wallet';
  END IF;
END
$guard$;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_sessions'::regclass AND conname = 'charity_sessions_auth_method_check') THEN
    ALTER TABLE charity_sessions ADD CONSTRAINT charity_sessions_auth_method_check
      CHECK (auth_method IN ('wallet', 'email'));
  END IF;
END $$;

-- Draft needs: saved privately, never public, published later with a wallet session.
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'charity_needs'::regclass AND conname = 'charity_needs_status_check'
       AND pg_get_constraintdef(oid) LIKE '%draft%'
  ) THEN
    ALTER TABLE charity_needs DROP CONSTRAINT IF EXISTS charity_needs_status_check;
    ALTER TABLE charity_needs ADD CONSTRAINT charity_needs_status_check
      CHECK (status IN ('draft', 'open', 'withdrawn'));
  END IF;
END $$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_needs'::regclass AND attname = 'published_at' AND NOT attisdropped) THEN
    ALTER TABLE charity_needs ADD COLUMN IF NOT EXISTS published_at TIMESTAMPTZ;
  END IF;
END
$guard$;

DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_action_check'
       AND pg_get_constraintdef(oid) LIKE '%published%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_action_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_action_check
      CHECK (action IN ('created', 'updated', 'withdrawn', 'published'));
  END IF;
END $$;
-- Which kind of session made the change (wallet signature or email code).
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_need_events'::regclass AND attname = 'actor_method' AND NOT attisdropped) THEN
    ALTER TABLE charity_need_events ADD COLUMN IF NOT EXISTS actor_method TEXT NOT NULL DEFAULT 'wallet';
  END IF;
END
$guard$;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_actor_method_check') THEN
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_actor_method_check
      CHECK (actor_method IN ('wallet', 'email'));
  END IF;
END $$;

-- Pending Xaman sign-in requests. The browser holds a random secret; only its SHA-256 is
-- stored. The EIN is encrypted with APPLICATION_DATA_KEY and is never sent to Xaman.
CREATE TABLE IF NOT EXISTS charity_xaman_requests (
  id UUID PRIMARY KEY,
  secret_hash TEXT NOT NULL CHECK (secret_hash ~ '^[0-9a-f]{64}$'),
  payload_uuid UUID NOT NULL UNIQUE,
  nonce TEXT NOT NULL CHECK (nonce ~ '^[0-9a-f]{64}$'),
  message_hash TEXT NOT NULL CHECK (message_hash ~ '^[0-9a-f]{64}$'),
  issued_at TIMESTAMPTZ NOT NULL,
  ein_data BYTEA NOT NULL,
  ein_nonce BYTEA NOT NULL,
  ein_auth_tag BYTEA NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  outcome TEXT CHECK (outcome IS NULL OR outcome IN ('signed', 'rejected', 'expired', 'invalid', 'not_linked'))
);
CREATE INDEX IF NOT EXISTS charity_xaman_requests_expires_idx ON charity_xaman_requests (expires_at);

-- Email sign-in codes: only an HMAC of the code (bound to the row id) is stored.
CREATE TABLE IF NOT EXISTS charity_email_codes (
  id UUID PRIMARY KEY,
  email_hash TEXT NOT NULL CHECK (email_hash ~ '^[0-9a-f]{64}$'),
  application_id UUID REFERENCES applications(id),
  code_hash TEXT NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 100),
  consumed_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS charity_email_codes_email_idx ON charity_email_codes (email_hash, created_at);
