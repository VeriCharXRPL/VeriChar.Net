-- Server-side WebAuthn (passkey) step-up: one fingerprint / Face ID tap re-checks "it's you" on the server.
--
-- account_webauthn_credentials: the PUBLIC half of each passkey an account registered
--   (POST /v1/account/security/webauthn/register/options -> /register/verify). A row holds only the credential id,
--   the public key (SPKI DER, base64url), its COSE algorithm (ES256 -7 or RS256 -257), the signature counter,
--   the authenticator AAGUID, the backup flags, the transports, an optional label and timestamps.
--   Never a biometric, a PRF output, a passcode, a vault key, or an attestation certificate (BIPA: the
--   fingerprint / face check stays inside the authenticator on the device).
-- account_webauthn_challenges: one-time challenges (32 random bytes; only their SHA-256 is kept), bound to the
--   account, the signed-in session and the purpose ('register' | 'step_up'), for at most 5 minutes. Single use:
--   the first verification attempt DELETEs the row in one statement (only the first caller wins), so a failed
--   attempt cannot retry the same challenge. Expired rows are pruned on every new challenge.
-- Idempotent: safe to run on every boot.
--
-- The credential_id and public_key_spki checks use char_length() plus a plain base64url class, not {22,1364} or
-- {100,1500} repetitions: Postgres regular expressions allow bounds only up to 255, so the old form passed
-- CREATE TABLE but failed (SQLSTATE 2201B) on every passkey insert. Same allowed characters and lengths.
-- CREATE TABLE IF NOT EXISTS leaves an existing table's constraints alone, so the drop + add at the end
-- re-applies the working form (same constraint names) to databases that already ran the old 024.

CREATE TABLE IF NOT EXISTS account_webauthn_credentials (
  credential_id   TEXT PRIMARY KEY CHECK (char_length(credential_id) BETWEEN 22 AND 1364 AND credential_id ~ '^[A-Za-z0-9_-]+$'),
  account_id      UUID NOT NULL REFERENCES account_security(account_id) ON DELETE CASCADE,
  public_key_spki TEXT NOT NULL CHECK (char_length(public_key_spki) BETWEEN 100 AND 1500 AND public_key_spki ~ '^[A-Za-z0-9_-]+$'),
  algorithm       INTEGER NOT NULL CHECK (algorithm IN (-7, -257)),
  sign_count      BIGINT NOT NULL DEFAULT 0 CHECK (sign_count BETWEEN 0 AND 4294967295),
  aaguid          TEXT CHECK (aaguid IS NULL OR aaguid ~ '^[0-9a-f]{32}$'),
  transports      JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(transports) = 'array' AND jsonb_array_length(transports) <= 6),
  backup_eligible BOOLEAN NOT NULL DEFAULT false,
  backed_up       BOOLEAN NOT NULL DEFAULT false,
  label           TEXT CHECK (label IS NULL OR length(label) <= 64),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_used_at    TIMESTAMPTZ,
  revoked_at      TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS account_webauthn_credentials_account_idx ON account_webauthn_credentials (account_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS account_webauthn_challenges (
  id                 UUID PRIMARY KEY,
  account_id         UUID NOT NULL REFERENCES account_security(account_id) ON DELETE CASCADE,
  session_token_hash TEXT NOT NULL REFERENCES account_sessions(token_hash) ON DELETE CASCADE CHECK (session_token_hash ~ '^[0-9a-f]{64}$'),
  purpose            TEXT NOT NULL CHECK (purpose IN ('register', 'step_up')),
  challenge_hash     TEXT NOT NULL CHECK (challenge_hash ~ '^[0-9a-f]{64}$'),
  expires_at         TIMESTAMPTZ NOT NULL,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT account_webauthn_challenges_expiry CHECK (expires_at > created_at AND expires_at <= created_at + interval '5 minutes')
);
CREATE INDEX IF NOT EXISTS account_webauthn_challenges_expiry_idx ON account_webauthn_challenges (expires_at);
CREATE INDEX IF NOT EXISTS account_webauthn_challenges_account_idx ON account_webauthn_challenges (account_id);

-- Repair for databases that already created account_webauthn_credentials with the old repetition form.
-- Runs on every boot after the CREATE TABLE above, so the working form always wins. Re-running changes nothing.
ALTER TABLE account_webauthn_credentials DROP CONSTRAINT IF EXISTS account_webauthn_credentials_credential_id_check;
ALTER TABLE account_webauthn_credentials ADD CONSTRAINT account_webauthn_credentials_credential_id_check
  CHECK (char_length(credential_id) BETWEEN 22 AND 1364 AND credential_id ~ '^[A-Za-z0-9_-]+$');
ALTER TABLE account_webauthn_credentials DROP CONSTRAINT IF EXISTS account_webauthn_credentials_public_key_spki_check;
ALTER TABLE account_webauthn_credentials ADD CONSTRAINT account_webauthn_credentials_public_key_spki_check
  CHECK (char_length(public_key_spki) BETWEEN 100 AND 1500 AND public_key_spki ~ '^[A-Za-z0-9_-]+$');
