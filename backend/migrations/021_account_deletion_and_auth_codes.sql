-- Mobile Companion M4: self-service account deletion + one-time codes that survive restarts.
--
-- 1. account_contact_codes: the email / phone one-time codes for contact sign-in (POST /v1/account/contact/*)
--    and for adding an email / phone sign-in to an existing account (POST /v1/account/contact/attach/*).
--    They were held in process memory, so a restart or a second Render instance lost them. Only a keyed
--    hash (HMAC-SHA-256) of the code and of the contact, and the contact sealed with AES-256-GCM (to create
--    or attach the sign-in), are stored; never the code or the raw contact. 10-minute expiry, 5 tries, single use.
-- 2. Account deletion (POST /v1/account/delete, the app and https://verichar.net/account): the row becomes a
--    tombstone. Every personal value (linked address, sign-in contact, 2-step email / phone, passcode verifier,
--    authenticator secret, recovery codes) is erased, the encrypted key vault and pending codes are deleted,
--    sessions and push devices are revoked, and deleted_at blocks any further sign-in or refresh.
--    VeriChar never holds funds; public XRPL transaction records cannot be changed by anyone and are not affected.
-- Idempotent: safe to run on every boot.

CREATE TABLE IF NOT EXISTS account_contact_codes (
  id             UUID PRIMARY KEY,
  purpose        TEXT NOT NULL CHECK (purpose IN ('signin', 'attach')),
  role           TEXT NOT NULL CHECK (role IN ('vendor', 'charity', 'enterprise', 'donor')),
  method         TEXT NOT NULL CHECK (method IN ('email', 'sms')),
  -- attach: the signed-in account the contact will be added to; signin: NULL (no account is revealed or bound).
  account_id     UUID REFERENCES account_security(account_id) ON DELETE CASCADE,
  -- signin: the id a brand-new account gets (the contact is sealed to it); attach: NULL.
  new_account_id UUID,
  CONSTRAINT account_contact_codes_target CHECK (
    (purpose = 'attach' AND account_id IS NOT NULL AND new_account_id IS NULL)
    OR (purpose = 'signin' AND account_id IS NULL AND new_account_id IS NOT NULL)),
  -- keyed hashes of the contact: [current key] or [current key, previous key] during a key rotation.
  contact_hashes JSONB NOT NULL CHECK (jsonb_typeof(contact_hashes) = 'array' AND jsonb_array_length(contact_hashes) BETWEEN 1 AND 2),
  contact_hash   TEXT NOT NULL CHECK (contact_hash ~ '^[0-9a-f]{64}$'),
  contact_enc    JSONB NOT NULL,
  code_hash      TEXT NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  attempts       INT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  expires_at     TIMESTAMPTZ NOT NULL,
  consumed_at    TIMESTAMPTZ,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT account_contact_codes_expiry CHECK (expires_at > created_at)
);
CREATE INDEX IF NOT EXISTS account_contact_codes_contact_idx ON account_contact_codes (contact_hash, created_at);
CREATE INDEX IF NOT EXISTS account_contact_codes_account_idx ON account_contact_codes (account_id) WHERE account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS account_contact_codes_expiry_idx ON account_contact_codes (expires_at);

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_security'::regclass AND attname = 'deleted_at' AND NOT attisdropped) THEN
    ALTER TABLE account_security ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_security'::regclass AND attname = 'deletion_reason' AND NOT attisdropped) THEN
    ALTER TABLE account_security ADD COLUMN IF NOT EXISTS deletion_reason TEXT;
  END IF;
END
$guard$;

ALTER TABLE account_security DROP CONSTRAINT IF EXISTS account_security_deletion_check;
ALTER TABLE account_security ADD CONSTRAINT account_security_deletion_check CHECK (
  (deleted_at IS NULL AND deletion_reason IS NULL) OR (deleted_at IS NOT NULL AND deletion_reason IN ('user_request')));

-- A tombstone holds nothing personal: no address, no contact, no second factor, no passcode, no recovery codes.
ALTER TABLE account_security DROP CONSTRAINT IF EXISTS account_security_tombstone_check;
ALTER TABLE account_security ADD CONSTRAINT account_security_tombstone_check CHECK (
  deleted_at IS NULL OR (
    address IS NULL AND contact_method IS NULL AND contact_hash IS NULL AND contact_enc IS NULL
    AND email_enc IS NULL AND email_hash IS NULL AND phone_enc IS NULL AND phone_hash IS NULL
    AND passcode_verifier IS NULL AND passcode_kdf IS NULL AND totp_secret_enc IS NULL AND totp_pending_enc IS NULL
    AND recovery_code_hashes = '[]'::jsonb));

-- Every live account keeps a root of trust (019); a deleted account has none by design.
ALTER TABLE account_security DROP CONSTRAINT IF EXISTS account_security_root_check;
ALTER TABLE account_security ADD CONSTRAINT account_security_root_check CHECK (address IS NOT NULL OR contact_hash IS NOT NULL OR deleted_at IS NOT NULL);

-- Push devices (020): 'account_deleted' joins the closed list of revocation reasons.
ALTER TABLE mobile_push_devices DROP CONSTRAINT IF EXISTS mobile_push_devices_status_reason_check;
ALTER TABLE mobile_push_devices ADD CONSTRAINT mobile_push_devices_status_reason_check CHECK (status_reason IS NULL OR status_reason IN (
  'user_revoked', 'logout', 'session_ended', 'passcode_rotated', 'account_reset', 'account_locked', 'account_suspended', 'account_deleted',
  'token_replaced', 'apns_unregistered', 'fcm_unregistered', 'bad_token', 'expired'));
