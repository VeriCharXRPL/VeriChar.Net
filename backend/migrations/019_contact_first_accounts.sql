-- Mobile Companion M2: email / phone-first accounts with deferred wallet linking.
--
-- A vendor, charity, enterprise or donor can now open an account with a one-time code sent to an
-- email address or phone number, then set a passcode and turn on 2-step verification, before any
-- XRPL wallet is involved. The XRPL address is linked later (a wallet-signed statement, Xaman or a
-- local signature) only when a gift, delivery or release needs it. Zero custody and zero
-- knowledge are unchanged: the contact is stored only as a keyed hash (HMAC-SHA-256, for lookup)
-- and sealed with AES-256-GCM (for sending codes); no raw contact, passcode, key or seed is stored.
-- Idempotent: safe to run on every boot.

ALTER TABLE account_security ALTER COLUMN address DROP NOT NULL;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_security'::regclass AND attname = 'contact_method' AND NOT attisdropped) THEN
    ALTER TABLE account_security ADD COLUMN IF NOT EXISTS contact_method TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_security'::regclass AND attname = 'contact_hash' AND NOT attisdropped) THEN
    ALTER TABLE account_security ADD COLUMN IF NOT EXISTS contact_hash TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_security'::regclass AND attname = 'contact_enc' AND NOT attisdropped) THEN
    ALTER TABLE account_security ADD COLUMN IF NOT EXISTS contact_enc JSONB;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_security'::regclass AND attname = 'contact_verified_at' AND NOT attisdropped) THEN
    ALTER TABLE account_security ADD COLUMN IF NOT EXISTS contact_verified_at TIMESTAMPTZ;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_security'::regclass AND attname = 'address_linked_at' AND NOT attisdropped) THEN
    ALTER TABLE account_security ADD COLUMN IF NOT EXISTS address_linked_at TIMESTAMPTZ;
  END IF;
END
$guard$;

ALTER TABLE account_security DROP CONSTRAINT IF EXISTS account_security_contact_check;
ALTER TABLE account_security ADD CONSTRAINT account_security_contact_check CHECK (
  (contact_method IS NULL AND contact_hash IS NULL AND contact_enc IS NULL AND contact_verified_at IS NULL)
  OR (contact_method IN ('email', 'sms') AND contact_hash ~ '^[0-9a-f]{64}$' AND contact_enc IS NOT NULL
      AND contact_verified_at IS NOT NULL AND role <> 'clinician'));

-- Every account keeps a root of trust: a linked XRPL address or a verified sign-in contact.
-- On rerun after 021, deleted accounts are allowed to have neither.
ALTER TABLE account_security DROP CONSTRAINT IF EXISTS account_security_root_check;
DO $root$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_attribute
     WHERE attrelid = 'account_security'::regclass AND attname = 'deleted_at' AND NOT attisdropped
  ) THEN
    ALTER TABLE account_security ADD CONSTRAINT account_security_root_check CHECK (address IS NOT NULL OR contact_hash IS NOT NULL OR deleted_at IS NOT NULL);
  ELSE
    ALTER TABLE account_security ADD CONSTRAINT account_security_root_check CHECK (address IS NOT NULL OR contact_hash IS NOT NULL);
  END IF;
END
$root$;

-- One account per role and contact (UNIQUE (role, address) from 012 already allows many NULL addresses).
CREATE UNIQUE INDEX IF NOT EXISTS account_security_contact_idx
  ON account_security (role, contact_method, contact_hash) WHERE contact_hash IS NOT NULL;
