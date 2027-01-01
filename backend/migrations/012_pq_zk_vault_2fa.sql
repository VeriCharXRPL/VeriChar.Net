-- December 2026 hardening pass (Testnet). Idempotent.
--
-- 1. Hybrid post-quantum release keys (M1, NIST FIPS 203): a release key may carry an
--    ML-KEM-768 public key (base64url, 1,184 bytes) next to its P-256 JWK. The key id the
--    party's XRPL account signs commits to both (partyKeys.keyIdFor). Write-once is unchanged.
-- 2. H2: charity keys are wallet-signed like vendor keys; Xaman SignIn memo attestations are
--    allowed for either role. 'zk_vault' marks a key held in the account's zero-knowledge vault.
--    Legacy 'charity_wallet_session' rows stay readable but giving to them pauses
--    (release_key_unsigned) until a wallet-signed key exists.
-- 3. Account security for every role (vendor, charity, enterprise, donor): mandatory passcode
--    (only scrypt of the client's HKDF authVerifier, never the passcode) and mandatory second
--    factor (TOTP secret encrypted at rest; email / SMS codes stored as HMAC), sessions (token
--    hashes), and the OPAQUE client-encrypted key vault. No plaintext key, passcode, vault key,
--    PRF output or biometric data is ever stored (Illinois BIPA, 740 ILCS 14).

-- A 1,184-byte ML-KEM-768 public key is exactly 1,579 base64url characters. The length is checked
-- with char_length(), not a {1579} repetition: Postgres regular expressions allow at most 255
-- repetitions, so the old form passed CREATE TABLE but failed (SQLSTATE 2201B) on every non-NULL
-- insert. Same constraint name and expression as migration 017, which re-applies it (drop + add)
-- for databases that already ran the old 012.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'need_release_keys'::regclass AND attname = 'ml_kem_public_key' AND NOT attisdropped) THEN
    ALTER TABLE need_release_keys ADD COLUMN IF NOT EXISTS ml_kem_public_key TEXT
      CONSTRAINT need_release_keys_ml_kem_public_key_check
      CHECK (ml_kem_public_key IS NULL OR (char_length(ml_kem_public_key) = 1579 AND ml_kem_public_key ~ '^[A-Za-z0-9_-]+$'));
  END IF;
END
$guard$;
ALTER TABLE need_release_keys DROP CONSTRAINT IF EXISTS need_release_keys_key_protection_check;
ALTER TABLE need_release_keys ADD CONSTRAINT need_release_keys_key_protection_check
  CHECK (key_protection IN ('software', 'device_webauthn', 'zk_vault'));
ALTER TABLE need_release_keys DROP CONSTRAINT IF EXISTS need_release_keys_attestation_shape;
ALTER TABLE need_release_keys ADD CONSTRAINT need_release_keys_attestation_shape CHECK (
  (attestation = 'wallet_signature' AND signer_public_key IS NOT NULL AND signature IS NOT NULL)
  OR (attestation = 'charity_wallet_session' AND role = 'charity' AND signer_public_key IS NULL AND signature IS NULL)
  OR (attestation = 'xaman_signin_memo' AND signer_public_key IS NOT NULL
      AND signature IS NOT NULL AND signed_blob IS NOT NULL));

CREATE TABLE IF NOT EXISTS account_security (
  account_id UUID PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('vendor', 'charity', 'enterprise', 'donor')),
  address TEXT NOT NULL CHECK (address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  passcode_verifier TEXT CHECK (passcode_verifier ~ '^scrypt\$[0-9]+\$[0-9]+\$[0-9]+\$[0-9a-f]{32}\$[0-9a-f]{64}$'),
  passcode_kdf JSONB CHECK (passcode_kdf IS NULL OR (passcode_kdf->>'alg' = 'PBKDF2' AND (passcode_kdf->>'iterations')::int >= 600000)),
  passcode_set_at TIMESTAMPTZ,
  failed_passcode_attempts INT NOT NULL DEFAULT 0 CHECK (failed_passcode_attempts >= 0),
  locked_until TIMESTAMPTZ,
  totp_secret_enc JSONB,
  totp_pending_enc JSONB,
  totp_last_step BIGINT,
  totp_enabled_at TIMESTAMPTZ,
  email_enc JSONB,
  email_hash TEXT CHECK (email_hash ~ '^[0-9a-f]{64}$'),
  email_verified_at TIMESTAMPTZ,
  phone_enc JSONB,
  phone_hash TEXT CHECK (phone_hash ~ '^[0-9a-f]{64}$'),
  phone_verified_at TIMESTAMPTZ,
  recovery_code_hashes JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(recovery_code_hashes) = 'array'),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (role, address)
);

CREATE TABLE IF NOT EXISTS account_sessions (
  token_hash TEXT PRIMARY KEY CHECK (token_hash ~ '^[0-9a-f]{64}$'),
  account_id UUID NOT NULL REFERENCES account_security(account_id),
  passcode_ok BOOLEAN NOT NULL DEFAULT false,
  second_factor_ok BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS account_sessions_account_idx ON account_sessions (account_id);

CREATE TABLE IF NOT EXISTS account_otp_challenges (
  id UUID PRIMARY KEY,
  account_id UUID NOT NULL REFERENCES account_security(account_id),
  method TEXT NOT NULL CHECK (method IN ('email', 'sms')),
  purpose TEXT NOT NULL CHECK (purpose IN ('enroll', 'signin')),
  code_hash TEXT NOT NULL CHECK (code_hash ~ '^[0-9a-f]{64}$'),
  destination_enc JSONB,
  destination_hash TEXT CHECK (destination_hash ~ '^[0-9a-f]{64}$'),
  attempts INT NOT NULL DEFAULT 0,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS account_otp_recent_idx ON account_otp_challenges (account_id, method, created_at);

-- The vault is opaque ciphertext plus public metadata. These checks are a second line behind
-- accountSecurity.validateVaultRecord: no top-level or slot field may carry a secret.
CREATE TABLE IF NOT EXISTS account_key_vaults (
  account_id UUID PRIMARY KEY REFERENCES account_security(account_id),
  vault_version INT NOT NULL CHECK (vault_version >= 1),
  key_version INT NOT NULL CHECK (key_version >= 1),
  record JSONB NOT NULL CHECK (
    jsonb_typeof(record) = 'object'
    AND record->>'alg' = 'AES-256-GCM'
    AND NOT (record ?| ARRAY['passcode', 'password', 'privateKey', 'privateKeyJwk', 'secretKey', 'seed', 'dek', 'vaultKey', 'prfOutput', 'biometric', 'attestationObject', 'plaintext'])
    AND NOT (record->'publicKeys'->'p256' ? 'd')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
