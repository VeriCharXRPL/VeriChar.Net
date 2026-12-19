-- Migration 027: widen the vault-hardening CHECK constraints left behind by 012 (live fix).
--
-- After PR #76 the server stores peppered passcode verifiers ('scrypt-peppered$v1$N$r$p$salt$hash'
-- when VAULT_VERIFIER_PEPPER is set) and Argon2id passcode KDF parameters by default, and accepts
-- a Recovery Kit 'recovery' slot in the vault record. The CHECK constraints created inline by
-- 012_pq_zk_vault_2fa.sql still only allowed legacy 'scrypt$...' verifiers and PBKDF2 KDF
-- parameters, so "Set passcode" failed on Postgres (CHECK violation -> 503
-- account_security_unavailable). 012 uses CREATE TABLE IF NOT EXISTS, which never alters an
-- existing table, so the fix lives here.
--
-- 025 stays reserved for the shelved ML-DSA-65 work.
--
-- Idempotent and safe on fresh and existing databases: every boot re-runs every migration in
-- name order (backend/src/migrate.js). Each DO block drops, by pg_constraint lookup, only the
-- CHECK constraints on the target column/expression (matched on pg_get_constraintdef), then adds
-- the widened constraint under its stable name. Other constraints that merely mention the column
-- (for example account_security_tombstone_check from 021) are never touched.

-- 1. account_security.passcode_verifier: NULL, legacy 'scrypt$N$r$p$salt$hash', or
--    'scrypt-peppered$v1$N$r$p$salt$hash' (accountSecurity.hashVerifier). Salt is 16 bytes
--    (32 hex) and the scrypt output 32 bytes (64 hex), as in 012.
DO $$
DECLARE
  c RECORD;
BEGIN
  FOR c IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'account_security'::regclass
      AND contype = 'c'
      AND (conname = 'account_security_passcode_verifier_check'
           OR pg_get_constraintdef(oid) ~ 'passcode_verifier ~ ')
  LOOP
    EXECUTE format('ALTER TABLE account_security DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE account_security ADD CONSTRAINT account_security_passcode_verifier_check CHECK (
  passcode_verifier IS NULL
  OR passcode_verifier ~ '^scrypt\$[0-9]+\$[0-9]+\$[0-9]+\$[0-9a-f]{32}\$[0-9a-f]{64}$'
  OR passcode_verifier ~ '^scrypt-peppered\$v1\$[0-9]+\$[0-9]+\$[0-9]+\$[0-9a-f]{32}\$[0-9a-f]{64}$'
);

-- 2. account_security.passcode_kdf: NULL, legacy PBKDF2 (iterations >= 600000, exactly as 012), or
--    Argon2id within accountSecurity.validateKdf bounds: v = 19, hkdf = 'HKDF-SHA-256',
--    19456 <= m <= 262144, p in 1..4, and (2 <= t <= 10) or (m >= 47104 and 1 <= t <= 10),
--    with a 16-byte base64url salt (22 chars). Every numeric cast is guarded by a digit check
--    inside a CASE, so malformed JSONB is rejected instead of raising a cast error.
DO $$
DECLARE
  c RECORD;
BEGIN
  FOR c IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'account_security'::regclass
      AND contype = 'c'
      AND (conname = 'account_security_passcode_kdf_check'
           OR pg_get_constraintdef(oid) ~ 'passcode_kdf ->>')
  LOOP
    EXECUTE format('ALTER TABLE account_security DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE account_security ADD CONSTRAINT account_security_passcode_kdf_check CHECK (
  passcode_kdf IS NULL
  OR (
    jsonb_typeof(passcode_kdf) = 'object'
    AND (
      (
        passcode_kdf->>'alg' = 'PBKDF2'
        AND CASE WHEN (passcode_kdf->>'iterations') ~ '^[0-9]{1,9}$'
                 THEN (passcode_kdf->>'iterations')::int >= 600000
                 ELSE false END
      )
      OR (
        passcode_kdf->>'alg' = 'Argon2id'
        AND passcode_kdf->>'v' = '19'
        AND passcode_kdf->>'hkdf' = 'HKDF-SHA-256'
        AND (passcode_kdf->>'salt') ~ '^[A-Za-z0-9_-]{22}$'
        AND CASE WHEN (passcode_kdf->>'m') ~ '^[0-9]{1,9}$'
                  AND (passcode_kdf->>'t') ~ '^[0-9]{1,9}$'
                  AND (passcode_kdf->>'p') ~ '^[0-9]{1,9}$'
                 THEN (passcode_kdf->>'m')::int BETWEEN 19456 AND 262144
                  AND (passcode_kdf->>'p')::int BETWEEN 1 AND 4
                  AND (
                    (passcode_kdf->>'t')::int BETWEEN 2 AND 10
                    OR ((passcode_kdf->>'m')::int >= 47104 AND (passcode_kdf->>'t')::int BETWEEN 1 AND 10)
                  )
                 ELSE false END
      )
    )
  )
);

-- 3. account_key_vaults.record: same shape checks as 012, with the forbidden top-level field list
--    widened to mirror the server/client FORBIDDEN_FIELD recovery names added in PR #76.
--    The 'recovery' slot (kind 'recovery', id, recoverySalt, iv, wrappedDek, tag) and Argon2id
--    record.kdf use none of these names and were already accepted by the 012 shape checks.
DO $$
DECLARE
  c RECORD;
BEGIN
  FOR c IN
    SELECT conname
    FROM pg_constraint
    WHERE conrelid = 'account_key_vaults'::regclass
      AND contype = 'c'
      AND (conname = 'account_key_vaults_record_check'
           OR pg_get_constraintdef(oid) ~ 'jsonb_typeof\(record\)')
  LOOP
    EXECUTE format('ALTER TABLE account_key_vaults DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;

ALTER TABLE account_key_vaults ADD CONSTRAINT account_key_vaults_record_check CHECK (
  jsonb_typeof(record) = 'object'
  AND record->>'alg' = 'AES-256-GCM'
  AND NOT (record ?| ARRAY[
    'passcode', 'password', 'privateKey', 'privateKeyJwk', 'secretKey', 'seed', 'dek', 'vaultKey',
    'prfOutput', 'biometric', 'attestationObject', 'plaintext',
    'recoveryKey', 'recovery_key', 'recoverySecret', 'recovery_secret', 'recovery-key',
    'recoveryKit', 'recovery_kit', 'recoveryPhrase', 'recovery_phrase'
  ])
  AND NOT (record->'publicKeys'->'p256' ? 'd')
);
