-- Mobile Companion device-bound remembered sessions (DPoP-style proof-of-possession,
-- bounded idle/absolute lifetimes, refresh rotation with family reuse detection, and
-- atomic anti-replay nonces).
--
-- Migration 036 is reserved by an open PR; 037 is on main.

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'family_id' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'device_jkt' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'device_public_jwk' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'remembered' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'web_origin' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'absolute_expires_at' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'last_seen_at' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'replaced_by_hash' AND NOT attisdropped) THEN
    ALTER TABLE account_sessions
      ADD COLUMN IF NOT EXISTS family_id UUID,
      ADD COLUMN IF NOT EXISTS device_jkt TEXT CHECK (device_jkt IS NULL OR device_jkt ~ '^[A-Za-z0-9_-]{43}$'),
      ADD COLUMN IF NOT EXISTS device_public_jwk JSONB CHECK (
        device_public_jwk IS NULL OR (
          jsonb_typeof(device_public_jwk) = 'object'
          AND device_public_jwk->>'kty' = 'EC'
          AND device_public_jwk->>'crv' = 'P-256'
          AND NOT (device_public_jwk ? 'd')
        )
      ),
      ADD COLUMN IF NOT EXISTS remembered BOOLEAN NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS web_origin BOOLEAN NOT NULL DEFAULT false,
      ADD COLUMN IF NOT EXISTS absolute_expires_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS replaced_by_hash TEXT CHECK (replaced_by_hash IS NULL OR replaced_by_hash ~ '^[0-9a-f]{64}$');
  END IF;
END
$guard$;

UPDATE account_sessions
   SET family_id = md5(token_hash)::uuid
 WHERE family_id IS NULL;

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'family_id' AND NOT attisdropped AND attnotnull) THEN
    ALTER TABLE account_sessions
      ALTER COLUMN family_id SET NOT NULL;
  END IF;
END
$guard$;

CREATE INDEX IF NOT EXISTS account_sessions_family_idx
  ON account_sessions (family_id);

CREATE INDEX IF NOT EXISTS account_sessions_account_active_idx
  ON account_sessions (account_id, expires_at)
  WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS account_dpop_nonces (
  jkt TEXT NOT NULL CHECK (jkt ~ '^[A-Za-z0-9_-]{43}$'),
  jti TEXT NOT NULL CHECK (char_length(jti) BETWEEN 16 AND 128),
  expires_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (jkt, jti)
);

CREATE INDEX IF NOT EXISTS account_dpop_nonces_expires_idx
  ON account_dpop_nonces (expires_at);

-- Sessions that existed before this migration have no device key (device_jkt NULL) and are not
-- web-marked; they are never bound or remembered later and end within 30 minutes.
UPDATE account_sessions
   SET remembered = false,
       expires_at = LEAST(expires_at, NOW() + INTERVAL '30 minutes')
 WHERE device_jkt IS NULL
   AND revoked_at IS NULL;
