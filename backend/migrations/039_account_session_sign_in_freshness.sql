-- Stolen-session setup gap (Testnet). Idempotent.
-- Records when a session family was issued by the original sign-in, and whether the
-- session was ever rotated by POST /v1/account/session/refresh. Setting the first passcode
-- and enrolling the first 2-step factor need a session within 10 minutes of its sign-in
-- with no refresh rotation since; otherwise the sign-in contact is re-verified first.
-- No session is revoked: users stay signed in.

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_attribute
     WHERE attrelid = 'account_sessions'::regclass AND attname = 'signed_in_at' AND NOT attisdropped
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_attribute
     WHERE attrelid = 'account_sessions'::regclass AND attname = 'refresh_rotated' AND NOT attisdropped
  ) THEN
    ALTER TABLE account_sessions
      ADD COLUMN IF NOT EXISTS signed_in_at TIMESTAMPTZ,
      ADD COLUMN IF NOT EXISTS refresh_rotated BOOLEAN NOT NULL DEFAULT false;
  END IF;
END $$;

-- During a rolling deploy, an older server still inserts sessions without these columns.
-- Record their original family sign-in time; a rotated legacy session must re-verify.
CREATE OR REPLACE FUNCTION account_sessions_legacy_sign_in_freshness() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  first_sign_in TIMESTAMPTZ;
BEGIN
  IF NEW.signed_in_at IS NULL THEN
    EXECUTE format(
      'SELECT COALESCE(f.signed_in_at, f.created_at) FROM %I.account_sessions f WHERE f.family_id = $1 ORDER BY f.created_at ASC LIMIT 1',
      TG_TABLE_SCHEMA
    ) INTO first_sign_in USING NEW.family_id;
    NEW.signed_in_at := COALESCE(first_sign_in, NEW.created_at);
    IF first_sign_in IS NOT NULL THEN
      NEW.refresh_rotated := true;
    END IF;
  END IF;
  RETURN NEW;
END $$;

DO $$
DECLARE
  table_schema TEXT;
BEGIN
  SELECT n.nspname INTO table_schema
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
   WHERE c.oid = 'account_sessions'::regclass;
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgrelid = 'account_sessions'::regclass
       AND tgname = 'account_sessions_legacy_sign_in_freshness_trg'
  ) THEN
    EXECUTE format(
      'CREATE TRIGGER account_sessions_legacy_sign_in_freshness_trg BEFORE INSERT ON %I.account_sessions FOR EACH ROW WHEN (NEW.signed_in_at IS NULL) EXECUTE PROCEDURE %I.account_sessions_legacy_sign_in_freshness()',
      table_schema, table_schema
    );
  END IF;
END $$;

-- Backfill only sessions that have not been recorded. Migrations run on every boot, so sessions
-- already recorded must keep their state: setting a passcode also rotates a token, but is not a refresh.
-- Legacy records cannot distinguish a refresh from another rotation, so any rotated legacy session
-- re-verifies before first-time setup.
UPDATE account_sessions s
   SET signed_in_at = COALESCE(
         (SELECT MIN(COALESCE(f.signed_in_at, f.created_at)) FROM account_sessions f WHERE f.family_id = s.family_id),
         s.created_at),
       refresh_rotated = s.refresh_rotated OR EXISTS (
         SELECT 1 FROM account_sessions f
          WHERE f.family_id = s.family_id
            AND f.replaced_by_hash IS NOT NULL
            AND f.token_hash <> s.token_hash
            AND (f.replaced_by_hash = s.token_hash OR f.created_at <= s.created_at))
 WHERE s.signed_in_at IS NULL;
