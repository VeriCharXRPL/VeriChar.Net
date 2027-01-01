-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- The record keeps the wallet and agreement while the member exists. When the member is
-- deleted, only a keyed wallet fingerprint and the acceptance metadata remain.
CREATE TABLE IF NOT EXISTS pro_confidentiality_acceptances (
  member_id    TEXT NOT NULL,
  account      TEXT NOT NULL,
  version      TEXT NOT NULL CHECK (char_length(version) BETWEEN 1 AND 40),
  text_sha256  TEXT NOT NULL CHECK (text_sha256 ~ '^[0-9a-f]{64}$'),
  accepted_text TEXT NOT NULL,
  accepted_at  TIMESTAMPTZ NOT NULL,
  platform     TEXT NOT NULL CHECK (platform IN ('web', 'android', 'ios', 'mobile')),
  PRIMARY KEY (member_id, version, text_sha256)
);

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'pro_confidentiality_acceptances'::regclass AND attname = 'account_fingerprint' AND NOT attisdropped) THEN
    ALTER TABLE pro_confidentiality_acceptances ADD COLUMN IF NOT EXISTS account_fingerprint TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'pro_confidentiality_acceptances'::regclass AND attname = 'account_fingerprint_key_id' AND NOT attisdropped) THEN
    ALTER TABLE pro_confidentiality_acceptances ADD COLUMN IF NOT EXISTS account_fingerprint_key_id TEXT;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'veripro_members'::regclass AND attname = 'deleted_at' AND NOT attisdropped) THEN
    ALTER TABLE veripro_members ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ;
  END IF;
END
$guard$;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute
                  WHERE attrelid = 'pro_confidentiality_acceptances'::regclass
                    AND attname = 'scrubbed_at' AND NOT attisdropped) THEN
    ALTER TABLE pro_confidentiality_acceptances ADD COLUMN scrubbed_at TIMESTAMPTZ;
  END IF;
END
$$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'veripro_members'::regclass
             AND attname = 'xrpl_address' AND attnotnull) THEN
    ALTER TABLE veripro_members ALTER COLUMN xrpl_address DROP NOT NULL;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'veripro_members'::regclass
                 AND conname = 'veripro_members_deleted_address_check') THEN
    ALTER TABLE veripro_members ADD CONSTRAINT veripro_members_deleted_address_check
      CHECK ((deleted_at IS NULL AND xrpl_address IS NOT NULL) OR (deleted_at IS NOT NULL AND xrpl_address IS NULL));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'pro_confidentiality_acceptances'::regclass
                 AND conname = 'pro_confidentiality_acceptances_key_id_check') THEN
    ALTER TABLE pro_confidentiality_acceptances ADD CONSTRAINT pro_confidentiality_acceptances_key_id_check CHECK (
      account_fingerprint_key_id IS NULL
      OR (account_fingerprint IS NOT NULL AND account_fingerprint_key_id ~ '^[0-9a-f]{16}$'));
  END IF;
END
$$;

DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'pro_confidentiality_acceptances'::regclass AND contype = 'p'
  ) THEN
    ALTER TABLE pro_confidentiality_acceptances
      DROP CONSTRAINT pro_confidentiality_acceptances_pkey;
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_attribute
     WHERE attrelid = 'pro_confidentiality_acceptances'::regclass
       AND attname IN ('member_id', 'account', 'accepted_text', 'platform') AND attnotnull
  ) THEN
    ALTER TABLE pro_confidentiality_acceptances
      ALTER COLUMN member_id DROP NOT NULL,
      ALTER COLUMN account DROP NOT NULL,
      ALTER COLUMN accepted_text DROP NOT NULL,
      ALTER COLUMN platform DROP NOT NULL;
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'pro_confidentiality_acceptances'::regclass
       AND conname = 'pro_confidentiality_acceptances_member_version_key'
  ) THEN
    ALTER TABLE pro_confidentiality_acceptances
      ADD CONSTRAINT pro_confidentiality_acceptances_member_version_key
      UNIQUE (member_id, version, text_sha256);
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'pro_confidentiality_acceptances'::regclass
       AND conname = 'pro_confidentiality_acceptances_retention_check'
  ) THEN
    ALTER TABLE pro_confidentiality_acceptances
      ADD CONSTRAINT pro_confidentiality_acceptances_retention_check CHECK (
        (member_id IS NOT NULL AND account IS NOT NULL AND accepted_text IS NOT NULL AND platform IS NOT NULL
          AND account_fingerprint IS NULL)
        OR
        (member_id IS NULL AND account IS NULL AND accepted_text IS NULL AND platform IS NULL
          AND account_fingerprint IS NOT NULL AND account_fingerprint ~ '^[0-9a-f]{128}$')
      );
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS pro_confidentiality_acceptances_member_idx
  ON pro_confidentiality_acceptances (member_id, accepted_at DESC);
CREATE INDEX IF NOT EXISTS pro_confidentiality_acceptances_fingerprint_idx
  ON pro_confidentiality_acceptances (account_fingerprint)
  WHERE account_fingerprint IS NOT NULL;

DO $$
DECLARE fk RECORD;
BEGIN
  FOR fk IN SELECT conname FROM pg_constraint
    WHERE conrelid = 'pro_confidentiality_acceptances'::regclass AND contype = 'f'
  LOOP
    EXECUTE format('ALTER TABLE pro_confidentiality_acceptances DROP CONSTRAINT %I', fk.conname);
  END LOOP;
END
$$;

CREATE OR REPLACE FUNCTION pro_confidentiality_acceptances_write_once() RETURNS trigger AS $$
DECLARE scrubbed_columns TEXT[] := ARRAY['member_id', 'account', 'accepted_text', 'platform', 'account_fingerprint', 'account_fingerprint_key_id', 'scrubbed_at'];
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD.member_id IS NOT NULL
       AND OLD.account IS NOT NULL
       AND OLD.accepted_text IS NOT NULL
       AND OLD.platform IS NOT NULL
       AND OLD.account_fingerprint IS NULL
       AND OLD.account_fingerprint_key_id IS NULL
       AND NEW.member_id IS NULL
       AND NEW.account IS NULL
       AND NEW.accepted_text IS NULL
       AND NEW.platform IS NULL
       AND NEW.account_fingerprint IS NOT NULL
       AND NEW.account_fingerprint ~ '^[0-9a-f]{128}$'
       AND NEW.account_fingerprint_key_id IS NOT NULL
       AND NEW.account_fingerprint_key_id ~ '^[0-9a-f]{16}$'
       AND OLD.scrubbed_at IS NULL
       AND (to_jsonb(NEW) - scrubbed_columns) = (to_jsonb(OLD) - scrubbed_columns) THEN
      NEW.scrubbed_at := NOW();
      RETURN NEW;
    END IF;
  ELSIF TG_OP = 'DELETE' THEN
    IF OLD.account_fingerprint IS NOT NULL
       AND OLD.member_id IS NULL
       AND OLD.account IS NULL
       AND OLD.scrubbed_at IS NOT NULL
       AND OLD.scrubbed_at < NOW() - INTERVAL '7 years' THEN
      RETURN OLD;
    END IF;
  END IF;
  RAISE EXCEPTION 'a confidentiality acceptance cannot be changed or removed' USING ERRCODE = 'check_violation';
END $$ LANGUAGE plpgsql;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgrelid = 'pro_confidentiality_acceptances'::regclass
       AND tgname = 'pro_confidentiality_acceptances_write_once'
  ) THEN
    CREATE TRIGGER pro_confidentiality_acceptances_write_once BEFORE UPDATE OR DELETE ON pro_confidentiality_acceptances
      FOR EACH ROW EXECUTE FUNCTION pro_confidentiality_acceptances_write_once();
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgrelid = 'pro_confidentiality_acceptances'::regclass
       AND tgname = 'pro_confidentiality_acceptances_no_truncate'
  ) THEN
    CREATE TRIGGER pro_confidentiality_acceptances_no_truncate BEFORE TRUNCATE ON pro_confidentiality_acceptances
      FOR EACH STATEMENT EXECUTE FUNCTION pro_confidentiality_acceptances_write_once();
  END IF;
END
$$;

-- Serialize acceptance inserts with member deletion.
CREATE OR REPLACE FUNCTION pro_confidentiality_acceptances_insert() RETURNS trigger AS $$
BEGIN
  PERFORM 1 FROM veripro_members WHERE id = NEW.member_id AND deleted_at IS NULL FOR SHARE;
  IF NOT FOUND OR NEW.scrubbed_at IS NOT NULL OR NEW.account_fingerprint IS NOT NULL OR NEW.account_fingerprint_key_id IS NOT NULL OR NEW.account IS NULL OR NEW.accepted_text IS NULL OR NEW.platform IS NULL THEN
    RAISE EXCEPTION 'a confidentiality acceptance requires an existing member' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

-- At commit, deletion and scrubbing must have happened together.
CREATE OR REPLACE FUNCTION pro_confidentiality_check_member_deletion() RETURNS trigger AS $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pro_confidentiality_acceptances
     WHERE member_id = OLD.id AND account_fingerprint IS NULL
  ) THEN
    RAISE EXCEPTION 'deleting a VeriPro member requires scrubbing its confidentiality acceptance'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NULL;
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION pro_confidentiality_check_scrub() RETURNS trigger AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM veripro_members WHERE id = OLD.member_id AND deleted_at IS NULL) THEN
    RAISE EXCEPTION 'a confidentiality acceptance can be scrubbed only when its member is deleted'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NULL;
END $$ LANGUAGE plpgsql;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgrelid = 'pro_confidentiality_acceptances'::regclass
       AND tgname = 'pro_confidentiality_acceptances_insert'
  ) THEN
    CREATE TRIGGER pro_confidentiality_acceptances_insert BEFORE INSERT ON pro_confidentiality_acceptances
      FOR EACH ROW EXECUTE FUNCTION pro_confidentiality_acceptances_insert();
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgrelid = 'pro_confidentiality_acceptances'::regclass
       AND tgname = 'pro_confidentiality_acceptances_scrub_on_deletion'
  ) THEN
    CREATE CONSTRAINT TRIGGER pro_confidentiality_acceptances_scrub_on_deletion
      AFTER UPDATE ON pro_confidentiality_acceptances
      DEFERRABLE INITIALLY DEFERRED
      FOR EACH ROW EXECUTE FUNCTION pro_confidentiality_check_scrub();
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgrelid = 'veripro_members'::regclass
       AND tgname = 'veripro_members_scrub_confidentiality'
  ) THEN
    CREATE CONSTRAINT TRIGGER veripro_members_scrub_confidentiality
      AFTER DELETE ON veripro_members
      DEFERRABLE INITIALLY DEFERRED
      FOR EACH ROW EXECUTE FUNCTION pro_confidentiality_check_member_deletion();
  END IF;
END
$$;

-- A deleted member kept only for job and escrow references cannot regain personal data.
CREATE OR REPLACE FUNCTION veripro_members_deleted_immutable() RETURNS trigger AS $$
BEGIN
  IF OLD.deleted_at IS NOT NULL THEN
    RAISE EXCEPTION 'a deleted VeriPro member cannot be changed' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION veripro_members_no_truncate() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'VeriPro members cannot be truncated' USING ERRCODE = 'check_violation';
END $$ LANGUAGE plpgsql;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'veripro_members'::regclass
                 AND tgname = 'veripro_members_no_truncate') THEN
    CREATE TRIGGER veripro_members_no_truncate BEFORE TRUNCATE ON veripro_members
      FOR EACH STATEMENT EXECUTE FUNCTION veripro_members_no_truncate();
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'veripro_members'::regclass
                 AND tgname = 'veripro_members_deleted_immutable') THEN
    CREATE TRIGGER veripro_members_deleted_immutable BEFORE UPDATE ON veripro_members
      FOR EACH ROW EXECUTE FUNCTION veripro_members_deleted_immutable();
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgrelid = 'veripro_members'::regclass
                 AND tgname = 'veripro_members_anonymize_confidentiality') THEN
    CREATE CONSTRAINT TRIGGER veripro_members_anonymize_confidentiality
      AFTER UPDATE ON veripro_members
      DEFERRABLE INITIALLY DEFERRED
      FOR EACH ROW WHEN (OLD.deleted_at IS NULL AND NEW.deleted_at IS NOT NULL)
      EXECUTE FUNCTION pro_confidentiality_check_member_deletion();
  END IF;
END
$$;

-- Fingerprints are kept for seven years after the member is deleted.
-- Records scrubbed before this timestamp existed start their retention period now.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pro_confidentiality_acceptances
              WHERE account_fingerprint IS NOT NULL AND scrubbed_at IS NULL) THEN
    ALTER TABLE pro_confidentiality_acceptances DISABLE TRIGGER pro_confidentiality_acceptances_write_once;
    UPDATE pro_confidentiality_acceptances SET scrubbed_at = NOW()
     WHERE account_fingerprint IS NOT NULL AND scrubbed_at IS NULL;
    SET CONSTRAINTS ALL IMMEDIATE;
    ALTER TABLE pro_confidentiality_acceptances ENABLE TRIGGER pro_confidentiality_acceptances_write_once;
  END IF;
END
$$;
CREATE INDEX IF NOT EXISTS pro_confidentiality_acceptances_scrubbed_at_idx
  ON pro_confidentiality_acceptances (scrubbed_at) WHERE scrubbed_at IS NOT NULL;

-- A session cannot be created for a deleted VeriPro member, including while deletion is running.
CREATE OR REPLACE FUNCTION charity_sessions_veripro_member() RETURNS trigger AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM applications a WHERE a.id = NEW.application_id AND a.kind = 'veripro_member') THEN
    PERFORM 1 FROM veripro_members m
      WHERE m.application_id = NEW.application_id AND m.deleted_at IS NULL
      FOR SHARE;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'a VeriPro session requires an existing member' USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_trigger
                  WHERE tgrelid = 'charity_sessions'::regclass
                    AND tgname = 'charity_sessions_veripro_member') THEN
    CREATE TRIGGER charity_sessions_veripro_member BEFORE INSERT ON charity_sessions
      FOR EACH ROW EXECUTE FUNCTION charity_sessions_veripro_member();
  END IF;
END
$$;

-- Withdrawn jobs of deleted posters no longer identify the poster.
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'veripro_jobs'::regclass
              AND attname = 'poster_member_id' AND attnotnull) THEN
    ALTER TABLE veripro_jobs ALTER COLUMN poster_member_id DROP NOT NULL;
  END IF;
END
$$;
