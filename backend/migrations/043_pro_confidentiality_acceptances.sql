-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Append-only record of each professional's acceptance of the confidentiality agreement.
-- The member id is retained without a foreign key so the proof survives member deletion.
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

CREATE INDEX IF NOT EXISTS pro_confidentiality_acceptances_member_idx
  ON pro_confidentiality_acceptances (member_id, accepted_at DESC);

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
BEGIN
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
