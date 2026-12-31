-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Record of each professional's acceptance of the confidentiality agreement.
CREATE TABLE IF NOT EXISTS pro_confidentiality_acceptances (
  member_id    TEXT NOT NULL REFERENCES veripro_members(id) ON DELETE CASCADE,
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
