-- A re-verified session replaces the previous session when the new session is first used,
-- or after a short deadline. Until then the previous session can retry the same verification.
-- proof holds the unsigned challenge or a keyed code hash; never a session token. Idempotent.
CREATE TABLE IF NOT EXISTS account_session_handoffs (
  previous_hash TEXT PRIMARY KEY REFERENCES account_sessions(token_hash) ON DELETE CASCADE,
  next_hash     TEXT NOT NULL UNIQUE REFERENCES account_sessions(token_hash) ON DELETE CASCADE,
  expires_at    TIMESTAMPTZ NOT NULL,
  proof         JSONB NOT NULL,
  attempts      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS account_session_handoffs_expiry_idx ON account_session_handoffs (expires_at);
