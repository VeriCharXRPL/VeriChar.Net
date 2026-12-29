-- December 2026 (Testnet). Idempotent.
-- Passkey step-up for Account & Privacy Settings. Separate from stepped_up_at, which a
-- passcode or 2-step check can set. Tied to the session row, and so to that session's account.

ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS passkey_stepped_up_at TIMESTAMPTZ;
