-- December 2026 (Testnet). Idempotent.
-- Fallback for Account & Privacy Settings when a passkey is not available:
-- a fresh passcode check and a fresh 2-step check, recorded separately on the session.
-- A passcode alone never opens settings.

ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS settings_passcode_at TIMESTAMPTZ;
ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS settings_second_at TIMESTAMPTZ;
