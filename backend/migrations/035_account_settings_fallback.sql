-- December 2026 (Testnet). Idempotent.
-- Fallback for Account & Privacy Settings when a passkey is not available:
-- a fresh passcode check and a fresh 2-step check, recorded separately on the session.
-- A passcode alone never opens settings.

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'settings_passcode_at' AND NOT attisdropped) THEN
    ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS settings_passcode_at TIMESTAMPTZ;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_sessions'::regclass AND attname = 'settings_second_at' AND NOT attisdropped) THEN
    ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS settings_second_at TIMESTAMPTZ;
  END IF;
END
$guard$;
