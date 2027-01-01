-- Signed-out WebAuthn (passkey) sign-in challenges: usernameless discoverable credential login.
--
-- Extends account_webauthn_challenges to support purpose = 'sign_in', which is issued before any
-- account or session exists (account_id IS NULL AND session_token_hash IS NULL). Existing
-- 'register' and 'step_up' challenges remain strictly bound to both account_id and session_token_hash.
-- Idempotent: safe to run on every boot.

ALTER TABLE account_webauthn_challenges ALTER COLUMN account_id DROP NOT NULL;
ALTER TABLE account_webauthn_challenges ALTER COLUMN session_token_hash DROP NOT NULL;

ALTER TABLE account_webauthn_challenges DROP CONSTRAINT IF EXISTS account_webauthn_challenges_purpose_check;
ALTER TABLE account_webauthn_challenges ADD CONSTRAINT account_webauthn_challenges_purpose_check
  CHECK (purpose IN ('register', 'step_up', 'sign_in'));

ALTER TABLE account_webauthn_challenges DROP CONSTRAINT IF EXISTS account_webauthn_challenges_purpose_binding;
ALTER TABLE account_webauthn_challenges ADD CONSTRAINT account_webauthn_challenges_purpose_binding
  CHECK (
    (purpose = 'sign_in' AND account_id IS NULL AND session_token_hash IS NULL)
    OR (purpose IN ('register', 'step_up') AND account_id IS NOT NULL AND session_token_hash IS NOT NULL)
  );

-- Allow passkey/account-bridged charity portal sessions (auth_method = 'account') without requiring EIN.
ALTER TABLE charity_sessions DROP CONSTRAINT IF EXISTS charity_sessions_auth_method_check;
ALTER TABLE charity_sessions ADD CONSTRAINT charity_sessions_auth_method_check
  CHECK (auth_method IN ('wallet', 'email', 'account'));

-- Link bridged charity sessions to the account sign-in that created them.
ALTER TABLE charity_sessions ADD COLUMN IF NOT EXISTS account_id UUID;
ALTER TABLE charity_sessions ADD COLUMN IF NOT EXISTS account_session_family UUID;
CREATE INDEX IF NOT EXISTS charity_sessions_account_idx ON charity_sessions (account_id) WHERE account_id IS NOT NULL;

-- Read-only account view right after a passkey sign-in. Does not grant passkey step-up.
ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS passkey_signin BOOLEAN NOT NULL DEFAULT false;
