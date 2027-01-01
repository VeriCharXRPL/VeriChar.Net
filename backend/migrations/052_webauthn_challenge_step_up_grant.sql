-- A passkey challenge is bound to the action and resource requested with it.
ALTER TABLE account_webauthn_challenges ADD COLUMN IF NOT EXISTS step_up_grant JSONB;
