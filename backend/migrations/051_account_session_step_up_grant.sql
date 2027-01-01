-- Each fresh check authorizes only the action and resource bound to it.
ALTER TABLE account_sessions ADD COLUMN IF NOT EXISTS step_up_grant JSONB;
