-- Session-bound wallet re-verification. The server records the account and the hash of the
-- session that requested the challenge; finish accepts only that account's wallet and that session
-- (or a refresh of it). Existing sign-in challenges leave both columns empty. Idempotent.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_wallet_challenges'::regclass AND attname = 'reverify_account_id' AND NOT attisdropped) OR
     NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'account_wallet_challenges'::regclass AND attname = 'reverify_session_hash' AND NOT attisdropped) THEN
    ALTER TABLE account_wallet_challenges
      ADD COLUMN IF NOT EXISTS reverify_account_id UUID REFERENCES account_security(account_id) ON DELETE CASCADE,
      ADD COLUMN IF NOT EXISTS reverify_session_hash TEXT CHECK (reverify_session_hash ~ '^[0-9a-f]{64}$');
  END IF;
END
$guard$;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'account_wallet_challenges'::regclass
       AND conname = 'account_wallet_challenges_reverify'
  ) THEN
    ALTER TABLE account_wallet_challenges
      ADD CONSTRAINT account_wallet_challenges_reverify CHECK (
        (reverify_account_id IS NULL AND reverify_session_hash IS NULL)
        OR (purpose = 'signin' AND reverify_account_id IS NOT NULL AND reverify_session_hash IS NOT NULL)
      );
  END IF;
END $$;
