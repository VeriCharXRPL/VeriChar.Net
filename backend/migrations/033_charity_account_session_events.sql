-- Record charity listing changes made with a full account session (passcode + second factor)
-- as 'account', never as a wallet signature. Idempotent.
-- 025 remains reserved for the shelved ML-DSA-65 work.
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
     WHERE conrelid = 'charity_need_events'::regclass AND conname = 'charity_need_events_actor_method_check'
       AND pg_get_constraintdef(oid) LIKE '%''account''%'
  ) THEN
    ALTER TABLE charity_need_events DROP CONSTRAINT IF EXISTS charity_need_events_actor_method_check;
    ALTER TABLE charity_need_events ADD CONSTRAINT charity_need_events_actor_method_check
      CHECK (actor_method IN ('wallet', 'email', 'ledger', 'donor', 'account'));
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS charity_need_escrows_released_destination_idx
  ON charity_need_escrows (destination, closed_at DESC, id DESC)
  WHERE status = 'released';
