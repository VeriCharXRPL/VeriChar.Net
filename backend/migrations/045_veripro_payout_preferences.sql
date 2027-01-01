-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Optional dollar payout range chosen by each professional. NULL means no limit.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'veripro_members'::regclass AND attname = 'payout_min_usd' AND NOT attisdropped) THEN
    ALTER TABLE veripro_members ADD COLUMN IF NOT EXISTS payout_min_usd NUMERIC;
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'veripro_members'::regclass AND attname = 'payout_max_usd' AND NOT attisdropped) THEN
    ALTER TABLE veripro_members ADD COLUMN IF NOT EXISTS payout_max_usd NUMERIC;
  END IF;
END
$guard$;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'veripro_members'::regclass AND conname = 'veripro_members_payout_range_chk') THEN
    ALTER TABLE veripro_members ADD CONSTRAINT veripro_members_payout_range_chk CHECK (
      (payout_min_usd IS NULL OR (payout_min_usd >= 0 AND payout_min_usd <> 'NaN'::numeric AND payout_min_usd <> 'Infinity'::numeric))
      AND (payout_max_usd IS NULL OR (payout_max_usd >= 0 AND payout_max_usd <> 'NaN'::numeric AND payout_max_usd <> 'Infinity'::numeric))
      AND (payout_min_usd IS NULL OR payout_max_usd IS NULL OR payout_min_usd <= payout_max_usd)
    );
  END IF;
END
$$;
