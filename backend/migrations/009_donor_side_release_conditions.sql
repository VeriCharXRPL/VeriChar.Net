-- Donor-side release conditions: back to the design in whitepaper v0.9.
-- Idempotent: every statement can run again on each boot.
--
-- The party creating the escrow, the donor's own device, makes the PREIMAGE-SHA-256
-- condition and fulfillment when they give (assets/verichar-release-kit.js, built from
-- backend/src/releaseKit.js). The fulfillment is sealed (AES-256-GCM) and the sealing key
-- split 2-of-2, each share encrypted on the donor's device to one independent oracle's
-- public key. VeriChar receives and stores only public data: the condition, the sealed
-- envelope (useless without both oracles' shares), and the two oracle-encrypted shares
-- (each readable only with that oracle's private key). Never a preimage, fulfillment,
-- sealing key, or readable share.
--
-- The stage 5 release condition pool (pre-made conditions handed out by the server) is
-- retired: no new conditions are accepted and none are handed out. Gifts already linked to
-- a pool condition keep working (release and refund are unchanged).

-- 1. A donor's condition no longer has to come from the pool: drop the foreign key.
DO $$
DECLARE c TEXT;
BEGIN
  FOR c IN SELECT conname FROM pg_constraint
            WHERE conrelid = 'donor_gift_requests'::regclass AND contype = 'f'
              AND confrelid = 'release_conditions'::regclass
  LOOP
    EXECUTE format('ALTER TABLE donor_gift_requests DROP CONSTRAINT %I', c);
  END LOOP;
END $$;

-- 2. Where each request's condition came from, and the donor-made release kit (public parts).
ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS condition_source TEXT;
UPDATE donor_gift_requests SET condition_source = 'release_pool' WHERE condition_source IS NULL;
ALTER TABLE donor_gift_requests ALTER COLUMN condition_source SET NOT NULL;
ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS sealed_envelope JSONB;
ALTER TABLE donor_gift_requests ADD COLUMN IF NOT EXISTS oracle_shares JSONB;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_condition_source_check') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_condition_source_check
      CHECK (condition_source IN ('release_pool', 'donor_device'));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_release_kit_check') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_release_kit_check
      CHECK ((condition_source = 'donor_device') = (sealed_envelope IS NOT NULL AND oracle_shares IS NOT NULL));
  END IF;
  -- The pool's foreign key used to guarantee the format; check it here instead.
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_condition_format') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_condition_format
      CHECK (condition ~ '^A0258020[0-9A-F]{64}810120$');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'donor_gift_requests'::regclass
                 AND conname = 'donor_gift_requests_release_kit_shape') THEN
    ALTER TABLE donor_gift_requests ADD CONSTRAINT donor_gift_requests_release_kit_shape
      CHECK (sealed_envelope IS NULL OR (jsonb_typeof(sealed_envelope) = 'object'
             AND sealed_envelope->>'condition' = condition
             AND jsonb_typeof(oracle_shares) = 'array' AND jsonb_array_length(oracle_shares) = 2));
  END IF;
END $$;

-- 3. A condition is used once, ever. donor_gift_requests.condition is already UNIQUE; a
--    donor-made condition must also not be a pool condition or an escrow already linked.
--    A pool-sourced row must still name a pool condition.
CREATE OR REPLACE FUNCTION donor_gift_requests_condition_once() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.condition IS NOT DISTINCT FROM OLD.condition
     AND NEW.condition_source IS NOT DISTINCT FROM OLD.condition_source THEN
    RETURN NEW;
  END IF;
  IF NEW.condition_source = 'release_pool' THEN
    IF NOT EXISTS (SELECT 1 FROM release_conditions WHERE condition = NEW.condition) THEN
      RAISE EXCEPTION 'pool request without a pool condition' USING ERRCODE = 'check_violation';
    END IF;
  ELSIF EXISTS (SELECT 1 FROM release_conditions WHERE condition = NEW.condition)
     OR EXISTS (SELECT 1 FROM charity_need_escrows WHERE condition = NEW.condition) THEN
    RAISE EXCEPTION 'condition already used' USING ERRCODE = 'unique_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS donor_gift_requests_condition_once ON donor_gift_requests;
CREATE TRIGGER donor_gift_requests_condition_once BEFORE INSERT OR UPDATE ON donor_gift_requests
  FOR EACH ROW EXECUTE FUNCTION donor_gift_requests_condition_once();

-- The release kit is written once with the request and never changed.
CREATE OR REPLACE FUNCTION donor_gift_requests_kit_frozen() RETURNS trigger AS $$
BEGIN
  IF NEW.sealed_envelope IS DISTINCT FROM OLD.sealed_envelope OR NEW.oracle_shares IS DISTINCT FROM OLD.oracle_shares THEN
    RAISE EXCEPTION 'release kit cannot be changed' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS donor_gift_requests_kit_frozen ON donor_gift_requests;
CREATE TRIGGER donor_gift_requests_kit_frozen BEFORE UPDATE ON donor_gift_requests
  FOR EACH ROW EXECUTE FUNCTION donor_gift_requests_kit_frozen();

-- 4. Retire the pool. Unassigned pool conditions are marked retired (kept as the record of
--    what was uploaded); assigned ones keep their gift. No new pool conditions can be added.
ALTER TABLE release_conditions ADD COLUMN IF NOT EXISTS retired_at TIMESTAMPTZ;
UPDATE release_conditions SET retired_at = now() WHERE assigned_gift_id IS NULL AND retired_at IS NULL;
CREATE OR REPLACE FUNCTION release_conditions_pool_retired() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'the release condition pool is retired; conditions are made on the donor''s device'
    USING ERRCODE = 'check_violation';
END $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS release_conditions_pool_retired ON release_conditions;
CREATE TRIGGER release_conditions_pool_retired BEFORE INSERT ON release_conditions
  FOR EACH ROW EXECUTE FUNCTION release_conditions_pool_retired();
DROP INDEX IF EXISTS release_conditions_available_idx;
