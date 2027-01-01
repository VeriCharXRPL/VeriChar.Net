-- Store per-category record counts (e.g. OFAC SDN entities, distinct normalized names,
-- and labeled XRP addresses) alongside the headline record_count on registry_sync_runs.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'registry_sync_runs'::regclass AND attname = 'record_counts' AND NOT attisdropped) THEN
    ALTER TABLE registry_sync_runs
      ADD COLUMN IF NOT EXISTS record_counts JSONB NOT NULL DEFAULT '{}'::jsonb;
  END IF;
END
$guard$;
