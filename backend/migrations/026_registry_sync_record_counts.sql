-- Store per-category record counts (e.g. OFAC SDN entities, distinct normalized names,
-- and labeled XRP addresses) alongside the headline record_count on registry_sync_runs.
ALTER TABLE registry_sync_runs
  ADD COLUMN IF NOT EXISTS record_counts JSONB NOT NULL DEFAULT '{}'::jsonb;
