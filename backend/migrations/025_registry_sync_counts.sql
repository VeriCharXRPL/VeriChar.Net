-- Persist per-dataset count breakdowns (for example OFAC SDN distinct entities,
-- indexed normalized names, and labeled XRP addresses) on registry_sync_runs so
-- /v1/reviewer/registry/status can report each count separately without re-parsing
-- snapshot files on read. Idempotent.

ALTER TABLE registry_sync_runs
  ADD COLUMN IF NOT EXISTS counts JSONB NOT NULL DEFAULT '{}'::jsonb;
