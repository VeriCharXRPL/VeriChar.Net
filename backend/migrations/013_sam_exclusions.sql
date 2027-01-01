-- M4 follow-up (December 2026, Testnet). Idempotent.
--
-- SAM.gov Public Exclusions extract, loaded by registryDatasets.js (dataset 'sam_exclusions')
-- for the fail-closed screening gate (screeningGate.js) at gift start and the charity-half
-- step. Only what the screen needs is kept, exactly as vendorRegistryCheck
-- .parseSamExclusionsCsv indexes it: normalized names (legal name, First Last, First Middle
-- Last, Cross-Reference aliases) and Unique Entity IDs, each with its row number in the
-- extract. Provenance (SHA-256 of the exact bytes, file name, record count) is in
-- registry_sync_runs. The SAM.gov API key is never stored. Public data only; no funds, keys,
-- or secrets.

CREATE TABLE IF NOT EXISTS sam_exclusion_keys (
  kind TEXT NOT NULL CHECK (kind IN ('name', 'uei')),
  value TEXT NOT NULL CHECK (char_length(value) BETWEEN 1 AND 400),
  row_no INTEGER NOT NULL CHECK (row_no >= 1),
  CHECK (kind <> 'uei' OR value ~ '^[A-Z0-9]{12}$'),
  PRIMARY KEY (kind, value, row_no)
);

-- registry_sync_runs (migration 005) learns the new dataset key.
-- On rerun after 017, LEIE sync records are also allowed.
ALTER TABLE registry_sync_runs DROP CONSTRAINT IF EXISTS registry_sync_runs_dataset_check;
DO $dataset$
DECLARE leie_enabled BOOLEAN;
BEGIN
  SELECT EXISTS (
    SELECT 1 FROM pg_class later JOIN pg_class base ON base.relnamespace = later.relnamespace
     WHERE base.oid = 'registry_sync_runs'::regclass AND later.relname = 'leie_exclusion_keys'
  ) INTO leie_enabled;
  IF leie_enabled THEN
    ALTER TABLE registry_sync_runs ADD CONSTRAINT registry_sync_runs_dataset_check
      CHECK (dataset IN ('eo_bmf', 'pub78', 'auto_revocation', 'ofac_sdn', 'sam_exclusions', 'leie'));
  ELSE
    ALTER TABLE registry_sync_runs ADD CONSTRAINT registry_sync_runs_dataset_check
      CHECK (dataset IN ('eo_bmf', 'pub78', 'auto_revocation', 'ofac_sdn', 'sam_exclusions'));
  END IF;
END
$dataset$;
