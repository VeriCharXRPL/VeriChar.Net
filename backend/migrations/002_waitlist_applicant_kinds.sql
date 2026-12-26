-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Extends the existing applications.kind check so early-access waitlist
-- tracks can include donors, without changing the applications table shape.
-- Re-run safety: migrate.js re-runs every migration on each boot. Once a later
-- migration has widened applications_kind_check to allow 'verinow_relief', this
-- earlier rewrite must not narrow it again (that fails once relief anchor rows exist).
DO $kind$
DECLARE def TEXT;
BEGIN
  SELECT pg_get_constraintdef(c.oid) INTO def
    FROM pg_constraint c
   WHERE c.conname = 'applications_kind_check'
     AND c.conrelid = 'applications'::regclass;
  IF def IS NULL OR (position('verinow_relief' IN def) = 0 AND position('veripro_member' IN def) = 0) THEN
    ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check;
    ALTER TABLE applications
      ADD CONSTRAINT applications_kind_check
      CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor'));
  END IF;
END
$kind$;
