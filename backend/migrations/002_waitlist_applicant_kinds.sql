-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Extends the existing applications.kind check so early-access waitlist
-- tracks can include donors, without changing the applications table shape.
-- Re-run safety: when a later migration (017, 030 or 031) has already widened
-- applications_kind_check, apply that wider constraint again.
ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check;
DO $kind$
DECLARE present TEXT[];
BEGIN
  SELECT array_agg(later.relname::text) INTO present
    FROM pg_class later JOIN pg_class base ON base.relnamespace = later.relnamespace
   WHERE base.oid = 'applications'::regclass
     AND later.relname IN ('clinician_profiles', 'verinow_applicants', 'veripro_members');
  IF 'veripro_members' = ANY (present) THEN
    ALTER TABLE applications ADD CONSTRAINT applications_kind_check
      CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor', 'clinician', 'verinow_relief', 'veripro_member'));
  ELSIF 'verinow_applicants' = ANY (present) THEN
    ALTER TABLE applications ADD CONSTRAINT applications_kind_check
      CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor', 'clinician', 'verinow_relief'));
  ELSIF 'clinician_profiles' = ANY (present) THEN
    ALTER TABLE applications ADD CONSTRAINT applications_kind_check
      CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor', 'clinician'));
  ELSE
    ALTER TABLE applications ADD CONSTRAINT applications_kind_check
      CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor'));
  END IF;
END
$kind$;
