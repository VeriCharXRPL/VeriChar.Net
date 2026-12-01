-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Extends the existing applications.kind check so early-access waitlist
-- tracks can include donors, without changing the applications table shape.
ALTER TABLE applications DROP CONSTRAINT IF EXISTS applications_kind_check;
ALTER TABLE applications
  ADD CONSTRAINT applications_kind_check
  CHECK (kind IN ('charity', 'vendor', 'enterprise', 'donor'));
