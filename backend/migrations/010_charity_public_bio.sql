-- Charity bio pages (Testnet): the public "About this charity" card at /donate?charity=<id>.
-- Idempotent. Plain public text only (about, website, city/area, state, and the street
-- address unless the charity chose area-only). With area-only on (for example a domestic
-- violence shelter) backend/src/charityBio.js drops the street and postal code before
-- this column is written, so they are never stored. No keys and no funds data.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'applications'::regclass AND attname = 'public_bio' AND NOT attisdropped) THEN
    ALTER TABLE applications ADD COLUMN IF NOT EXISTS public_bio JSONB;
  END IF;
END
$guard$;
