-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Deleted members' withdrawn jobs have no destination tag; every other need keeps one.
DO $$
DECLARE
  existing RECORD;
  expected TEXT := 'CHECK (((destination_tag IS NOT NULL) OR ((status = ''withdrawn''::text) AND (item = ''Deleted''::text) AND (description = ''Deleted''::text))))';
  required BOOLEAN;
BEGIN
  SELECT pg_get_constraintdef(oid) AS definition, convalidated, contype
    INTO existing
    FROM pg_constraint
   WHERE conrelid = 'charity_needs'::regclass
     AND conname = 'charity_needs_destination_tag_required';
  SELECT attnotnull INTO required
    FROM pg_attribute
   WHERE attrelid = 'charity_needs'::regclass
     AND attname = 'destination_tag' AND NOT attisdropped;

  IF NOT EXISTS (SELECT 1 FROM pg_constraint
                  WHERE conrelid = 'charity_needs'::regclass
                    AND conname = 'charity_needs_destination_tag_required') THEN
    ALTER TABLE charity_needs
      ALTER COLUMN destination_tag DROP NOT NULL,
      ADD CONSTRAINT charity_needs_destination_tag_required
        CHECK (destination_tag IS NOT NULL
               OR (status = 'withdrawn' AND item = 'Deleted' AND description = 'Deleted'));
  ELSIF existing.definition <> expected OR existing.contype <> 'c' OR NOT existing.convalidated THEN
    ALTER TABLE charity_needs
      DROP CONSTRAINT charity_needs_destination_tag_required,
      ALTER COLUMN destination_tag DROP NOT NULL,
      ADD CONSTRAINT charity_needs_destination_tag_required
        CHECK (destination_tag IS NOT NULL
               OR (status = 'withdrawn' AND item = 'Deleted' AND description = 'Deleted'));
  ELSIF required THEN
    ALTER TABLE charity_needs ALTER COLUMN destination_tag DROP NOT NULL;
  END IF;
END
$$;
