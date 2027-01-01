-- The Xaman payload UUID the server stored when it verified a release key's SignIn blob.
-- The donor's browser and phone re-check the extra xaman-signin memo against it.
-- need_release_keys.signature holds only the raw XRPL signature in hex, so the UUID has its own column.
-- Existing rows stay NULL: single-memo keys still verify; two-memo keys without a UUID are refused.
-- 025 is reserved and 036 is used by another change.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'need_release_keys'::regclass AND attname = 'xaman_payload_uuid' AND NOT attisdropped) THEN
    ALTER TABLE need_release_keys ADD COLUMN IF NOT EXISTS xaman_payload_uuid UUID;
  END IF;
END
$guard$;
