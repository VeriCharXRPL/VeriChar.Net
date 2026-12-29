-- Sealed tracking numbers now start with a 12-byte key id header (src/sealedRecordKey.js):
-- "VCK", a format version, and an 8-byte key id. A 34-character tracking number sealed this
-- way is 46 bytes, so the encrypted-shape check allows up to 46. Rows sealed before the header
-- (6 to 34 bytes) stay valid and readable. Idempotent: runs on every boot and changes nothing
-- once the wider check is in place. 032 keeps its own check when it sees ">= 6" in this one.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conrelid = 'delivery_shipping_tracking'::regclass
      AND conname = 'delivery_shipping_tracking_encrypted_shape'
      AND pg_get_constraintdef(oid) LIKE '%octet_length(tracking_ciphertext) <= 46%'
  ) THEN
    ALTER TABLE delivery_shipping_tracking DROP CONSTRAINT IF EXISTS delivery_shipping_tracking_encrypted_shape;
    ALTER TABLE delivery_shipping_tracking ADD CONSTRAINT delivery_shipping_tracking_encrypted_shape CHECK (
      (tracking_blind_index IS NULL AND tracking_ciphertext IS NULL AND tracking_nonce IS NULL
        AND tracking_auth_tag IS NULL AND tracking_last4 IS NULL)
      OR (tracking_blind_index IS NOT NULL AND tracking_blind_index ~ '^[0-9a-f]{64}$'
        AND tracking_ciphertext IS NOT NULL AND octet_length(tracking_ciphertext) BETWEEN 6 AND 46
        AND tracking_nonce IS NOT NULL AND octet_length(tracking_nonce) = 12
        AND tracking_auth_tag IS NOT NULL AND octet_length(tracking_auth_tag) = 16
        AND tracking_last4 IS NOT NULL AND tracking_last4 ~ '^[0-9A-Z]{4}$')
    );
  END IF;
END
$$;
