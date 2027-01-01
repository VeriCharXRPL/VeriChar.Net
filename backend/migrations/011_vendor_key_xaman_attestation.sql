-- Vendor release keys registered from the browser (vendor.html), Testnet. Idempotent.
--
-- The vendor's browser makes the vendor's release key pair and sends only the PUBLIC key.
-- The key statement (need, role, vendor address, key fingerprint; partyKeys.keyStatement) is
-- signed in Xaman as the only memo of an off-ledger SignIn pseudo transaction that is never
-- submitted (no fee, nothing moves). attestation 'xaman_signin_memo' keeps that signed blob
-- (signed_blob) plus its signing public key and signature, so anyone can re-check it with
-- xamanSignIn.verifySignedMemoBlob(signed_blob, { message: canonical statement, address }).
-- Keys stay write-once per need and role (009). No funds, no secrets, no fulfillments.
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'need_release_keys'::regclass AND attname = 'signed_blob' AND NOT attisdropped) THEN
    ALTER TABLE need_release_keys ADD COLUMN IF NOT EXISTS signed_blob TEXT
      CHECK (signed_blob ~ '^([0-9A-F]{2})+$' AND length(signed_blob) BETWEEN 80 AND 8192);
  END IF;
END
$guard$;
ALTER TABLE need_release_keys DROP CONSTRAINT IF EXISTS need_release_keys_attestation_check;
ALTER TABLE need_release_keys ADD CONSTRAINT need_release_keys_attestation_check
  CHECK (attestation IN ('wallet_signature', 'charity_wallet_session', 'xaman_signin_memo'));
-- On rerun after 012, Xaman attestations are also allowed for charity release keys.
ALTER TABLE need_release_keys DROP CONSTRAINT IF EXISTS need_release_keys_attestation_shape;
DO $attestation$
BEGIN
  IF EXISTS (
    SELECT 1 FROM pg_attribute
     WHERE attrelid = 'need_release_keys'::regclass AND attname = 'ml_kem_public_key' AND NOT attisdropped
  ) THEN
    ALTER TABLE need_release_keys ADD CONSTRAINT need_release_keys_attestation_shape CHECK (
      (attestation = 'wallet_signature' AND signer_public_key IS NOT NULL AND signature IS NOT NULL)
      OR (attestation = 'charity_wallet_session' AND role = 'charity' AND signer_public_key IS NULL AND signature IS NULL)
      OR (attestation = 'xaman_signin_memo' AND signer_public_key IS NOT NULL
          AND signature IS NOT NULL AND signed_blob IS NOT NULL));
  ELSE
    ALTER TABLE need_release_keys ADD CONSTRAINT need_release_keys_attestation_shape CHECK (
      (attestation = 'wallet_signature' AND signer_public_key IS NOT NULL AND signature IS NOT NULL)
      OR (attestation = 'charity_wallet_session' AND role = 'charity' AND signer_public_key IS NULL AND signature IS NULL)
      OR (attestation = 'xaman_signin_memo' AND role = 'vendor' AND signer_public_key IS NOT NULL
          AND signature IS NOT NULL AND signed_blob IS NOT NULL));
  END IF;
END
$attestation$;
