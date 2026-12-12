-- December 2026 (Testnet). Idempotent: migrate.js re-runs every file on boot.
--
-- Wave 2 hardening of the carrier shipping tracking added in 015.
--   1. One carrier tracking number belongs to ONE gift. delivery_shipping_tracking already allows
--      one shipment per escrow (UNIQUE escrow_id); this adds a unique index on the normalized
--      (carrier, tracking number) pair, so two different gifts (or vendors) can never attach the
--      same parcel. The app stores carrier lower case and the tracking number upper case already;
--      the index normalizes again (lower / upper) so a row written any other way is still caught.
--      Re-attaching the SAME gift keeps working (same row). If this statement fails, two gifts
--      already share a tracking number; fix the duplicate row by hand, then redeploy.
--   2. carrier_webhook_replays: one row per accepted carrier webhook (SHA-256 of its signature),
--      kept for the replay window so the exact same signed request is accepted only once, even
--      across several API instances. Holds no gift, vendor, charity, or tracking data.
--   3. vendor_profiles.website_url is https only for every new write. NOT VALID so older rows
--      written under 015 (http or https) are left alone; the API already requires a public
--      https URL (publicHttpsUrl.js).

CREATE UNIQUE INDEX IF NOT EXISTS delivery_shipping_tracking_carrier_tracking_uidx
  ON delivery_shipping_tracking (lower(carrier), upper(tracking_number));

CREATE TABLE IF NOT EXISTS carrier_webhook_replays (
  replay_key TEXT PRIMARY KEY CHECK (replay_key ~ '^[0-9a-f]{64}$'),
  seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS carrier_webhook_replays_expires_idx ON carrier_webhook_replays (expires_at);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
    WHERE conname = 'vendor_profiles_website_https_only' AND conrelid = 'vendor_profiles'::regclass
  ) THEN
    ALTER TABLE vendor_profiles ADD CONSTRAINT vendor_profiles_website_https_only
      CHECK (website_url IS NULL OR website_url ~ '^https://') NOT VALID;
  END IF;
END
$$;
