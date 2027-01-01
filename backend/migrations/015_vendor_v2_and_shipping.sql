-- December 2026 (Testnet). Idempotent: migrate.js re-runs every file on boot.
--
-- Blue-Collar Vendor Portal v2 and the Corporate audit trail.
--   1. vendor_profiles: a verified vendor's goods / services catalog, service travel radius,
--      website, and preferred payout method. bank_offramp and paypal are the defaults a vendor
--      can pick without ever touching crypto; xrp_wallet is an explicit opt-in. VeriChar never
--      holds funds or fiat: the escrow still pays the vendor's account on the XRP Ledger, and any
--      bank or PayPal payout happens through the vendor's own licensed off-ramp provider.
--   2. delivery_shipping_tracking: one UPS / USPS / FedEx tracking number per gift (escrow),
--      the carrier status, the carrier's delivery time, and SANITIZED carrier events (status and
--      time only: no addresses, names, signatures, GPS, or photos). Never read by a public,
--      donor, need, or shelter endpoint.
--   3. charity_delivery_notifications: when the carrier reports "delivered", ONE queued notice
--      per gift (UNIQUE escrow_id) telling the charity to check the delivery. A notice never
--      releases anything: payout still needs the charity's own confirmation (slide to confirm +
--      step-up) and the vendor's own release engine (EscrowFinish).
--   4. charity_need_escrows: ledger indexes and the EscrowCreate close time read from the
--      validated ledger (Escrow entry PreviousTxnLgrSeq; tx / account_tx ledger_index), so
--      substantiation exports can cite them. Nullable: older rows simply have none.

CREATE TABLE IF NOT EXISTS vendor_profiles (
  vendor_address TEXT PRIMARY KEY CHECK (vendor_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  catalog JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(catalog) = 'array' AND jsonb_array_length(catalog) <= 200),
  service_radius_miles INTEGER CHECK (service_radius_miles IS NULL OR service_radius_miles BETWEEN 0 AND 5000),
  website_url TEXT CHECK (website_url IS NULL OR (website_url ~ '^https?://' AND char_length(website_url) <= 2048)),
  preferred_payout_method TEXT NOT NULL DEFAULT 'bank_offramp'
    CHECK (preferred_payout_method IN ('bank_offramp', 'paypal', 'xrp_wallet')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS delivery_shipping_tracking (
  id UUID PRIMARY KEY,
  escrow_id UUID NOT NULL UNIQUE REFERENCES charity_need_escrows(id),
  need_id UUID NOT NULL REFERENCES charity_needs(id),
  vendor_address TEXT NOT NULL CHECK (vendor_address ~ '^r[1-9A-HJ-NP-Za-km-z]{24,34}$'),
  carrier TEXT NOT NULL CHECK (carrier IN ('ups', 'usps', 'fedex')),
  tracking_number TEXT NOT NULL CHECK (tracking_number ~ '^[0-9A-Z]{12,34}$'),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'in_transit', 'out_for_delivery', 'delivered', 'exception')),
  carrier_delivered_at TIMESTAMPTZ,
  carrier_events JSONB NOT NULL DEFAULT '[]'::jsonb
    CHECK (jsonb_typeof(carrier_events) = 'array' AND jsonb_array_length(carrier_events) <= 20),
  last_source TEXT NOT NULL DEFAULT 'vendor_attach'
    CHECK (last_source IN ('vendor_attach', 'carrier_verifier', 'carrier_webhook')),
  last_checked_at TIMESTAMPTZ,
  attached_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((status = 'delivered') = (carrier_delivered_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS delivery_shipping_tracking_number_idx ON delivery_shipping_tracking (carrier, tracking_number);
CREATE INDEX IF NOT EXISTS delivery_shipping_tracking_vendor_idx ON delivery_shipping_tracking (vendor_address, attached_at);

CREATE TABLE IF NOT EXISTS charity_delivery_notifications (
  id UUID PRIMARY KEY,
  escrow_id UUID NOT NULL UNIQUE REFERENCES charity_need_escrows(id),
  need_id UUID NOT NULL REFERENCES charity_needs(id),
  shipment_id UUID NOT NULL REFERENCES delivery_shipping_tracking(id),
  carrier TEXT NOT NULL CHECK (carrier IN ('ups', 'usps', 'fedex')),
  carrier_delivered_at TIMESTAMPTZ NOT NULL,
  state TEXT NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'seen')),
  queued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  seen_at TIMESTAMPTZ,
  CHECK ((state = 'seen') = (seen_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS charity_delivery_notifications_need_idx ON charity_delivery_notifications (need_id, queued_at);

DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_need_escrows'::regclass AND attname = 'create_ledger_index' AND NOT attisdropped) THEN
    ALTER TABLE charity_need_escrows ADD COLUMN IF NOT EXISTS create_ledger_index BIGINT
      CHECK (create_ledger_index IS NULL OR create_ledger_index BETWEEN 1 AND 4294967295);
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_need_escrows'::regclass AND attname = 'close_ledger_index' AND NOT attisdropped) THEN
    ALTER TABLE charity_need_escrows ADD COLUMN IF NOT EXISTS close_ledger_index BIGINT
      CHECK (close_ledger_index IS NULL OR close_ledger_index BETWEEN 1 AND 4294967295);
  END IF;
END
$guard$;
DO $guard$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = 'charity_need_escrows'::regclass AND attname = 'created_on_ledger_at' AND NOT attisdropped) THEN
    ALTER TABLE charity_need_escrows ADD COLUMN IF NOT EXISTS created_on_ledger_at TIMESTAMPTZ;
  END IF;
END
$guard$;
CREATE INDEX IF NOT EXISTS charity_need_escrows_destination_idx ON charity_need_escrows (destination);
