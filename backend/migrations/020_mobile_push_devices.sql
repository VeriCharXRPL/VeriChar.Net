-- Mobile Companion M3: direct APNs / FCM push devices and a generic-text-only push outbox.
-- Testnet only; charity and vendor accounts only; zero PII. Spec: "M0 Push & Mobile API Contract" §2
-- (numbered 020 because 019 is contact-first accounts). Direct Apple APNs + Google FCM only: there is no
-- third-party push relay, so the provider can only be 'apns' (iOS) or 'fcm' (Android).
--
-- A device row holds an ENCRYPTED push token plus a blind index, and nothing about the person.
-- Token encryption (mobilePushStore.js): AES-256-GCM under an HKDF-SHA-256 subkey of APPLICATION_DATA_KEY
--   (info "verichar mobile push token encryption v1"), 12-byte nonce, 16-byte tag,
--   AAD = device_id || ':' || provider || ':' || platform.
-- Blind index: HMAC-SHA-256 under a second HKDF subkey (info "verichar mobile push token blind index v1")
--   over "push:<provider>:<token>", 64 lower-case hex; APPLICATION_DATA_KEY_PREVIOUS is read-only, like 018.
-- Push stops with the session that registered it: the worker only sends while that session is not revoked.
-- The outbox has NO text column: only a closed event type and an opaque random id.
-- Idempotent: safe to run on every boot.

CREATE TABLE IF NOT EXISTS mobile_push_devices (
  device_id          UUID PRIMARY KEY,
  account_id         UUID NOT NULL REFERENCES account_security(account_id) ON DELETE CASCADE,
  role               TEXT NOT NULL CHECK (role IN ('charity', 'vendor')),
  device_install_id  UUID NOT NULL,
  platform           TEXT NOT NULL CHECK (platform IN ('ios', 'android')),
  provider           TEXT NOT NULL CHECK (provider IN ('apns', 'fcm')),
  CONSTRAINT mobile_push_devices_provider_platform CHECK (
    (provider = 'apns' AND platform = 'ios') OR (provider = 'fcm' AND platform = 'android')),
  token_ciphertext   BYTEA NOT NULL CHECK (octet_length(token_ciphertext) BETWEEN 16 AND 4200),
  token_nonce        BYTEA NOT NULL CHECK (octet_length(token_nonce) = 12),
  token_auth_tag     BYTEA NOT NULL CHECK (octet_length(token_auth_tag) = 16),
  token_blind_index  TEXT  NOT NULL CHECK (token_blind_index ~ '^[0-9a-f]{64}$'),
  token_hint         TEXT  NOT NULL CHECK (token_hint ~ '^[A-Za-z0-9_:-]{4}$'),
  app_version        TEXT  NOT NULL CHECK (app_version ~ '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'),
  session_token_hash TEXT  NOT NULL REFERENCES account_sessions(token_hash) ON DELETE CASCADE
                           CHECK (session_token_hash ~ '^[0-9a-f]{64}$'),
  token_status       TEXT  NOT NULL DEFAULT 'active' CHECK (token_status IN ('active', 'revoked', 'invalid')),
  status_reason      TEXT  CHECK (status_reason IS NULL OR status_reason IN (
    'user_revoked', 'logout', 'session_ended', 'passcode_rotated', 'account_reset', 'account_locked', 'account_suspended',
    'token_replaced', 'apns_unregistered', 'fcm_unregistered', 'bad_token', 'expired')),
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at         TIMESTAMPTZ NOT NULL,
  revoked_at         TIMESTAMPTZ,
  CONSTRAINT mobile_push_devices_expiry CHECK (expires_at > created_at),
  CONSTRAINT mobile_push_devices_status_shape CHECK (
    (token_status = 'active'  AND revoked_at IS NULL     AND status_reason IS NULL) OR
    (token_status <> 'active' AND revoked_at IS NOT NULL AND status_reason IS NOT NULL)),
  UNIQUE (account_id, device_install_id)
);
-- One ACTIVE registration per physical token across all accounts (a shared phone moves, it never duplicates).
CREATE UNIQUE INDEX IF NOT EXISTS mobile_push_devices_active_token_uq ON mobile_push_devices (token_blind_index) WHERE token_status = 'active';
CREATE INDEX IF NOT EXISTS mobile_push_devices_account_active_idx ON mobile_push_devices (account_id) WHERE token_status = 'active';
CREATE INDEX IF NOT EXISTS mobile_push_devices_session_idx ON mobile_push_devices (session_token_hash);

-- Forbidden roles can never be stored, and a row can never change who it belongs to.
CREATE OR REPLACE FUNCTION mobile_push_devices_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE acct_role TEXT;
BEGIN
  SELECT role INTO acct_role FROM account_security WHERE account_id = NEW.account_id;
  IF acct_role IS NULL OR acct_role NOT IN ('charity', 'vendor') OR acct_role <> NEW.role THEN
    RAISE EXCEPTION 'mobile_push_role_forbidden' USING ERRCODE = '23514';
  END IF;
  IF TG_OP = 'UPDATE' AND (NEW.account_id <> OLD.account_id OR NEW.role <> OLD.role OR NEW.device_install_id <> OLD.device_install_id
      OR NEW.platform <> OLD.platform OR NEW.provider <> OLD.provider OR NEW.created_at <> OLD.created_at) THEN
    RAISE EXCEPTION 'mobile_push_identity_immutable' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS mobile_push_devices_guard_trg ON mobile_push_devices;
CREATE TRIGGER mobile_push_devices_guard_trg BEFORE INSERT OR UPDATE ON mobile_push_devices
  FOR EACH ROW EXECUTE FUNCTION mobile_push_devices_guard();

-- Outbox + audit: NO text column can hold a message. Only a closed event type and an opaque id.
CREATE TABLE IF NOT EXISTS mobile_push_deliveries (
  delivery_id          UUID PRIMARY KEY,
  device_id            UUID NOT NULL REFERENCES mobile_push_devices(device_id) ON DELETE CASCADE,
  event_type           TEXT NOT NULL CHECK (event_type IN (
    'vendor_fulfillment_assigned', 'charity_confirmation_requested', 'vendor_delivery_confirmed', 'vendor_delivery_disputed',
    'escrow_release_confirmed', 'refund_window_approaching', 'account_security_alert')),
  resource_id          UUID NOT NULL,
  dedupe_key           TEXT NOT NULL CHECK (dedupe_key ~ '^[0-9a-f]{64}$'),
  status               TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'sending', 'sent', 'failed', 'unregistered', 'suppressed')),
  attempts             SMALLINT NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 8),
  not_before           TIMESTAMPTZ NOT NULL DEFAULT now(),
  provider_http_status SMALLINT CHECK (provider_http_status IS NULL OR provider_http_status BETWEEN 100 AND 599),
  provider_error       TEXT CHECK (provider_error IS NULL OR provider_error ~ '^[A-Za-z0-9_]{1,64}$'),
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
  sent_at              TIMESTAMPTZ,
  UNIQUE (device_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS mobile_push_deliveries_queue_idx ON mobile_push_deliveries (not_before) WHERE status IN ('queued', 'sending');

-- An event may only be queued for a role allowed to receive it (closed matrix, mirrored in mobilePushContract.js).
CREATE OR REPLACE FUNCTION mobile_push_deliveries_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE dev_role TEXT;
BEGIN
  SELECT role INTO dev_role FROM mobile_push_devices WHERE device_id = NEW.device_id;
  IF dev_role IS NULL OR NOT (
       (NEW.event_type IN ('vendor_fulfillment_assigned', 'vendor_delivery_confirmed', 'vendor_delivery_disputed') AND dev_role = 'vendor')
    OR (NEW.event_type = 'charity_confirmation_requested' AND dev_role = 'charity')
    OR (NEW.event_type IN ('escrow_release_confirmed', 'refund_window_approaching', 'account_security_alert') AND dev_role IN ('charity', 'vendor'))
  ) THEN RAISE EXCEPTION 'mobile_push_event_role_mismatch' USING ERRCODE = '23514'; END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS mobile_push_deliveries_guard_trg ON mobile_push_deliveries;
CREATE TRIGGER mobile_push_deliveries_guard_trg BEFORE INSERT ON mobile_push_deliveries
  FOR EACH ROW EXECUTE FUNCTION mobile_push_deliveries_guard();
