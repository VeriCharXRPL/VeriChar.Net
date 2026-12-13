-- Mobile Companion M5: wallet-signed account challenges that survive restarts and multiple instances.
--
-- account_wallet_challenges: the statements an XRPL wallet signs for
--   POST /v1/account/signin/challenge -> /signin/finish        (purpose 'signin')
--   POST /v1/account/reset/challenge  -> /reset/finish         (purpose 'reset', wallet-signed recovery)
--   POST /v1/account/wallet/link/challenge -> /wallet/link/finish (purpose 'link', bound to the signed-in account)
-- They were held in process memory, so a Render restart or a second instance lost them mid sign-in.
-- A row holds only the unsigned statement (public XRPL address, role, nonce, times), its canonical text, the
-- optional Xaman payload id and the SHA-256 of the one-time request secret (never the secret itself), for at
-- most 5 minutes. No passcode, key, signature, email or phone is stored. Single use: finishing a challenge
-- DELETEs the row in one statement (only the first caller wins); expired rows are pruned on every new challenge.
-- Idempotent: safe to run on every boot.

CREATE TABLE IF NOT EXISTS account_wallet_challenges (
  id           UUID PRIMARY KEY,
  purpose      TEXT NOT NULL CHECK (purpose IN ('signin', 'reset', 'link')),
  -- link: the signed-in account the address will be linked to; signin / reset: NULL (no account is bound).
  account_id   UUID REFERENCES account_security(account_id) ON DELETE CASCADE,
  CONSTRAINT account_wallet_challenges_target CHECK ((purpose = 'link') = (account_id IS NOT NULL)),
  statement    JSONB NOT NULL CHECK (jsonb_typeof(statement) = 'object'),
  message      TEXT NOT NULL CHECK (length(message) BETWEEN 2 AND 4096),
  payload_uuid TEXT CHECK (payload_uuid IS NULL OR payload_uuid ~ '^[0-9a-f-]{1,64}$'),
  secret_hash  TEXT CHECK (secret_hash IS NULL OR secret_hash ~ '^[0-9a-f]{64}$'),
  expires_at   TIMESTAMPTZ NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT account_wallet_challenges_expiry CHECK (expires_at > created_at AND expires_at <= created_at + interval '15 minutes')
);
CREATE INDEX IF NOT EXISTS account_wallet_challenges_expiry_idx ON account_wallet_challenges (expires_at);
CREATE INDEX IF NOT EXISTS account_wallet_challenges_account_idx ON account_wallet_challenges (account_id) WHERE account_id IS NOT NULL;
