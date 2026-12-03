-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Single-use, server-issued wallet-ownership proof nonces (walletProofNonces.js).
-- Stores only the random nonce and the SHA-256 of the challenge: no EIN, address,
-- public key, or signature. Rows expire with their challenge and are pruned.
CREATE TABLE IF NOT EXISTS wallet_proof_nonces (
  nonce TEXT PRIMARY KEY CHECK (nonce ~ '^[0-9a-f]{32,128}$'),
  challenge_hash TEXT NOT NULL CHECK (challenge_hash ~ '^[0-9a-f]{64}$'),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS wallet_proof_nonces_expires_at_idx ON wallet_proof_nonces (expires_at);
