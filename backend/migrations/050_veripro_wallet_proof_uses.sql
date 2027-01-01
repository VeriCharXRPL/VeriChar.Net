-- Idempotent: migrate.js re-runs every SQL file on each invocation.
-- Single-use record for VeriPro wallet registration proofs (walletProofToken jti).
-- A row stays until the proof expires, so a used proof is refused even if its member is deleted.
CREATE TABLE IF NOT EXISTS veripro_wallet_proof_uses (
  jti TEXT PRIMARY KEY,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS veripro_wallet_proof_uses_expires_idx ON veripro_wallet_proof_uses (expires_at);
