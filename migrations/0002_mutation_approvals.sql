-- Migration 0002: Persistent atomic mutation approvals, replay nonces, and duplicate prevention
-- Database: t-traxx-oauth-state (UUID: 2266edf3-0a24-47d1-8566-b5c365eea803, Region: APAC)

CREATE TABLE IF NOT EXISTS mutation_approvals (
  id TEXT PRIMARY KEY,
  tool_name TEXT NOT NULL,
  args_json TEXT NOT NULL,
  args_digest TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'expired', 'executing', 'completed', 'failed_ambiguous')),
  confirmation_token TEXT,
  nonce TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  executed_at INTEGER,
  request_id TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS mutation_approvals_status_exp ON mutation_approvals(status, expires_at);
CREATE INDEX IF NOT EXISTS mutation_approvals_digest ON mutation_approvals(args_digest);

CREATE TABLE IF NOT EXISTS mutation_nonces (
  nonce TEXT PRIMARY KEY,
  args_digest TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  consumed_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS mutation_nonces_exp ON mutation_nonces(expires_at);

CREATE TABLE IF NOT EXISTS mutation_dedup (
  args_digest TEXT PRIMARY KEY,
  tool_name TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('executing', 'completed', 'failed_ambiguous')),
  expires_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS mutation_dedup_exp ON mutation_dedup(expires_at);
