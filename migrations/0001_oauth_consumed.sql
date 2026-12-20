-- Migration 0001: OAuth single-use token/code consumption table for replay protection
-- Database: t-traxx-oauth-state (UUID: 2266edf3-0a24-47d1-8566-b5c365eea803, Region: APAC)

CREATE TABLE IF NOT EXISTS oauth_consumed (
  jti TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS oauth_consumed_exp ON oauth_consumed(expires_at);
