-- Open Agent Vault D1 Schema: Universal AI Context Storage & Cross-AI Recall
-- Stores indexed metadata and revocable share token hashes in D1.
-- Full context content is stored in R2 (VAULT_BUCKET) under key contexts/<slug>.md.

CREATE TABLE IF NOT EXISTS contexts (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  project TEXT NOT NULL DEFAULT '',
  source_agent TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '[]',
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  r2_key TEXT NOT NULL,
  preview TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1,
  share_token_hash TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_contexts_updated
  ON contexts (updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_contexts_project_updated
  ON contexts (project, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_contexts_share_token
  ON contexts (share_token_hash);
