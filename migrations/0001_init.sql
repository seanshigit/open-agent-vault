-- Open Agent Vault D1 Schema
-- Stores indexed metadata and content for skills, rules, knowledge docs, memories, and task records.
-- Large file blobs are stored in R2 (VAULT_BUCKET) and referenced by r2_key.

CREATE TABLE IF NOT EXISTS vault_items (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('skill', 'rule', 'knowledge')),
  slug TEXT NOT NULL,
  title TEXT NOT NULL,
  target_path TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '[]',
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  r2_key TEXT NOT NULL,
  preview TEXT NOT NULL DEFAULT '',
  source_device TEXT NOT NULL DEFAULT '',
  version INTEGER NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(kind, slug)
);

CREATE INDEX IF NOT EXISTS idx_vault_items_kind_updated
  ON vault_items (kind, updated_at DESC);

CREATE TABLE IF NOT EXISTS memories (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL DEFAULT 'habit',
  content TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '[]',
  source_agent TEXT NOT NULL DEFAULT '',
  importance INTEGER NOT NULL DEFAULT 3 CHECK (importance BETWEEN 1 AND 5),
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_memories_category_updated
  ON memories (category, updated_at DESC);

CREATE TABLE IF NOT EXISTS tasks (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done', 'cancelled')),
  notes TEXT NOT NULL DEFAULT '',
  project TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '[]',
  source_agent TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tasks_status_updated
  ON tasks (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS sync_events (
  id TEXT PRIMARY KEY,
  device TEXT NOT NULL,
  action TEXT NOT NULL,
  summary TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sync_events_created
  ON sync_events (created_at DESC);
