-- Open Agent Vault D1 Schema: v2 Platform
-- Adds version history snapshots, audit logs, scoped API tokens, and FTS5 BM25 search indexes.

CREATE TABLE IF NOT EXISTS vault_versions (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL CHECK (kind IN ('skill', 'rule', 'knowledge')),
  slug TEXT NOT NULL,
  version INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  r2_key TEXT NOT NULL,
  source_device TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  UNIQUE(kind, slug, version)
);

CREATE INDEX IF NOT EXISTS idx_vault_versions_lookup
  ON vault_versions (kind, slug, version DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created
  ON audit_logs (created_at DESC);

CREATE TABLE IF NOT EXISTS api_tokens (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL DEFAULT '["read"]',
  created_at TEXT NOT NULL,
  revoked_at TEXT NOT NULL DEFAULT '',
  last_used_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_api_tokens_hash
  ON api_tokens (token_hash);

-- FTS5 Full-Text Search virtual tables (BM25 ranking on real D1/SQLite)
CREATE VIRTUAL TABLE IF NOT EXISTS vault_items_fts USING fts5(
  item_id UNINDEXED,
  kind UNINDEXED,
  slug,
  title,
  tags,
  preview
);

CREATE TRIGGER IF NOT EXISTS trg_vault_items_fts_ai AFTER INSERT ON vault_items BEGIN
  INSERT INTO vault_items_fts (item_id, kind, slug, title, tags, preview)
  VALUES (new.id, new.kind, new.slug, new.title, new.tags, new.preview);
END;

CREATE TRIGGER IF NOT EXISTS trg_vault_items_fts_ad AFTER DELETE ON vault_items BEGIN
  DELETE FROM vault_items_fts WHERE item_id = old.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_vault_items_fts_au AFTER UPDATE ON vault_items BEGIN
  DELETE FROM vault_items_fts WHERE item_id = old.id;
  INSERT INTO vault_items_fts (item_id, kind, slug, title, tags, preview)
  VALUES (new.id, new.kind, new.slug, new.title, new.tags, new.preview);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
  mem_id UNINDEXED,
  category,
  content,
  tags
);

CREATE TRIGGER IF NOT EXISTS trg_memories_fts_ai AFTER INSERT ON memories BEGIN
  INSERT INTO memories_fts (mem_id, category, content, tags)
  VALUES (new.id, new.category, new.content, new.tags);
END;

CREATE TRIGGER IF NOT EXISTS trg_memories_fts_ad AFTER DELETE ON memories BEGIN
  DELETE FROM memories_fts WHERE mem_id = old.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_memories_fts_au AFTER UPDATE ON memories BEGIN
  DELETE FROM memories_fts WHERE mem_id = old.id;
  INSERT INTO memories_fts (mem_id, category, content, tags)
  VALUES (new.id, new.category, new.content, new.tags);
END;

CREATE VIRTUAL TABLE IF NOT EXISTS contexts_fts USING fts5(
  ctx_id UNINDEXED,
  slug,
  title,
  summary,
  tags,
  preview
);

CREATE TRIGGER IF NOT EXISTS trg_contexts_fts_ai AFTER INSERT ON contexts BEGIN
  INSERT INTO contexts_fts (ctx_id, slug, title, summary, tags, preview)
  VALUES (new.id, new.slug, new.title, new.summary, new.tags, new.preview);
END;

CREATE TRIGGER IF NOT EXISTS trg_contexts_fts_ad AFTER DELETE ON contexts BEGIN
  DELETE FROM contexts_fts WHERE ctx_id = old.id;
END;

CREATE TRIGGER IF NOT EXISTS trg_contexts_fts_au AFTER UPDATE ON contexts BEGIN
  DELETE FROM contexts_fts WHERE ctx_id = old.id;
  INSERT INTO contexts_fts (ctx_id, slug, title, summary, tags, preview)
  VALUES (new.id, new.slug, new.title, new.summary, new.tags, new.preview);
END;
