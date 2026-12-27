-- Open Agent Vault D1 Schema: v5 Memory & Context Governance, Scoping & Adoption Feedback
-- Strictly additive migration mirrored idempotently in src/db/schema.ts (ensureSchema).
-- Preserves all existing v1-v4 rows with status='active', use_count=0, reject_count=0.

ALTER TABLE memories ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
  CHECK (status IN ('active', 'pending_verification', 'outdated', 'archived'));
ALTER TABLE memories ADD COLUMN project_slug TEXT NOT NULL DEFAULT '';
ALTER TABLE memories ADD COLUMN verified_at TEXT NOT NULL DEFAULT '';
ALTER TABLE memories ADD COLUMN superseded_by TEXT NOT NULL DEFAULT '';
ALTER TABLE memories ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE memories ADD COLUMN reject_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE memories ADD COLUMN last_used_at TEXT NOT NULL DEFAULT '';

ALTER TABLE contexts ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
  CHECK (status IN ('active', 'pending_verification', 'outdated', 'archived'));
ALTER TABLE contexts ADD COLUMN verified_at TEXT NOT NULL DEFAULT '';
ALTER TABLE contexts ADD COLUMN superseded_by TEXT NOT NULL DEFAULT '';
ALTER TABLE contexts ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE contexts ADD COLUMN reject_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE contexts ADD COLUMN last_used_at TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS idx_memories_status_project
  ON memories (status, project_slug, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_contexts_status_project
  ON contexts (status, project, updated_at DESC);

CREATE INDEX IF NOT EXISTS idx_memories_superseded_by
  ON memories (superseded_by);
