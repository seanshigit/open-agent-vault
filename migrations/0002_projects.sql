-- Open Agent Vault D1 Schema: Local Project Cloud Storage & Searchable Index
-- Stores project metadata and indexed file metadata/symbols/previews in D1.
-- Full file blobs are stored in R2 (VAULT_BUCKET) under key projects/<slug>/<relPath>.

CREATE TABLE IF NOT EXISTS projects (
  slug TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  root_path TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '[]',
  file_count INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  source_device TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_projects_updated
  ON projects (updated_at DESC);

CREATE TABLE IF NOT EXISTS project_files (
  project_slug TEXT NOT NULL,
  rel_path TEXT NOT NULL,
  language TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL DEFAULT 0,
  r2_key TEXT NOT NULL,
  symbols TEXT NOT NULL DEFAULT '',
  preview TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL,
  PRIMARY KEY (project_slug, rel_path)
);

CREATE INDEX IF NOT EXISTS idx_project_files_slug
  ON project_files (project_slug, rel_path);
