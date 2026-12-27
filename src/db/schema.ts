export const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS vault_items (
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
  )`,
  `CREATE INDEX IF NOT EXISTS idx_vault_items_kind_updated ON vault_items (kind, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS memories (
    id TEXT PRIMARY KEY,
    category TEXT NOT NULL DEFAULT 'habit',
    content TEXT NOT NULL,
    tags TEXT NOT NULL DEFAULT '[]',
    source_agent TEXT NOT NULL DEFAULT '',
    importance INTEGER NOT NULL DEFAULT 3 CHECK (importance BETWEEN 1 AND 5),
    updated_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending_verification', 'outdated', 'archived')),
    project_slug TEXT NOT NULL DEFAULT '',
    verified_at TEXT NOT NULL DEFAULT '',
    superseded_by TEXT NOT NULL DEFAULT '',
    use_count INTEGER NOT NULL DEFAULT 0,
    reject_count INTEGER NOT NULL DEFAULT 0,
    last_used_at TEXT NOT NULL DEFAULT ''
  )`,
  `CREATE INDEX IF NOT EXISTS idx_memories_category_updated ON memories (category, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_progress', 'done', 'cancelled')),
    notes TEXT NOT NULL DEFAULT '',
    project TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '[]',
    source_agent TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_tasks_status_updated ON tasks (status, updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS sync_events (
    id TEXT PRIMARY KEY,
    device TEXT NOT NULL,
    action TEXT NOT NULL,
    summary TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_sync_events_created ON sync_events (created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS projects (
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
  )`,
  `CREATE INDEX IF NOT EXISTS idx_projects_updated ON projects (updated_at DESC)`,
  `CREATE TABLE IF NOT EXISTS project_files (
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
  )`,
  `CREATE INDEX IF NOT EXISTS idx_project_files_slug ON project_files (project_slug, rel_path)`,
  `CREATE TABLE IF NOT EXISTS contexts (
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
    created_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending_verification', 'outdated', 'archived')),
    verified_at TEXT NOT NULL DEFAULT '',
    superseded_by TEXT NOT NULL DEFAULT '',
    use_count INTEGER NOT NULL DEFAULT 0,
    reject_count INTEGER NOT NULL DEFAULT 0,
    last_used_at TEXT NOT NULL DEFAULT ''
  )`,
  `CREATE INDEX IF NOT EXISTS idx_contexts_updated ON contexts (updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_contexts_project_updated ON contexts (project, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_contexts_share_token ON contexts (share_token_hash)`,
  `CREATE TABLE IF NOT EXISTS vault_versions (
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
  )`,
  `CREATE INDEX IF NOT EXISTS idx_vault_versions_lookup ON vault_versions (kind, slug, version DESC)`,
  `CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    resource TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS api_tokens (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes TEXT NOT NULL DEFAULT '["read"]',
    created_at TEXT NOT NULL,
    revoked_at TEXT NOT NULL DEFAULT '',
    last_used_at TEXT NOT NULL DEFAULT ''
  )`,
  `CREATE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens (token_hash)`,
  `CREATE TABLE IF NOT EXISTS telemetry_events (
    id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    cmd TEXT NOT NULL,
    sub TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    ok INTEGER NOT NULL CHECK (ok IN (0, 1)),
    error_category TEXT NOT NULL DEFAULT '',
    http_retries INTEGER NOT NULL DEFAULT 0 CHECK (http_retries >= 0),
    proxy_active INTEGER NOT NULL DEFAULT 0 CHECK (proxy_active IN (0, 1)),
    mode TEXT NOT NULL DEFAULT '' CHECK (mode IN ('', 'fast', 'full', 'noop')),
    client_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_telemetry_events_ts ON telemetry_events (ts DESC)`,
  `CREATE TABLE IF NOT EXISTS mcp_usage_hourly (
    hour_bucket TEXT NOT NULL,
    tool TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('read', 'write')),
    actor TEXT NOT NULL,
    call_count INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (hour_bucket, tool, actor)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_mcp_usage_hourly_bucket ON mcp_usage_hourly (hour_bucket DESC)`,
  `CREATE TABLE IF NOT EXISTS auth_rate_limits (
    client_key TEXT PRIMARY KEY,
    bucket TEXT NOT NULL CHECK (bucket IN ('auth', 'share')),
    fail_count INTEGER NOT NULL DEFAULT 0,
    window_start_ms INTEGER NOT NULL DEFAULT 0,
    blocked_until_ms INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_auth_rate_limits_blocked ON auth_rate_limits (blocked_until_ms)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_logs_action_created ON audit_logs (action, created_at DESC)`,
] as const;

export const FTS_SCHEMA_STATEMENTS = [
  `CREATE VIRTUAL TABLE IF NOT EXISTS vault_items_fts USING fts5(item_id UNINDEXED, kind UNINDEXED, slug, title, tags, preview)`,
  `CREATE TRIGGER IF NOT EXISTS trg_vault_items_fts_ai AFTER INSERT ON vault_items BEGIN INSERT INTO vault_items_fts (item_id, kind, slug, title, tags, preview) VALUES (new.id, new.kind, new.slug, new.title, new.tags, new.preview); END`,
  `CREATE TRIGGER IF NOT EXISTS trg_vault_items_fts_ad AFTER DELETE ON vault_items BEGIN DELETE FROM vault_items_fts WHERE item_id = old.id; END`,
  `CREATE TRIGGER IF NOT EXISTS trg_vault_items_fts_au AFTER UPDATE ON vault_items BEGIN DELETE FROM vault_items_fts WHERE item_id = old.id; INSERT INTO vault_items_fts (item_id, kind, slug, title, tags, preview) VALUES (new.id, new.kind, new.slug, new.title, new.tags, new.preview); END`,
  `CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(mem_id UNINDEXED, category, content, tags)`,
  `CREATE TRIGGER IF NOT EXISTS trg_memories_fts_ai AFTER INSERT ON memories BEGIN INSERT INTO memories_fts (mem_id, category, content, tags) VALUES (new.id, new.category, new.content, new.tags); END`,
  `CREATE TRIGGER IF NOT EXISTS trg_memories_fts_ad AFTER DELETE ON memories BEGIN DELETE FROM memories_fts WHERE mem_id = old.id; END`,
  `CREATE TRIGGER IF NOT EXISTS trg_memories_fts_au AFTER UPDATE ON memories BEGIN DELETE FROM memories_fts WHERE mem_id = old.id; INSERT INTO memories_fts (mem_id, category, content, tags) VALUES (new.id, new.category, new.content, new.tags); END`,
  `CREATE VIRTUAL TABLE IF NOT EXISTS contexts_fts USING fts5(ctx_id UNINDEXED, slug, title, summary, tags, preview)`,
  `CREATE TRIGGER IF NOT EXISTS trg_contexts_fts_ai AFTER INSERT ON contexts BEGIN INSERT INTO contexts_fts (ctx_id, slug, title, summary, tags, preview) VALUES (new.id, new.slug, new.title, new.summary, new.tags, new.preview); END`,
  `CREATE TRIGGER IF NOT EXISTS trg_contexts_fts_ad AFTER DELETE ON contexts BEGIN DELETE FROM contexts_fts WHERE ctx_id = old.id; END`,
  `CREATE TRIGGER IF NOT EXISTS trg_contexts_fts_au AFTER UPDATE ON contexts BEGIN DELETE FROM contexts_fts WHERE ctx_id = old.id; INSERT INTO contexts_fts (ctx_id, slug, title, summary, tags, preview) VALUES (new.id, new.slug, new.title, new.summary, new.tags, new.preview); END`,
] as const;

const schemaReady = new WeakMap<D1Database, Promise<void>>();
const ftsAvailable = new WeakMap<D1Database, boolean>();

export function isFtsAvailable(db: D1Database): boolean {
  return ftsAvailable.get(db) !== false;
}

export function markFtsUnavailable(db: D1Database): void {
  ftsAvailable.set(db, false);
}

export const V5_MEMORY_COLUMNS: ReadonlyArray<readonly [string, string]> = [
  ["status", `ALTER TABLE memories ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending_verification', 'outdated', 'archived'))`],
  ["project_slug", `ALTER TABLE memories ADD COLUMN project_slug TEXT NOT NULL DEFAULT ''`],
  ["verified_at", `ALTER TABLE memories ADD COLUMN verified_at TEXT NOT NULL DEFAULT ''`],
  ["superseded_by", `ALTER TABLE memories ADD COLUMN superseded_by TEXT NOT NULL DEFAULT ''`],
  ["use_count", `ALTER TABLE memories ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0`],
  ["reject_count", `ALTER TABLE memories ADD COLUMN reject_count INTEGER NOT NULL DEFAULT 0`],
  ["last_used_at", `ALTER TABLE memories ADD COLUMN last_used_at TEXT NOT NULL DEFAULT ''`],
];

export const V5_CONTEXT_COLUMNS: ReadonlyArray<readonly [string, string]> = [
  ["status", `ALTER TABLE contexts ADD COLUMN status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending_verification', 'outdated', 'archived'))`],
  ["verified_at", `ALTER TABLE contexts ADD COLUMN verified_at TEXT NOT NULL DEFAULT ''`],
  ["superseded_by", `ALTER TABLE contexts ADD COLUMN superseded_by TEXT NOT NULL DEFAULT ''`],
  ["use_count", `ALTER TABLE contexts ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0`],
  ["reject_count", `ALTER TABLE contexts ADD COLUMN reject_count INTEGER NOT NULL DEFAULT 0`],
  ["last_used_at", `ALTER TABLE contexts ADD COLUMN last_used_at TEXT NOT NULL DEFAULT ''`],
];

export const V5_GOVERNANCE_INDEX_STATEMENTS = [
  `CREATE INDEX IF NOT EXISTS idx_memories_status_project ON memories (status, project_slug, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_contexts_status_project ON contexts (status, project, updated_at DESC)`,
  `CREATE INDEX IF NOT EXISTS idx_memories_superseded_by ON memories (superseded_by)`,
] as const;

const PRAGMA_TABLE_INFO = [
  "PRAGMA table_info(memories)",
  "PRAGMA table_info(contexts)",
] as const;

function extractColumnNames(res?: D1Result<unknown>): Set<string> {
  const names = new Set<string>();
  const rows = (res?.results ?? []) as Array<{ name?: unknown }>;
  for (const r of rows) {
    if (typeof r?.name === "string" && r.name) names.add(r.name);
  }
  return names;
}

async function ensureV5GovernanceColumns(
  db: D1Database,
  memPragma?: D1Result<unknown>,
  ctxPragma?: D1Result<unknown>,
): Promise<void> {
  const memCols = extractColumnNames(memPragma);
  const ctxCols = extractColumnNames(ctxPragma);
  // Gracefully skip on legacy mock D1 test harnesses that do not implement PRAGMA table_info
  if (memCols.size === 0 && ctxCols.size === 0) return;

  const missingAlters: string[] = [];
  if (memCols.size > 0) {
    for (const [col, ddl] of V5_MEMORY_COLUMNS) {
      if (!memCols.has(col)) missingAlters.push(ddl);
    }
  }
  if (ctxCols.size > 0) {
    for (const [col, ddl] of V5_CONTEXT_COLUMNS) {
      if (!ctxCols.has(col)) missingAlters.push(ddl);
    }
  }

  for (const sql of missingAlters) {
    try {
      await db.prepare(sql).run();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!/duplicate column name/i.test(msg)) throw err;
    }
  }

  await db.batch(V5_GOVERNANCE_INDEX_STATEMENTS.map((sql) => db.prepare(sql)));
}

/**
 * Idempotently bootstraps D1 tables, v5 governance columns/indexes, and FTS5 virtual
 * tables/triggers per D1Database instance (falling back to core tables if FTS5 is unavailable).
 */
export function ensureSchema(db: D1Database): Promise<void> {
  let ready = schemaReady.get(db);
  if (!ready) {
    ready = (async () => {
      try {
        const res = await db.batch(
          [...SCHEMA_STATEMENTS, ...FTS_SCHEMA_STATEMENTS, ...PRAGMA_TABLE_INFO].map((sql) =>
            db.prepare(sql),
          ),
        );
        ftsAvailable.set(db, true);
        await ensureV5GovernanceColumns(db, res[res.length - 2], res[res.length - 1]);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/fts5|virtual\s+table/i.test(msg)) {
          try {
            const coreRes = await db.batch(
              [...SCHEMA_STATEMENTS, ...PRAGMA_TABLE_INFO].map((sql) => db.prepare(sql)),
            );
            ftsAvailable.set(db, false);
            await ensureV5GovernanceColumns(db, coreRes[coreRes.length - 2], coreRes[coreRes.length - 1]);
            return;
          } catch (coreErr) {
            schemaReady.delete(db);
            throw coreErr;
          }
        }
        schemaReady.delete(db);
        throw err;
      }
    })();
    schemaReady.set(db, ready);
  }
  return ready;
}
