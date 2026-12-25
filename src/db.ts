import { sha256Hex } from "./auth";

export type VaultItemKind = "skill" | "rule" | "knowledge";
export type TaskStatus = "open" | "in_progress" | "done" | "cancelled";

export function isKind(value: unknown): value is VaultItemKind {
  return value === "skill" || value === "rule" || value === "knowledge";
}

export function isTaskStatus(value: unknown): value is TaskStatus {
  return value === "open" || value === "in_progress" || value === "done" || value === "cancelled";
}

export function clampLimit(limit?: number): number {
  return Math.min(Math.max(limit ?? 100, 1), 500);
}

export class VaultInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VaultInputError";
  }
}

export class VaultConflictError extends Error {
  readonly kind: VaultItemKind;
  readonly slug: string;
  readonly currentSha256: string;
  readonly currentVersion: number;

  constructor(
    kind: VaultItemKind,
    slug: string,
    currentSha256: string,
    currentVersion: number,
  ) {
    super(`Conflict on ${kind}/${slug}: remote version ${currentVersion} differs from expected sha256`);
    this.name = "VaultConflictError";
    this.kind = kind;
    this.slug = slug;
    this.currentSha256 = currentSha256;
    this.currentVersion = currentVersion;
  }
}

export class VaultStorageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VaultStorageError";
  }
}

const VALID_TASK_ID = /^[a-zA-Z0-9_-]{1,64}$/;

export function validateTargetPath(raw: string | undefined): string {
  const trimmed = raw?.trim() ?? "";
  if (!trimmed) return "";
  if (
    trimmed.includes("\0") ||
    trimmed.includes("\\") ||
    !trimmed.startsWith("~/") ||
    trimmed.slice(2).replace(/\/+/g, "").length === 0 ||
    trimmed.split("/").some((seg) => seg === "..")
  ) {
    throw new VaultInputError(
      "Invalid targetPath: must start with '~/' and must not contain '..', '\\\\', or null bytes",
    );
  }
  return trimmed;
}

export function validateTaskId(id: string | undefined): string | undefined {
  if (id === undefined || id === "") return undefined;
  if (!VALID_TASK_ID.test(id)) {
    throw new VaultInputError(
      "Invalid task id: must match /^[a-zA-Z0-9_-]{1,64}$/",
    );
  }
  return id;
}

export interface VaultItemMeta {
  id: string;
  kind: VaultItemKind;
  slug: string;
  title: string;
  targetPath: string;
  tags: string[];
  sha256: string;
  sizeBytes: number;
  r2Key: string;
  preview: string;
  sourceDevice: string;
  version: number;
  updatedAt: string;
  createdAt: string;
}

export interface VaultItemWithContent extends VaultItemMeta {
  content: string;
}

export interface MemoryRecord {
  id: string;
  category: string;
  content: string;
  tags: string[];
  sourceAgent: string;
  importance: number;
  updatedAt: string;
  createdAt: string;
}

export interface TaskRecord {
  id: string;
  title: string;
  status: TaskStatus;
  notes: string;
  project: string;
  tags: string[];
  sourceAgent: string;
  updatedAt: string;
  createdAt: string;
}

export interface SyncEventRecord {
  id: string;
  device: string;
  action: string;
  summary: string;
  createdAt: string;
}

export interface VaultEnv {
  VAULT_DB: D1Database;
  VAULT_BUCKET: R2Bucket;
  VAULT_API_KEY?: string;
  VAULT_NAME?: string;
}

const SCHEMA_STATEMENTS = [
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
    created_at TEXT NOT NULL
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
    created_at TEXT NOT NULL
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
] as const;

const FTS_SCHEMA_STATEMENTS = [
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

/**
 * Idempotently bootstraps D1 tables, indexes, and FTS5 virtual tables/triggers
 * in 1 D1 batch per D1Database instance (falling back to core tables if FTS5 is unavailable).
 */
export function ensureSchema(db: D1Database): Promise<void> {
  let ready = schemaReady.get(db);
  if (!ready) {
    ready = db
      .batch([...SCHEMA_STATEMENTS, ...FTS_SCHEMA_STATEMENTS].map((sql) => db.prepare(sql)))
      .then(() => {
        ftsAvailable.set(db, true);
      })
      .catch(async (err) => {
        const msg = err instanceof Error ? err.message : String(err);
        if (/fts5|virtual\s+table/i.test(msg)) {
          try {
            await db.batch(SCHEMA_STATEMENTS.map((sql) => db.prepare(sql)));
            ftsAvailable.set(db, false);
            return;
          } catch (coreErr) {
            schemaReady.delete(db);
            throw coreErr;
          }
        }
        schemaReady.delete(db);
        throw err;
      });
    schemaReady.set(db, ready);
  }
  return ready;
}

interface VaultItemRow {
  id: string;
  kind: VaultItemKind;
  slug: string;
  title: string;
  target_path: string;
  tags: string;
  sha256: string;
  size_bytes: number;
  r2_key: string;
  preview: string;
  source_device: string;
  version: number;
  updated_at: string;
  created_at: string;
}

interface MemoryRow {
  id: string;
  category: string;
  content: string;
  tags: string;
  source_agent: string;
  importance: number;
  updated_at: string;
  created_at: string;
}

interface TaskRow {
  id: string;
  title: string;
  status: TaskStatus;
  notes: string;
  project: string;
  tags: string;
  source_agent: string;
  updated_at: string;
  created_at: string;
}

interface SyncEventRow {
  id: string;
  device: string;
  action: string;
  summary: string;
  created_at: string;
}

export function parseTags(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((x): x is string => typeof x === "string");
    }
    return [];
  } catch {
    return [];
  }
}

export function mapItemRow(row: VaultItemRow): VaultItemMeta {
  return {
    id: row.id,
    kind: row.kind,
    slug: row.slug,
    title: row.title,
    targetPath: row.target_path,
    tags: parseTags(row.tags),
    sha256: row.sha256,
    sizeBytes: row.size_bytes,
    r2Key: row.r2_key,
    preview: row.preview ?? "",
    sourceDevice: row.source_device,
    version: row.version,
    updatedAt: row.updated_at,
    createdAt: row.created_at,
  };
}

export function mapMemoryRow(row: MemoryRow): MemoryRecord {
  return {
    id: row.id,
    category: row.category,
    content: row.content,
    tags: parseTags(row.tags),
    sourceAgent: row.source_agent,
    importance: row.importance,
    updatedAt: row.updated_at,
    createdAt: row.created_at,
  };
}

export function mapTaskRow(row: TaskRow): TaskRecord {
  return {
    id: row.id,
    title: row.title,
    status: row.status,
    notes: row.notes,
    project: row.project,
    tags: parseTags(row.tags),
    sourceAgent: row.source_agent,
    updatedAt: row.updated_at,
    createdAt: row.created_at,
  };
}

export function normalizeSlug(slug: string): string {
  return slug
    .trim()
    .replace(/^\/+/, "")
    .replace(/\.\.+/g, ".")
    .replace(/[^a-zA-Z0-9._/-]/g, "-");
}

const COMPACT_ITEM_COLUMNS =
  "id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, source_device, version, updated_at, created_at";

export function sanitizeFtsQuery(raw: string): string {
  const tokens = raw.trim().match(/[A-Za-z0-9_\u4e00-\u9fff]+/g);
  if (!tokens || tokens.length === 0) return "";
  return tokens.map((t) => `"${t}"`).join(" ");
}

export async function listVaultItems(
  env: VaultEnv,
  opts: { kind?: VaultItemKind; query?: string; limit?: number; compact?: boolean } = {},
): Promise<VaultItemMeta[]> {
  const limit = clampLimit(opts.limit);
  const cols = opts.compact ? COMPACT_ITEM_COLUMNS : "*";

  if (opts.query?.trim() && isFtsAvailable(env.VAULT_DB)) {
    const ftsQuery = sanitizeFtsQuery(opts.query);
    if (ftsQuery) {
      try {
        const ftsCols = opts.compact
          ? "v.id, v.kind, v.slug, v.title, v.target_path, v.tags, v.sha256, v.size_bytes, v.r2_key, v.source_device, v.version, v.updated_at, v.created_at"
          : "v.*";
        const kindClause = opts.kind ? "AND v.kind = ?" : "";
        const binds: unknown[] = opts.kind ? [ftsQuery, opts.kind, limit] : [ftsQuery, limit];
        const ftsRes = await env.VAULT_DB.prepare(
          `SELECT ${ftsCols} FROM vault_items v
           JOIN vault_items_fts f ON f.item_id = v.id
           WHERE vault_items_fts MATCH ? ${kindClause}
           ORDER BY bm25(vault_items_fts) LIMIT ?`,
        )
          .bind(...binds)
          .all<VaultItemRow>();
        if (ftsRes.results && ftsRes.results.length > 0) {
          return ftsRes.results.map(mapItemRow);
        }
      } catch {
        markFtsUnavailable(env.VAULT_DB);
      }
    }
  }

  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (opts.kind) {
    clauses.push("kind = ?");
    binds.push(opts.kind);
  }
  if (opts.query && opts.query.trim()) {
    const like = `%${opts.query.trim()}%`;
    clauses.push("(slug LIKE ? OR title LIKE ? OR preview LIKE ? OR tags LIKE ?)");
    binds.push(like, like, like, like);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  binds.push(limit);

  const result = await env.VAULT_DB.prepare(
    `SELECT ${cols} FROM vault_items ${where} ORDER BY updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<VaultItemRow>();

  const mapped = (result.results ?? []).map(mapItemRow);
  if (opts.query?.trim()) {
    const needle = opts.query.trim().toLowerCase();
    mapped.sort((a, b) => {
      const score = (x: VaultItemMeta) =>
        (x.slug.toLowerCase().includes(needle) ? 4 : 0) +
        (x.title.toLowerCase().includes(needle) ? 3 : 0) +
        (x.preview.toLowerCase().includes(needle) ? 1 : 0);
      return score(b) - score(a);
    });
  }
  return mapped;
}

async function readR2Blob(env: VaultEnv, row: VaultItemRow): Promise<VaultItemWithContent> {
  const obj = await env.VAULT_BUCKET.get(row.r2_key);
  if (!obj) {
    throw new VaultStorageError(
      `Missing blob in R2 for ${row.kind}/${row.slug} (${row.r2_key})`,
    );
  }
  return { ...mapItemRow(row), content: await obj.text() };
}

export async function batchGetVaultItems(
  env: VaultEnv,
  keys: Array<{ kind: VaultItemKind; slug: string }>,
): Promise<{
  items: VaultItemWithContent[];
  missing: Array<{ kind: VaultItemKind; slug: string }>;
}> {
  if (keys.length === 0) return { items: [], missing: [] };

  const normalized = keys.map((k) => ({ kind: k.kind, slug: normalizeSlug(k.slug) }));
  const batchRes = await env.VAULT_DB.batch<VaultItemRow>(
    normalized.map((k) =>
      env.VAULT_DB.prepare("SELECT * FROM vault_items WHERE kind = ? AND slug = ?").bind(
        k.kind,
        k.slug,
      ),
    ),
  );

  const found: VaultItemRow[] = [];
  const missing: Array<{ kind: VaultItemKind; slug: string }> = [];
  for (let i = 0; i < normalized.length; i += 1) {
    const row = batchRes[i]?.results?.[0];
    if (row) found.push(row);
    else missing.push(normalized[i]!);
  }

  const items = await Promise.all(found.map((row) => readR2Blob(env, row)));
  return { items, missing };
}

export async function getVaultItem(
  env: VaultEnv,
  kind: VaultItemKind,
  slug: string,
): Promise<VaultItemWithContent | null> {
  const cleanSlug = normalizeSlug(slug);
  const row = await env.VAULT_DB.prepare(
    "SELECT * FROM vault_items WHERE kind = ? AND slug = ?",
  )
    .bind(kind, cleanSlug)
    .first<VaultItemRow>();

  return row ? readR2Blob(env, row) : null;
}

export interface BatchUpsertInput {
  kind: VaultItemKind;
  slug: string;
  title?: string;
  content: string;
  targetPath?: string;
  tags?: string[];
  expectedSha256?: string;
}

interface PreparedUpsert {
  kind: VaultItemKind;
  cleanSlug: string;
  title: string;
  content: string;
  targetPath: string;
  tags: string[];
  tagsJson: string;
  digest: string;
  sizeBytes: number;
  r2Key: string;
  preview: string;
  expectedSha256?: string;
}

const textEncoder = new TextEncoder();

async function prepareUpsert(entry: BatchUpsertInput): Promise<PreparedUpsert> {
  const cleanSlug = normalizeSlug(entry.slug);
  if (!cleanSlug) throw new VaultInputError("slug is required");
  const targetPath = validateTargetPath(entry.targetPath);
  const digest = await sha256Hex(entry.content);
  const tags = entry.tags ?? [];
  return {
    kind: entry.kind,
    cleanSlug,
    title: entry.title?.trim() || cleanSlug,
    content: entry.content,
    targetPath,
    tags,
    tagsJson: JSON.stringify(tags),
    digest,
    sizeBytes: textEncoder.encode(entry.content).byteLength,
    r2Key: `${entry.kind}/${cleanSlug}`,
    preview: entry.content.slice(0, 600),
    expectedSha256: entry.expectedSha256,
  };
}

function putR2Blob(bucket: R2Bucket, item: PreparedUpsert): Promise<R2Object | null> {
  return bucket.put(item.r2Key, item.content, {
    httpMetadata: { contentType: "text/markdown; charset=utf-8" },
    customMetadata: { kind: item.kind, slug: item.cleanSlug, sha256: item.digest },
  });
}

function putVersionBlob(
  bucket: R2Bucket,
  item: PreparedUpsert,
  version: number,
): Promise<R2Object | null> {
  return bucket.put(`versions/${item.kind}/${item.cleanSlug}/v${version}`, item.content, {
    httpMetadata: { contentType: "text/markdown; charset=utf-8" },
    customMetadata: {
      kind: item.kind,
      slug: item.cleanSlug,
      version: String(version),
      sha256: item.digest,
    },
  });
}

function buildVersionStatement(
  db: D1Database,
  item: PreparedUpsert,
  version: number,
  device: string,
  now: string,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO vault_versions (id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      crypto.randomUUID(),
      item.kind,
      item.cleanSlug,
      version,
      item.digest,
      item.sizeBytes,
      `versions/${item.kind}/${item.cleanSlug}/v${version}`,
      device,
      now,
    );
}

export interface AuditInput {
  actor: string;
  action: string;
  resource: string;
  detail?: string;
}

export function buildAuditStatement(
  db: D1Database,
  input: AuditInput,
  now = new Date().toISOString(),
): D1PreparedStatement {
  return db
    .prepare(
      "INSERT INTO audit_logs (id, actor, action, resource, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(
      crypto.randomUUID(),
      input.actor,
      input.action,
      input.resource,
      (input.detail ?? "").slice(0, 500),
      now,
    );
}

function buildUpsertStatement(
  db: D1Database,
  item: PreparedUpsert,
  existing: VaultItemRow | null | undefined,
  id: string,
  version: number,
  device: string,
  now: string,
): D1PreparedStatement {
  if (existing) {
    return db
      .prepare(
        `UPDATE vault_items
         SET title = ?, target_path = ?, tags = ?, sha256 = ?, size_bytes = ?,
             r2_key = ?, preview = ?, source_device = ?, version = ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        item.title,
        item.targetPath,
        item.tagsJson,
        item.digest,
        item.sizeBytes,
        item.r2Key,
        item.preview,
        device,
        version,
        now,
        id,
      );
  }
  return db
    .prepare(
      `INSERT INTO vault_items (
        id, kind, slug, title, target_path, tags, sha256, size_bytes,
        r2_key, preview, source_device, version, updated_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
    )
    .bind(
      id,
      item.kind,
      item.cleanSlug,
      item.title,
      item.targetPath,
      item.tagsJson,
      item.digest,
      item.sizeBytes,
      item.r2Key,
      item.preview,
      device,
      now,
      now,
    );
}

function isUpsertConflict(
  existing: VaultItemRow,
  item: PreparedUpsert,
  force?: boolean,
): boolean {
  return (
    !force &&
    item.expectedSha256 !== undefined &&
    existing.sha256 !== item.expectedSha256 &&
    existing.sha256 !== item.digest
  );
}

export async function upsertVaultItem(
  env: VaultEnv,
  input: BatchUpsertInput & {
    sourceDevice?: string;
    force?: boolean;
    audit?: { actor: string; action: string; resource: string; detail?: string };
  },
): Promise<{ item: VaultItemMeta; unchanged: boolean }> {
  const item = await prepareUpsert(input);
  const device = input.sourceDevice?.trim() || "web";
  const now = new Date().toISOString();

  const existing = await env.VAULT_DB.prepare(
    "SELECT * FROM vault_items WHERE kind = ? AND slug = ?",
  )
    .bind(item.kind, item.cleanSlug)
    .first<VaultItemRow>();

  if (existing && isUpsertConflict(existing, item, input.force)) {
    throw new VaultConflictError(item.kind, item.cleanSlug, existing.sha256, existing.version);
  }
  if (existing && existing.sha256 === item.digest && existing.target_path === item.targetPath) {
    return { item: mapItemRow(existing), unchanged: true };
  }

  const id = existing?.id ?? crypto.randomUUID();
  const version = existing ? existing.version + 1 : 1;
  const createdAt = existing?.created_at ?? now;

  await Promise.all([
    putR2Blob(env.VAULT_BUCKET, item),
    putVersionBlob(env.VAULT_BUCKET, item, version),
  ]);

  const writeStmts: D1PreparedStatement[] = [
    buildUpsertStatement(env.VAULT_DB, item, existing, id, version, device, now),
    buildVersionStatement(env.VAULT_DB, item, version, device, now),
  ];

  if (input.audit) {
    writeStmts.push(
      buildAuditStatement(
        env.VAULT_DB,
        { ...input.audit, detail: input.audit.detail ?? `v${version}` },
        now,
      ),
    );
  }

  await env.VAULT_DB.batch(writeStmts);

  return {
    item: {
      id,
      kind: item.kind,
      slug: item.cleanSlug,
      title: item.title,
      targetPath: item.targetPath,
      tags: item.tags,
      sha256: item.digest,
      sizeBytes: item.sizeBytes,
      r2Key: item.r2Key,
      preview: item.preview,
      sourceDevice: device,
      version,
      updatedAt: now,
      createdAt,
    },
    unchanged: false,
  };
}

export async function batchUpsertVaultItems(
  env: VaultEnv,
  entries: BatchUpsertInput[],
  opts: { device: string; force?: boolean; blockedCount?: number },
): Promise<{
  results: Array<{ slug: string; kind: VaultItemKind; version: number; unchanged: boolean }>;
  conflicts: Array<{
    slug: string;
    kind: VaultItemKind;
    currentSha256: string;
    currentVersion: number;
  }>;
}> {
  const now = new Date().toISOString();
  const results: Array<{ slug: string; kind: VaultItemKind; version: number; unchanged: boolean }> = [];
  const conflicts: Array<{
    slug: string;
    kind: VaultItemKind;
    currentSha256: string;
    currentVersion: number;
  }> = [];

  const prepared = await Promise.all(entries.map(prepareUpsert));
  const existingByIndex =
    prepared.length > 0
      ? await env.VAULT_DB.batch<VaultItemRow>(
          prepared.map((p) =>
            env.VAULT_DB.prepare("SELECT * FROM vault_items WHERE kind = ? AND slug = ?").bind(
              p.kind,
              p.cleanSlug,
            ),
          ),
        )
      : [];

  const toWrite: Array<{
    item: PreparedUpsert;
    existing: VaultItemRow | undefined;
    id: string;
    version: number;
  }> = [];

  for (let i = 0; i < prepared.length; i += 1) {
    const p = prepared[i]!;
    const existing = existingByIndex[i]?.results?.[0];

    if (existing && isUpsertConflict(existing, p, opts.force)) {
      conflicts.push({
        slug: p.cleanSlug,
        kind: p.kind,
        currentSha256: existing.sha256,
        currentVersion: existing.version,
      });
      continue;
    }
    if (existing && existing.sha256 === p.digest && existing.target_path === p.targetPath) {
      results.push({ slug: existing.slug, kind: existing.kind, version: existing.version, unchanged: true });
      continue;
    }

    const id = existing?.id ?? crypto.randomUUID();
    const version = existing ? existing.version + 1 : 1;
    toWrite.push({ item: p, existing, id, version });
    results.push({ slug: p.cleanSlug, kind: p.kind, version, unchanged: false });
  }

  if (toWrite.length > 0) {
    await Promise.all(
      toWrite.flatMap(({ item, version }) => [
        putR2Blob(env.VAULT_BUCKET, item),
        putVersionBlob(env.VAULT_BUCKET, item, version),
      ]),
    );
  }

  const syncSummary = `updated=${toWrite.length}, unchanged=${results.length - toWrite.length}, blocked=${opts.blockedCount ?? 0}, conflicts=${conflicts.length}`;
  const writeStmts = toWrite.flatMap(({ item, existing, id, version }) => [
    buildUpsertStatement(env.VAULT_DB, item, existing, id, version, opts.device, now),
    buildVersionStatement(env.VAULT_DB, item, version, opts.device, now),
  ]);
  writeStmts.push(
    env.VAULT_DB.prepare(
      "INSERT INTO sync_events (id, device, action, summary, created_at) VALUES (?, ?, ?, ?, ?)",
    ).bind(crypto.randomUUID(), opts.device, "push", syncSummary, now),
  );

  await env.VAULT_DB.batch(writeStmts);
  return { results, conflicts };
}

const R2_DELETE_CHUNK_SIZE = 1000;

/**
 * Deletes R2 objects in native batches of up to 1,000 keys so deleting large
 * version histories or multi-file projects stays within Cloudflare Free-tier limits.
 */
export async function deleteR2KeysBatch(bucket: R2Bucket, keys: string[]): Promise<void> {
  const unique = Array.from(new Set(keys.filter(Boolean)));
  if (unique.length === 0) return;
  if (unique.length === 1) {
    await bucket.delete(unique[0]!);
    return;
  }
  for (let i = 0; i < unique.length; i += R2_DELETE_CHUNK_SIZE) {
    await bucket.delete(unique.slice(i, i + R2_DELETE_CHUNK_SIZE));
  }
}

export async function deleteVaultItem(
  env: VaultEnv,
  kind: VaultItemKind,
  slug: string,
  audit?: AuditInput,
): Promise<boolean> {
  const cleanSlug = normalizeSlug(slug);
  const [itemRes, verRes] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("SELECT id, r2_key FROM vault_items WHERE kind = ? AND slug = ?").bind(
      kind,
      cleanSlug,
    ),
    env.VAULT_DB.prepare("SELECT r2_key FROM vault_versions WHERE kind = ? AND slug = ?").bind(
      kind,
      cleanSlug,
    ),
  ]);

  const existing = (itemRes?.results?.[0] ?? null) as { id: string; r2_key: string } | null;
  if (!existing) return false;

  const versionKeys = ((verRes?.results ?? []) as Array<{ r2_key: string }>).map((v) => v.r2_key);
  await deleteR2KeysBatch(env.VAULT_BUCKET, [existing.r2_key, ...versionKeys]);

  const deleteStmts: D1PreparedStatement[] = [
    env.VAULT_DB.prepare("DELETE FROM vault_items WHERE id = ?").bind(existing.id),
    env.VAULT_DB.prepare("DELETE FROM vault_versions WHERE kind = ? AND slug = ?").bind(
      kind,
      cleanSlug,
    ),
  ];
  if (audit) {
    deleteStmts.push(buildAuditStatement(env.VAULT_DB, audit));
  }
  await env.VAULT_DB.batch(deleteStmts);
  return true;
}

export async function listMemories(
  env: VaultEnv,
  opts: { category?: string; query?: string; limit?: number } = {},
): Promise<MemoryRecord[]> {
  const limit = clampLimit(opts.limit);

  if (opts.query?.trim() && isFtsAvailable(env.VAULT_DB)) {
    const ftsQuery = sanitizeFtsQuery(opts.query);
    if (ftsQuery) {
      try {
        const catClause = opts.category?.trim() ? "AND m.category = ?" : "";
        const binds: unknown[] = opts.category?.trim()
          ? [ftsQuery, opts.category.trim(), limit]
          : [ftsQuery, limit];
        const ftsRes = await env.VAULT_DB.prepare(
          `SELECT m.* FROM memories m
           JOIN memories_fts f ON f.mem_id = m.id
           WHERE memories_fts MATCH ? ${catClause}
           ORDER BY bm25(memories_fts) LIMIT ?`,
        )
          .bind(...binds)
          .all<MemoryRow>();
        if (ftsRes.results && ftsRes.results.length > 0) {
          return ftsRes.results.map(mapMemoryRow);
        }
      } catch {
        markFtsUnavailable(env.VAULT_DB);
      }
    }
  }

  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (opts.category && opts.category.trim()) {
    clauses.push("category = ?");
    binds.push(opts.category.trim());
  }
  if (opts.query && opts.query.trim()) {
    const like = `%${opts.query.trim()}%`;
    clauses.push("(content LIKE ? OR tags LIKE ? OR category LIKE ?)");
    binds.push(like, like, like);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  binds.push(limit);

  const result = await env.VAULT_DB.prepare(
    `SELECT * FROM memories ${where} ORDER BY importance DESC, updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<MemoryRow>();

  return (result.results ?? []).map(mapMemoryRow);
}

export async function createMemory(
  env: VaultEnv,
  input: {
    content: string;
    category?: string;
    tags?: string[];
    sourceAgent?: string;
    importance?: number;
    audit?: AuditInput;
  },
): Promise<MemoryRecord> {
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const category = input.category?.trim() || "habit";
  const tags = input.tags ?? [];
  const sourceAgent = input.sourceAgent?.trim() || "manual";
  const importance = Math.min(Math.max(Math.round(input.importance ?? 3), 1), 5);

  const insertStmt = env.VAULT_DB.prepare(
    `INSERT INTO memories (id, category, content, tags, source_agent, importance, updated_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  ).bind(id, category, input.content.trim(), JSON.stringify(tags), sourceAgent, importance, now, now);

  if (input.audit) {
    await env.VAULT_DB.batch([
      insertStmt,
      buildAuditStatement(
        env.VAULT_DB,
        { ...input.audit, resource: input.audit.resource || `memory/${id}` },
        now,
      ),
    ]);
  } else {
    await insertStmt.run();
  }

  return {
    id,
    category,
    content: input.content.trim(),
    tags,
    sourceAgent,
    importance,
    updatedAt: now,
    createdAt: now,
  };
}

export async function deleteMemory(env: VaultEnv, id: string): Promise<boolean> {
  const res = await env.VAULT_DB.prepare("DELETE FROM memories WHERE id = ?").bind(id).run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function listTasks(
  env: VaultEnv,
  opts: { status?: TaskStatus; project?: string; query?: string; limit?: number } = {},
): Promise<TaskRecord[]> {
  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (opts.status) {
    clauses.push("status = ?");
    binds.push(opts.status);
  }
  if (opts.project && opts.project.trim()) {
    clauses.push("project = ?");
    binds.push(opts.project.trim());
  }
  if (opts.query && opts.query.trim()) {
    const like = `%${opts.query.trim()}%`;
    clauses.push("(title LIKE ? OR notes LIKE ? OR project LIKE ? OR tags LIKE ?)");
    binds.push(like, like, like, like);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  binds.push(clampLimit(opts.limit));

  const result = await env.VAULT_DB.prepare(
    `SELECT * FROM tasks ${where} ORDER BY updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<TaskRow>();

  return (result.results ?? []).map(mapTaskRow);
}

export async function upsertTask(
  env: VaultEnv,
  input: {
    id?: string;
    title: string;
    status?: TaskStatus;
    notes?: string;
    project?: string;
    tags?: string[];
    sourceAgent?: string;
    audit?: AuditInput;
  },
): Promise<TaskRecord> {
  const validatedId = validateTaskId(input.id);
  const now = new Date().toISOString();
  const title = input.title.trim();
  const status: TaskStatus = input.status ?? "open";
  const notes = input.notes ?? "";
  const project = input.project?.trim() ?? "";
  const tags = input.tags ?? [];
  const sourceAgent = input.sourceAgent?.trim() || "manual";

  const existing = validatedId
    ? await env.VAULT_DB.prepare("SELECT * FROM tasks WHERE id = ?")
        .bind(validatedId)
        .first<TaskRow>()
    : null;

  const id = existing?.id ?? validatedId ?? crypto.randomUUID();
  const createdAt = existing?.created_at ?? now;

  const writeStmt = existing
    ? env.VAULT_DB.prepare(
        `UPDATE tasks SET title = ?, status = ?, notes = ?, project = ?, tags = ?, source_agent = ?, updated_at = ?
         WHERE id = ?`,
      ).bind(title, status, notes, project, JSON.stringify(tags), sourceAgent, now, id)
    : env.VAULT_DB.prepare(
        `INSERT INTO tasks (id, title, status, notes, project, tags, source_agent, updated_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(id, title, status, notes, project, JSON.stringify(tags), sourceAgent, now, createdAt);

  if (input.audit) {
    await env.VAULT_DB.batch([
      writeStmt,
      buildAuditStatement(
        env.VAULT_DB,
        { ...input.audit, resource: input.audit.resource || `task/${id}` },
        now,
      ),
    ]);
  } else {
    await writeStmt.run();
  }

  return {
    id,
    title,
    status,
    notes,
    project,
    tags,
    sourceAgent,
    updatedAt: now,
    createdAt,
  };
}

export async function deleteTask(env: VaultEnv, id: string): Promise<boolean> {
  const res = await env.VAULT_DB.prepare("DELETE FROM tasks WHERE id = ?").bind(id).run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function getVaultSummary(env: VaultEnv): Promise<{
  counts: {
    skills: number;
    rules: number;
    knowledge: number;
    memories: number;
    tasks: number;
    projects: number;
    contexts: number;
  };
  recentSyncs: SyncEventRecord[];
}> {
  const [itemCounts, memCount, taskCount, projCount, ctxCount, syncRows] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("SELECT kind, COUNT(*) as count FROM vault_items GROUP BY kind"),
    env.VAULT_DB.prepare("SELECT COUNT(*) as count FROM memories"),
    env.VAULT_DB.prepare("SELECT COUNT(*) as count FROM tasks"),
    env.VAULT_DB.prepare("SELECT COUNT(*) as count FROM projects"),
    env.VAULT_DB.prepare("SELECT COUNT(*) as count FROM contexts"),
    env.VAULT_DB.prepare("SELECT * FROM sync_events ORDER BY created_at DESC LIMIT 10"),
  ]);

  const byKind: Record<VaultItemKind, number> = { skill: 0, rule: 0, knowledge: 0 };
  for (const row of (itemCounts?.results ?? []) as Array<{ kind: VaultItemKind; count: number }>) {
    if (row.kind in byKind) {
      byKind[row.kind] = Number(row.count);
    }
  }

  const memTotal = ((memCount?.results?.[0] as { count: number } | undefined)?.count ?? 0);
  const taskTotal = ((taskCount?.results?.[0] as { count: number } | undefined)?.count ?? 0);
  const projTotal = ((projCount?.results?.[0] as { count: number } | undefined)?.count ?? 0);
  const ctxTotal = ((ctxCount?.results?.[0] as { count: number } | undefined)?.count ?? 0);

  return {
    counts: {
      skills: byKind.skill,
      rules: byKind.rule,
      knowledge: byKind.knowledge,
      memories: Number(memTotal),
      tasks: Number(taskTotal),
      projects: Number(projTotal),
      contexts: Number(ctxTotal),
    },
    recentSyncs: ((syncRows?.results ?? []) as SyncEventRow[]).map((r) => ({
      id: r.id,
      device: r.device,
      action: r.action,
      summary: r.summary,
      createdAt: r.created_at,
    })),
  };
}
