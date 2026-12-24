import { sha256Hex } from "./auth";

export type VaultItemKind = "skill" | "rule" | "knowledge";
export type TaskStatus = "open" | "in_progress" | "done" | "cancelled";

export function isKind(value: unknown): value is VaultItemKind {
  return value === "skill" || value === "rule" || value === "knowledge";
}

export function isTaskStatus(value: unknown): value is TaskStatus {
  return value === "open" || value === "in_progress" || value === "done" || value === "cancelled";
}

function clampLimit(limit?: number): number {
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
] as const;

const schemaReady = new WeakMap<D1Database, Promise<void>>();

/**
 * Idempotently bootstraps D1 tables and indexes once per D1Database instance,
 * enabling zero-config "Deploy to Cloudflare" deployments without manual migrations.
 */
export function ensureSchema(db: D1Database): Promise<void> {
  let ready = schemaReady.get(db);
  if (!ready) {
    ready = db
      .batch(SCHEMA_STATEMENTS.map((sql) => db.prepare(sql)))
      .then(() => undefined)
      .catch((err) => {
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

function parseTags(raw: string): string[] {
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

function mapItemRow(row: VaultItemRow): VaultItemMeta {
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

function mapMemoryRow(row: MemoryRow): MemoryRecord {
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

function mapTaskRow(row: TaskRow): TaskRecord {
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

export async function listVaultItems(
  env: VaultEnv,
  opts: { kind?: VaultItemKind; query?: string; limit?: number; compact?: boolean } = {},
): Promise<VaultItemMeta[]> {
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
  binds.push(clampLimit(opts.limit));
  const cols = opts.compact ? COMPACT_ITEM_COLUMNS : "*";

  const result = await env.VAULT_DB.prepare(
    `SELECT ${cols} FROM vault_items ${where} ORDER BY updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<VaultItemRow>();

  return (result.results ?? []).map(mapItemRow);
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

  const items = await Promise.all(
    found.map(async (row) => {
      const obj = await env.VAULT_BUCKET.get(row.r2_key);
      if (!obj) {
        throw new VaultStorageError(
          `Missing blob in R2 for ${row.kind}/${row.slug} (${row.r2_key})`,
        );
      }
      return { ...mapItemRow(row), content: await obj.text() };
    }),
  );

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

  if (!row) return null;
  const obj = await env.VAULT_BUCKET.get(row.r2_key);
  if (!obj) {
    throw new VaultStorageError(
      `Missing blob in R2 for ${kind}/${cleanSlug} (${row.r2_key})`,
    );
  }
  const content = await obj.text();

  return {
    ...mapItemRow(row),
    content,
  };
}

export async function upsertVaultItem(
  env: VaultEnv,
  input: {
    kind: VaultItemKind;
    slug: string;
    title?: string;
    content: string;
    targetPath?: string;
    tags?: string[];
    sourceDevice?: string;
    expectedSha256?: string;
    force?: boolean;
  },
): Promise<{ item: VaultItemMeta; unchanged: boolean }> {
  const cleanSlug = normalizeSlug(input.slug);
  if (!cleanSlug) {
    throw new VaultInputError("slug is required");
  }

  const now = new Date().toISOString();
  const digest = await sha256Hex(input.content);
  const sizeBytes = new TextEncoder().encode(input.content).byteLength;
  const r2Key = `${input.kind}/${cleanSlug}`;
  const preview = input.content.slice(0, 600);
  const tagsJson = JSON.stringify(input.tags ?? []);
  const title = input.title?.trim() || cleanSlug;
  const targetPath = validateTargetPath(input.targetPath);
  const sourceDevice = input.sourceDevice?.trim() || "web";

  const existing = await env.VAULT_DB.prepare(
    "SELECT * FROM vault_items WHERE kind = ? AND slug = ?",
  )
    .bind(input.kind, cleanSlug)
    .first<VaultItemRow>();

  if (
    existing &&
    !input.force &&
    input.expectedSha256 !== undefined &&
    existing.sha256 !== input.expectedSha256 &&
    existing.sha256 !== digest
  ) {
    throw new VaultConflictError(
      input.kind,
      cleanSlug,
      existing.sha256,
      existing.version,
    );
  }

  if (existing && existing.sha256 === digest && existing.target_path === targetPath) {
    return { item: mapItemRow(existing), unchanged: true };
  }

  await env.VAULT_BUCKET.put(r2Key, input.content, {
    httpMetadata: { contentType: "text/markdown; charset=utf-8" },
    customMetadata: {
      kind: input.kind,
      slug: cleanSlug,
      sha256: digest,
    },
  });

  const id = existing?.id ?? crypto.randomUUID();
  const version = existing ? existing.version + 1 : 1;
  const createdAt = existing?.created_at ?? now;

  if (existing) {
    await env.VAULT_DB.prepare(
      `UPDATE vault_items
       SET title = ?, target_path = ?, tags = ?, sha256 = ?, size_bytes = ?,
           r2_key = ?, preview = ?, source_device = ?, version = ?, updated_at = ?
       WHERE id = ?`,
    )
      .bind(
        title,
        targetPath,
        tagsJson,
        digest,
        sizeBytes,
        r2Key,
        preview,
        sourceDevice,
        version,
        now,
        id,
      )
      .run();
  } else {
    await env.VAULT_DB.prepare(
      `INSERT INTO vault_items (
        id, kind, slug, title, target_path, tags, sha256, size_bytes,
        r2_key, preview, source_device, version, updated_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
    )
      .bind(
        id,
        input.kind,
        cleanSlug,
        title,
        targetPath,
        tagsJson,
        digest,
        sizeBytes,
        r2Key,
        preview,
        sourceDevice,
        now,
        createdAt,
      )
      .run();
  }

  return {
    item: {
      id,
      kind: input.kind,
      slug: cleanSlug,
      title,
      targetPath,
      tags: input.tags ?? [],
      sha256: digest,
      sizeBytes,
      r2Key,
      preview,
      sourceDevice,
      version,
      updatedAt: now,
      createdAt,
    },
    unchanged: false,
  };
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
  const encoder = new TextEncoder();
  const results: Array<{ slug: string; kind: VaultItemKind; version: number; unchanged: boolean }> = [];
  const conflicts: Array<{
    slug: string;
    kind: VaultItemKind;
    currentSha256: string;
    currentVersion: number;
  }> = [];

  const prepared = await Promise.all(
    entries.map(async (entry) => {
      const cleanSlug = normalizeSlug(entry.slug);
      if (!cleanSlug) throw new VaultInputError("slug is required");
      const targetPath = validateTargetPath(entry.targetPath);
      const digest = await sha256Hex(entry.content);
      return {
        kind: entry.kind,
        cleanSlug,
        title: entry.title?.trim() || cleanSlug,
        content: entry.content,
        targetPath,
        tagsJson: JSON.stringify(entry.tags ?? []),
        digest,
        sizeBytes: encoder.encode(entry.content).byteLength,
        r2Key: `${entry.kind}/${cleanSlug}`,
        preview: entry.content.slice(0, 600),
        expectedSha256: entry.expectedSha256,
      };
    }),
  );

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
    item: (typeof prepared)[number];
    existing: VaultItemRow | undefined;
    id: string;
    version: number;
  }> = [];

  for (let i = 0; i < prepared.length; i += 1) {
    const p = prepared[i]!;
    const existing = existingByIndex[i]?.results?.[0];

    if (
      existing &&
      !opts.force &&
      p.expectedSha256 !== undefined &&
      existing.sha256 !== p.expectedSha256 &&
      existing.sha256 !== p.digest
    ) {
      conflicts.push({
        slug: p.cleanSlug,
        kind: p.kind,
        currentSha256: existing.sha256,
        currentVersion: existing.version,
      });
      continue;
    }

    if (existing && existing.sha256 === p.digest && existing.target_path === p.targetPath) {
      results.push({
        slug: existing.slug,
        kind: existing.kind,
        version: existing.version,
        unchanged: true,
      });
      continue;
    }

    const id = existing?.id ?? crypto.randomUUID();
    const version = existing ? existing.version + 1 : 1;
    toWrite.push({ item: p, existing, id, version });
    results.push({
      slug: p.cleanSlug,
      kind: p.kind,
      version,
      unchanged: false,
    });
  }

  if (toWrite.length > 0) {
    await Promise.all(
      toWrite.map(({ item }) =>
        env.VAULT_BUCKET.put(item.r2Key, item.content, {
          httpMetadata: { contentType: "text/markdown; charset=utf-8" },
          customMetadata: {
            kind: item.kind,
            slug: item.cleanSlug,
            sha256: item.digest,
          },
        }),
      ),
    );
  }

  const updatedCount = toWrite.length;
  const unchangedCount = results.length - updatedCount;
  const syncSummary = `updated=${updatedCount}, unchanged=${unchangedCount}, blocked=${opts.blockedCount ?? 0}, conflicts=${conflicts.length}`;

  const writeStmts: D1PreparedStatement[] = toWrite.map(({ item, existing, id, version }) =>
    existing
      ? env.VAULT_DB.prepare(
          `UPDATE vault_items
           SET title = ?, target_path = ?, tags = ?, sha256 = ?, size_bytes = ?,
               r2_key = ?, preview = ?, source_device = ?, version = ?, updated_at = ?
           WHERE id = ?`,
        ).bind(
          item.title,
          item.targetPath,
          item.tagsJson,
          item.digest,
          item.sizeBytes,
          item.r2Key,
          item.preview,
          opts.device,
          version,
          now,
          id,
        )
      : env.VAULT_DB.prepare(
          `INSERT INTO vault_items (
            id, kind, slug, title, target_path, tags, sha256, size_bytes,
            r2_key, preview, source_device, version, updated_at, created_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
        ).bind(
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
          opts.device,
          now,
          now,
        ),
  );

  writeStmts.push(
    env.VAULT_DB.prepare(
      "INSERT INTO sync_events (id, device, action, summary, created_at) VALUES (?, ?, ?, ?, ?)",
    ).bind(crypto.randomUUID(), opts.device, "push", syncSummary, now),
  );

  await env.VAULT_DB.batch(writeStmts);

  return { results, conflicts };
}

export async function deleteVaultItem(
  env: VaultEnv,
  kind: VaultItemKind,
  slug: string,
): Promise<boolean> {
  const cleanSlug = normalizeSlug(slug);
  const existing = await env.VAULT_DB.prepare(
    "SELECT id, r2_key FROM vault_items WHERE kind = ? AND slug = ?",
  )
    .bind(kind, cleanSlug)
    .first<{ id: string; r2_key: string }>();

  if (!existing) return false;
  await Promise.all([
    env.VAULT_BUCKET.delete(existing.r2_key),
    env.VAULT_DB.prepare("DELETE FROM vault_items WHERE id = ?").bind(existing.id).run(),
  ]);
  return true;
}

export async function listMemories(
  env: VaultEnv,
  opts: { category?: string; query?: string; limit?: number } = {},
): Promise<MemoryRecord[]> {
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
  binds.push(clampLimit(opts.limit));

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
  },
): Promise<MemoryRecord> {
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  const category = input.category?.trim() || "habit";
  const tags = input.tags ?? [];
  const sourceAgent = input.sourceAgent?.trim() || "manual";
  const importance = Math.min(Math.max(Math.round(input.importance ?? 3), 1), 5);

  await env.VAULT_DB.prepare(
    `INSERT INTO memories (id, category, content, tags, source_agent, importance, updated_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(id, category, input.content.trim(), JSON.stringify(tags), sourceAgent, importance, now, now)
    .run();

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

  if (existing) {
    await env.VAULT_DB.prepare(
      `UPDATE tasks SET title = ?, status = ?, notes = ?, project = ?, tags = ?, source_agent = ?, updated_at = ?
       WHERE id = ?`,
    )
      .bind(title, status, notes, project, JSON.stringify(tags), sourceAgent, now, id)
      .run();
  } else {
    await env.VAULT_DB.prepare(
      `INSERT INTO tasks (id, title, status, notes, project, tags, source_agent, updated_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(id, title, status, notes, project, JSON.stringify(tags), sourceAgent, now, createdAt)
      .run();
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

export async function recordSyncEvent(
  env: VaultEnv,
  device: string,
  action: string,
  summary: string,
): Promise<void> {
  await env.VAULT_DB.prepare(
    "INSERT INTO sync_events (id, device, action, summary, created_at) VALUES (?, ?, ?, ?, ?)",
  )
    .bind(crypto.randomUUID(), device, action, summary, new Date().toISOString())
    .run();
}

export async function getVaultSummary(env: VaultEnv): Promise<{
  counts: {
    skills: number;
    rules: number;
    knowledge: number;
    memories: number;
    tasks: number;
  };
  recentSyncs: SyncEventRecord[];
}> {
  const [itemCounts, memCount, taskCount, syncRows] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("SELECT kind, COUNT(*) as count FROM vault_items GROUP BY kind"),
    env.VAULT_DB.prepare("SELECT COUNT(*) as count FROM memories"),
    env.VAULT_DB.prepare("SELECT COUNT(*) as count FROM tasks"),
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

  return {
    counts: {
      skills: byKind.skill,
      rules: byKind.rule,
      knowledge: byKind.knowledge,
      memories: Number(memTotal),
      tasks: Number(taskTotal),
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
