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

export interface VaultAiBinding {
  run(model: string, input: Record<string, unknown>): Promise<unknown>;
}

export interface VaultEnv {
  VAULT_DB: D1Database;
  VAULT_BUCKET: R2Bucket;
  VAULT_API_KEY?: string;
  VAULT_NAME?: string;
  AI?: VaultAiBinding;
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

export interface AuditInput {
  actor: string;
  action: string;
  resource: string;
  detail?: string;
}

export interface VaultItemRow {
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

export interface MemoryRow {
  id: string;
  category: string;
  content: string;
  tags: string;
  source_agent: string;
  importance: number;
  updated_at: string;
  created_at: string;
}

export interface TaskRow {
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

export interface SyncEventRow {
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

export function sanitizeFtsQuery(raw: string): string {
  const tokens = raw.trim().match(/[A-Za-z0-9_\u4e00-\u9fff]+/g);
  if (!tokens || tokens.length === 0) return "";
  return tokens.map((t) => `"${t}"`).join(" ");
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
