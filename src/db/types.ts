export type VaultItemKind = "skill" | "rule" | "knowledge";
export type TaskStatus = "open" | "in_progress" | "done" | "cancelled";

export const GOVERNANCE_STATUSES = [
  "active",
  "pending_verification",
  "outdated",
  "archived",
] as const;
export type GovernanceStatus = (typeof GOVERNANCE_STATUSES)[number];
export type ScopeStatus =
  | "matched_project"
  | "global"
  | "project_context_unknown"
  | "cross_project_analogy";
export type FeedbackOutcome = "used" | "rejected" | "outdated";

export interface GovernanceMeta {
  scopeStatus: ScopeStatus;
  canAuthorizeAction: boolean;
  referenceOnly: boolean;
  analogyOnly: boolean;
}
export type GovernanceSafetyMeta = GovernanceMeta;

export interface MarkdownSectionMeta {
  sectionId: string;
  level: number;
  heading: string;
  startLine: number;
  endLine: number;
  byteStart: number;
  byteEnd: number;
  byteLength: number;
}

export interface MarkdownOutlineResult {
  encrypted: boolean;
  totalBytes: number;
  totalLines: number;
  sha256?: string;
  sections: MarkdownSectionMeta[];
}

export interface MarkdownSectionResult {
  sectionId: string;
  level: number;
  heading: string;
  startLine: number;
  endLine: number;
  offset: number;
  byteLength: number;
  totalSectionBytes: number;
  truncated: boolean;
  hasMore: boolean;
  nextOffset: number | null;
  content: string;
}

export type ReconcileRecommendation = "create_new" | "update_existing" | "review_conflict";
export type ReconcileReason =
  | "no_overlap"
  | "related_context"
  | "high_overlap"
  | "conflicting_directive"
  | "supersede_cue"
  | "multiple_active_overlaps";

export interface ReconcileCandidate extends GovernanceMeta {
  kind: "memory" | "context";
  id: string;
  slug?: string;
  title?: string;
  snippet: string;
  status: GovernanceStatus;
  project: string;
  score: number;
  conflictCue: boolean;
}

export interface ReconcileResult {
  recommendation: ReconcileRecommendation;
  reason: ReconcileReason;
  candidates: ReconcileCandidate[];
}

export interface GovernanceStatusCounts {
  active: number;
  pending_verification: number;
  outdated: number;
  archived: number;
}

export interface InsightsGovernanceSummary {
  memoriesByStatus: GovernanceStatusCounts;
  contextsByStatus: GovernanceStatusCounts;
  feedback: {
    totalUsed: number;
    totalRejected: number;
    adoptionRate: number | null;
  };
}

export function isKind(value: unknown): value is VaultItemKind {
  return value === "skill" || value === "rule" || value === "knowledge";
}

export function isTaskStatus(value: unknown): value is TaskStatus {
  return value === "open" || value === "in_progress" || value === "done" || value === "cancelled";
}

export function isValidGovernanceStatus(value: unknown): value is GovernanceStatus {
  return (
    value === "active" ||
    value === "pending_verification" ||
    value === "outdated" ||
    value === "archived"
  );
}
export const isGovernanceStatus = isValidGovernanceStatus;

export function isFeedbackOutcome(value: unknown): value is FeedbackOutcome {
  return value === "used" || value === "rejected" || value === "outdated";
}

/**
 * Single source of truth for v5 recall authorization safety metadata (96-cell truth table).
 * `canAuthorizeAction` is true IFF `status === "active"` AND `scopeStatus ∈ {"global", "matched_project"}`.
 */
export function computeGovernanceMeta(
  status: GovernanceStatus,
  recordProject?: string | null,
  currentProject?: string | null,
): GovernanceMeta {
  const recP = (recordProject ?? "").trim() || null;
  const curP = (currentProject ?? "").trim() || null;
  const scopeStatus: ScopeStatus =
    recP === null
      ? "global"
      : curP === null
        ? "project_context_unknown"
        : recP === curP
          ? "matched_project"
          : "cross_project_analogy";
  const analogyOnly = scopeStatus === "cross_project_analogy";
  const canAuthorizeAction =
    status === "active" && (scopeStatus === "global" || scopeStatus === "matched_project");
  return { scopeStatus, canAuthorizeAction, referenceOnly: !canAuthorizeAction, analogyOnly };
}

export function governancePriorityRank(
  status: GovernanceStatus,
  scopeStatus: ScopeStatus,
): number {
  if (status === "outdated" || status === "archived") return 4;
  if (status === "active" && scopeStatus === "matched_project") return 0;
  if (status === "active" && scopeStatus === "global") return 1;
  if (status === "pending_verification" && scopeStatus !== "cross_project_analogy") return 2;
  return 3;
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
const VALID_OPT_SLUG = /^[a-zA-Z0-9._-]{1,64}$/;

export function assertGovernanceStatus(value: unknown, field = "status"): GovernanceStatus {
  if (!isValidGovernanceStatus(value)) {
    throw new VaultInputError(
      `Invalid ${field}: expected one of ${GOVERNANCE_STATUSES.join(", ")}`,
    );
  }
  return value;
}

export function validateOptionalSlug(raw: unknown, field = "projectSlug"): string {
  if (raw === undefined || raw === null || raw === "") return "";
  if (typeof raw !== "string") {
    throw new VaultInputError(`Invalid ${field}: expected string`);
  }
  const slug = raw.trim();
  if (!slug) return "";
  if (slug === "." || slug === ".." || !VALID_OPT_SLUG.test(slug)) {
    throw new VaultInputError(
      `Invalid ${field}: must match /^[a-zA-Z0-9._-]{1,64}$/ and cannot be '.' or '..'`,
    );
  }
  return slug;
}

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
  status?: GovernanceStatus;
  projectSlug?: string;
  verifiedAt?: string;
  supersededBy?: string;
  useCount?: number;
  rejectCount?: number;
  lastUsedAt?: string;
  scopeStatus?: ScopeStatus;
  canAuthorizeAction?: boolean;
  referenceOnly?: boolean;
  analogyOnly?: boolean;
  updatedAt: string;
  createdAt: string;
}

export interface ContextMeta {
  id: string;
  slug: string;
  title: string;
  summary: string;
  project: string;
  sourceAgent: string;
  tags: string[];
  sha256: string;
  sizeBytes: number;
  r2Key: string;
  preview: string;
  version: number;
  shared: boolean;
  status?: GovernanceStatus;
  verifiedAt?: string;
  supersededBy?: string;
  useCount?: number;
  rejectCount?: number;
  lastUsedAt?: string;
  scopeStatus?: ScopeStatus;
  canAuthorizeAction?: boolean;
  referenceOnly?: boolean;
  analogyOnly?: boolean;
  updatedAt: string;
  createdAt: string;
}

export interface InsightsResponse {
  governance?: InsightsGovernanceSummary;
  [key: string]: unknown;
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
  status?: GovernanceStatus;
  project_slug?: string;
  verified_at?: string;
  superseded_by?: string;
  use_count?: number;
  reject_count?: number;
  last_used_at?: string;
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
    status: isValidGovernanceStatus(row.status) ? row.status : "active",
    projectSlug: row.project_slug ?? "",
    verifiedAt: row.verified_at ?? "",
    supersededBy: row.superseded_by ?? "",
    useCount: Number(row.use_count ?? 0),
    rejectCount: Number(row.reject_count ?? 0),
    lastUsedAt: row.last_used_at ?? "",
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
