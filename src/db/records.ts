import { assertNoSecrets } from "../redaction";
import { buildReconcileQuery, evaluateReconcileCandidates, type ReconcileInput } from "../reconcile";
import {
  applyOptionalAiRerank,
  buildMultiTermLikeClause,
  hybridCandidateLimit,
  planHybridSearch,
  rankHybridCandidates,
} from "../search";
import { isFtsAvailable, markFtsUnavailable } from "./schema";
import {
  type AuditInput,
  type FeedbackOutcome,
  type GovernanceStatus,
  type MemoryRecord,
  type MemoryRow,
  type ReconcileResult,
  type ScopeStatus,
  type SyncEventRecord,
  type SyncEventRow,
  type TaskRecord,
  type TaskRow,
  type TaskStatus,
  type VaultEnv,
  type VaultItemKind,
  VaultInputError,
  assertGovernanceStatus,
  buildAuditStatement,
  clampLimit,
  computeGovernanceMeta,
  governancePriorityRank,
  isFeedbackOutcome,
  isValidGovernanceStatus,
  mapMemoryRow,
  mapTaskRow,
  validateOptionalSlug,
  validateTaskId,
} from "./types";

const MAX_REC = 65_536;
const FB_ID_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const enc = new TextEncoder();

export interface GovQueryOpts {
  project?: string;
  status?: string;
  includeInactive?: boolean;
  includeCrossProject?: boolean;
  limit?: number;
}

export const parseGovQuery = (o: GovQueryOpts) => ({
  limit: clampLimit(o.limit),
  statusFilter: o.status ? assertGovernanceStatus(o.status, "status") : undefined,
  curProj: validateOptionalSlug(o.project, "project"),
  incInactive: Boolean(o.includeInactive),
  incCross: Boolean(o.includeCrossProject),
});

export const passGovStatus = (st: GovernanceStatus, sf: GovernanceStatus | undefined, inc: boolean) =>
  sf ? st === sf : inc || st === "active" || st === "pending_verification";

export const pushStatusSql = (
  clauses: string[],
  binds: unknown[],
  sf: GovernanceStatus | undefined,
  inc: boolean,
  alias = "",
): void => {
  const col = alias ? `${alias}.status` : "status";
  if (sf) { clauses.push(`${col} = ?`); binds.push(sf); }
  else if (!inc) clauses.push(`${col} IN ('active', 'pending_verification')`);
};

export const govRank = (x: { status?: GovernanceStatus; scopeStatus?: ScopeStatus }) =>
  governancePriorityRank(x.status ?? "active", x.scopeStatus ?? "global");

export const runHybridList = async <TRow, TItem extends { status?: GovernanceStatus; scopeStatus?: ScopeStatus; updatedAt: string }>(
  env: VaultEnv,
  query: string,
  maxLike: number,
  limit: number,
  table: "memories" | "contexts",
  alias: string,
  ftsTable: string,
  ftsIdCol: string,
  likeCols: string[],
  orderBy: string,
  baseFilters: (clauses: string[], binds: unknown[], alias?: string) => void,
  postFilters: (clauses: string[], binds: unknown[], alias?: string) => void,
  filterMap: (rows: TRow[]) => TItem[],
  toCand: (x: TItem, idx: number, fromFts: boolean) => {
    item: TItem; primary: string; mid: string; body: string; updatedAt: string; stableKey: string; ftsRankIndex?: number;
  },
): Promise<TItem[]> => {
  const plan = planHybridSearch(query, maxLike);
  const candLim = hybridCandidateLimit(limit);
  const rank = async (rows: TRow[], fromFts: boolean): Promise<TItem[]> => {
    const scored = rankHybridCandidates(plan, filterMap(rows).map((x, i) => toCand(x, i, fromFts)));
    scored.sort((a, b) => b.score - a.score || govRank(a.item) - govRank(b.item) || b.updatedAt.localeCompare(a.updatedAt) || a.stableKey.localeCompare(b.stableKey));
    return applyOptionalAiRerank(env, plan.raw, scored, limit);
  };

  if (!plan.preferLike && plan.ftsQuery && isFtsAvailable(env.VAULT_DB)) {
    try {
      const extra: string[] = [], binds: unknown[] = [plan.ftsQuery];
      baseFilters(extra, binds, alias);
      postFilters(extra, binds, alias);
      binds.push(candLim);
      const r = await env.VAULT_DB.prepare(
        `SELECT ${alias}.* FROM ${table} ${alias} JOIN ${ftsTable} f ON f.${ftsIdCol} = ${alias}.id WHERE ${ftsTable} MATCH ? ${extra.length ? `AND ${extra.join(" AND ")}` : ""} ORDER BY bm25(${ftsTable}) LIMIT ?`,
      ).bind(...binds).all<TRow>();
      if (r.results?.length) {
        const ranked = await rank(r.results, true);
        if (ranked.length) return ranked;
      }
    } catch {
      markFtsUnavailable(env.VAULT_DB);
    }
  }

  const clauses: string[] = [], binds: unknown[] = [];
  baseFilters(clauses, binds);
  const like = buildMultiTermLikeClause(likeCols, plan.likeTerms);
  clauses.push(like.sql);
  binds.push(...like.binds);
  postFilters(clauses, binds);
  binds.push(candLim);
  const r = await env.VAULT_DB.prepare(
    `SELECT * FROM ${table} WHERE ${clauses.join(" AND ")} ORDER BY ${orderBy} LIMIT ?`,
  ).bind(...binds).all<TRow>();
  return rank(r.results ?? [], false);
};

export const runReconcileQuery = async <T>(
  db: D1Database,
  table: "memories" | "contexts",
  projCol: "project_slug" | "project",
  likeCols: string[],
  input: ReconcileInput,
  maxLike: number,
): Promise<{ project: string; rows: T[] }> => {
  if (typeof input.content !== "string" || !input.content.trim()) throw new VaultInputError("content is required");
  if (enc.encode(input.content).byteLength > MAX_REC) throw new VaultInputError("Reconcile content exceeds 64 KiB limit");
  const project = validateOptionalSlug(input.project, "project");
  const plan = buildReconcileQuery(input, maxLike);
  const clauses = ["status IN ('active', 'pending_verification')"], binds: unknown[] = [];
  if (project) { clauses.push(`(${projCol} = '' OR ${projCol} = ?)`); binds.push(project); }
  if (plan.likeTerms.length) {
    const like = buildMultiTermLikeClause(likeCols, plan.likeTerms);
    clauses.push(like.sql);
    binds.push(...like.binds);
  }
  binds.push(40);
  const res = await db.prepare(`SELECT * FROM ${table} WHERE ${clauses.join(" AND ")} ORDER BY updated_at DESC LIMIT ?`).bind(...binds).all<T>();
  return { project, rows: res.results ?? [] };
};

const annotateMemory = (row: MemoryRow, curProj: string | null): MemoryRecord => {
  const m = mapMemoryRow(row);
  return { ...m, ...computeGovernanceMeta(m.status ?? "active", m.projectSlug ?? "", curProj) };
};

export async function listMemories(
  env: VaultEnv,
  opts: GovQueryOpts & { category?: string; query?: string } = {},
): Promise<MemoryRecord[]> {
  const { limit, statusFilter, curProj, incInactive, incCross } = parseGovQuery(opts);
  const cat = opts.category?.trim() || "";
  const filterMap = (rows: MemoryRow[]) =>
    rows
      .map((r) => annotateMemory(r, curProj || null))
      .filter((m) => passGovStatus(m.status ?? "active", statusFilter, incInactive) && (!curProj || incCross || !m.projectSlug || m.projectSlug === curProj));
  const baseFilters = (c: string[], b: unknown[], a = "") => {
    if (cat) { c.push(`${a ? `${a}.` : ""}category = ?`); b.push(cat); }
  };
  const postFilters = (c: string[], b: unknown[], a = "") => {
    pushStatusSql(c, b, statusFilter, incInactive, a);
    if (curProj && !incCross) { const col = a ? `${a}.project_slug` : "project_slug"; c.push(`(${col} = '' OR ${col} = ?)`); b.push(curProj); }
  };

  if (!opts.query?.trim()) {
    const c: string[] = [], b: unknown[] = [];
    baseFilters(c, b); postFilters(c, b); b.push(limit);
    const r = await env.VAULT_DB.prepare(`SELECT * FROM memories ${c.length ? `WHERE ${c.join(" AND ")}` : ""} ORDER BY importance DESC, updated_at DESC LIMIT ?`).bind(...b).all<MemoryRow>();
    return filterMap(r.results ?? []).sort((a, b2) => govRank(a) - govRank(b2) || b2.importance - a.importance || b2.updatedAt.localeCompare(a.updatedAt) || a.id.localeCompare(b2.id)).slice(0, limit);
  }
  return runHybridList<MemoryRow, MemoryRecord>(
    env, opts.query, 8, limit, "memories", "m", "memories_fts", "mem_id", ["content", "tags", "category"],
    "importance DESC, updated_at DESC", baseFilters, postFilters, filterMap,
    (x, i, f) => ({ item: x, primary: x.category, mid: x.tags.join(" "), body: x.content, updatedAt: x.updatedAt, stableKey: x.id, ftsRankIndex: f ? i : undefined }),
  );
}

export async function createMemory(
  env: VaultEnv,
  input: { content: string; category?: string; tags?: string[]; sourceAgent?: string; importance?: number; projectSlug?: string; status?: GovernanceStatus; supersededBy?: string; audit?: AuditInput },
): Promise<MemoryRecord> {
  const id = crypto.randomUUID(), now = new Date().toISOString();
  const category = input.category?.trim() || "habit", tags = input.tags ?? [], sourceAgent = input.sourceAgent?.trim() || "manual";
  const importance = Math.min(Math.max(Math.round(input.importance ?? 3), 1), 5);
  const status = input.status !== undefined ? assertGovernanceStatus(input.status, "status") : "active";
  const projectSlug = validateOptionalSlug(input.projectSlug, "projectSlug");
  const supersededBy = validateOptionalSlug(input.supersededBy, "supersededBy");
  const verifiedAt = status === "active" ? now : "", content = input.content.trim();
  const ins = env.VAULT_DB.prepare(
    "INSERT INTO memories (id, category, content, tags, source_agent, importance, updated_at, created_at, status, project_slug, verified_at, superseded_by, use_count, reject_count, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, '')",
  ).bind(id, category, content, JSON.stringify(tags), sourceAgent, importance, now, now, status, projectSlug, verifiedAt, supersededBy);
  if (input.audit) await env.VAULT_DB.batch([ins, buildAuditStatement(env.VAULT_DB, { ...input.audit, resource: input.audit.resource || `memory/${id}` }, now)]);
  else await ins.run();
  return annotateMemory({ id, category, content, tags: JSON.stringify(tags), source_agent: sourceAgent, importance, status, project_slug: projectSlug, verified_at: verifiedAt, superseded_by: supersededBy, use_count: 0, reject_count: 0, last_used_at: "", updated_at: now, created_at: now }, projectSlug || null);
}

export const resolveGovPatch = (
  prevRaw: GovernanceStatus | undefined,
  prevVer: string | undefined,
  prevSup: string | undefined,
  patch: { status?: unknown; supersededBy?: unknown; verify?: unknown },
  selfIds: readonly string[],
  now: string,
) => {
  if (patch.verify !== undefined && typeof patch.verify !== "boolean") throw new VaultInputError("Invalid verify");
  const prev: GovernanceStatus = isValidGovernanceStatus(prevRaw) ? prevRaw : "active";
  let next: GovernanceStatus = patch.status !== undefined ? assertGovernanceStatus(patch.status, "status") : prev;
  if (patch.verify === true) {
    if (patch.status !== undefined && next !== "active") throw new VaultInputError("verify incompatible with status");
    if (patch.status === undefined) {
      if (prev !== "pending_verification" && prev !== "active") throw new VaultInputError("Cannot verify inactive record");
      next = "active";
    }
  }
  const supersededBy = patch.supersededBy !== undefined ? validateOptionalSlug(patch.supersededBy, "supersededBy") : (prevSup ?? "");
  if (supersededBy && selfIds.includes(supersededBy)) throw new VaultInputError("Self-supersede forbidden");
  return { prev, next, verifiedAt: (next === "active" && prev !== "active") || patch.verify === true ? now : (prevVer ?? ""), supersededBy };
}

export async function patchMemory(
  env: VaultEnv,
  id: string,
  patch: { status?: unknown; projectSlug?: unknown; supersededBy?: unknown; content?: unknown; category?: unknown; tags?: unknown; importance?: unknown; verify?: unknown; allowSecrets?: boolean },
  audit: AuditInput,
): Promise<MemoryRecord | null> {
  const { status, projectSlug, supersededBy, content, category, tags, importance, verify } = patch;
  if ([status, projectSlug, supersededBy, content, category, tags, importance, verify].every((v) => v === undefined)) throw new VaultInputError("At least one patch field is required");
  const existing = await env.VAULT_DB.prepare("SELECT * FROM memories WHERE id = ?").bind(id).first<MemoryRow>();
  if (!existing) return null;
  const now = new Date().toISOString();
  const gov = resolveGovPatch(existing.status, existing.verified_at, existing.superseded_by, { status, supersededBy, verify }, [existing.id], now);
  const nextProj = projectSlug !== undefined ? validateOptionalSlug(projectSlug, "projectSlug") : (existing.project_slug ?? "");
  let nextContent = existing.content, nextCat = existing.category, nextTags = existing.tags, nextImp = existing.importance;
  if (content !== undefined) {
    if (typeof content !== "string" || !content.trim()) throw new VaultInputError("Invalid content");
    nextContent = content.trim();
    assertNoSecrets(nextContent, Boolean(patch.allowSecrets), "Save blocked: secret patterns detected");
  }
  if (category !== undefined) { if (typeof category !== "string" || !category.trim()) throw new VaultInputError("Invalid category"); nextCat = category.trim(); }
  if (tags !== undefined) { if (!Array.isArray(tags) || !tags.every((x) => typeof x === "string")) throw new VaultInputError("Invalid tags"); nextTags = JSON.stringify(tags); }
  if (importance !== undefined) { if (typeof importance !== "number" || !Number.isFinite(importance)) throw new VaultInputError("Invalid importance"); nextImp = Math.min(Math.max(Math.round(importance), 1), 5); }
  await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("UPDATE memories SET category = ?, content = ?, tags = ?, importance = ?, status = ?, project_slug = ?, verified_at = ?, superseded_by = ?, updated_at = ? WHERE id = ?")
      .bind(nextCat, nextContent, nextTags, nextImp, gov.next, nextProj, gov.verifiedAt, gov.supersededBy, now, id),
    buildAuditStatement(env.VAULT_DB, { actor: audit.actor, action: audit.action || "memory.patch", resource: audit.resource || `memory/${id}`, detail: `status=${gov.prev}->${gov.next}` }, now),
  ]);
  return annotateMemory({ ...existing, category: nextCat, content: nextContent, tags: nextTags, importance: nextImp, status: gov.next, project_slug: nextProj, verified_at: gov.verifiedAt, superseded_by: gov.supersededBy, updated_at: now }, nextProj || null);
}

export async function reconcileMemories(env: VaultEnv, input: ReconcileInput): Promise<ReconcileResult> {
  const { project, rows } = await runReconcileQuery<MemoryRow>(env.VAULT_DB, "memories", "project_slug", ["content", "tags", "category"], input, 8);
  return evaluateReconcileCandidates(
    { ...input, project: project || null },
    rows.map((r) => { const m = mapMemoryRow(r); return { kind: "memory" as const, id: m.id, content: m.content, tags: m.tags, status: m.status ?? "active", project: m.projectSlug ?? "", updatedAt: m.updatedAt }; }),
  );
}

export interface FeedbackResult {
  kind: "memory" | "context"; id: string; slug?: string; status: GovernanceStatus; verifiedAt: string; supersededBy: string; useCount: number; rejectCount: number; lastUsedAt: string;
}

export async function recordGovernanceFeedback(
  env: VaultEnv,
  input: { kind: unknown; id: unknown; outcome: unknown; verify?: unknown; supersededBy?: unknown },
  audit: { actor: string },
): Promise<FeedbackResult | null> {
  if (input.kind !== "memory" && input.kind !== "context") throw new VaultInputError("Invalid kind");
  const id = typeof input.id === "string" ? input.id.trim() : "";
  if (!id || id === "." || id === ".." || !FB_ID_RE.test(id)) throw new VaultInputError("Invalid id");
  if (!isFeedbackOutcome(input.outcome)) throw new VaultInputError("Invalid outcome");
  const outcome: FeedbackOutcome = input.outcome;
  if (input.verify !== undefined && typeof input.verify !== "boolean") throw new VaultInputError("Invalid verify");
  const verify = Boolean(input.verify);
  if (verify && outcome !== "used") throw new VaultInputError("verify requires outcome 'used'");
  const sup = validateOptionalSlug(input.supersededBy, "supersededBy"), now = new Date().toISOString();

  type GovRow = { id: string; slug?: string; status?: GovernanceStatus; verified_at?: string; superseded_by?: string; use_count?: number; reject_count?: number; last_used_at?: string };
  const row = input.kind === "memory"
    ? await env.VAULT_DB.prepare("SELECT * FROM memories WHERE id = ?").bind(id).first<GovRow>()
    : await env.VAULT_DB.prepare("SELECT * FROM contexts WHERE id = ? OR slug = ?").bind(id, id).first<GovRow>();
  if (!row) return null;
  if (sup && (sup === row.id || sup === row.slug)) throw new VaultInputError("Self-supersede forbidden");

  const prev: GovernanceStatus = isValidGovernanceStatus(row.status) ? row.status : "active";
  let next: GovernanceStatus = prev, useCount = Number(row.use_count ?? 0), rejectCount = Number(row.reject_count ?? 0);
  let verifiedAt = row.verified_at ?? "", supersededBy = row.superseded_by ?? "", lastUsedAt = row.last_used_at ?? "";
  if (outcome === "used") { useCount += 1; lastUsedAt = now; if (verify && prev === "pending_verification") { next = "active"; verifiedAt = now; } }
  else if (outcome === "rejected") { rejectCount += 1; }
  else { rejectCount += 1; next = "outdated"; if (sup) supersededBy = sup; }

  const tbl = input.kind === "memory" ? "memories" : "contexts";
  await env.VAULT_DB.batch([
    env.VAULT_DB.prepare(`UPDATE ${tbl} SET status = ?, verified_at = ?, superseded_by = ?, use_count = ?, reject_count = ?, last_used_at = ?, updated_at = ? WHERE id = ?`)
      .bind(next, verifiedAt, supersededBy, useCount, rejectCount, lastUsedAt, now, row.id),
    buildAuditStatement(env.VAULT_DB, { actor: audit.actor, action: "feedback.record", resource: `${input.kind}/${row.slug ?? row.id}`, detail: `outcome=${outcome},status=${next}${verify ? ",verify=1" : ""}` }, now),
  ]);
  return { kind: input.kind, id: row.id, ...(input.kind === "context" && row.slug ? { slug: row.slug } : {}), status: next, verifiedAt, supersededBy, useCount, rejectCount, lastUsedAt };
}

export const deleteMemory = async (env: VaultEnv, id: string): Promise<boolean> =>
  ((await env.VAULT_DB.prepare("DELETE FROM memories WHERE id = ?").bind(id).run()).meta?.changes ?? 0) > 0;

export async function listTasks(env: VaultEnv, opts: { status?: TaskStatus; project?: string; query?: string; limit?: number } = {}): Promise<TaskRecord[]> {
  const c: string[] = [], b: unknown[] = [];
  if (opts.status) { c.push("status = ?"); b.push(opts.status); }
  if (opts.project?.trim()) { c.push("project = ?"); b.push(opts.project.trim()); }
  if (opts.query?.trim()) { const l = buildMultiTermLikeClause(["title", "notes", "project", "tags"], [opts.query.trim()]); c.push(l.sql); b.push(...l.binds); }
  b.push(clampLimit(opts.limit));
  return ((await env.VAULT_DB.prepare(`SELECT * FROM tasks ${c.length ? `WHERE ${c.join(" AND ")}` : ""} ORDER BY updated_at DESC LIMIT ?`).bind(...b).all<TaskRow>()).results ?? []).map(mapTaskRow);
}

export async function upsertTask(
  env: VaultEnv,
  input: { id?: string; title: string; status?: TaskStatus; notes?: string; project?: string; tags?: string[]; sourceAgent?: string; audit?: AuditInput },
): Promise<TaskRecord> {
  const vid = validateTaskId(input.id), now = new Date().toISOString();
  const title = input.title.trim(), status: TaskStatus = input.status ?? "open", notes = input.notes ?? "";
  const project = input.project?.trim() ?? "", tags = input.tags ?? [], sourceAgent = input.sourceAgent?.trim() || "manual";
  const ex = vid ? await env.VAULT_DB.prepare("SELECT * FROM tasks WHERE id = ?").bind(vid).first<TaskRow>() : null;
  const id = ex?.id ?? vid ?? crypto.randomUUID(), createdAt = ex?.created_at ?? now;
  const st = ex
    ? env.VAULT_DB.prepare("UPDATE tasks SET title = ?, status = ?, notes = ?, project = ?, tags = ?, source_agent = ?, updated_at = ? WHERE id = ?").bind(title, status, notes, project, JSON.stringify(tags), sourceAgent, now, id)
    : env.VAULT_DB.prepare("INSERT INTO tasks (id, title, status, notes, project, tags, source_agent, updated_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(id, title, status, notes, project, JSON.stringify(tags), sourceAgent, now, createdAt);
  if (input.audit) await env.VAULT_DB.batch([st, buildAuditStatement(env.VAULT_DB, { ...input.audit, resource: input.audit.resource || `task/${id}` }, now)]);
  else await st.run();
  return { id, title, status, notes, project, tags, sourceAgent, updatedAt: now, createdAt };
}

export const deleteTask = async (env: VaultEnv, id: string): Promise<boolean> =>
  ((await env.VAULT_DB.prepare("DELETE FROM tasks WHERE id = ?").bind(id).run()).meta?.changes ?? 0) > 0;

export async function getVaultSummary(env: VaultEnv) {
  const res = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("SELECT kind, COUNT(*) as count FROM vault_items GROUP BY kind"),
    ...["memories", "tasks", "projects", "contexts"].map((t) => env.VAULT_DB.prepare(`SELECT COUNT(*) as count FROM ${t}`)),
    env.VAULT_DB.prepare("SELECT * FROM sync_events ORDER BY created_at DESC LIMIT 10"),
  ]);
  const byK: Record<VaultItemKind, number> = { skill: 0, rule: 0, knowledge: 0 };
  for (const r of (res[0]?.results ?? []) as Array<{ kind: VaultItemKind; count: number }>) if (r.kind in byK) byK[r.kind] = Number(r.count);
  const c0 = (i: number) => Number((res[i]?.results?.[0] as { count?: number } | undefined)?.count ?? 0);
  return {
    counts: { skills: byK.skill, rules: byK.rule, knowledge: byK.knowledge, memories: c0(1), tasks: c0(2), projects: c0(3), contexts: c0(4) },
    recentSyncs: ((res[5]?.results ?? []) as SyncEventRow[]).map((r): SyncEventRecord => ({ id: r.id, device: r.device, action: r.action, summary: r.summary, createdAt: r.created_at })),
  };
}
