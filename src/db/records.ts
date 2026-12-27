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
  type MemoryRecord,
  type MemoryRow,
  type SyncEventRecord,
  type SyncEventRow,
  type TaskRecord,
  type TaskRow,
  type TaskStatus,
  type VaultEnv,
  type VaultItemKind,
  buildAuditStatement,
  clampLimit,
  mapMemoryRow,
  mapTaskRow,
  validateTaskId,
} from "./types";

export async function listMemories(
  env: VaultEnv,
  opts: { category?: string; query?: string; limit?: number } = {},
): Promise<MemoryRecord[]> {
  const limit = clampLimit(opts.limit);

  if (!opts.query?.trim()) {
    const clauses: string[] = [];
    const binds: unknown[] = [];
    if (opts.category?.trim()) {
      clauses.push("category = ?");
      binds.push(opts.category.trim());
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

  const plan = planHybridSearch(opts.query, 8);
  const candidateLimit = hybridCandidateLimit(limit);
  const rankMemories = async (rows: MemoryRow[], fromFts: boolean): Promise<MemoryRecord[]> => {
    const mapped = rows.map(mapMemoryRow);
    const scored = rankHybridCandidates(
      plan,
      mapped.map((x, idx) => ({
        item: x,
        primary: x.category,
        mid: x.tags.join(" "),
        body: x.content,
        updatedAt: x.updatedAt,
        stableKey: x.id,
        ftsRankIndex: fromFts ? idx : undefined,
      })),
    );
    return applyOptionalAiRerank(env, plan.raw, scored, limit);
  };

  if (!plan.preferLike && plan.ftsQuery && isFtsAvailable(env.VAULT_DB)) {
    try {
      const catClause = opts.category?.trim() ? "AND m.category = ?" : "";
      const binds: unknown[] = opts.category?.trim()
        ? [plan.ftsQuery, opts.category.trim(), candidateLimit]
        : [plan.ftsQuery, candidateLimit];
      const ftsRes = await env.VAULT_DB.prepare(
        `SELECT m.* FROM memories m
         JOIN memories_fts f ON f.mem_id = m.id
         WHERE memories_fts MATCH ? ${catClause}
         ORDER BY bm25(memories_fts) LIMIT ?`,
      )
        .bind(...binds)
        .all<MemoryRow>();
      if (ftsRes.results && ftsRes.results.length > 0) {
        const ranked = await rankMemories(ftsRes.results, true);
        if (ranked.length > 0) return ranked;
      }
    } catch {
      markFtsUnavailable(env.VAULT_DB);
    }
  }

  const clauses: string[] = [];
  const binds: unknown[] = [];
  if (opts.category?.trim()) {
    clauses.push("category = ?");
    binds.push(opts.category.trim());
  }
  const like = buildMultiTermLikeClause(["content", "tags", "category"], plan.likeTerms);
  clauses.push(like.sql);
  binds.push(...like.binds, candidateLimit);

  const result = await env.VAULT_DB.prepare(
    `SELECT * FROM memories WHERE ${clauses.join(" AND ")} ORDER BY importance DESC, updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<MemoryRow>();

  return rankMemories(result.results ?? [], false);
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
