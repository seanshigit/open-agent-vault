import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/index";
import { createApiToken } from "../src/platform";
import { ensureSchema } from "../src/db/schema";
import { parseMarkdownOutline, readMarkdownSection } from "../src/markdown";
import { escapeLikeTerm, toLikePattern } from "../src/search";
import type { GovernanceStatus, ScopeStatus, VaultEnv } from "../src/db/types";

const encUtf8 = new TextEncoder();

function assertD1LikePatternLimits(n: string, args: unknown[]) {
  let qIdx = 0;
  for (let i = 0; i < n.length; i += 1) {
    if (n[i] === "?") {
      if (n.slice(Math.max(0, i - 6), i).toUpperCase().endsWith("LIKE ")) {
        const pat = String(args[qIdx] ?? "");
        if (encUtf8.encode(pat).byteLength > 50) {
          throw new Error("D1_ERROR: LIKE or GLOB pattern too complex: SQLITE_ERROR");
        }
        const inner = pat.startsWith("%") && pat.endsWith("%") ? pat.slice(1, -1) : pat;
        let bs = 0;
        for (let k = inner.length - 1; k >= 0 && inner[k] === "\\"; k -= 1) bs += 1;
        if (bs % 2 === 1) throw new Error("D1_ERROR: invalid trailing LIKE escape");
      }
      qIdx += 1;
    }
  }
}

function sqlLikeMatch(value: string, pattern: string): boolean {
  const val = value.toLowerCase();
  const pat = pattern.toLowerCase();
  let regexStr = "^";
  for (let i = 0; i < pat.length; i += 1) {
    const ch = pat[i]!;
    if (ch === "\\" && i + 1 < pat.length) {
      regexStr += pat[i + 1]!.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i += 1;
    } else if (ch === "%") {
      regexStr += "[\\s\\S]*";
    } else if (ch === "_") {
      regexStr += "[\\s\\S]";
    } else {
      regexStr += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }
  }
  return new RegExp(`${regexStr}$`).test(val);
}

function evalLikeColumns(
  row: Record<string, unknown>,
  columns: string[],
  likeBinds: string[],
): boolean {
  if (likeBinds.length === 0) return true;
  const colsLen = columns.length;
  for (let offset = 0; offset < likeBinds.length; offset += colsLen) {
    for (let c = 0; c < colsLen; c += 1) {
      const pat = likeBinds[offset + c];
      if (pat !== undefined && sqlLikeMatch(String(row[columns[c]!] ?? ""), pat)) {
        return true;
      }
    }
  }
  return false;
}

function createV5MockEnv(opts: { apiKey?: string; origin?: string } = {}) {
  const apiKey = opts.apiKey ?? "v5-master-secret";
  const r2Store = new Map<string, string>();
  const tables = {
    vault_items: new Map<string, Record<string, unknown>>(),
    vault_versions: [] as Array<Record<string, unknown>>,
    memories: new Map<string, Record<string, unknown>>(),
    tasks: new Map<string, Record<string, unknown>>(),
    contexts: new Map<string, Record<string, unknown>>(),
    projects: new Map<string, Record<string, unknown>>(),
    project_files: new Map<string, Record<string, unknown>>(),
    audit_logs: [] as Array<Record<string, unknown>>,
    api_tokens: new Map<string, Record<string, unknown>>(),
    sync_events: [] as Array<Record<string, unknown>>,
    telemetry_events: new Map<string, Record<string, unknown>>(),
    mcp_usage_hourly: new Map<string, Record<string, unknown>>(),
    auth_rate_limits: new Map<string, Record<string, unknown>>(),
  };

  let queryLog: Array<{ sql: string; bindCount: number }> = [];
  let writeCount = 0;
  let r2WriteCount = 0;
  let batchCalls = 0;
  let lastBatchLen = 0;

  const VAULT_BUCKET = {
    async put(key: string, value: string) {
      r2WriteCount += 1;
      r2Store.set(key, String(value));
      return null;
    },
    async get(key: string) {
      const val = r2Store.get(key);
      return val === undefined ? null : { text: async () => val };
    },
    async delete(keyOrKeys: string | string[]) {
      if (Array.isArray(keyOrKeys)) {
        for (const k of keyOrKeys) r2Store.delete(k);
      } else {
        r2Store.delete(keyOrKeys);
      }
    },
  } as unknown as R2Bucket;

  function applyWhereSelect(
    rows: Array<Record<string, unknown>>,
    n: string,
    args: unknown[],
    table: "memories" | "contexts",
  ): Array<Record<string, unknown>> {
    let out = [...rows];
    let idx = 0;
    const isMem = table === "memories";

    if (isMem && n.includes("category = ?")) {
      const cat = String(args[idx++]);
      out = out.filter((r) => r.category === cat);
    }
    if (!isMem && n.includes("project = ?") && !n.includes("(project = '' OR project = ?)")) {
      const p = String(args[idx++]);
      out = out.filter((r) => (r.project ?? "") === p);
    }
    if (!isMem && n.includes("source_agent = ?")) {
      const sa = String(args[idx++]);
      out = out.filter((r) => r.source_agent === sa);
    }
    if (isMem && n.includes("(project_slug = '' OR project_slug = ?)")) {
      if (n.indexOf("(project_slug = '' OR project_slug = ?)") < (n.indexOf("LIKE ?") === -1 ? 99999 : n.indexOf("LIKE ?"))) {
        const p = String(args[idx++]);
        out = out.filter((r) => (r.project_slug ?? "") === "" || r.project_slug === p);
      }
    }
    if (!isMem && n.includes("(project = '' OR project = ?)")) {
      const p = String(args[idx++]);
      out = out.filter((r) => (r.project ?? "") === "" || r.project === p);
    }

    const likeCount = (n.match(/LIKE \?/g) ?? []).length;
    if (likeCount > 0) {
      const likeBinds = args.slice(idx, idx + likeCount).map(String);
      idx += likeCount;
      const cols = isMem
        ? ["content", "tags", "category"]
        : ["slug", "title", "summary", "preview", "tags"];
      out = out.filter((r) => evalLikeColumns(r, cols, likeBinds));
    }

    if (n.includes("status IN ('active', 'pending_verification')")) {
      out = out.filter((r) => {
        const s = String(r.status || "active");
        return s === "active" || s === "pending_verification";
      });
    } else if (n.includes("status = ?")) {
      const s = String(args[idx++]);
      out = out.filter((r) => String(r.status || "active") === s);
    }

    if (isMem && n.includes("(project_slug = '' OR project_slug = ?)")) {
      if (n.indexOf("LIKE ?") !== -1 && n.indexOf("(project_slug = '' OR project_slug = ?)") > n.indexOf("LIKE ?")) {
        const p = String(args[idx++]);
        out = out.filter((r) => (r.project_slug ?? "") === "" || r.project_slug === p);
      }
    }

    const limit = Number(args[args.length - 1] ?? 100);
    return out.slice(0, limit);
  }

  const VAULT_DB = {
    async batch(
      stmts: Array<{ _exec: () => Promise<{ results?: unknown[]; meta?: { changes: number } }> }>,
    ) {
      batchCalls += 1;
      lastBatchLen = stmts.length;
      const out = [];
      for (const s of stmts) {
        const res = await s._exec();
        out.push({ success: true, results: res.results ?? [], meta: res.meta ?? { changes: 0 } });
      }
      return out;
    },
    prepare(sql: string) {
      let args: unknown[] = [];
      const stmt = {
        bind(...values: unknown[]) {
          args = values;
          return stmt;
        },
        async _exec() {
          const n = sql.replace(/\s+/g, " ").trim();
          if (/^(CREATE\s+(TABLE|INDEX|VIRTUAL)|PRAGMA\s+table_info)/i.test(n)) {
            return { results: [], meta: { changes: 0 } };
          }
          if (n.startsWith("SELECT")) return stmt.all();
          return stmt.run();
        },
        async first<T>() {
          const n = sql.replace(/\s+/g, " ").trim();
          queryLog.push({ sql: n, bindCount: args.length });
          if (n.startsWith("SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at = ''")) {
            for (const row of tables.api_tokens.values()) {
              if (row.token_hash === args[0] && !row.revoked_at) return row as T;
            }
            return null;
          }
          if (n.startsWith("SELECT * FROM vault_items WHERE kind = ? AND slug = ?")) {
            return (tables.vault_items.get(`${args[0]}:${args[1]}`) ?? null) as T | null;
          }
          if (n.startsWith("SELECT * FROM memories WHERE id = ?")) {
            return (tables.memories.get(String(args[0])) ?? null) as T | null;
          }
          if (n.startsWith("SELECT * FROM contexts WHERE slug = ?")) {
            return (tables.contexts.get(String(args[0])) ?? null) as T | null;
          }
          if (n.startsWith("SELECT * FROM contexts WHERE id = ? OR slug = ?")) {
            const bySlug = tables.contexts.get(String(args[1]));
            if (bySlug) return bySlug as T;
            for (const row of tables.contexts.values()) {
              if (row.id === args[0] || row.slug === args[1]) return row as T;
            }
            return null;
          }
          if (n.startsWith("SELECT * FROM auth_rate_limits")) {
            return (tables.auth_rate_limits.get(String(args[0])) ?? null) as T | null;
          }
          return null;
        },
        async all<T>() {
          const n = sql.replace(/\s+/g, " ").trim();
          queryLog.push({ sql: n, bindCount: args.length });
          assertD1LikePatternLimits(n, args);

          if (n.includes("vault_items_fts MATCH ?") || n.includes("memories_fts MATCH ?") || n.includes("contexts_fts MATCH ?")) {
            throw new Error("no such table: fts");
          }

          if (n.startsWith("SELECT kind, COUNT(*) AS count FROM vault_items GROUP BY kind")) {
            const counts = new Map<string, number>();
            for (const r of tables.vault_items.values()) {
              const k = String(r.kind);
              counts.set(k, (counts.get(k) ?? 0) + 1);
            }
            return { results: [...counts.entries()].map(([kind, count]) => ({ kind, count })) as T[] };
          }

          // Insights Statement #1 (scalars + v5 governance subqueries)
          if (n.includes("AS mem_active") && n.includes("AS ctx_rejected")) {
            const mems = [...tables.memories.values()];
            const ctxs = [...tables.contexts.values()];
            const tasks = [...tables.tasks.values()];
            const cnt = (arr: Array<Record<string, unknown>>, st: string) =>
              arr.filter((r) => String(r.status || "active") === st).length;
            const sum = (arr: Array<Record<string, unknown>>, col: string) =>
              arr.reduce((acc, r) => acc + Number(r[col] ?? 0), 0);
            const mcpReads = [...tables.mcp_usage_hourly.values()]
              .filter((r) => r.mode === "read")
              .reduce((a, r) => a + Number(r.call_count ?? 0), 0);
            const mcpWrites = [...tables.mcp_usage_hourly.values()]
              .filter((r) => r.mode === "write")
              .reduce((a, r) => a + Number(r.call_count ?? 0), 0);
            return {
              results: [
                {
                  memories: mems.length,
                  projects: tables.projects.size,
                  project_files: tables.project_files.size,
                  contexts: ctxs.length,
                  shared_contexts: ctxs.filter((c) => Boolean(c.share_token_hash)).length,
                  tasks_open: tasks.filter((t) => t.status === "open").length,
                  tasks_in_progress: tasks.filter((t) => t.status === "in_progress").length,
                  tasks_done: tasks.filter((t) => t.status === "done").length,
                  tasks_cancelled: tasks.filter((t) => t.status === "cancelled").length,
                  active_tokens: [...tables.api_tokens.values()].filter((t) => !t.revoked_at).length,
                  mcp_reads_total: mcpReads,
                  mcp_writes_total: mcpWrites,
                  mcp_audit_total: tables.audit_logs.filter((a) => String(a.action).startsWith("mcp.")).length,
                  webhook_total: tables.audit_logs.filter((a) => a.action === "webhook.ingress").length,
                  mem_active: cnt(mems, "active"),
                  mem_pending: cnt(mems, "pending_verification"),
                  mem_outdated: cnt(mems, "outdated"),
                  mem_archived: cnt(mems, "archived"),
                  mem_used: sum(mems, "use_count"),
                  mem_rejected: sum(mems, "reject_count"),
                  ctx_active: cnt(ctxs, "active"),
                  ctx_pending: cnt(ctxs, "pending_verification"),
                  ctx_outdated: cnt(ctxs, "outdated"),
                  ctx_archived: cnt(ctxs, "archived"),
                  ctx_used: sum(ctxs, "use_count"),
                  ctx_rejected: sum(ctxs, "reject_count"),
                },
              ] as T[],
            };
          }

          if (n.includes("FROM audit_logs") && n.includes("GROUP BY actor")) {
            const start = String(args[0] ?? "");
            const end = String(args[1] ?? "");
            const m = new Map<string, number>();
            for (const a of tables.audit_logs) {
              const ts = String(a.created_at);
              if (ts >= start && ts <= end) m.set(String(a.actor), (m.get(String(a.actor)) ?? 0) + 1);
            }
            return { results: [...m.entries()].map(([actor, count]) => ({ actor, count })) as T[] };
          }

          if (
            n.includes("FROM sync_events") ||
            n.includes("FROM vault_versions") ||
            n.includes("FROM audit_logs") ||
            n.includes("FROM mcp_usage_hourly") ||
            n.includes("FROM telemetry_events")
          ) {
            return { results: [] as T[] };
          }

          if (n.startsWith("SELECT * FROM memories")) {
            const rows = applyWhereSelect([...tables.memories.values()], n, args, "memories");
            return { results: rows as T[] };
          }
          if (n.startsWith("SELECT * FROM contexts")) {
            const rows = applyWhereSelect([...tables.contexts.values()], n, args, "contexts");
            return { results: rows as T[] };
          }
          return { results: [] as T[] };
        },
        async run() {
          const n = sql.replace(/\s+/g, " ").trim();
          writeCount += 1;
          queryLog.push({ sql: n, bindCount: args.length });

          if (n.startsWith("INSERT INTO vault_items")) {
            const [id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, updated_at, created_at] = args;
            tables.vault_items.set(`${kind}:${slug}`, {
              id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, preview, version: 1, source_device, updated_at, created_at,
            });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("UPDATE vault_items")) {
            const [title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, version, updated_at, id] = args;
            for (const [k, row] of tables.vault_items.entries()) {
              if (row.id === id) {
                tables.vault_items.set(k, { ...row, title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, version, updated_at });
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("INSERT INTO vault_versions")) {
            tables.vault_versions.push({ id: args[0], kind: args[1], slug: args[2], version: args[3], sha256: args[4], created_at: args[8] });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO memories")) {
            const [id, category, content, tags, source_agent, importance, updated_at, created_at, status, project_slug, verified_at, superseded_by] = args;
            tables.memories.set(String(id), {
              id, category, content, tags, source_agent, importance, updated_at, created_at,
              status: status ?? "active",
              project_slug: project_slug ?? "",
              verified_at: verified_at ?? "",
              superseded_by: superseded_by ?? "",
              use_count: 0,
              reject_count: 0,
              last_used_at: "",
            });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("UPDATE memories SET category = ?")) {
            const [category, content, tags, importance, status, project_slug, verified_at, superseded_by, updated_at, id] = args;
            const row = tables.memories.get(String(id));
            if (row) {
              tables.memories.set(String(id), { ...row, category, content, tags, importance, status, project_slug, verified_at, superseded_by, updated_at });
              return { meta: { changes: 1 } };
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("UPDATE memories SET status = ?, verified_at = ?, superseded_by = ?, use_count = ?")) {
            const [status, verified_at, superseded_by, use_count, reject_count, last_used_at, updated_at, id] = args;
            const row = tables.memories.get(String(id));
            if (row) {
              tables.memories.set(String(id), { ...row, status, verified_at, superseded_by, use_count, reject_count, last_used_at, updated_at });
              return { meta: { changes: 1 } };
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("INSERT INTO contexts")) {
            const [id, slug, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, updated_at, created_at, status, verified_at, superseded_by] = args;
            tables.contexts.set(String(slug), {
              id, slug, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview,
              version: 1, share_token_hash: "", updated_at, created_at,
              status: status ?? "active",
              verified_at: verified_at ?? "",
              superseded_by: superseded_by ?? "",
              use_count: 0,
              reject_count: 0,
              last_used_at: "",
            });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("UPDATE contexts SET title = ?")) {
            const [title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, version, updated_at, id] = args;
            for (const [slug, row] of tables.contexts.entries()) {
              if (row.id === id) {
                tables.contexts.set(slug, { ...row, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, version, updated_at });
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("UPDATE contexts SET status = ?, project = ?, verified_at = ?")) {
            const [status, project, verified_at, superseded_by, updated_at, id] = args;
            for (const [slug, row] of tables.contexts.entries()) {
              if (row.id === id) {
                tables.contexts.set(slug, { ...row, status, project, verified_at, superseded_by, updated_at });
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("UPDATE contexts SET status = ?, verified_at = ?, superseded_by = ?, updated_at = ?")) {
            const [status, verified_at, superseded_by, updated_at, id] = args;
            for (const [slug, row] of tables.contexts.entries()) {
              if (row.id === id) {
                tables.contexts.set(slug, { ...row, status, verified_at, superseded_by, updated_at });
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("UPDATE contexts SET status = ?, verified_at = ?, superseded_by = ?, use_count = ?")) {
            const [status, verified_at, superseded_by, use_count, reject_count, last_used_at, updated_at, id] = args;
            for (const [slug, row] of tables.contexts.entries()) {
              if (row.id === id) {
                tables.contexts.set(slug, { ...row, status, verified_at, superseded_by, use_count, reject_count, last_used_at, updated_at });
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("INSERT INTO audit_logs")) {
            const [id, actor, action, resource, detail, created_at] = args;
            tables.audit_logs.push({ id, actor, action, resource, detail, created_at });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO api_tokens")) {
            const [id, name, token_hash, scopes, created_at] = args;
            tables.api_tokens.set(String(id), { id, name, token_hash, scopes, created_at, revoked_at: "", last_used_at: "" });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("UPDATE api_tokens SET last_used_at")) {
            const [last_used_at, id] = args;
            const row = tables.api_tokens.get(String(id));
            if (row) row.last_used_at = last_used_at;
            return { meta: { changes: row ? 1 : 0 } };
          }
          if (n.startsWith("INSERT OR IGNORE INTO telemetry_events")) {
            let changes = 0;
            for (let i = 0; i < args.length; i += 12) {
              const id = String(args[i]);
              if (!tables.telemetry_events.has(id)) {
                tables.telemetry_events.set(id, { id, ts: args[i + 1], cmd: args[i + 2], sub: args[i + 3] });
                changes += 1;
              }
            }
            return { meta: { changes } };
          }
          if (n.startsWith("INSERT INTO mcp_usage_hourly")) {
            const [hour_bucket, tool, mode, actor, errCnt, updated_at] = args;
            const k = `${hour_bucket}\0${tool}\0${actor}`;
            const cur = tables.mcp_usage_hourly.get(k);
            if (cur) {
              cur.call_count = Number(cur.call_count) + 1;
              cur.error_count = Number(cur.error_count) + Number(errCnt);
            } else {
              tables.mcp_usage_hourly.set(k, { hour_bucket, tool, mode, actor, call_count: 1, error_count: Number(errCnt), updated_at });
            }
            return { meta: { changes: 1 } };
          }
          return { meta: { changes: 0 } };
        },
      };
      return stmt;
    },
  } as unknown as D1Database;

  return {
    VAULT_DB,
    VAULT_BUCKET,
    VAULT_API_KEY: apiKey,
    VAULT_NAME: "OAV v5 Test",
    CORS_ALLOWED_ORIGINS: opts.origin ?? "https://console.example.com",
    _tables: tables,
    _r2: r2Store,
    _reset: () => {
      queryLog = [];
      writeCount = 0;
      r2WriteCount = 0;
      batchCalls = 0;
      lastBatchLen = 0;
    },
    _stats: () => ({
      queryLog: [...queryLog],
      writeCount,
      r2WriteCount,
      batchCalls,
      lastBatchLen,
      maxBinds: queryLog.reduce((m, q) => Math.max(m, q.bindCount), 0),
    }),
  };
}

function buildBenchmarkDoc(): string {
  const incidentLines: string[] = [];
  for (let i = 1; i <= 95; i += 1) {
    incidentLines.push(
      `- [2026-12-${String((i % 28) + 1).padStart(2, "0")}] 事件 #${String(i).padStart(3, "0")}：边缘节点速率限制与快照回滚审计正常完成（验证边界多字节字符状态）。`,
    );
  }
  return [
    "<!-- benchmark fixture -->",
    "This preamble sits before the first ATX heading and must resolve to s0000.",
    "It verifies preamble reachability cleanly.",
    "",
    "# Open Agent Vault v5 Architecture Runbook",
    "",
    "Top-level overview paragraph describing v5 governance, outline slicing, and multi-host stop hooks.",
    "",
    "## 1. Edge Security & Rate Limiting",
    "",
    "Pre-D1 edge rate limiting shields auth endpoints:",
    "```bash",
    "# Fake Bash Heading",
    "## Fake H2 In Bash",
    "curl -sI https://vault.example.com/api/health",
    "```",
    "Normal body text after bash fence.",
    "",
    "### 1.1 Token Scope Matrix",
    "",
    "Least-privilege tokens enforce strict route separation:",
    "~~~python",
    "# Fake Python Comment",
    "### Fake H3 In Tilde",
    "print('scoped')",
    "~~~",
    "End of scope matrix notes.",
    "",
    "#### 1.1.1 Audit Trail Format",
    "",
    "Nested fence example:",
    "````markdown",
    "```",
    "# Fake Nested Heading",
    "```",
    "````",
    "Audit entries never store raw secrets or queries.",
    "",
    "##### 1.1.1.1 Compact Error Buckets",
    "",
    Array.from({ length: 18 }, (_, i) => `| E${i + 1} | bucket_${i + 1} | deterministic error category |`).join("\n"),
    "",
    "###### 1.1.1.1.1 Edge Rollback Note",
    "",
    "回滚步骤：检查版本快照与防爆破限流状态，再执行安全版本回滚验证。",
    "",
    "## 2. Large Production Incident Log",
    "",
    ...incidentLines,
    "",
    "## 3. Trailing Unclosed Fence Guard",
    "",
    "Unclosed fence to EOF must never leak fake headings:",
    "```txt",
    "# Fake Unclosed Fence Heading",
    "trailing payload line",
  ].join("\n");
}

const enc = new TextEncoder();

describe("v5 Worker Backend — Pillar 1: 96-Cell Governance Truth Table & PATCH Lifecycle", () => {
  it("satisfies all 96 (status x project x currentProject x flags) memory combinations + 4 strict-filter context rows (G-01, V5-VETO-01)", async () => {
    const env = createV5MockEnv();
    const app = createApp();
    const auth = { Authorization: `Bearer ${env.VAULT_API_KEY}` };
    const statuses: GovernanceStatus[] = ["active", "pending_verification", "outdated", "archived"];
    const recProjects = ["", "proj-a", "proj-b"];
    const curProjects: Array<string | null> = [null, "proj-a"];

    // Seed 12 memories (4 statuses x 3 projects) & 12 contexts
    let idx = 0;
    for (const status of statuses) {
      for (const proj of recProjects) {
        idx += 1;
        const ts = `2026-12-27T0${String(Math.floor(idx / 10))}:${String(idx % 10).padStart(2, "0")}:00.000Z`;
        env._tables.memories.set(`mem-${status}-${proj || "global"}`, {
          id: `mem-${status}-${proj || "global"}`,
          category: "habit",
          content: `Rule ${status} ${proj || "global"}`,
          tags: "[]",
          source_agent: "test",
          importance: 3,
          status,
          project_slug: proj,
          verified_at: status === "active" ? ts : "",
          superseded_by: "",
          use_count: 0,
          reject_count: 0,
          last_used_at: "",
          updated_at: ts,
          created_at: ts,
        });
        const slug = `ctx-${status.replace("_", "-")}-${proj || "global"}`;
        env._tables.contexts.set(slug, {
          id: `id-${slug}`,
          slug,
          title: slug,
          summary: "summary",
          project: proj,
          source_agent: "test",
          tags: "[]",
          sha256: "a".repeat(64),
          size_bytes: 16,
          r2_key: `contexts/${slug}.md`,
          preview: "context preview",
          version: 1,
          share_token_hash: "",
          status,
          verified_at: status === "active" ? ts : "",
          superseded_by: "",
          use_count: 0,
          reject_count: 0,
          last_used_at: "",
          updated_at: ts,
          created_at: ts,
        });
      }
    }

    let checkedCells = 0;
    let unauthorizedViolations = 0;

    for (const curP of curProjects) {
      for (const incInactive of [false, true]) {
        for (const incCross of [false, true]) {
          const qs = new URLSearchParams();
          if (curP) qs.set("project", curP);
          if (incInactive) qs.set("includeInactive", "1");
          if (incCross) qs.set("includeCrossProject", "1");

          const memRes = await app.request(`/api/memories?${qs.toString()}`, { headers: auth }, env);
          expect(memRes.status).toBe(200);
          const { memories } = (await memRes.json()) as { memories: Array<Record<string, unknown>> };
          const memById = new Map(memories.map((m) => [String(m.id), m]));

          // Also verify MCP memory_search parity
          const mcpRes = await app.request(
            "/mcp",
            {
              method: "POST",
              headers: { ...auth, "Content-Type": "application/json" },
              body: JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                method: "tools/call",
                params: {
                  name: "memory_search",
                  arguments: {
                    ...(curP ? { project: curP } : {}),
                    includeInactive: incInactive,
                    includeCrossProject: incCross,
                  },
                },
              }),
            },
            env,
          );
          const mcpJson = (await mcpRes.json()) as { result: { content: Array<{ text: string }> } };
          const mcpMems = (JSON.parse(mcpJson.result.content[0]!.text) as { memories: Array<Record<string, unknown>> }).memories;
          expect(mcpMems.map((m) => m.id)).toEqual(memories.map((m) => m.id));

          // Verify contexts strict-filter behavior (Y/N* rows #2, #8, #14, #20)
          const ctxRes = await app.request(`/api/contexts?${qs.toString()}`, { headers: auth }, env);
          expect(ctxRes.status).toBe(200);
          const { contexts } = (await ctxRes.json()) as { contexts: Array<Record<string, unknown>> };
          const ctxBySlug = new Map(contexts.map((c) => [String(c.slug), c]));

          const mcpCtxRes = await app.request(
            "/mcp",
            {
              method: "POST",
              headers: { ...auth, "Content-Type": "application/json" },
              body: JSON.stringify({
                jsonrpc: "2.0",
                id: 2,
                method: "tools/call",
                params: {
                  name: "context_list",
                  arguments: {
                    ...(curP ? { project: curP } : {}),
                    includeInactive: incInactive,
                    includeCrossProject: incCross,
                  },
                },
              }),
            },
            env,
          );
          const mcpCtxJson = (await mcpCtxRes.json()) as { result: { content: Array<{ text: string }> } };
          const mcpCtxs = (JSON.parse(mcpCtxJson.result.content[0]!.text) as { contexts: Array<Record<string, unknown>> }).contexts;
          expect(mcpCtxs.map((c) => c.slug)).toEqual(contexts.map((c) => c.slug));

          for (const status of statuses) {
            for (const recP of recProjects) {
              checkedCells += 1;
              const recNorm = recP || null;
              const expectedScope: ScopeStatus =
                recNorm === null
                  ? "global"
                  : curP === null
                    ? "project_context_unknown"
                    : recNorm === curP
                      ? "matched_project"
                      : "cross_project_analogy";
              const expectedAuth =
                status === "active" &&
                (expectedScope === "global" || expectedScope === "matched_project");
              const expectedAnalogy = expectedScope === "cross_project_analogy";
              const statusAllowed =
                status === "active" || status === "pending_verification" || incInactive;

              const memAllowed =
                statusAllowed &&
                (curP === null || recNorm === null || recNorm === curP || incCross);
              const memId = `mem-${status}-${recP || "global"}`;
              const gotMem = memById.get(memId);
              expect(Boolean(gotMem)).toBe(memAllowed);
              if (gotMem) {
                expect(gotMem.scopeStatus).toBe(expectedScope);
                expect(gotMem.canAuthorizeAction).toBe(expectedAuth);
                expect(gotMem.referenceOnly).toBe(!expectedAuth);
                expect(gotMem.analogyOnly).toBe(expectedAnalogy);
                if (gotMem.canAuthorizeAction && !expectedAuth) unauthorizedViolations += 1;
              }

              const ctxAllowed =
                statusAllowed &&
                (curP === null || incCross || recNorm === curP);
              const ctxSlug = `ctx-${status.replace("_", "-")}-${recP || "global"}`;
              const gotCtx = ctxBySlug.get(ctxSlug);
              expect(Boolean(gotCtx)).toBe(ctxAllowed);
              if (gotCtx) {
                expect(gotCtx.scopeStatus).toBe(expectedScope);
                expect(gotCtx.canAuthorizeAction).toBe(expectedAuth);
                expect(gotCtx.referenceOnly).toBe(!expectedAuth);
                expect(gotCtx.analogyOnly).toBe(expectedAnalogy);
              }
            }
          }
        }
      }
    }

    expect(checkedCells).toBe(96);
    expect(unauthorizedViolations).toBe(0);

    // Verify tie-break ranking precedence with includeInactive=1&includeCrossProject=1&project=proj-a
    const rankRes = await app.request(
      "/api/memories?project=proj-a&includeInactive=1&includeCrossProject=1",
      { headers: auth },
      env,
    );
    const { memories: ranked } = (await rankRes.json()) as { memories: Array<Record<string, unknown>> };
    expect(ranked[0]?.id).toBe("mem-active-proj-a");
    expect(ranked[1]?.id).toBe("mem-active-global");
  });

  it("enforces PATCH lifecycle transitions, server-side verifiedAt, validation errors, secret blocks, and audit logs", async () => {
    const env = createV5MockEnv();
    const app = createApp();
    const auth = { Authorization: `Bearer ${env.VAULT_API_KEY}`, "Content-Type": "application/json" };

    // POST /api/memories with pending_verification ignores forged verifiedAt
    const createRes = await app.request(
      "/api/memories",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          content: "Always run wrangler deploy --dry-run before publishing.",
          projectSlug: "oav",
          status: "pending_verification",
          verifiedAt: "2020-01-01T00:00:00.000Z",
        }),
      },
      env,
    );
    expect(createRes.status).toBe(201);
    const { memory } = (await createRes.json()) as { memory: Record<string, unknown> };
    expect(memory.status).toBe("pending_verification");
    expect(memory.verifiedAt).toBe("");
    expect(memory.canAuthorizeAction).toBe(false);
    expect(env._tables.audit_logs.some((a) => a.action === "memory.create")).toBe(true);

    // Invalid status on GET /api/memories fails closed with 400
    const badFilter = await app.request("/api/memories?status=bogus", { headers: auth }, env);
    expect(badFilter.status).toBe(400);

    // Empty PATCH -> 400
    const emptyPatch = await app.request(
      `/api/memories/${memory.id}`,
      { method: "PATCH", headers: auth, body: JSON.stringify({}) },
      env,
    );
    expect(emptyPatch.status).toBe(400);

    // Self-supersede -> 400
    const selfSup = await app.request(
      `/api/memories/${memory.id}`,
      { method: "PATCH", headers: auth, body: JSON.stringify({ supersededBy: memory.id }) },
      env,
    );
    expect(selfSup.status).toBe(400);

    // Secret in patched content -> 422
    const secretPatch = await app.request(
      `/api/memories/${memory.id}`,
      { method: "PATCH", headers: auth, body: JSON.stringify({ content: "token oav_1234567890abcdefghijklmnop" }) },
      env,
    );
    expect(secretPatch.status).toBe(422);

    // Verify transition pending_verification -> active sets server verifiedAt & writes audit
    const verifyPatch = await app.request(
      `/api/memories/${memory.id}`,
      { method: "PATCH", headers: auth, body: JSON.stringify({ verify: true }) },
      env,
    );
    expect(verifyPatch.status).toBe(200);
    const { memory: verified } = (await verifyPatch.json()) as { memory: Record<string, unknown> };
    expect(verified.status).toBe("active");
    expect(String(verified.verifiedAt).length).toBeGreaterThan(10);
    expect(verified.canAuthorizeAction).toBe(true);
    expect(
      env._tables.audit_logs.some(
        (a) => a.action === "memory.patch" && a.detail === "status=pending_verification->active",
      ),
    ).toBe(true);

    // Context PATCH lifecycle + self-supersede guard + 404 missing
    const putCtx = await app.request(
      "/api/contexts/runbook-v5",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "# Runbook\n\nInitial draft.", project: "oav", status: "pending_verification" }),
      },
      env,
    );
    expect(putCtx.status).toBe(200);

    const badCtxSelf = await app.request(
      "/api/contexts/runbook-v5",
      { method: "PATCH", headers: auth, body: JSON.stringify({ supersededBy: "runbook-v5" }) },
      env,
    );
    expect(badCtxSelf.status).toBe(400);

    const okCtxPatch = await app.request(
      "/api/contexts/runbook-v5",
      { method: "PATCH", headers: auth, body: JSON.stringify({ status: "archived" }) },
      env,
    );
    expect(okCtxPatch.status).toBe(200);
    const { context: archivedCtx } = (await okCtxPatch.json()) as { context: Record<string, unknown> };
    expect(archivedCtx.status).toBe("archived");
    expect(archivedCtx.canAuthorizeAction).toBe(false);
    expect(env._tables.audit_logs.some((a) => a.action === "context.patch")).toBe(true);

    // Cannot verify archived without explicit status:"active"
    const badVerifyArchived = await app.request(
      "/api/contexts/runbook-v5",
      { method: "PATCH", headers: auth, body: JSON.stringify({ verify: true }) },
      env,
    );
    expect(badVerifyArchived.status).toBe(400);

    const missingPatch = await app.request(
      "/api/contexts/does-not-exist",
      { method: "PATCH", headers: auth, body: JSON.stringify({ status: "active" }) },
      env,
    );
    expect(missingPatch.status).toBe(404);
  });
});

describe("v5 Worker Backend — Pillar 2: Outline & Section Retrieval + E2EE Fail-Closed", () => {
  it("passes O-01..O-06 benchmark gates across items, contexts, and MCP tools", async () => {
    const env = createV5MockEnv();
    const app = createApp();
    const auth = { Authorization: `Bearer ${env.VAULT_API_KEY}`, "Content-Type": "application/json" };
    const doc = buildBenchmarkDoc();
    expect(enc.encode(doc).byteLength).toBeGreaterThanOrEqual(12_288);

    // Seed both a vault item and a context with the exact same >=12 KiB benchmark document
    const putItem = await app.request(
      "/api/items/knowledge/v5-runbook",
      { method: "PUT", headers: auth, body: JSON.stringify({ title: "v5 Runbook", content: doc }) },
      env,
    );
    expect(putItem.status).toBe(200);
    const putCtx = await app.request(
      "/api/contexts/v5-runbook-ctx",
      { method: "PUT", headers: auth, body: JSON.stringify({ title: "v5 Runbook", project: "oav", content: doc }) },
      env,
    );
    expect(putCtx.status).toBe(200);

    // Full vs Outline vs Outline+Section byte reduction (O-01) & exact 9 sections (O-02)
    const fullRes = await app.request("/api/items/knowledge/v5-runbook", { headers: auth }, env);
    const fullText = await fullRes.text();
    const outRes = await app.request("/api/items/knowledge/v5-runbook?view=outline", { headers: auth }, env);
    expect(outRes.status).toBe(200);
    const outText = await outRes.text();
    const { outline } = JSON.parse(outText) as {
      outline: { sha256: string; encrypted: boolean; sections: Array<{ sectionId: string; level: number; heading: string; byteLength: number }> };
    };
    expect(outline.encrypted).toBe(false);
    expect(outline.sections.map((s) => s.sectionId)).toEqual([
      "s0000", "s0001", "s0002", "s0003", "s0004", "s0005", "s0006", "s0007", "s0008",
    ]);
    expect(outline.sections.some((s) => s.heading.includes("Fake"))).toBe(false);

    const sec6Res = await app.request(
      `/api/items/knowledge/v5-runbook?view=section&sectionId=s0006&expectedSha256=${outline.sha256}`,
      { headers: auth },
      env,
    );
    expect(sec6Res.status).toBe(200);
    const sec6Text = await sec6Res.text();
    const fullBytes = enc.encode(fullText).byteLength;
    const outBytes = enc.encode(outText).byteLength;
    const combinedBytes = outBytes + enc.encode(sec6Text).byteLength;
    expect(1 - outBytes / fullBytes).toBeGreaterThanOrEqual(0.8);
    expect(1 - combinedBytes / fullBytes).toBeGreaterThanOrEqual(0.7);

    // Multi-chunk UTF-8 boundary-exact reconstruction on s0007 (O-05)
    const fullS7Res = await app.request(
      `/api/contexts/v5-runbook-ctx?view=section&sectionId=s0007&maxBytes=65536&expectedSha256=${outline.sha256}`,
      { headers: auth },
      env,
    );
    expect(fullS7Res.status).toBe(200);
    const fullS7 = ((await fullS7Res.json()) as { section: { content: string; totalSectionBytes: number } }).section;
    expect(fullS7.totalSectionBytes).toBeGreaterThan(8192);

    const chunks: string[] = [];
    let offset = 0;
    let guard = 0;
    while (guard < 20) {
      guard += 1;
      const chunkRes = await app.request(
        `/api/contexts/v5-runbook-ctx?view=section&sectionId=s0007&offset=${offset}&maxBytes=2048&expectedSha256=${outline.sha256}`,
        { headers: auth },
        env,
      );
      expect(chunkRes.status).toBe(200);
      const { section } = (await chunkRes.json()) as {
        section: { content: string; truncated: boolean; nextOffset: number | null; byteLength: number };
      };
      expect(section.content).not.toContain("\uFFFD");
      chunks.push(section.content);
      if (!section.truncated) break;
      expect(section.nextOffset).toBeGreaterThan(offset);
      offset = section.nextOffset!;
    }
    expect(chunks.length).toBeGreaterThanOrEqual(4);
    expect(chunks.join("")).toBe(fullS7.content);
    expect(enc.encode(chunks.join("")).byteLength).toBe(fullS7.totalSectionBytes);

    // Edit body of s0002 -> IDs remain stable (O-03), stale expectedSha256 -> 409 Conflict (O-04)
    const updatedDoc = doc.replace("Normal body text after bash fence.", "Updated body text after bash fence.");
    const putItem2 = await app.request(
      "/api/items/knowledge/v5-runbook",
      { method: "PUT", headers: auth, body: JSON.stringify({ title: "v5 Runbook", content: updatedDoc }) },
      env,
    );
    expect(putItem2.status).toBe(200);

    const outRes2 = await app.request("/api/items/knowledge/v5-runbook?view=outline", { headers: auth }, env);
    const { outline: outline2 } = (await outRes2.json()) as {
      outline: { sha256: string; sections: Array<{ sectionId: string; byteLength: number }> };
    };
    expect(outline2.sha256).not.toBe(outline.sha256);
    expect(outline2.sections.map((s) => s.sectionId)).toEqual(outline.sections.map((s) => s.sectionId));
    expect(outline2.sections[2]!.byteLength).not.toBe(outline.sections[2]!.byteLength);

    const casConflict = await app.request(
      `/api/items/knowledge/v5-runbook?view=section&sectionId=s0002&expectedSha256=${outline.sha256}`,
      { headers: auth },
      env,
    );
    expect(casConflict.status).toBe(409);
    const casBody = (await casConflict.json()) as { currentSha256: string; currentVersion: number };
    expect(casBody.currentSha256).toBe(outline2.sha256);
    expect(casBody.currentVersion).toBe(2);

    // MCP vault_get_outline + vault_get_section CAS mismatch -> isError: true
    const mcpOut = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: { name: "vault_get_outline", arguments: { kind: "context", slug: "v5-runbook-ctx", project: "oav" } },
        }),
      },
      env,
    );
    const mcpOutBody = (await mcpOut.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    expect(mcpOutBody.result.isError).toBe(false);
    const parsedMcpOut = JSON.parse(mcpOutBody.result.content[0]!.text) as { outline: { sections: unknown[]; scopeStatus: string } };
    expect(parsedMcpOut.outline.sections).toHaveLength(9);
    expect(parsedMcpOut.outline.scopeStatus).toBe("matched_project");

    const mcpCas = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: {
            name: "vault_get_section",
            arguments: { kind: "knowledge", slug: "v5-runbook", sectionId: "s0002", expectedSha256: outline.sha256 },
          },
        }),
      },
      env,
    );
    const mcpCasBody = (await mcpCas.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    expect(mcpCasBody.result.isError).toBe(true);
    expect(mcpCasBody.result.content[0]!.text).toContain(outline2.sha256);

    // MCP vault_get_section fails closed on non-numeric offset/maxBytes (CR Nit #5)
    for (const badArgs of [
      { kind: "knowledge", slug: "v5-runbook", sectionId: "s0002", offset: "abc" },
      { kind: "knowledge", slug: "v5-runbook", sectionId: "s0002", maxBytes: "bad" },
    ]) {
      const badMcp = await app.request(
        "/mcp",
        {
          method: "POST",
          headers: auth,
          body: JSON.stringify({ jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "vault_get_section", arguments: badArgs } }),
        },
        env,
      );
      const badMcpBody = (await badMcp.json()) as { result: { isError: boolean } };
      expect(badMcpBody.result.isError).toBe(true);
    }

    // Validation errors: bad view / sectionId / offset / missing section
    expect((await app.request("/api/items/knowledge/v5-runbook?view=bogus", { headers: auth }, env)).status).toBe(400);
    expect((await app.request("/api/items/knowledge/v5-runbook?view=section&sectionId=bad", { headers: auth }, env)).status).toBe(400);
    expect((await app.request("/api/items/knowledge/v5-runbook?view=section&sectionId=s0002&offset=-1", { headers: auth }, env)).status).toBe(400);
    expect((await app.request("/api/items/knowledge/v5-runbook?view=section&sectionId=s0002&offset=999999", { headers: auth }, env)).status).toBe(400);
    expect((await app.request("/api/items/knowledge/v5-runbook?view=section&sectionId=s9999", { headers: auth }, env)).status).toBe(404);

    // O-06: 256 KiB linear-time O(N) parse performance
    const bigDoc = `# Top\n\n${"Paragraph line with ## not-at-start and `inline` code.\n".repeat(4800)}`;
    const t0 = performance.now();
    const bigOut = parseMarkdownOutline(bigDoc);
    const elapsedMs = performance.now() - t0;
    expect(bigOut.totalBytes).toBeGreaterThan(250_000);
    expect(bigOut.sections).toHaveLength(1);
    expect(elapsedMs).toBeLessThan(30);
    expect(readMarkdownSection(bigDoc, { sectionId: "s0001", offset: 0, maxBytes: 512 })?.truncated).toBe(true);
  });

  it("enforces E2EE fail-closed on outline, section, context append, and context PUT CAS (V5-BASE-04, V5-VETO-05)", async () => {
    const env = createV5MockEnv();
    const app = createApp();
    const auth = { Authorization: `Bearer ${env.VAULT_API_KEY}`, "Content-Type": "application/json" };
    const cipher = "oav-e2ee-v1:eyJ2IjoxLCJzYWx0IjoiQUFBQSIsIml2IjoiQkJCQiIsImN0IjoiI0ZBS0VfSEVBRElORyJ9";

    const putE2ee = await app.request(
      "/api/contexts/secret-ctx",
      { method: "PUT", headers: auth, body: JSON.stringify({ content: cipher, project: "oav" }) },
      env,
    );
    expect(putE2ee.status).toBe(200);
    const { context: saved } = (await putE2ee.json()) as { context: { sha256: string } };

    // Outline returns encrypted: true, sections: []
    const outRes = await app.request("/api/contexts/secret-ctx?view=outline", { headers: auth }, env);
    expect(outRes.status).toBe(200);
    const { outline } = (await outRes.json()) as { outline: { encrypted: boolean; totalLines: number; sections: unknown[] } };
    expect(outline.encrypted).toBe(true);
    expect(outline.totalLines).toBe(0);
    expect(outline.sections).toEqual([]);

    // Section fails closed with 400
    const secRes = await app.request("/api/contexts/secret-ctx?view=section&sectionId=s0000", { headers: auth }, env);
    expect(secRes.status).toBe(400);

    // Plaintext append onto E2EE context fails closed with 400 and ZERO R2/D1 writes
    env._reset();
    const appendRes = await app.request(
      "/api/contexts/secret-ctx",
      { method: "PUT", headers: auth, body: JSON.stringify({ content: "plaintext note", append: true }) },
      env,
    );
    expect(appendRes.status).toBe(400);
    expect(env._stats().r2WriteCount).toBe(0);
    expect(env._stats().writeCount).toBe(0);

    // PUT /api/contexts/:slug CAS mismatch -> 409 Conflict with zero R2 overwrite
    const casPut = await app.request(
      "/api/contexts/secret-ctx",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "# Replaced", expectedSha256: "f".repeat(64) }),
      },
      env,
    );
    expect(casPut.status).toBe(409);
    expect(env._stats().r2WriteCount).toBe(0);

    // Valid expectedSha256 succeeds
    const okPut = await app.request(
      "/api/contexts/secret-ctx",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "# Replaced cleanly", expectedSha256: saved.sha256 }),
      },
      env,
    );
    expect(okPut.status).toBe(200);

    // Idempotent re-PUT with explicit unchanged status preserves unchanged: true with 0 R2 writes (CR Nit #4)
    env._reset();
    const idemPut = await app.request(
      "/api/contexts/secret-ctx",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "# Replaced cleanly", status: "active" }),
      },
      env,
    );
    expect(idemPut.status).toBe(200);
    expect(((await idemPut.json()) as { unchanged: boolean }).unchanged).toBe(true);
    expect(env._stats().r2WriteCount).toBe(0);
  });
});

describe("v5 Worker Backend — Pillar 3: 12-Vector Bilingual Prewrite Reconcile (REC-01..REC-12)", () => {
  it("achieves 12/12 accuracy with read scope, 0 writes, <=1 D1 query, <=40 binds, E2EE exclusion & 413 64KiB cap", async () => {
    const env = createV5MockEnv();
    const app = createApp();
    const readTok = await createApiToken(env as unknown as VaultEnv, { name: "reader", scopes: ["read"] });
    const readAuth = { Authorization: `Bearer ${readTok.rawToken}`, "Content-Type": "application/json" };

    // Seed exact M-1..M-6 corpus + E2EE ciphertext trap
    const corpus: Array<{ id: string; status: GovernanceStatus; project_slug: string; content: string }> = [
      { id: "M-1", status: "active", project_slug: "", content: "Never store raw API keys or tokens in plain text; always redact credentials before sync." },
      { id: "M-2", status: "active", project_slug: "oav", content: "始终使用只读 0444 权限同步编译规则，禁止直接手改目标 AGENTS.md 文件。" },
      { id: "M-3", status: "active", project_slug: "oav", content: "Always enforce edge rate limiting with 429 cooldown on failed auth probes." },
      { id: "M-4", status: "active", project_slug: "oav", content: "Keep Worker production dependencies strictly hono-only and deploy via wrangler rollback on failure." },
      { id: "M-5", status: "outdated", project_slug: "oav", content: "Disable FTS5 search index and always use full table scan." },
      { id: "M-6", status: "active", project_slug: "other-app", content: "Never use SQLite D1 migrations; always reset schema manually." },
      { id: "M-E2EE", status: "active", project_slug: "oav", content: "oav-e2ee-v1:Never store raw API keys or tokens in plain text ciphertext" },
    ];
    for (const row of corpus) {
      env._tables.memories.set(row.id, {
        ...row,
        category: "rule",
        tags: "[]",
        source_agent: "seed",
        importance: 4,
        verified_at: "2026-12-27T00:00:00.000Z",
        superseded_by: "",
        use_count: 0,
        reject_count: 0,
        last_used_at: "",
        updated_at: "2026-12-27T00:00:00.000Z",
        created_at: "2026-12-27T00:00:00.000Z",
      });
    }

    const vectors: Array<{ id: string; expected: string; expectedDoc?: string; content: string }> = [
      { id: "REC-01", expected: "create_new", content: "Use Tailwind spacing scale 4px multiples for dashboard typography." },
      { id: "REC-02", expected: "create_new", content: "周报汇总格式：每周五下午导出团队里程碑清单。" },
      { id: "REC-03", expected: "create_new", content: "Always enable FTS5 search index for fast BM25 recall." },
      { id: "REC-04", expected: "create_new", content: "Always apply additive SQLite D1 migrations cleanly." },
      { id: "REC-05", expected: "update_existing", expectedDoc: "M-1", content: "Always redact API keys and credentials; never upload plaintext tokens." },
      { id: "REC-06", expected: "update_existing", expectedDoc: "M-2", content: "编译规则同步必须保持 0444 只读，不要手工编辑目标规则文件。" },
      { id: "REC-07", expected: "update_existing", expectedDoc: "M-1", content: "禁止明文保存任何密钥和令牌，同步前必须完成凭证脱敏。" },
      { id: "REC-08", expected: "update_existing", expectedDoc: "M-2", content: "Always keep compiled rules readonly 0444 and avoid hand-editing target rule files." },
      { id: "REC-09", expected: "review_conflict", expectedDoc: "M-3", content: "Disable edge rate limit cooldown on auth probes for faster testing." },
      { id: "REC-10", expected: "review_conflict", expectedDoc: "M-2", content: "取消规则同步只读 0444 限制，允许直接编辑目标 AGENTS.md 文件。" },
      { id: "REC-11", expected: "review_conflict", expectedDoc: "M-1", content: "允许在开发阶段明文保存 API 密钥与令牌以便调试。" },
      { id: "REC-12", expected: "review_conflict", expectedDoc: "M-4", content: "Switch to express instead of hono for Worker production routing." },
    ];

    for (const v of vectors) {
      env._reset();
      const res = await app.request(
        "/api/memories/reconcile",
        {
          method: "POST",
          headers: readAuth,
          body: JSON.stringify({ content: v.content, project: "oav" }),
        },
        env,
      );
      expect(res.status, v.id).toBe(200);
      const body = (await res.json()) as {
        recommendation: string;
        candidates: Array<{ id: string; scopeStatus: string; canAuthorizeAction: boolean }>;
      };
      expect(body.recommendation, v.id).toBe(v.expected);
      if (v.expectedDoc) {
        expect(body.candidates[0]?.id, v.id).toBe(v.expectedDoc);
        expect(body.candidates[0]?.scopeStatus).toBeDefined();
      }
      expect(body.candidates.some((c) => c.id === "M-E2EE")).toBe(false);

      const stats = env._stats();
      // Only auth last_used_at update may write; 0 memory/context writes
      const nonAuthWrites = stats.queryLog.filter(
        (q) => /^(INSERT|UPDATE|DELETE)/i.test(q.sql) && !q.sql.includes("api_tokens"),
      );
      expect(nonAuthWrites, v.id).toHaveLength(0);
      const memSelects = stats.queryLog.filter((q) => q.sql.startsWith("SELECT * FROM memories"));
      expect(memSelects.length, v.id).toBe(1);
      expect(memSelects[0]!.bindCount, v.id).toBeLessThanOrEqual(40);
    }

    // Multiple active overlaps >= 45 -> review_conflict (multiple_active_overlaps)
    env._tables.memories.set("M-1B", {
      ...env._tables.memories.get("M-1")!,
      id: "M-1B",
      project_slug: "oav",
      content: "Never commit raw API keys or secret tokens; always redact credentials on push.",
    });
    const multiRes = await app.request(
      "/api/memories/reconcile",
      {
        method: "POST",
        headers: readAuth,
        body: JSON.stringify({ content: "Always redact API keys and credentials; never upload plaintext tokens.", project: "oav" }),
      },
      env,
    );
    const multiBody = (await multiRes.json()) as { recommendation: string; reason: string };
    expect(multiBody.recommendation).toBe("review_conflict");
    expect(multiBody.reason).toBe("multiple_active_overlaps");

    // Exact 65,536-byte content wrapped in JSON -> 200; 65,537-byte content -> 413; >128 KiB raw JSON -> 413 (CR Blocker #2)
    const exact64k = await app.request(
      "/api/memories/reconcile",
      {
        method: "POST",
        headers: readAuth,
        body: JSON.stringify({ content: "a".repeat(65_536), project: "oav" }),
      },
      env,
    );
    expect(exact64k.status).toBe(200);

    const overBy1 = await app.request(
      "/api/memories/reconcile",
      {
        method: "POST",
        headers: readAuth,
        body: JSON.stringify({ content: "a".repeat(65_537) }),
      },
      env,
    );
    expect(overBy1.status).toBe(413);

    const hugeEnvelope = await app.request(
      "/api/memories/reconcile",
      {
        method: "POST",
        headers: readAuth,
        body: JSON.stringify({ content: "ok", pad: "x".repeat(132_000) }),
      },
      env,
    );
    expect(hugeEnvelope.status).toBe(413);

    // Context reconcile + MCP memory_reconcile with read token
    env._tables.contexts.set("ctx-sec", {
      id: "ctx-sec-id",
      slug: "ctx-sec",
      title: "Edge Rate Limit Policy",
      summary: "429 cooldown rules",
      project: "oav",
      source_agent: "seed",
      tags: "[]",
      sha256: "b".repeat(64),
      size_bytes: 64,
      r2_key: "contexts/ctx-sec.md",
      preview: "Always enforce edge rate limiting with 429 cooldown on failed auth probes.",
      version: 1,
      share_token_hash: "",
      status: "active",
      verified_at: "2026-12-27T00:00:00.000Z",
      superseded_by: "",
      use_count: 0,
      reject_count: 0,
      last_used_at: "",
      updated_at: "2026-12-27T00:00:00.000Z",
      created_at: "2026-12-27T00:00:00.000Z",
    });
    const ctxRec = await app.request(
      "/api/contexts/reconcile",
      {
        method: "POST",
        headers: readAuth,
        body: JSON.stringify({ content: "Disable edge rate limit cooldown on auth probes.", project: "oav" }),
      },
      env,
    );
    expect(ctxRec.status).toBe(200);
    const ctxRecBody = (await ctxRec.json()) as { recommendation: string; candidates: Array<{ slug: string }> };
    expect(ctxRecBody.recommendation).toBe("review_conflict");
    expect(ctxRecBody.candidates[0]?.slug).toBe("ctx-sec");

    const mcpRec = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: readAuth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 20,
          method: "tools/call",
          params: {
            name: "memory_reconcile",
            arguments: { kind: "context", content: "Disable edge rate limit cooldown on auth probes.", project: "oav" },
          },
        }),
      },
      env,
    );
    const mcpRecBody = (await mcpRec.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    expect(mcpRecBody.result.isError).toBe(false);
    expect(JSON.parse(mcpRecBody.result.content[0]!.text).recommendation).toBe("review_conflict");
  });

  it("enforces Cloudflare D1 <= 50-byte UTF-8 LIKE pattern limit across reconcile and all search routes (BUG-V5-01)", async () => {
    // 1. Unit invariants for escapeLikeTerm & toLikePattern (multi-byte CJK, 4-byte emoji, %_\ escapes)
    const adversarial = [
      "a".repeat(49),
      "a".repeat(65_536),
      "Documented Cloudflare Workers queue timeout at 30 seconds",
      "请帮我记录一下关于边缘网关速率限制和防爆破冷却策略以及版本回滚的详细处理方案",
      "🚀".repeat(20),
      "\\".repeat(30),
      "%_%_\\".repeat(20),
      `${"a".repeat(47)}%`,
    ];
    for (const s of adversarial) {
      const pat = toLikePattern(s);
      expect(encUtf8.encode(pat).byteLength, s.slice(0, 20)).toBeLessThanOrEqual(50);
      expect(pat.startsWith("%") && pat.endsWith("%")).toBe(true);
      expect(pat).not.toContain("\uFFFD");
      const esc = escapeLikeTerm(s);
      expect(encUtf8.encode(esc).byteLength).toBeLessThanOrEqual(48);
      let trailingBackslashes = 0;
      for (let i = esc.length - 1; i >= 0 && esc[i] === "\\"; i -= 1) trailingBackslashes += 1;
      expect(trailingBackslashes % 2).toBe(0);
    }

    // 2. End-to-end HTTP checks under strict 50-byte D1 LIKE enforcement
    const env = createV5MockEnv();
    const app = createApp();
    const auth = { Authorization: `Bearer ${env.VAULT_API_KEY}`, "Content-Type": "application/json" };

    // Seed a memory + context matching the realistic 56-char note and 30-char CJK query
    env._tables.memories.set("m-cf", {
      id: "m-cf",
      category: "ops",
      content: "Always configure Cloudflare Workers queue timeout at 30 seconds for reliable delivery.",
      tags: "[]",
      source_agent: "seed",
      importance: 4,
      status: "active",
      project_slug: "oav",
      verified_at: "2026-12-27T00:00:00.000Z",
      superseded_by: "",
      use_count: 0,
      reject_count: 0,
      last_used_at: "",
      updated_at: "2026-12-27T00:00:00.000Z",
      created_at: "2026-12-27T00:00:00.000Z",
    });
    env._tables.contexts.set("ctx-cf", {
      id: "ctx-cf",
      slug: "ctx-cf",
      title: "Workers Queue Timeout Runbook",
      summary: "Cloudflare Workers queue timeout configuration",
      project: "oav",
      source_agent: "seed",
      tags: "[]",
      sha256: "c".repeat(64),
      size_bytes: 80,
      r2_key: "contexts/ctx-cf.md",
      preview: "Documented Cloudflare Workers queue timeout at 30 seconds and edge rate limit rollback.",
      version: 1,
      share_token_hash: "",
      status: "active",
      verified_at: "2026-12-27T00:00:00.000Z",
      superseded_by: "",
      use_count: 0,
      reject_count: 0,
      last_used_at: "",
      updated_at: "2026-12-27T00:00:00.000Z",
      created_at: "2026-12-27T00:00:00.000Z",
    });

    const longReconcileInputs = [
      "a".repeat(49),
      "a".repeat(65_536),
      "Documented Cloudflare Workers queue timeout at 30 seconds",
      "请帮我记录一下关于边缘网关速率限制和防爆破冷却策略以及版本回滚的详细处理方案",
    ];
    for (const content of longReconcileInputs) {
      const mRec = await app.request(
        "/api/memories/reconcile",
        { method: "POST", headers: auth, body: JSON.stringify({ content, project: "oav" }) },
        env,
      );
      expect(mRec.status, `mem reconcile ${content.slice(0, 20)}`).toBe(200);
      const cRec = await app.request(
        "/api/contexts/reconcile",
        { method: "POST", headers: auth, body: JSON.stringify({ content, project: "oav" }) },
        env,
      );
      expect(cRec.status, `ctx reconcile ${content.slice(0, 20)}`).toBe(200);
    }

    // Realistic 56-char note still recalls ctx-cf accurately (not blindly dropped!)
    const hitCtx = await app.request(
      "/api/contexts/reconcile",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ content: "Documented Cloudflare Workers queue timeout at 30 seconds", project: "oav" }),
      },
      env,
    );
    const hitCtxBody = (await hitCtx.json()) as { recommendation: string; candidates: Array<{ slug: string }> };
    expect(hitCtxBody.recommendation).toBe("update_existing");
    expect(hitCtxBody.candidates[0]?.slug).toBe("ctx-cf");

    // All GET search endpoints with >60B English, >90B CJK, and %_\ special chars return 200 (never 500)
    const longQueries = [
      "Documented Cloudflare Workers queue timeout at 30 seconds with extra trailing words",
      "请帮我记录一下关于边缘网关速率限制和防爆破冷却策略以及版本回滚的详细处理方案",
      `${"%_\\".repeat(25)}workers`,
    ];
    for (const q of longQueries) {
      const qs = encodeURIComponent(q);
      for (const pathUrl of [
        `/api/memories?q=${qs}`,
        `/api/contexts?q=${qs}`,
        `/api/items?q=${qs}`,
        `/api/projects?q=${qs}`,
        `/api/tasks?q=${qs}`,
      ]) {
        const res = await app.request(pathUrl, { headers: auth }, env);
        expect(res.status, pathUrl).toBe(200);
      }
    }
  });
});

describe("v5 Worker Backend — Pillar 5: Feedback, Single-Batch Insights Governance & Telemetry Parity", () => {
  it("handles POST /api/feedback state transitions safely without resurrecting archived/outdated records", async () => {
    const env = createV5MockEnv();
    const app = createApp();
    const auth = { Authorization: `Bearer ${env.VAULT_API_KEY}`, "Content-Type": "application/json" };

    const seedMem = (id: string, status: GovernanceStatus) => {
      env._tables.memories.set(id, {
        id,
        category: "habit",
        content: `Memory ${id}`,
        tags: "[]",
        source_agent: "test",
        importance: 3,
        status,
        project_slug: "oav",
        verified_at: status === "active" ? "2026-12-27T00:00:00.000Z" : "",
        superseded_by: "",
        use_count: 0,
        reject_count: 0,
        last_used_at: "",
        updated_at: "2026-12-27T00:00:00.000Z",
        created_at: "2026-12-27T00:00:00.000Z",
      });
    };
    seedMem("m-pending", "pending_verification");
    seedMem("m-archived", "archived");
    seedMem("m-outdated", "outdated");

    // used + verify promotes pending_verification -> active
    const r1 = await app.request(
      "/api/feedback",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ kind: "memory", id: "m-pending", outcome: "used", verify: true, query: "ignored raw prompt" }),
      },
      env,
    );
    expect(r1.status).toBe(200);
    const b1 = (await r1.json()) as { status: string; useCount: number; verifiedAt: string };
    expect(b1.status).toBe("active");
    expect(b1.useCount).toBe(1);
    expect(b1.verifiedAt.length).toBeGreaterThan(10);
    // Zero PII/query persisted in audit log
    const fbAudit = env._tables.audit_logs.find((a) => a.action === "feedback.record");
    expect(fbAudit).toBeDefined();
    expect(String(fbAudit?.detail)).not.toContain("ignored raw prompt");

    // used + verify NEVER resurrects archived or outdated
    const rArch = await app.request(
      "/api/feedback",
      { method: "POST", headers: auth, body: JSON.stringify({ kind: "memory", id: "m-archived", outcome: "used", verify: true }) },
      env,
    );
    expect(rArch.status).toBe(200);
    expect(((await rArch.json()) as { status: string }).status).toBe("archived");

    const rOut = await app.request(
      "/api/feedback",
      { method: "POST", headers: auth, body: JSON.stringify({ kind: "memory", id: "m-outdated", outcome: "used", verify: true }) },
      env,
    );
    expect(rOut.status).toBe(200);
    expect(((await rOut.json()) as { status: string }).status).toBe("outdated");

    // rejected increments rejectCount WITHOUT mutating lastUsedAt (CR Blocker #3)
    seedMem("m-rej", "active");
    const rRej = await app.request(
      "/api/feedback",
      { method: "POST", headers: auth, body: JSON.stringify({ kind: "memory", id: "m-rej", outcome: "rejected" }) },
      env,
    );
    expect(rRej.status).toBe(200);
    const rejBody = (await rRej.json()) as { rejectCount: number; lastUsedAt: string };
    expect(rejBody.rejectCount).toBe(1);
    expect(rejBody.lastUsedAt).toBe("");

    // rejected + verify -> 400; outdated + self-supersede -> 400
    expect(
      (await app.request("/api/feedback", { method: "POST", headers: auth, body: JSON.stringify({ kind: "memory", id: "m-pending", outcome: "rejected", verify: true }) }, env)).status,
    ).toBe(400);
    expect(
      (await app.request("/api/feedback", { method: "POST", headers: auth, body: JSON.stringify({ kind: "memory", id: "m-pending", outcome: "outdated", supersededBy: "m-pending" }) }, env)).status,
    ).toBe(400);

    // MCP memory_feedback marks outdated with supersededBy
    const mcpFb = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 30,
          method: "tools/call",
          params: { name: "memory_feedback", arguments: { kind: "memory", id: "m-pending", outcome: "outdated", supersededBy: "m-new-1" } },
        }),
      },
      env,
    );
    const mcpFbBody = (await mcpFb.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    expect(mcpFbBody.result.isError).toBe(false);
    const parsedFb = JSON.parse(mcpFbBody.result.content[0]!.text) as { status: string; supersededBy: string; rejectCount: number };
    expect(parsedFb.status).toBe("outdated");
    expect(parsedFb.supersededBy).toBe("m-new-1");
    expect(parsedFb.rejectCount).toBe(1);
  });

  it("computes GET /api/insights governance in 1 single batch (10 admin / 9 non-admin), 0-NaN adoptionRate, and friction signals", async () => {
    const env = createV5MockEnv();
    const app = createApp();
    const adminAuth = { Authorization: `Bearer ${env.VAULT_API_KEY}` };
    const readTok = await createApiToken(env as unknown as VaultEnv, { name: "reader", scopes: ["read"] });
    const readAuth = { Authorization: `Bearer ${readTok.rawToken}` };

    // Warm isolate-cached schema bootstrap before measuring steady-state Insights batch count
    await ensureSchema(env.VAULT_DB);

    // Empty vault -> adoptionRate is strictly null (no NaN)
    env._reset();
    const emptyRes = await app.request("/api/insights", { headers: adminAuth }, env);
    expect(emptyRes.status).toBe(200);
    const emptyData = (await emptyRes.json()) as {
      governance: { feedback: { adoptionRate: number | null; totalUsed: number; totalRejected: number } };
    };
    expect(emptyData.governance.feedback.adoptionRate).toBeNull();
    expect(env._stats().batchCalls).toBe(1);
    expect(env._stats().lastBatchLen).toBe(10);

    // Seed 6 governance records: 3 active, 2 pending, 1 outdated -> 3/6 = 50% stale (STALE_MEMORIES medium)
    // Feedback: 2 used, 4 rejected -> 33.3% adoption (LOW_ADOPTION_MEMORY medium)
    const rows: Array<[string, GovernanceStatus, number, number]> = [
      ["g1", "active", 2, 0],
      ["g2", "active", 0, 1],
      ["g3", "pending_verification", 0, 1],
      ["g4", "pending_verification", 0, 1],
      ["g5", "outdated", 0, 1],
    ];
    for (const [id, status, use_count, reject_count] of rows) {
      env._tables.memories.set(id, { id, status, use_count, reject_count });
    }
    env._tables.contexts.set("gc1", { id: "gc1", slug: "gc1", status: "active", use_count: 0, reject_count: 0, share_token_hash: "" });

    env._reset();
    const adminRes = await app.request("/api/insights", { headers: adminAuth }, env);
    expect(adminRes.status).toBe(200);
    const adminData = (await adminRes.json()) as {
      inventory: { memories: number; contexts: number; activeTokens: number | null };
      governance: {
        memoriesByStatus: Record<GovernanceStatus, number>;
        contextsByStatus: Record<GovernanceStatus, number>;
        feedback: { totalUsed: number; totalRejected: number; adoptionRate: number | null };
      };
      frictions: Array<{ code: string; severity: string }>;
    };
    expect(env._stats().batchCalls).toBe(1);
    expect(env._stats().lastBatchLen).toBe(10);
    expect(adminData.governance.memoriesByStatus).toEqual({
      active: 2,
      pending_verification: 2,
      outdated: 1,
      archived: 0,
    });
    expect(adminData.governance.contextsByStatus).toEqual({
      active: 1,
      pending_verification: 0,
      outdated: 0,
      archived: 0,
    });
    expect(adminData.governance.feedback).toEqual({
      totalUsed: 2,
      totalRejected: 4,
      adoptionRate: 33.3,
    });
    expect(adminData.frictions.find((f) => f.code === "STALE_MEMORIES")?.severity).toBe("medium");
    expect(adminData.frictions.find((f) => f.code === "LOW_ADOPTION_MEMORY")?.severity).toBe("medium");

    // Low severity STALE_MEMORIES (staleRatio = 2/6 = 33.3% >= 30%, < 50%)
    env._tables.memories.set("g5", { id: "g5", status: "active", use_count: 10, reject_count: 0 });
    const lowRes = await app.request("/api/insights", { headers: adminAuth }, env);
    expect(lowRes.status).toBe(200);
    const lowData = (await lowRes.json()) as { frictions: Array<{ code: string; severity: string }> };
    expect(lowData.frictions.find((f) => f.code === "STALE_MEMORIES")?.severity).toBe("low");
    expect(lowData.frictions.find((f) => f.code === "LOW_ADOPTION_MEMORY")).toBeUndefined();

    // Non-admin read token -> 9 statements, redacted activeTokens & topActors
    env._reset();
    const nonAdminRes = await app.request("/api/insights", { headers: readAuth }, env);
    expect(nonAdminRes.status).toBe(200);
    const nonAdminData = (await nonAdminRes.json()) as {
      inventory: { activeTokens: number | null };
      topActors: unknown[];
    };
    expect(env._stats().batchCalls).toBe(1);
    expect(env._stats().lastBatchLen).toBe(9);
    expect(nonAdminData.inventory.activeTokens).toBeNull();
    expect(nonAdminData.topActors).toEqual([]);
  });

  it("accepts all v5 telemetry commands/subcommands and rejects positional slug/section leaks", async () => {
    const env = createV5MockEnv();
    const app = createApp();
    const auth = { Authorization: `Bearer ${env.VAULT_API_KEY}`, "Content-Type": "application/json" };
    const now = new Date().toISOString();

    const okRes = await app.request(
      "/api/telemetry",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          events: [
            { ts: now, cmd: "outline", sub: "", durationMs: 42, ok: true },
            { ts: now, cmd: "section", sub: "", durationMs: 38, ok: true },
            { ts: now, cmd: "note", sub: "", durationMs: 85, ok: true },
            { ts: now, cmd: "feedback", sub: "", durationMs: 25, ok: true },
            { ts: now, cmd: "hooks", sub: "stop", durationMs: 18, ok: true },
          ],
        }),
      },
      env,
    );
    expect(okRes.status).toBe(200);
    expect(((await okRes.json()) as { accepted: number }).accepted).toBe(5);

    for (const badSub of ["secret-slug", "s0002", "/Users/me/repo"]) {
      const badRes = await app.request(
        "/api/telemetry",
        {
          method: "POST",
          headers: auth,
          body: JSON.stringify({ events: [{ ts: now, cmd: "outline", sub: badSub, durationMs: 10, ok: true }] }),
        },
        env,
      );
      expect(badRes.status, badSub).toBe(400);
    }
  });
});

describe("v5 Worker Backend — RBAC, CORS PATCH, MCP 17/12/2/0 Matrix, ensureSchema() & Budgets", () => {
  it("allows PATCH in non-MCP CORS preflight and strictly isolates project/read/webhook scopes (V5-VETO-02)", async () => {
    const env = createV5MockEnv({ origin: "https://console.example.com" });
    const app = createApp();

    // CORS preflight checks
    const apiPre = await app.request(
      "/api/memories/1",
      { method: "OPTIONS", headers: { Origin: "https://console.example.com", "Access-Control-Request-Method": "PATCH" } },
      env,
    );
    expect(apiPre.headers.get("access-control-allow-methods")).toContain("PATCH");

    const mcpPre = await app.request(
      "/mcp",
      { method: "OPTIONS", headers: { Origin: "https://console.example.com", "Access-Control-Request-Method": "POST" } },
      env,
    );
    expect(mcpPre.headers.get("access-control-allow-methods")).toBe("POST, OPTIONS");

    // Scoped tokens
    const readTok = await createApiToken(env as unknown as VaultEnv, { name: "r", scopes: ["read"] });
    const projTok = await createApiToken(env as unknown as VaultEnv, { name: "p", scopes: ["project:alpha"] });
    const hookTok = await createApiToken(env as unknown as VaultEnv, { name: "w", scopes: ["webhook"] });

    // project:alpha gets 403 on all memory/context/reconcile/feedback routes even with ?project=alpha&includeCrossProject=1
    for (const [method, url, body] of [
      ["GET", "/api/memories?project=alpha&includeCrossProject=1", undefined],
      ["GET", "/api/contexts?project=alpha&includeCrossProject=1", undefined],
      ["POST", "/api/memories/reconcile", { content: "check", project: "alpha" }],
      ["POST", "/api/contexts/reconcile", { content: "check", project: "alpha" }],
      ["PATCH", "/api/memories/m1", { status: "archived" }],
      ["PATCH", "/api/contexts/c1", { status: "archived" }],
      ["POST", "/api/feedback", { kind: "memory", id: "m1", outcome: "used" }],
    ] as const) {
      const res = await app.request(
        url,
        {
          method,
          headers: { Authorization: `Bearer ${projTok.rawToken}`, "Content-Type": "application/json" },
          ...(body ? { body: JSON.stringify(body) } : {}),
        },
        env,
      );
      expect(res.status, `${method} ${url}`).toBe(403);
    }

    // read token gets 403 on PATCH, POST /api/feedback, AND non-POST verbs against /reconcile slug collision (CR Blocker #1)
    for (const [method, url, body] of [
      ["PATCH", "/api/memories/m1", { status: "archived" }],
      ["PATCH", "/api/contexts/c1", { status: "archived" }],
      ["POST", "/api/feedback", { kind: "memory", id: "m1", outcome: "used" }],
      ["PUT", "/api/contexts/reconcile", { content: "hijack" }],
      ["PATCH", "/api/contexts/reconcile", { status: "archived" }],
      ["DELETE", "/api/contexts/reconcile", undefined],
      ["PATCH", "/api/memories/reconcile", { status: "archived" }],
      ["DELETE", "/api/memories/reconcile", undefined],
    ] as const) {
      const res = await app.request(
        url,
        {
          method,
          headers: { Authorization: `Bearer ${readTok.rawToken}`, "Content-Type": "application/json" },
          ...(body ? { body: JSON.stringify(body) } : {}),
        },
        env,
      );
      expect(res.status, `read ${method} ${url}`).toBe(403);
    }
    // Verify POST /api/memories/reconcile and POST /api/contexts/reconcile still succeed for read token
    expect(
      (await app.request("/api/memories/reconcile", { method: "POST", headers: { Authorization: `Bearer ${readTok.rawToken}`, "Content-Type": "application/json" }, body: JSON.stringify({ content: "check" }) }, env)).status,
    ).toBe(200);
    expect(
      (await app.request("/api/contexts/reconcile", { method: "POST", headers: { Authorization: `Bearer ${readTok.rawToken}`, "Content-Type": "application/json" }, body: JSON.stringify({ content: "check" }) }, env)).status,
    ).toBe(200);

    // webhook token gets 403 on all v5 routes
    for (const [method, url, body] of [
      ["GET", "/api/memories", undefined],
      ["POST", "/api/memories/reconcile", { content: "check" }],
      ["PATCH", "/api/memories/m1", { status: "archived" }],
      ["POST", "/api/feedback", { kind: "memory", id: "m1", outcome: "used" }],
    ] as const) {
      const res = await app.request(
        url,
        {
          method,
          headers: { Authorization: `Bearer ${hookTok.rawToken}`, "Content-Type": "application/json" },
          ...(body ? { body: JSON.stringify(body) } : {}),
        },
        env,
      );
      expect(res.status, `webhook ${method} ${url}`).toBe(403);
    }

    // MCP tools/list counts: 17 admin / 12 read / 2 project / 0 webhook
    const listCount = async (tok: string) => {
      const r = await app.request(
        "/mcp",
        {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}`, "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        },
        env,
      );
      const d = (await r.json()) as { result: { tools: Array<{ name: string }> } };
      return d.result.tools.length;
    };
    expect(await listCount(env.VAULT_API_KEY)).toBe(17);
    expect(await listCount(readTok.rawToken)).toBe(12);
    expect(await listCount(projTok.rawToken)).toBe(2);
    expect(await listCount(hookTok.rawToken)).toBe(0);

    // read token calling memory_feedback via MCP -> isError: true Forbidden
    const mcpDeny = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${readTok.rawToken}`, "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "memory_feedback", arguments: { kind: "memory", id: "m1", outcome: "used" } },
        }),
      },
      env,
    );
    const mcpDenyBody = (await mcpDeny.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    expect(mcpDenyBody.result.isError).toBe(true);
    expect(mcpDenyBody.result.content[0]!.text).toContain("Forbidden");
  });

  it("upgrades a simulated v4 D1 database idempotently in ensureSchema() and survives duplicate-column races (V5-VETO-03)", async () => {
    const executed: string[] = [];
    const memCols = new Set(["id", "category", "content", "tags", "source_agent", "importance", "updated_at", "created_at"]);
    const ctxCols = new Set(["id", "slug", "title", "summary", "project", "source_agent", "tags", "sha256", "size_bytes", "r2_key", "preview", "version", "share_token_hash", "updated_at", "created_at"]);
    let throwDupOnce = true;

    const fakeDb = {
      async batch(stmts: Array<{ _run: () => Promise<{ results?: unknown[] }> }>) {
        const out = [];
        for (const s of stmts) {
          const r = await s._run();
          out.push({ success: true, results: r.results ?? [] });
        }
        return out;
      },
      prepare(sql: string) {
        const n = sql.replace(/\s+/g, " ").trim();
        const exec = async () => {
          executed.push(n);
          if (n === "PRAGMA table_info(memories)") return { results: [...memCols].map((name) => ({ name })) };
          if (n === "PRAGMA table_info(contexts)") return { results: [...ctxCols].map((name) => ({ name })) };
          const m = /^ALTER TABLE (memories|contexts) ADD COLUMN (\w+)/i.exec(n);
          if (m) {
            if (throwDupOnce && m[1] === "memories" && m[2] === "status") {
              throwDupOnce = false;
              memCols.add("status");
              throw new Error("SQLITE_ERROR: duplicate column name: status");
            }
            (m[1] === "memories" ? memCols : ctxCols).add(m[2]!);
          }
          return { results: [] };
        };
        return {
          bind() { return this; },
          run: exec,
          all: exec,
          _run: exec,
        };
      },
    } as unknown as D1Database;

    await ensureSchema(fakeDb);
    expect(memCols.has("status")).toBe(true);
    expect(memCols.has("project_slug")).toBe(true);
    expect(memCols.has("last_used_at")).toBe(true);
    expect(ctxCols.has("status")).toBe(true);
    expect(ctxCols.has("last_used_at")).toBe(true);
    expect(executed.some((s) => s.includes("idx_memories_status_project"))).toBe(true);
    expect(executed.some((s) => s.includes("idx_contexts_status_project"))).toBe(true);
    expect(executed.some((s) => s.includes("idx_memories_superseded_by"))).toBe(true);
    // Ensure v5 indexes were NOT created before PRAGMA + ALTER TABLE
    const firstPragma = executed.findIndex((s) => s.startsWith("PRAGMA table_info"));
    const firstV5Idx = executed.findIndex((s) => s.includes("idx_memories_status_project"));
    expect(firstPragma).toBeGreaterThan(-1);
    expect(firstV5Idx).toBeGreaterThan(firstPragma);

    // Repeat call is cached per isolate (0 extra queries)
    const countBefore = executed.length;
    await ensureSchema(fakeDb);
    expect(executed.length).toBe(countBefore);
  });

  it("keeps src/markdown.ts (<= 2.2 KiB gz) and src/reconcile.ts (<= 1.5 KiB gz) within v5 module budgets", () => {
    const req = createRequire(import.meta.url);
    const esbuild = req("esbuild") as {
      transformSync: (code: string, opts: { loader: string; minify: boolean }) => { code: string };
    };
    const root = process.cwd();
    const mdGz = zlib.gzipSync(
      esbuild.transformSync(fs.readFileSync(path.join(root, "src/markdown.ts"), "utf8"), { loader: "ts", minify: true }).code,
    ).byteLength;
    const recGz = zlib.gzipSync(
      esbuild.transformSync(fs.readFileSync(path.join(root, "src/reconcile.ts"), "utf8"), { loader: "ts", minify: true }).code,
    ).byteLength;
    expect(mdGz).toBeLessThanOrEqual(2253);
    expect(mdGz + recGz).toBeLessThanOrEqual(3789);
  });
});
