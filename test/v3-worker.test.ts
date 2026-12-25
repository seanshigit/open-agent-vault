import { describe, expect, it } from "vitest";
import { createApp, type CreateAppOptions } from "../src/index";
import { computeTrend, getVaultInsights, ingestTelemetryEvents } from "../src/insights";
import type { VaultEnv } from "../src/db";

/**
 * High-fidelity in-memory D1 + R2 mock supporting all v1–v3 tables, SQLite
 * nearest-rank p50/p95 telemetry aggregation, mcp_usage_hourly upserts,
 * auth_rate_limits, bind-param cap verification, and query counting.
 * Pure TypeScript (Node 20+ compatible, zero native addons).
 */
function createV3MockEnv(apiKey = "v3-master-secret", extra: { CORS_ALLOWED_ORIGINS?: string } = {}) {
  const r2Store = new Map<string, string>();
  const tables = {
    vault_items: new Map<string, Record<string, unknown>>(),
    vault_versions: [] as Array<Record<string, unknown>>,
    memories: new Map<string, Record<string, unknown>>(),
    tasks: new Map<string, Record<string, unknown>>(),
    sync_events: [] as Array<Record<string, unknown>>,
    projects: new Map<string, Record<string, unknown>>(),
    project_files: new Map<string, Record<string, unknown>>(),
    contexts: new Map<string, Record<string, unknown>>(),
    audit_logs: [] as Array<Record<string, unknown>>,
    api_tokens: new Map<string, Record<string, unknown>>(),
    telemetry_events: new Map<string, Record<string, unknown>>(),
    mcp_usage_hourly: new Map<string, Record<string, unknown>>(),
    auth_rate_limits: new Map<string, Record<string, unknown>>(),
  };

  let batchCalls = 0;
  let lastBatchLen = 0;
  let maxBindsInStmt = 0;
  let prepareCalls = 0;
  let r2GetCalls = 0;
  let failNextMcpUsage = false;
  let failNextSummary = false;

  const VAULT_BUCKET = {
    async put(key: string, value: string) {
      r2Store.set(key, value);
      return { key };
    },
    async get(key: string) {
      r2GetCalls += 1;
      const val = r2Store.get(key);
      if (val === undefined) return null;
      return { async text() { return val; } };
    },
    async delete(keyOrKeys: string | string[]) {
      if (Array.isArray(keyOrKeys)) for (const k of keyOrKeys) r2Store.delete(k);
      else r2Store.delete(keyOrKeys);
    },
  } as unknown as R2Bucket;

  const VAULT_DB = {
    async batch(statements: Array<{ _exec: () => Promise<{ results?: unknown[]; meta?: { changes: number } }> }>) {
      batchCalls += 1;
      lastBatchLen = statements.length;
      const out = [];
      for (const s of statements) {
        const res = await s._exec();
        out.push({ success: true, results: res.results ?? [], meta: res.meta ?? { changes: 0 } });
      }
      return out;
    },
    prepare(sql: string) {
      prepareCalls += 1;
      let args: unknown[] = [];
      const n = sql.replace(/\s+/g, " ").trim();

      const stmt = {
        bind(...values: unknown[]) {
          args = values;
          if (values.length > maxBindsInStmt) maxBindsInStmt = values.length;
          if (values.length > 100) {
            throw new Error(`D1 bind limit exceeded: ${values.length} > 100`);
          }
          return stmt;
        },
        async _exec() {
          if (/^CREATE\s+(TABLE|INDEX|VIRTUAL|TRIGGER)/i.test(n)) {
            if (/VIRTUAL\s+TABLE/i.test(n)) throw new Error("FTS5 virtual table not supported in mock");
            return { results: [], meta: { changes: 0 } };
          }
          if (n.startsWith("SELECT")) return stmt.all();
          return stmt.run();
        },
        async first<T>() {
          const allRes = await stmt.all<T>();
          return (allRes.results?.[0] ?? null) as T | null;
        },
        async all<T>() {
          if (failNextSummary && n.includes("FROM sync_events ORDER BY created_at DESC")) {
            failNextSummary = false;
            throw new Error("Simulated unexpected D1 crash");
          }
          if (n.includes("MATCH ?")) throw new Error("FTS5 not supported in mock");

          // Scalar insights inventory query
          if (n.includes("AS active_tokens") && n.includes("AS mcp_reads_total")) {
            const tasks = Array.from(tables.tasks.values());
            const ctxs = Array.from(tables.contexts.values());
            const toks = Array.from(tables.api_tokens.values());
            const mcpRows = Array.from(tables.mcp_usage_hourly.values());
            return {
              results: [
                {
                  memories: tables.memories.size,
                  projects: tables.projects.size,
                  project_files: tables.project_files.size,
                  contexts: ctxs.length,
                  shared_contexts: ctxs.filter((c) => Boolean(c.share_token_hash)).length,
                  tasks_open: tasks.filter((t) => t.status === "open").length,
                  tasks_in_progress: tasks.filter((t) => t.status === "in_progress").length,
                  tasks_done: tasks.filter((t) => t.status === "done").length,
                  tasks_cancelled: tasks.filter((t) => t.status === "cancelled").length,
                  active_tokens: toks.filter((t) => !t.revoked_at).length,
                  mcp_reads_total: mcpRows.filter((r) => r.mode === "read").reduce((a, r) => a + Number(r.call_count), 0),
                  mcp_writes_total: mcpRows.filter((r) => r.mode === "write").reduce((a, r) => a + Number(r.call_count), 0),
                  mcp_audit_total: tables.audit_logs.filter((a) => String(a.action).startsWith("mcp.")).length,
                  webhook_total: tables.audit_logs.filter((a) => a.action === "webhook.ingress").length,
                },
              ] as T[],
            };
          }

          // Windowed telemetry aggregation with exact nearest-rank p50/p95
          if (n.includes("FROM telemetry_events WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT 5000")) {
            const [curStart, prevStart, nowIso] = args as [string, string, string];
            const filtered = Array.from(tables.telemetry_events.values())
              .filter((r) => String(r.ts) >= prevStart && String(r.ts) <= nowIso)
              .sort((a, b) => String(b.ts).localeCompare(String(a.ts)))
              .slice(0, 5000);
            const groups = new Map<string, Array<Record<string, unknown>>>();
            for (const r of filtered) {
              const command = r.sub ? `${r.cmd} ${r.sub}` : String(r.cmd);
              const period = String(r.ts) >= curStart ? "current" : "previous";
              const key = `${command}\0${period}`;
              const list = groups.get(key) ?? [];
              list.push(r);
              groups.set(key, list);
            }
            const out: unknown[] = [];
            for (const [k, list] of groups) {
              const [command, period] = k.split("\0");
              const durs = list.map((r) => Number(r.duration_ms)).sort((a, b) => a - b);
              const cnt = durs.length;
              const r50 = Math.floor((50 * cnt + 99) / 100) - 1;
              const r95 = Math.floor((95 * cnt + 99) / 100) - 1;
              out.push({
                command,
                period,
                runs: cnt,
                ok_runs: list.filter((r) => Number(r.ok) === 1).length,
                failed_runs: list.filter((r) => Number(r.ok) === 0).length,
                retries: list.reduce((a, r) => a + Number(r.http_retries), 0),
                fast_runs: list.filter((r) => r.mode === "fast").length,
                noop_runs: list.filter((r) => r.mode === "noop").length,
                full_runs: list.filter((r) => r.mode === "full").length,
                p50_ms: durs[r50] ?? 0,
                p95_ms: durs[r95] ?? 0,
              });
            }
            return { results: out as T[] };
          }

          // Current-window telemetry error breakdown
          if (n.startsWith("SELECT error_category, COUNT(*) AS count FROM telemetry_events")) {
            const [curStart, nowIso] = args as [string, string];
            const counts = new Map<string, number>();
            for (const r of tables.telemetry_events.values()) {
              if (String(r.ts) >= curStart && String(r.ts) <= nowIso && Number(r.ok) === 0 && r.error_category) {
                const cat = String(r.error_category);
                counts.set(cat, (counts.get(cat) ?? 0) + 1);
              }
            }
            const rows = Array.from(counts.entries())
              .map(([error_category, count]) => ({ error_category, count }))
              .sort((a, b) => b.count - a.count || a.error_category.localeCompare(b.error_category));
            return { results: rows as T[] };
          }

          // Windowed sync_events / vault_versions
          if (n.includes("FROM sync_events WHERE created_at >= ? AND created_at <= ? GROUP BY period")) {
            const [curStart, prevStart, nowIso] = args as [string, string, string];
            let c = 0, p = 0;
            for (const r of tables.sync_events) {
              const t = String(r.created_at);
              if (t >= prevStart && t <= nowIso) { if (t >= curStart) c += 1; else p += 1; }
            }
            const out = [];
            if (c) out.push({ period: "current", count: c });
            if (p) out.push({ period: "previous", count: p });
            return { results: out as T[] };
          }
          if (n.includes("FROM vault_versions WHERE created_at >= ? AND created_at <= ? GROUP BY period")) {
            const [curStart, prevStart, nowIso] = args as [string, string, string];
            let c = 0, p = 0;
            for (const r of tables.vault_versions) {
              const t = String(r.created_at);
              if (t >= prevStart && t <= nowIso) { if (t >= curStart) c += 1; else p += 1; }
            }
            const out = [];
            if (c) out.push({ period: "current", count: c });
            if (p) out.push({ period: "previous", count: p });
            return { results: out as T[] };
          }
          if (n.includes("SELECT action, CASE WHEN created_at >= ? THEN 'current' ELSE 'previous' END AS period")) {
            const [curStart, prevStart, nowIso] = args as [string, string, string];
            const m = new Map<string, number>();
            for (const r of tables.audit_logs) {
              const t = String(r.created_at);
              if (t >= prevStart && t <= nowIso) {
                const period = t >= curStart ? "current" : "previous";
                const k = `${r.action}\0${period}`;
                m.set(k, (m.get(k) ?? 0) + 1);
              }
            }
            const out = Array.from(m.entries()).map(([k, count]) => {
              const [action, period] = k.split("\0");
              return { action, period, count };
            });
            return { results: out as T[] };
          }
          if (n.includes("FROM mcp_usage_hourly WHERE hour_bucket > ? AND hour_bucket <= ?")) {
            const [curH, prevH, nowH] = args as [string, string, string];
            const m = new Map<string, { tool: string; mode: string; period: string; calls: number; errors: number }>();
            for (const r of tables.mcp_usage_hourly.values()) {
              const hb = String(r.hour_bucket);
              if (hb > prevH && hb <= nowH) {
                const period = hb > curH ? "current" : "previous";
                const k = `${r.tool}\0${r.mode}\0${period}`;
                const cur = m.get(k) ?? { tool: String(r.tool), mode: String(r.mode), period, calls: 0, errors: 0 };
                cur.calls += Number(r.call_count);
                cur.errors += Number(r.error_count);
                m.set(k, cur);
              }
            }
            return { results: Array.from(m.values()) as T[] };
          }
          if (n.startsWith("SELECT actor, COUNT(*) AS count FROM audit_logs")) {
            const [curStart, nowIso] = args as [string, string];
            const m = new Map<string, number>();
            for (const r of tables.audit_logs) {
              const t = String(r.created_at);
              if (t >= curStart && t <= nowIso) {
                const a = String(r.actor);
                m.set(a, (m.get(a) ?? 0) + 1);
              }
            }
            return {
              results: Array.from(m.entries())
                .map(([actor, count]) => ({ actor, count }))
                .sort((a, b) => b.count - a.count || a.actor.localeCompare(b.actor))
                .slice(0, 10) as T[],
            };
          }

          // auth_rate_limits lookup
          if (n.startsWith("SELECT blocked_until_ms FROM auth_rate_limits WHERE client_key = ?")) {
            const row = tables.auth_rate_limits.get(String(args[0]));
            return { results: (row ? [{ blocked_until_ms: row.blocked_until_ms }] : []) as T[] };
          }

          // Standard v1/v2 queries
          if (n.startsWith("SELECT kind, COUNT(*)")) {
            const counts = new Map<string, number>();
            for (const row of tables.vault_items.values()) {
              const k = String(row.kind);
              counts.set(k, (counts.get(k) ?? 0) + 1);
            }
            return { results: Array.from(counts.entries()).map(([kind, count]) => ({ kind, count })) as T[] };
          }
          if (n.startsWith("SELECT COUNT(*) as count FROM memories")) return { results: [{ count: tables.memories.size }] as T[] };
          if (n.startsWith("SELECT COUNT(*) as count FROM tasks")) return { results: [{ count: tables.tasks.size }] as T[] };
          if (n.startsWith("SELECT COUNT(*) as count FROM projects")) return { results: [{ count: tables.projects.size }] as T[] };
          if (n.startsWith("SELECT COUNT(*) as count FROM contexts")) return { results: [{ count: tables.contexts.size }] as T[] };
          if (n.startsWith("SELECT * FROM vault_items WHERE kind = ? AND slug = ?")) {
            const row = tables.vault_items.get(`${args[0]}:${args[1]}`);
            return { results: (row ? [row] : []) as T[] };
          }
          if (n.startsWith("SELECT") && n.includes("FROM vault_items")) {
            return { results: Array.from(tables.vault_items.values()) as T[] };
          }
          if (n.startsWith("SELECT * FROM vault_versions WHERE kind = ? AND slug = ? AND version = ?")) {
            const row = tables.vault_versions.find(
              (v) => v.kind === args[0] && v.slug === args[1] && Number(v.version) === Number(args[2]),
            );
            return { results: (row ? [row] : []) as T[] };
          }
          if (n.startsWith("SELECT * FROM vault_versions WHERE kind = ? AND slug = ?")) {
            return {
              results: tables.vault_versions
                .filter((v) => v.kind === args[0] && v.slug === args[1])
                .sort((a, b) => Number(b.version) - Number(a.version)) as T[],
            };
          }
          if (n.startsWith("SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at = ''")) {
            for (const row of tables.api_tokens.values()) {
              if (row.token_hash === args[0] && !row.revoked_at) return { results: [row] as T[] };
            }
            return { results: [] as T[] };
          }
          if (n.startsWith("SELECT") && n.includes("FROM api_tokens")) {
            return { results: Array.from(tables.api_tokens.values()) as T[] };
          }
          if (n.startsWith("SELECT * FROM projects WHERE slug = ?")) {
            const row = tables.projects.get(String(args[0]));
            return { results: (row ? [row] : []) as T[] };
          }
          if (n.startsWith("SELECT COUNT(*) as file_count")) {
            const rows = Array.from(tables.project_files.values()).filter((r) => r.project_slug === args[0]);
            return {
              results: [{ file_count: rows.length, total_bytes: rows.reduce((a, r) => a + Number(r.size_bytes), 0) }] as T[],
            };
          }
          if (n.includes("FROM project_files WHERE project_slug = ? AND rel_path = ?")) {
            const row = tables.project_files.get(`${args[0]}:${args[1]}`);
            return { results: (row ? [row] : []) as T[] };
          }
          if (n.startsWith("SELECT * FROM contexts WHERE slug = ?")) {
            const row = tables.contexts.get(String(args[0]));
            return { results: (row ? [row] : []) as T[] };
          }
          if (n.startsWith("SELECT id FROM contexts WHERE slug = ?")) {
            const row = tables.contexts.get(String(args[0]));
            return { results: (row ? [{ id: row.id }] : []) as T[] };
          }
          if (n.startsWith("SELECT * FROM contexts WHERE share_token_hash = ?")) {
            for (const row of tables.contexts.values()) {
              if (row.share_token_hash === args[0]) return { results: [row] as T[] };
            }
            return { results: [] as T[] };
          }
          if (n.includes("FROM sync_events ORDER BY created_at DESC")) {
            const rows = [...tables.sync_events]
              .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)) || String(a.id).localeCompare(String(b.id)))
              .slice(0, 10);
            return { results: rows as T[] };
          }
          if (n.startsWith("SELECT * FROM audit_logs")) {
            return { results: [...tables.audit_logs].reverse() as T[] };
          }
          return { results: [] as T[] };
        },
        async run() {
          if (n.startsWith("INSERT INTO vault_items")) {
            const [id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, updated_at, created_at] = args;
            tables.vault_items.set(`${kind}:${slug}`, { id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, version: 1, updated_at, created_at });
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
            const [id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at] = args;
            tables.vault_versions.push({ id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO sync_events")) {
            const [id, device, action, summary, created_at] = args;
            tables.sync_events.push({ id, device, action, summary, created_at });
            return { meta: { changes: 1 } };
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
          if (n.startsWith("INSERT INTO projects")) {
            const [slug, name, description, root_path, tags, source_device, updated_at, created_at] = args;
            if (!tables.projects.has(String(slug))) {
              tables.projects.set(String(slug), { slug, name, description, root_path, tags, file_count: 0, total_bytes: 0, source_device, updated_at, created_at });
            }
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("UPDATE projects")) {
            const [name, description, root_path, tags, file_count, total_bytes, source_device, updated_at, slug] = args;
            const row = tables.projects.get(String(slug));
            if (row) tables.projects.set(String(slug), { ...row, name, description, root_path, tags, file_count, total_bytes, source_device, updated_at });
            return { meta: { changes: row ? 1 : 0 } };
          }
          if (n.startsWith("INSERT INTO project_files")) {
            const [project_slug, rel_path, language, sha256, size_bytes, r2_key, symbols, preview, updated_at] = args;
            tables.project_files.set(`${project_slug}:${rel_path}`, { project_slug, rel_path, language, sha256, size_bytes, r2_key, symbols, preview, updated_at });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO contexts")) {
            const [id, slug, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, updated_at, created_at] = args;
            tables.contexts.set(String(slug), { id, slug, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, version: 1, share_token_hash: "", updated_at, created_at });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("UPDATE contexts SET share_token_hash = ?")) {
            const [hash, id] = args;
            for (const row of tables.contexts.values()) {
              if (row.id === id) { row.share_token_hash = hash; return { meta: { changes: 1 } }; }
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("INSERT INTO memories")) {
            const [id, category, content, tags, source_agent, importance, updated_at, created_at] = args;
            tables.memories.set(String(id), { id, category, content, tags, source_agent, importance, updated_at, created_at });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO tasks")) {
            const [id, title, status, notes, project, tags, source_agent, updated_at, created_at] = args;
            tables.tasks.set(String(id), { id, title, status, notes, project, tags, source_agent, updated_at, created_at });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT OR IGNORE INTO telemetry_events")) {
            let changes = 0;
            for (let i = 0; i < args.length; i += 12) {
              const id = String(args[i]);
              if (!tables.telemetry_events.has(id)) {
                tables.telemetry_events.set(id, {
                  id,
                  ts: args[i + 1],
                  cmd: args[i + 2],
                  sub: args[i + 3],
                  duration_ms: args[i + 4],
                  ok: args[i + 5],
                  error_category: args[i + 6],
                  http_retries: args[i + 7],
                  proxy_active: args[i + 8],
                  mode: args[i + 9],
                  client_hash: args[i + 10],
                  created_at: args[i + 11],
                });
                changes += 1;
              }
            }
            return { meta: { changes } };
          }
          if (n.startsWith("DELETE FROM telemetry_events WHERE ts < ?")) {
            const cutoff = String(args[0]);
            let changes = 0;
            for (const [k, row] of tables.telemetry_events.entries()) {
              if (String(row.ts) < cutoff) { tables.telemetry_events.delete(k); changes += 1; }
            }
            return { meta: { changes } };
          }
          if (n.startsWith("DELETE FROM telemetry_events WHERE id IN")) {
            const sorted = Array.from(tables.telemetry_events.values()).sort(
              (a, b) => String(b.ts).localeCompare(String(a.ts)) || String(b.id).localeCompare(String(a.id)),
            );
            let changes = 0;
            for (const row of sorted.slice(10000)) {
              tables.telemetry_events.delete(String(row.id));
              changes += 1;
            }
            return { meta: { changes } };
          }
          if (n.startsWith("INSERT INTO mcp_usage_hourly")) {
            if (failNextMcpUsage) {
              failNextMcpUsage = false;
              throw new Error("Simulated D1 mcp_usage_hourly error");
            }
            const [hour_bucket, tool, mode, actor, errCnt, updated_at] = args;
            const k = `${hour_bucket}\0${tool}\0${actor}`;
            const cur = tables.mcp_usage_hourly.get(k);
            if (cur) {
              cur.call_count = Number(cur.call_count) + 1;
              cur.error_count = Number(cur.error_count) + Number(errCnt);
              cur.updated_at = updated_at;
            } else {
              tables.mcp_usage_hourly.set(k, { hour_bucket, tool, mode, actor, call_count: 1, error_count: Number(errCnt), updated_at });
            }
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("DELETE FROM mcp_usage_hourly WHERE hour_bucket < ?")) {
            const cutoff = String(args[0]);
            let changes = 0;
            for (const [k, row] of tables.mcp_usage_hourly.entries()) {
              if (String(row.hour_bucket) < cutoff) { tables.mcp_usage_hourly.delete(k); changes += 1; }
            }
            return { meta: { changes } };
          }
          if (n.startsWith("INSERT OR REPLACE INTO auth_rate_limits")) {
            const [client_key, bucket, fail_count, window_start_ms, blocked_until_ms, updated_at] = args;
            tables.auth_rate_limits.set(String(client_key), { client_key, bucket, fail_count, window_start_ms, blocked_until_ms, updated_at });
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
    VAULT_NAME: "OAV v3 Test",
    ...extra,
    _tables: tables,
    _r2: r2Store,
    _stats: () => ({ batchCalls, lastBatchLen, maxBindsInStmt, prepareCalls, r2GetCalls }),
    _resetCounts: () => { batchCalls = 0; lastBatchLen = 0; maxBindsInStmt = 0; prepareCalls = 0; r2GetCalls = 0; },
    _failNextMcpUsage: () => { failNextMcpUsage = true; },
    _failNextSummary: () => { failNextSummary = true; },
  };
}

function assertBaseSecurityHeaders(res: Response, expectedCsp?: string) {
  expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  expect(res.headers.get("x-frame-options")).toBe("DENY");
  expect(res.headers.get("referrer-policy")).toBe("no-referrer");
  expect(res.headers.get("permissions-policy")).toBe("camera=(), microphone=(), geolocation=()");
  expect(res.headers.get("strict-transport-security")).toBe("max-age=31536000; includeSubDomains");
  expect(res.headers.get("cache-control")).toBe("no-store");
  if (expectedCsp) {
    expect(res.headers.get("content-security-policy")).toBe(expectedCsp);
  }
}

describe("v3 Worker Backend: Security, Versions, Insights, Telemetry & Hardening", () => {
  it("emits per-request cryptographic CSP nonces on GET / and full security headers across 200/400/401/403/404/429/500 + strict CORS", async () => {
    const app = createApp();
    const env = createV3MockEnv("tok", { CORS_ALLOWED_ORIGINS: "https://console.example.com, *" });
    const auth = { Authorization: "Bearer tok" };

    // 1. Two consecutive GET / produce distinct nonces matching CSP header, <style>, and <script>
    const g1 = await app.request("/", {}, env);
    const g2 = await app.request("/", {}, env);
    expect(g1.status).toBe(200);
    assertBaseSecurityHeaders(g1);
    const csp1 = g1.headers.get("content-security-policy") ?? "";
    const csp2 = g2.headers.get("content-security-policy") ?? "";
    const m1 = /script-src 'nonce-([A-Za-z0-9_-]{20,})'; style-src 'nonce-([A-Za-z0-9_-]{20,})'/.exec(csp1);
    const m2 = /script-src 'nonce-([A-Za-z0-9_-]{20,})'/.exec(csp2);
    expect(m1).not.toBeNull();
    expect(m1![1]).toBe(m1![2]);
    expect(m2).not.toBeNull();
    expect(m1![1]).not.toBe(m2![1]);
    expect(csp1).toContain("frame-ancestors 'none'");
    expect(csp1).toContain("object-src 'none'");
    expect(csp1).toContain("connect-src 'self'");
    const html1 = await g1.text();
    expect(html1).toContain(`<style nonce="${m1![1]}"`);
    expect(html1).toContain(`<script nonce="${m1![1]}"`);

    // 2. Security headers on 200 /api/health, 401 /api/items, 400 malformed URI, 404, 500 onError
    const apiCsp = "default-src 'none'; frame-ancestors 'none'";
    assertBaseSecurityHeaders(await app.request("/api/health", {}, env), apiCsp);
    const r401 = await app.request("/api/items", {}, env);
    expect(r401.status).toBe(401);
    assertBaseSecurityHeaders(r401, apiCsp);

    const r400 = await app.request("/api/items/rule/%E0%A4%A", { headers: auth }, env);
    expect(r400.status).toBe(400);
    assertBaseSecurityHeaders(r400, apiCsp);

    const r404 = await app.request("/api/items/rule/does-not-exist.md", { headers: auth }, env);
    expect(r404.status).toBe(404);
    assertBaseSecurityHeaders(r404, apiCsp);

    // Trigger 500 via app.onError and verify headers survive fresh error Response
    env._failNextSummary();
    const r500 = await app.request("/api/summary", { headers: auth }, env);
    expect(r500.status).toBe(500);
    assertBaseSecurityHeaders(r500, apiCsp);

    // 3. Strict CORS: rejects evil origins & ignores '*', echoes exact allowlisted origin without credentials
    const evilRes = await app.request("/api/summary", { headers: { ...auth, Origin: "https://evil.example" } }, env);
    expect(evilRes.status).toBe(200);
    expect(evilRes.headers.get("access-control-allow-origin")).toBeNull();

    const evilPre = await app.request("/api/summary", { method: "OPTIONS", headers: { Origin: "https://evil.example" } }, env);
    expect(evilPre.status).toBe(204);
    expect(evilPre.headers.get("access-control-allow-origin")).toBeNull();

    const okCors = await app.request("/api/summary", { headers: { ...auth, Origin: "https://console.example.com" } }, env);
    expect(okCors.status).toBe(200);
    expect(okCors.headers.get("access-control-allow-origin")).toBe("https://console.example.com");
    expect(okCors.headers.get("vary")).toContain("Origin");
    expect(okCors.headers.get("access-control-allow-credentials")).toBeNull();
  });

  it("enforces pre-D1 2-tier rate limits on /api/*, /mcp, and /c/:token with 0 D1 overhead when locked, valid-auth reset, and cross-isolate lockout", async () => {
    let now = 1_700_000_000_000;
    const opts: CreateAppOptions = {
      rateLimit: { windowMs: 300_000, authMaxFailures: 10, shareMaxFailures: 20, now: () => now },
    };
    const appA = createApp(opts);
    const env = createV3MockEnv("tok");
    const ip1 = { "CF-Connecting-IP": "198.51.100.10", "X-Forwarded-For": "203.0.113.1" };
    const ip2 = { "CF-Connecting-IP": "198.51.100.20" };

    // 1. Partial failures reset back to 0 on valid auth (no self-lockout from occasional typos)
    for (let i = 0; i < 5; i += 1) {
      const r = await appA.request("/api/items", { headers: { ...ip1, Authorization: "Bearer wrong" } }, env);
      expect(r.status).toBe(401);
    }
    const okReset = await appA.request("/api/health", { headers: ip1 }, env);
    expect(okReset.status).toBe(200);
    const validAuth = await appA.request("/api/summary", { headers: { ...ip1, Authorization: "Bearer tok" } }, env);
    expect(validAuth.status).toBe(200);
    // Reset happened: 10 full failures now required before attempt 11 locks out
    for (let i = 0; i < 10; i += 1) {
      const r = await appA.request(
        "/api/items",
        { headers: { "CF-Connecting-IP": "198.51.100.10", "X-Forwarded-For": `203.0.113.${i + 2}`, Authorization: "Bearer bad" } },
        env,
      );
      expect(r.status).toBe(401);
      expect(await r.json()).toEqual({ error: "Unauthorized" });
    }

    // Exactly 1 lockout audit log written on transition
    expect(env._tables.audit_logs.filter((a) => a.action === "auth.rate_limit")).toHaveLength(1);
    expect(env._tables.auth_rate_limits.size).toBe(1);

    // 2. Attempt 11 (even with spoofed X-Forwarded-For & oav_ token) short-circuits pre-D1 with 429 & 0 D1 queries!
    env._resetCounts();
    const locked = await appA.request(
      "/api/items",
      { headers: { "CF-Connecting-IP": "198.51.100.10", "X-Forwarded-For": "1.2.3.4", Authorization: "Bearer oav_fake_token_12345678901234567890" } },
      env,
    );
    expect(locked.status).toBe(429);
    assertBaseSecurityHeaders(locked, "default-src 'none'; frame-ancestors 'none'");
    expect(Number(locked.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    expect(await locked.json()).toMatchObject({ error: "Too many failed authentication attempts" });
    expect(env._stats().prepareCalls).toBe(0);
    expect(env._stats().batchCalls).toBe(0);
    // No audit amplification on repeated locked probes
    expect(env._tables.audit_logs.filter((a) => a.action === "auth.rate_limit")).toHaveLength(1);

    // 3. Another IP succeeds immediately with 0 extra auth_rate_limits queries
    const otherOk = await appA.request("/api/items", { headers: { ...ip2, Authorization: "Bearer tok" } }, env);
    expect(otherOk.status).toBe(200);

    // 4. Cross-isolate enforcement: fresh isolate B sees D1 auth_rate_limits row on first bad probe -> 429
    const appB = createApp(opts);
    const crossIso1 = await appB.request(
      "/mcp",
      { method: "POST", headers: { ...ip1, Authorization: "Bearer bad" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) },
      env,
    );
    expect(crossIso1.status).toBe(429);
    env._resetCounts();
    const crossIso2 = await appB.request("/api/items", { headers: { ...ip1, Authorization: "Bearer bad" } }, env);
    expect(crossIso2.status).toBe(429);
    expect(env._stats().prepareCalls).toBe(0);

    // 5. Window expiry lifts lockout cleanly
    now += 300_001;
    const afterExpiry = await appA.request("/api/items", { headers: { ...ip1, Authorization: "Bearer tok" } }, env);
    expect(afterExpiry.status).toBe(200);

    // 6. Share endpoint (/c/:token) isolated bucket: 20 invalid -> probe 21 returns 429 with 0 D1 calls
    const shareIp = { "CF-Connecting-IP": "198.51.100.99" };
    // Create one real shared context to verify valid share hits don't increment failure count
    await appA.request(
      "/api/contexts/pub-ctx",
      { method: "PUT", headers: { ...shareIp, Authorization: "Bearer tok", "Content-Type": "application/json" }, body: JSON.stringify({ content: "Hello share" }) },
      env,
    );
    const shareCreate = await appA.request(
      "/api/contexts/pub-ctx/share",
      { method: "POST", headers: { ...shareIp, Authorization: "Bearer tok" } },
      env,
    );
    const { token: shareTok } = (await shareCreate.json()) as { token: string };
    const validShare = await appA.request(`/c/${shareTok}`, { headers: shareIp }, env);
    expect(validShare.status).toBe(200);
    expect(validShare.headers.get("x-robots-tag")).toBe("noindex, nofollow");
    expect(validShare.headers.get("cache-control")).toBe("no-store");

    for (let i = 0; i < 20; i += 1) {
      const r = await appA.request("/c/invalid-short", { headers: shareIp }, env);
      expect(r.status).toBe(404);
    }
    env._resetCounts();
    const shareLocked = await appA.request(`/c/${shareTok}`, { headers: shareIp }, env);
    expect(shareLocked.status).toBe(429);
    expect(shareLocked.headers.get("x-robots-tag")).toBe("noindex, nofollow");
    expect(Number(shareLocked.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    expect(env._stats().prepareCalls).toBe(0);
    // Auth bucket on same IP remains unaffected by share lockout
    expect((await appA.request("/api/items", { headers: { ...shareIp, Authorization: "Bearer tok" } }, env)).status).toBe(200);
  });

  it("supports GET /api/versions/:kind/:slug/:version (slash slugs, E2EE, scopes, validation, R2 prefix guard) and additive sha256 on push", async () => {
    const app = createApp();
    const env = createV3MockEnv("tok");
    const masterAuth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    // Mint read, project:demo, and webhook tokens
    const mint = async (name: string, scopes: string[]) => {
      const r = await app.request("/api/tokens", { method: "POST", headers: masterAuth, body: JSON.stringify({ name, scopes }) }, env);
      return ((await r.json()) as { rawToken: string }).rawToken;
    };
    const readTok = await mint("reader", ["read"]);
    const projTok = await mint("proj", ["project:demo"]);
    const hookTok = await mint("hook", ["webhook"]);

    // Push v1 via /api/sync/push and verify additive sha256 on both initial & unchanged push
    const p1 = await app.request(
      "/api/sync/push",
      {
        method: "POST",
        headers: masterAuth,
        body: JSON.stringify({
          device: "mac",
          items: [{ kind: "rule", slug: "codex/AGENTS.md", content: "# Rule V1", targetPath: "~/.codex/AGENTS.md" }],
        }),
      },
      env,
    );
    expect(p1.status).toBe(200);
    const p1Json = (await p1.json()) as { results: Array<{ version: number; sha256: string; unchanged: boolean }> };
    expect(p1Json.results[0]!.version).toBe(1);
    expect(p1Json.results[0]!.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(p1Json.results[0]!.unchanged).toBe(false);

    const p1Again = await app.request(
      "/api/sync/push",
      {
        method: "POST",
        headers: masterAuth,
        body: JSON.stringify({
          device: "mac",
          items: [{ kind: "rule", slug: "codex/AGENTS.md", content: "# Rule V1", targetPath: "~/.codex/AGENTS.md" }],
        }),
      },
      env,
    );
    const p1AgainJson = (await p1Again.json()) as { results: Array<{ sha256: string; unchanged: boolean }> };
    expect(p1AgainJson.results[0]!.unchanged).toBe(true);
    expect(p1AgainJson.results[0]!.sha256).toBe(p1Json.results[0]!.sha256);

    // Put v2 with E2EE ciphertext envelope
    const e2eePayload = 'oav-e2ee-v1:{"v":1,"alg":"AES-256-GCM","kdf":"PBKDF2-SHA256","iter":100000,"salt":"AA==","iv":"AA==","ct":"AA=="}';
    await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      { method: "PUT", headers: masterAuth, body: JSON.stringify({ content: e2eePayload }) },
      env,
    );

    // Version list still works for encoded & unencoded slash slugs
    const listRes = await app.request("/api/versions/rule/codex%2FAGENTS.md", { headers: { Authorization: `Bearer ${readTok}` } }, env);
    expect(listRes.status).toBe(200);
    expect(((await listRes.json()) as { versions: unknown[] }).versions).toHaveLength(2);

    // Single version read with read token (encoded + unencoded slash slug)
    const snap1 = await app.request("/api/versions/rule/codex%2FAGENTS.md/1", { headers: { Authorization: `Bearer ${readTok}` } }, env);
    expect(snap1.status).toBe(200);
    expect(await snap1.json()).toMatchObject({
      version: { kind: "rule", slug: "codex/AGENTS.md", version: 1, encrypted: false, content: "# Rule V1" },
    });

    const snap2 = await app.request("/api/versions/rule/codex/AGENTS.md/2", { headers: { Authorization: `Bearer ${readTok}` } }, env);
    expect(snap2.status).toBe(200);
    expect(await snap2.json()).toMatchObject({
      version: { kind: "rule", slug: "codex/AGENTS.md", version: 2, encrypted: true, content: e2eePayload },
    });

    // Scope rejection (401 unauth, 403 project/webhook)
    expect((await app.request("/api/versions/rule/codex%2FAGENTS.md/1", {}, env)).status).toBe(401);
    expect((await app.request("/api/versions/rule/codex%2FAGENTS.md/1", { headers: { Authorization: `Bearer ${projTok}` } }, env)).status).toBe(403);
    expect((await app.request("/api/versions/rule/codex%2FAGENTS.md/1", { headers: { Authorization: `Bearer ${hookTok}` } }, env)).status).toBe(403);

    // Strict input validation (400 on version=0, -1, abc, overflow, bad kind, bad URI encoding, traversal; 404 missing)
    for (const badPath of [
      "/api/versions/rule/codex%2FAGENTS.md/0",
      "/api/versions/rule/codex%2FAGENTS.md/-1",
      "/api/versions/rule/codex%2FAGENTS.md/abc",
      "/api/versions/rule/foo/abc",
      "/api/versions/rule/codex%2FAGENTS.md/9999999999",
      "/api/versions/invalid/foo/1",
      "/api/versions/rule/%E0%A4%A/1",
      "/api/versions/rule/..%2Fsecret/1",
    ]) {
      expect((await app.request(badPath, { headers: masterAuth }, env)).status, badPath).toBe(400);
    }
    expect((await app.request("/api/versions/rule/codex%2FAGENTS.md/99", { headers: masterAuth }, env)).status).toBe(404);

    // Defense-in-depth R2 prefix guard: tampered r2_key outside "versions/" -> 502 without reading R2
    env._tables.vault_versions.push({
      id: "tampered",
      kind: "rule",
      slug: "tampered.md",
      version: 1,
      sha256: "abc",
      size_bytes: 10,
      r2_key: "contexts/secret.md",
      source_device: "x",
      created_at: new Date().toISOString(),
    });
    env._r2.set("contexts/secret.md", "TOP SECRET");
    env._resetCounts();
    const tamperedRes = await app.request("/api/versions/rule/tampered.md/1", { headers: masterAuth }, env);
    expect(tamperedRes.status).toBe(502);
    expect(env._stats().r2GetCalls).toBe(0);
  });

  it("blocks self-leaking oav_* tokens across all write paths (BASE-05) and attaches principal to GET /api/summary", async () => {
    const app = createApp();
    const env = createV3MockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };
    const leaked = "Authorization: Bearer oav_abcdefghijklmnopqrstuvwxyz123456";

    // PUT /api/items -> 422
    expect((await app.request("/api/items/rule/leak.md", { method: "PUT", headers: auth, body: JSON.stringify({ content: leaked }) }, env)).status).toBe(422);
    // POST /api/sync/push -> blocked
    const pushRes = await app.request("/api/sync/push", { method: "POST", headers: auth, body: JSON.stringify({ items: [{ kind: "rule", slug: "l.md", content: leaked }] }) }, env);
    expect(((await pushRes.json()) as { blocked: unknown[] }).blocked).toHaveLength(1);
    // PUT /api/contexts -> 422
    expect((await app.request("/api/contexts/leak-ctx", { method: "PUT", headers: auth, body: JSON.stringify({ content: leaked }) }, env)).status).toBe(422);
    // POST /api/memories -> 422
    expect((await app.request("/api/memories", { method: "POST", headers: auth, body: JSON.stringify({ content: leaked }) }, env)).status).toBe(422);
    // POST /api/tasks -> 422
    expect((await app.request("/api/tasks", { method: "POST", headers: auth, body: JSON.stringify({ title: "x", notes: leaked }) }, env)).status).toBe(422);
    // POST /api/ingress/webhook -> 422
    expect((await app.request("/api/ingress/webhook", { method: "POST", headers: auth, body: JSON.stringify({ text: leaked }) }, env)).status).toBe(422);
    // MCP vault_put_item -> isError: true
    const mcpRes = await app.request("/mcp", {
      method: "POST",
      headers: auth,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "vault_put_item", arguments: { kind: "rule", slug: "x.md", content: leaked } } }),
    }, env);
    expect(((await mcpRes.json()) as { result: { isError: boolean } }).result.isError).toBe(true);

    // GET /api/summary principal for master vs read token
    const sumMaster = await (await app.request("/api/summary", { headers: auth }, env)).json();
    expect(sumMaster).toMatchObject({ principal: { actor: "master", scopes: ["admin"], isAdmin: true } });

    const tokCreate = await (await app.request("/api/tokens", { method: "POST", headers: auth, body: JSON.stringify({ name: "viewer", scopes: ["read"] }) }, env)).json() as { rawToken: string };
    const sumRead = await (await app.request("/api/summary", { headers: { Authorization: `Bearer ${tokCreate.rawToken}` } }, env)).json();
    expect(sumRead).toMatchObject({ principal: { actor: "token:viewer", scopes: ["read"], isAdmin: false } });
  });

  it("enforces POST /api/telemetry scope, 16KB 413 cap, 50-event cap, allowlist, field stripping, dedup, and 8-row D1 chunking", async () => {
    const app = createApp();
    const env = createV3MockEnv("tok");
    const masterAuth = { Authorization: "Bearer tok", "Content-Type": "application/json" };
    const mint = async (name: string, scopes: string[]) =>
      ((await (await app.request("/api/tokens", { method: "POST", headers: masterAuth, body: JSON.stringify({ name, scopes }) }, env)).json()) as { rawToken: string }).rawToken;
    const readTok = await mint("r", ["read"]);
    const writeTok = await mint("w", ["write"]);
    const projTok = await mint("p", ["project:demo"]);
    const hookTok = await mint("h", ["webhook"]);

    const nowIso = new Date().toISOString();
    const validEvent = {
      ts: nowIso,
      cmd: "watch",
      sub: "sync",
      durationMs: 420,
      ok: true,
      errorCategory: "timeout", // normalized to "" when ok=true
      httpRetries: 0,
      proxyActive: false,
      mode: "fast",
      clientHash: "aabbccdd1122",
      slug: "SECRET_MUST_BE_STRIPPED",
      content: "RAW_CONTENT_MUST_NOT_PERSIST",
      token: "oav_must_not_persist",
    };

    // Scope enforcement
    expect((await app.request("/api/telemetry", { method: "POST", body: JSON.stringify({ events: [validEvent] }) }, env)).status).toBe(401);
    expect((await app.request("/api/telemetry", { method: "POST", headers: { Authorization: `Bearer ${readTok}` }, body: JSON.stringify({ events: [validEvent] }) }, env)).status).toBe(403);
    expect((await app.request("/api/telemetry", { method: "POST", headers: { Authorization: `Bearer ${projTok}` }, body: JSON.stringify({ events: [validEvent] }) }, env)).status).toBe(403);
    expect((await app.request("/api/telemetry", { method: "POST", headers: { Authorization: `Bearer ${hookTok}` }, body: JSON.stringify({ events: [validEvent] }) }, env)).status).toBe(403);

    // 16KB cap -> 413 (both with Content-Length and without)
    const hugeBody = JSON.stringify({ events: [validEvent], pad: "x".repeat(17_000) });
    expect((await app.request("/api/telemetry", { method: "POST", headers: { ...masterAuth, "Content-Length": "20000" }, body: "{}" }, env)).status).toBe(413);
    expect((await app.request("/api/telemetry", { method: "POST", headers: { Authorization: `Bearer ${writeTok}` }, body: hugeBody }, env)).status).toBe(413);

    // 0 events & 51 events -> 400
    expect((await app.request("/api/telemetry", { method: "POST", headers: masterAuth, body: JSON.stringify({ events: [] }) }, env)).status).toBe(400);
    expect((await app.request("/api/telemetry", { method: "POST", headers: masterAuth, body: JSON.stringify({ events: Array.from({ length: 51 }, () => validEvent) }) }, env)).status).toBe(400);

    // Closed allowlist rejections -> 400
    const badEvents = [
      { ...validEvent, cmd: "../etc" },
      { ...validEvent, sub: "arbitrary-slug" },
      { ...validEvent, errorCategory: "raw stack trace" },
      { ...validEvent, clientHash: "NOT_HEX!!" },
      { ...validEvent, durationMs: -1 },
      { ...validEvent, durationMs: 9_999_999 },
      { ...validEvent, mode: "turbo" },
      { ...validEvent, ts: new Date(Date.now() + 600_000).toISOString() },
    ];
    for (const bad of badEvents) {
      expect((await app.request("/api/telemetry", { method: "POST", headers: masterAuth, body: JSON.stringify({ events: [bad] }) }, env)).status).toBe(400);
    }

    // Valid write-token upload: strips unknown fields, normalizes errorCategory on ok=true, drops >90d expired
    const expiredTs = new Date(Date.now() - 95 * 86_400_000).toISOString();
    const r1 = await app.request(
      "/api/telemetry",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${writeTok}`, "Content-Type": "application/json" },
        body: JSON.stringify({ events: [validEvent, { ...validEvent, ts: expiredTs }] }),
      },
      env,
    );
    expect(r1.status).toBe(200);
    expect(await r1.json()).toEqual({ accepted: 1, inserted: 1, deduplicated: 0, droppedExpired: 1 });
    const stored = Array.from(env._tables.telemetry_events.values())[0]!;
    expect(stored.error_category).toBe("");
    expect(JSON.stringify(stored)).not.toContain("SECRET_MUST_BE_STRIPPED");
    expect(JSON.stringify(stored)).not.toContain("RAW_CONTENT_MUST_NOT_PERSIST");

    // Idempotent replay -> inserted: 0, deduplicated: 1
    const r2 = await app.request(
      "/api/telemetry",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${writeTok}`, "Content-Type": "application/json" },
        body: JSON.stringify({ events: [validEvent] }),
      },
      env,
    );
    expect(await r2.json()).toEqual({ accepted: 1, inserted: 0, deduplicated: 1, droppedExpired: 0 });

    // Max 50-event batch executes in 1 D1 batch (7 chunked inserts + 3 prunes = 10 stmts, <= 96 binds/stmt)
    const batch50 = Array.from({ length: 50 }, (_, i) => ({
      ts: nowIso,
      cmd: "push",
      durationMs: 100 + i,
      ok: true,
      eventId: `batch50_ev_${String(i).padStart(4, "0")}`,
    }));
    env._resetCounts();
    const res50 = await ingestTelemetryEvents(env as unknown as VaultEnv, JSON.stringify({ events: batch50 }), undefined, "master");
    expect(res50).toEqual({ accepted: 50, inserted: 50, deduplicated: 0, droppedExpired: 0 });
    expect(env._stats().batchCalls).toBe(1);
    expect(env._stats().lastBatchLen).toBe(10);
    expect(env._stats().maxBindsInStmt).toBeLessThanOrEqual(96);
  });

  it("computes GET /api/insights with exact WoW math, disjoint windows, 0-NaN empty state, 1 D1 batch, MCP rollups, and non-admin redaction", async () => {
    // 1. Unit check computeTrend
    expect(computeTrend(0, 0)).toEqual({ current: 0, previous: 0, delta: 0, deltaPct: null, direction: "flat" });
    expect(computeTrend(5, 0)).toEqual({ current: 5, previous: 0, delta: 5, deltaPct: null, direction: "new" });
    expect(computeTrend(6, 4)).toEqual({ current: 6, previous: 4, delta: 2, deltaPct: 50, direction: "up" });
    expect(computeTrend(3, 4)).toEqual({ current: 3, previous: 4, delta: -1, deltaPct: -25, direction: "down" });
    expect(computeTrend(4, 4)).toEqual({ current: 4, previous: 4, delta: 0, deltaPct: 0, direction: "flat" });

    // 2. Empty DB 0-NaN invariant + 1 D1 batch
    const app = createApp();
    const env = createV3MockEnv("tok");
    const masterAuth = { Authorization: "Bearer tok", "Content-Type": "application/json" };
    // Bootstrap schema first so we measure steady-state GET /api/insights batch count cleanly
    await app.request("/api/health", {}, env);
    await app.request("/api/items", { headers: masterAuth }, env);
    env._resetCounts();

    const emptyRes = await app.request("/api/insights", { headers: masterAuth }, env);
    expect(emptyRes.status).toBe(200);
    expect(env._stats().batchCalls).toBe(1);
    expect(env._stats().lastBatchLen).toBe(10);
    expect(env._stats().r2GetCalls).toBe(0);
    const emptyJson = await emptyRes.text();
    expect(emptyJson).not.toMatch(/NaN|Infinity/);
    const emptyData = JSON.parse(emptyJson);
    expect(emptyData.windowDays).toBe(7);
    expect(emptyData.telemetry.hasData).toBe(false);
    expect(emptyData.telemetry.successRate).toBe(100);
    expect(emptyData.adoptionFunnel.map((s: { capability: string }) => s.capability)).toEqual([
      "items", "projects", "contexts", "mcp", "webhooks",
    ]);

    // 3. Days clamping (0 -> 1, -5 -> 1, 999 -> 90, abc -> 7)
    expect(((await (await app.request("/api/insights?days=0", { headers: masterAuth }, env)).json()) as { windowDays: number }).windowDays).toBe(1);
    expect(((await (await app.request("/api/insights?days=-5", { headers: masterAuth }, env)).json()) as { windowDays: number }).windowDays).toBe(1);
    expect(((await (await app.request("/api/insights?days=999", { headers: masterAuth }, env)).json()) as { windowDays: number }).windowDays).toBe(90);
    expect(((await (await app.request("/api/insights?days=abc", { headers: masterAuth }, env)).json()) as { windowDays: number }).windowDays).toBe(7);

    // 4. Populate real activity via routes (0-extra-subrequest project.sync & context.upsert audits + MCP read/write rollups)
    await app.request("/api/projects/demo/sync", { method: "POST", headers: masterAuth, body: JSON.stringify({ files: [{ relPath: "src/a.ts", content: "export const x = 1;" }] }) }, env);
    await app.request("/api/contexts/handoff", { method: "PUT", headers: masterAuth, body: JSON.stringify({ content: "Handoff notes" }) }, env);
    expect(env._tables.audit_logs.some((a) => a.action === "project.sync")).toBe(true);
    expect(env._tables.audit_logs.some((a) => a.action === "context.upsert")).toBe(true);

    // MCP read tool + fail-open check when D1 metric write errors
    await app.request("/mcp", { method: "POST", headers: masterAuth, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "vault_list_items", arguments: {} } }) }, env);
    expect(env._tables.mcp_usage_hourly.size).toBe(1);
    env._failNextMcpUsage();
    const mcpFailOpen = await app.request("/mcp", { method: "POST", headers: masterAuth, body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "vault_list_items", arguments: {} } }) }, env);
    expect(mcpFailOpen.status).toBe(200);

    // 5. Exact window boundary disjointness & nearest-rank p50/p95 using fixed clock
    const nowMs = Date.parse("2026-12-25T20:00:00.000Z");
    const day = 86_400_000;
    const curStartMs = nowMs - 7 * day;
    const prevStartMs = nowMs - 14 * day;

    env._tables.sync_events.push(
      { id: "s0", device: "mac", action: "push", summary: "old", created_at: new Date(prevStartMs - 1).toISOString() }, // excluded
      { id: "s1", device: "mac", action: "push", summary: "prev-edge", created_at: new Date(prevStartMs).toISOString() }, // previous
      { id: "s2", device: "mac", action: "push", summary: "prev-end", created_at: new Date(curStartMs - 1).toISOString() }, // previous
      { id: "s3", device: "mac", action: "push", summary: "curr-edge", created_at: new Date(curStartMs).toISOString() }, // current
      { id: "s4", device: "mac", action: "push", summary: "curr-now", created_at: new Date(nowMs).toISOString() }, // current
      { id: "s5", device: "mac", action: "push", summary: "curr-mid", created_at: new Date(nowMs - day).toISOString() }, // current
    );
    env._tables.telemetry_events.set("t1", {
      id: "t1", ts: new Date(curStartMs).toISOString(), cmd: "watch", sub: "sync", duration_ms: 517, ok: 1, error_category: "", http_retries: 0, proxy_active: 0, mode: "fast", client_hash: "aabbccdd", created_at: new Date(nowMs).toISOString(),
    });
    env._tables.telemetry_events.set("t2", {
      id: "t2", ts: new Date(nowMs).toISOString(), cmd: "watch", sub: "sync", duration_ms: 3827, ok: 1, error_category: "", http_retries: 0, proxy_active: 0, mode: "full", client_hash: "aabbccdd", created_at: new Date(nowMs).toISOString(),
    });

    const fixedInsights = await getVaultInsights(env as unknown as VaultEnv, { actor: "master", scopes: ["admin"] }, { days: 7, nowMs });
    expect(fixedInsights.trends.syncEvents).toEqual({ current: 3, previous: 2, delta: 1, deltaPct: 50, direction: "up" });
    expect(fixedInsights.telemetry.watchSyncFastPathRate).toBe(50);
    expect(fixedInsights.telemetry.commands[0]).toMatchObject({ command: "watch sync", runs: 2, p50Ms: 517, p95Ms: 3827, prevP95Ms: null });
    expect(fixedInsights.frictions.some((f) => f.code === "SLOW_HOTPATH")).toBe(true);

    // 6. Non-admin scope redaction + project/webhook 403
    const readTok = ((await (await app.request("/api/tokens", { method: "POST", headers: masterAuth, body: JSON.stringify({ name: "r1", scopes: ["read"] }) }, env)).json()) as { rawToken: string }).rawToken;
    const projTok = ((await (await app.request("/api/tokens", { method: "POST", headers: masterAuth, body: JSON.stringify({ name: "p1", scopes: ["project:demo"] }) }, env)).json()) as { rawToken: string }).rawToken;
    const hookTok = ((await (await app.request("/api/tokens", { method: "POST", headers: masterAuth, body: JSON.stringify({ name: "h1", scopes: ["webhook"] }) }, env)).json()) as { rawToken: string }).rawToken;

    env._resetCounts();
    const readRes = await app.request("/api/insights", { headers: { Authorization: `Bearer ${readTok}` } }, env);
    expect(readRes.status).toBe(200);
    expect(env._stats().batchCalls).toBe(1);
    expect(env._stats().lastBatchLen).toBe(9);
    const readInsights = (await readRes.json()) as { principal: { isAdmin: boolean }; inventory: { activeTokens: number | null }; topActors: unknown[] };
    expect(readInsights.principal.isAdmin).toBe(false);
    expect(readInsights.inventory.activeTokens).toBeNull();
    expect(readInsights.topActors).toEqual([]);

    expect((await app.request("/api/insights", { headers: { Authorization: `Bearer ${projTok}` } }, env)).status).toBe(403);
    expect((await app.request("/api/insights", { headers: { Authorization: `Bearer ${hookTok}` } }, env)).status).toBe(403);
  });
});
