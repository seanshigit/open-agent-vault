import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { createRequire } from "node:module";
import { describe, expect, it, vi } from "vitest";
import { createApp } from "../src/index";
import { createApiToken } from "../src/platform";
import { isExemptGenericSecretValue, scanForSecrets } from "../src/redaction";
import {
  CONCEPT_CLUSTER_STRINGS,
  applyOptionalAiRerank,
  buildMultiTermLikeClause,
  planHybridSearch,
  rankHybridCandidates,
} from "../src/search";
import type { VaultAiBinding, VaultEnv } from "../src/db/types";

function sqlLikeMatch(value: string, pattern: string): boolean {
  // Emulate SQLite LIKE ... ESCAPE '\' case-insensitively on ASCII
  const val = value.toLowerCase();
  const pat = pattern.toLowerCase();
  let regexStr = "^";
  for (let i = 0; i < pat.length; i += 1) {
    const ch = pat[i]!;
    if (ch === "\\" && i + 1 < pat.length) {
      const next = pat[i + 1]!;
      regexStr += next.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      i += 1;
    } else if (ch === "%") {
      regexStr += "[\\s\\S]*";
    } else if (ch === "_") {
      regexStr += "[\\s\\S]";
    } else {
      regexStr += ch.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    }
  }
  regexStr += "$";
  return new RegExp(regexStr).test(val);
}

function validateSafeFtsQuery(q: string): string[] {
  // Reject dangerous unquoted FTS5 syntax (mirrors real SQLite FTS5 parser errors)
  const parts = q.split(/\s+OR\s+/);
  const terms: string[] = [];
  for (const p of parts) {
    const m = /^"([A-Za-z0-9_\u4e00-\u9fff]+)"$/.exec(p.trim());
    if (!m) {
      throw new Error(`Unsafe FTS5 syntax: ${q}`);
    }
    terms.push(m[1]!.toLowerCase());
  }
  return terms;
}

function createV4MockEnv(opts: { apiKey?: string; ai?: VaultAiBinding } = {}) {
  const apiKey = opts.apiKey ?? "v4-master-secret";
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

  const VAULT_BUCKET = {
    async put(key: string, value: string) {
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

  const VAULT_DB = {
    async batch(
      stmts: Array<{ _exec: () => Promise<{ results?: unknown[]; meta?: { changes: number } }> }>,
    ) {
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
          if (/^CREATE\s+(TABLE|INDEX|VIRTUAL)/i.test(n)) {
            return { results: [], meta: { changes: 0 } };
          }
          if (n.startsWith("SELECT")) return stmt.all();
          return stmt.run();
        },
        async first<T>() {
          const n = sql.replace(/\s+/g, " ").trim();
          if (n.startsWith("SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at = ''")) {
            for (const row of tables.api_tokens.values()) {
              if (row.token_hash === args[0] && !row.revoked_at) return row as T;
            }
            return null;
          }
          if (n.startsWith("SELECT * FROM vault_items WHERE kind = ? AND slug = ?")) {
            return (tables.vault_items.get(`${args[0]}:${args[1]}`) ?? null) as T | null;
          }
          if (n.startsWith("SELECT") && n.includes("FROM contexts WHERE slug = ?")) {
            return (tables.contexts.get(String(args[0])) ?? null) as T | null;
          }
          if (n.startsWith("SELECT * FROM auth_rate_limits")) {
            return (tables.auth_rate_limits.get(String(args[0])) ?? null) as T | null;
          }
          return null;
        },
        async all<T>() {
          const n = sql.replace(/\s+/g, " ").trim();
          queryLog.push({ sql: n, bindCount: args.length });

          // FTS5 MATCH queries (simulates SQLite FTS5 unicode61 word-level tokenization!)
          if (n.includes("vault_items_fts MATCH ?")) {
            const terms = validateSafeFtsQuery(String(args[0]));
            let idx = 1;
            let rows = Array.from(tables.vault_items.values());
            if (n.includes("AND v.kind = ?")) {
              const k = String(args[idx++]);
              rows = rows.filter((r) => r.kind === k);
            }
            const limit = Number(args[idx] ?? 100);
            rows = rows.filter((r) => {
              const tokens = `${r.slug} ${r.title} ${r.preview} ${r.tags}`
                .toLowerCase()
                .match(/[a-z0-9_\u4e00-\u9fff]+/g) ?? [];
              const set = new Set(tokens);
              return terms.some((t) => set.has(t));
            });
            return { results: rows.slice(0, limit) as T[] };
          }
          if (n.includes("memories_fts MATCH ?")) {
            const terms = validateSafeFtsQuery(String(args[0]));
            let idx = 1;
            let rows = Array.from(tables.memories.values());
            if (n.includes("AND m.category = ?")) {
              const cat = String(args[idx++]);
              rows = rows.filter((r) => r.category === cat);
            }
            const limit = Number(args[idx] ?? 100);
            rows = rows.filter((r) => {
              const tokens = `${r.category} ${r.tags} ${r.content}`
                .toLowerCase()
                .match(/[a-z0-9_\u4e00-\u9fff]+/g) ?? [];
              const set = new Set(tokens);
              return terms.some((t) => set.has(t));
            });
            return { results: rows.slice(0, limit) as T[] };
          }
          if (n.includes("contexts_fts MATCH ?")) {
            const terms = validateSafeFtsQuery(String(args[0]));
            let idx = 1;
            let rows = Array.from(tables.contexts.values());
            if (n.includes("AND c.project = ?")) {
              const proj = String(args[idx++]);
              rows = rows.filter((r) => r.project === proj);
            }
            if (n.includes("AND c.source_agent = ?")) {
              const agent = String(args[idx++]);
              rows = rows.filter((r) => r.source_agent === agent);
            }
            const limit = Number(args[idx] ?? 100);
            rows = rows.filter((r) => {
              const tokens = `${r.slug} ${r.title} ${r.summary} ${r.preview} ${r.tags}`
                .toLowerCase()
                .match(/[a-z0-9_\u4e00-\u9fff]+/g) ?? [];
              const set = new Set(tokens);
              return terms.some((t) => set.has(t));
            });
            return { results: rows.slice(0, limit) as T[] };
          }

          // Multi-term LIKE queries
          if (n.startsWith("SELECT") && n.includes("FROM vault_items")) {
            let rows = Array.from(tables.vault_items.values());
            let idx = 0;
            if (n.includes("kind = ?")) {
              const k = String(args[idx++]);
              rows = rows.filter((r) => r.kind === k);
            }
            const limit = Number(args[args.length - 1] ?? 100);
            if (n.includes("LIKE ?")) {
              const likeBinds = args.slice(idx, args.length - 1).map(String);
              rows = rows.filter((r) =>
                evalLikeColumns(r, ["slug", "title", "preview", "tags"], likeBinds),
              );
            }
            return { results: rows.slice(0, limit) as T[] };
          }

          if (n.startsWith("SELECT * FROM memories")) {
            let rows = Array.from(tables.memories.values());
            let idx = 0;
            if (n.includes("category = ?")) {
              const c = String(args[idx++]);
              rows = rows.filter((r) => r.category === c);
            }
            const limit = Number(args[args.length - 1] ?? 100);
            if (n.includes("LIKE ?")) {
              const likeBinds = args.slice(idx, args.length - 1).map(String);
              rows = rows.filter((r) =>
                evalLikeColumns(r, ["content", "tags", "category"], likeBinds),
              );
            }
            return { results: rows.slice(0, limit) as T[] };
          }

          if (n.startsWith("SELECT * FROM contexts")) {
            let rows = Array.from(tables.contexts.values());
            let idx = 0;
            if (n.includes("project = ?")) {
              const p = String(args[idx++]);
              rows = rows.filter((r) => r.project === p);
            }
            if (n.includes("source_agent = ?")) {
              const a = String(args[idx++]);
              rows = rows.filter((r) => r.source_agent === a);
            }
            const limit = Number(args[args.length - 1] ?? 100);
            if (n.includes("LIKE ?")) {
              const likeBinds = args.slice(idx, args.length - 1).map(String);
              rows = rows.filter((r) =>
                evalLikeColumns(r, ["slug", "title", "summary", "preview", "tags"], likeBinds),
              );
            }
            return { results: rows.slice(0, limit) as T[] };
          }

          if (n.startsWith("SELECT") && n.includes("FROM project_files")) {
            let rows = Array.from(tables.project_files.values());
            let idx = 0;
            if (n.includes("project_slug = ?")) {
              const p = String(args[idx++]);
              rows = rows.filter((r) => r.project_slug === p);
            }
            const limit = Number(args[args.length - 1] ?? 30);
            if (n.includes("LIKE ?")) {
              const likeBinds = args.slice(idx, args.length - 1).map(String);
              rows = rows.filter((r) =>
                evalLikeColumns(r, ["rel_path", "symbols", "preview", "language"], likeBinds),
              );
            }
            return { results: rows.slice(0, limit) as T[] };
          }

          // Insights queries
          if (n.startsWith("SELECT kind, COUNT(*) AS count FROM vault_items")) {
            return { results: [] as T[] };
          }
          if (n.startsWith("SELECT (SELECT COUNT(*) FROM memories)")) {
            return {
              results: [
                {
                  memories: tables.memories.size,
                  projects: tables.projects.size,
                  project_files: tables.project_files.size,
                  contexts: tables.contexts.size,
                  shared_contexts: 0,
                  tasks_open: 0,
                  tasks_in_progress: 0,
                  tasks_done: 0,
                  tasks_cancelled: 0,
                  active_tokens: tables.api_tokens.size,
                  mcp_reads_total: 0,
                  mcp_writes_total: 0,
                  mcp_audit_total: 0,
                  webhook_total: 0,
                },
              ] as T[],
            };
          }
          if (n.startsWith("SELECT error_category, COUNT(*) AS count FROM telemetry_events")) {
            const counts = new Map<string, number>();
            const start = String(args[0]);
            const end = String(args[1]);
            for (const row of tables.telemetry_events.values()) {
              const ts = String(row.ts);
              const cat = String(row.error_category ?? "");
              if (ts >= start && ts <= end && Number(row.ok) === 0 && cat) {
                counts.set(cat, (counts.get(cat) ?? 0) + 1);
              }
            }
            return {
              results: Array.from(counts.entries()).map(([error_category, count]) => ({
                error_category,
                count,
              })) as T[],
            };
          }
          if (n.startsWith("SELECT command, period,")) {
            return { results: [] as T[] };
          }
          return { results: [] as T[] };
        },
        async run() {
          const n = sql.replace(/\s+/g, " ").trim();
          if (n.startsWith("INSERT INTO vault_items")) {
            const [id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, updated_at, created_at] = args;
            tables.vault_items.set(`${kind}:${slug}`, {
              id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, version: 1, updated_at, created_at,
            });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO vault_versions")) {
            const [id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at] = args;
            tables.vault_versions.push({ id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO api_tokens")) {
            const [id, name, token_hash, scopes, created_at] = args;
            tables.api_tokens.set(String(id), { id, name, token_hash, scopes, created_at, revoked_at: "", last_used_at: "" });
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
          if (n.startsWith("INSERT INTO mcp_usage_hourly")) {
            const key = `${args[0]}|${args[1]}|${args[3]}`;
            const cur = tables.mcp_usage_hourly.get(key);
            if (cur) {
              cur.call_count = Number(cur.call_count) + 1;
              cur.error_count = Number(cur.error_count) + Number(args[4]);
            } else {
              tables.mcp_usage_hourly.set(key, {
                hour_bucket: args[0],
                tool: args[1],
                mode: args[2],
                actor: args[3],
                call_count: 1,
                error_count: Number(args[4]),
                updated_at: args[5],
              });
            }
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO audit_logs")) {
            tables.audit_logs.push({
              id: args[0],
              actor: args[1],
              action: args[2],
              resource: args[3],
              detail: args[4],
              created_at: args[5],
            });
            return { meta: { changes: 1 } };
          }
          return { meta: { changes: 0 } };
        },
      };
      return stmt;
    },
  } as unknown as D1Database;

  const env: VaultEnv & {
    _tables: typeof tables;
    _resetQueryLog: () => void;
    _getQueryLog: () => Array<{ sql: string; bindCount: number }>;
  } = {
    VAULT_DB,
    VAULT_BUCKET,
    VAULT_API_KEY: apiKey,
    VAULT_NAME: "Open Agent Vault",
    ...(opts.ai ? { AI: opts.ai } : {}),
    _tables: tables,
    _resetQueryLog: () => {
      queryLog = [];
    },
    _getQueryLog: () => [...queryLog],
  };

  return env;
}

function seedBilingualCorpus(env: ReturnType<typeof createV4MockEnv>) {
  const ts = "2026-12-26T00:00:00.000Z";
  const addItem = (id: string, slug: string, title: string, preview: string, kind = "rule") => {
    env._tables.vault_items.set(`${kind}:${slug}`, {
      id,
      kind,
      slug,
      title,
      target_path: "",
      tags: "[]",
      sha256: id,
      size_bytes: preview.length,
      r2_key: `${kind}/${slug}`,
      preview,
      source_device: "test",
      version: 1,
      updated_at: ts,
      created_at: ts,
    });
  };
  const addCtx = (id: string, slug: string, title: string, preview: string) => {
    env._tables.contexts.set(slug, {
      id,
      slug,
      title,
      summary: "",
      project: "oav",
      source_agent: "codex",
      tags: "[]",
      sha256: id,
      size_bytes: preview.length,
      r2_key: `contexts/${slug}.md`,
      preview,
      version: 1,
      share_token_hash: "",
      updated_at: ts,
      created_at: ts,
    });
  };
  const addMem = (id: string, category: string, content: string) => {
    env._tables.memories.set(id, {
      id,
      category,
      content,
      tags: "[]",
      source_agent: "claude",
      importance: 5,
      updated_at: ts,
      created_at: ts,
    });
  };
  const addFile = (
    id: string,
    relPath: string,
    symbols: string,
    preview: string,
    projectSlug = "oav",
  ) => {
    env._tables.project_files.set(`${projectSlug}:${relPath}`, {
      id,
      project_slug: projectSlug,
      rel_path: relPath,
      language: relPath.endsWith(".ts") ? "typescript" : "javascript",
      sha256: id,
      size_bytes: preview.length,
      r2_key: `projects/${projectSlug}/${relPath}`,
      symbols,
      preview,
      updated_at: ts,
      created_at: ts,
    });
  };

  // Exact 16-document benchmark corpus from 02-data-spec.md §1.3A
  addItem(
    "D-01",
    "edge/rate-guard",
    "防爆破限流策略",
    "针对 401/404 探测实施防爆破限流与 429 冷却保护",
  );
  addCtx(
    "D-02",
    "prod-release-ops",
    "Production Release & Wrangler Rollback",
    "Run wrangler rollback immediately if post-deploy smoke fails",
  );
  addFile(
    "D-03",
    "src/redaction.ts",
    "scanForSecrets assertNoSecrets",
    "Credential scanner and secret redaction rules for API keys",
  );
  addItem(
    "D-04",
    "cli/conflict-guide",
    "Cross-Device 3-Way Merge Resolution",
    "Use oav diff and oav resolve --keep merge for 3-way line merge",
  );
  addMem(
    "D-05",
    "security",
    "端到端加密规范：敏感笔记仅在客户端使用 PBKDF2 和 AES-GCM 加密，服务端永不接触明文",
  );
  addItem(
    "D-06",
    "hooks/auto-capture",
    "Agent Session Transcript Auto-Capture",
    "Claude Stop hook and daemon watch capture JSONL session transcripts",
  );
  addCtx(
    "D-07",
    "access-policy",
    "最小权限令牌与作用域隔离",
    "为每个 AI 客户端签发只读或项目级作用域令牌，禁止泄露主密钥",
  );
  addMem(
    "D-08",
    "architecture",
    "D1 database schema migration must stay additive and mirror FTS5 index DDL in ensureSchema",
  );
  addItem(
    "D-09",
    "perf/watch-fastpath",
    "后台监听增量同步延迟优化",
    "通过本地 SHA-256 哈希短路与单文件直推将监听同步延迟降至 1 秒以内",
  );
  addFile(
    "D-10",
    "cli/adapters.mjs",
    "compileRulesForTarget syncCompiledRules",
    "Readonly 0444 compiled rules target output and drift detection",
  );
  addCtx(
    "D-11",
    "backup-mirror",
    "本地网盘自动镜像与软链接防护",
    "同步成功后增量写入 iCloud 本地目录并拦截路径穿越与软链接逃逸",
  );
  addMem(
    "D-12",
    "networking",
    "Auto-detect macOS scutil HTTP proxy and retry transient network timeout failures",
  );
  addItem(
    "D-13",
    "ops/version-recovery",
    "历史版本快照与一键撤销恢复",
    "支持可视化行级对比历史快照并一键回退误覆盖资产",
  );
  addCtx(
    "D-14",
    "hybrid-search-v4",
    "Bilingual Hybrid Semantic Search Recall",
    "Zero-dep BM25 plus synonym cluster expansion with optional env.AI rerank",
  );
  addMem(
    "D-15",
    "workflow",
    "非破坏性提交后钩子在后台静默增量更新项目代码索引与提交摘要",
  );
  addFile(
    "D-16",
    "src/insights.ts",
    "getVaultInsights computeTrend",
    "Cloud WoW telemetry metrics and 5-capability adoption funnel SQL",
  );
}

describe("v4 Worker Secret Redaction — 28-Vector Precision/Recall & Anti-Bypass", () => {
  const TN_VECTORS: ReadonlyArray<[string, string]> = [
    ["TN-01", 'api_key = "550e8400-e29b-41d4-a716-446655440000"'],
    ["TN-02", 'access_token: "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"'],
    ["TN-03", 'auth_token = "00000000-0000-0000-0000-000000000000"'],
    ["TN-04", 'api_key = "d41d8cd98f00b204e9800998ecf8427e"'],
    ["TN-05", 'secret_key = "da39a3ee5e6b4b0d3255bfef95601890afd80709"'],
    ["TN-06", 'access_token = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"'],
    [
      "TN-07",
      'auth_token = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"',
    ],
    ["TN-08", 'api_key = "<YOUR_API_KEY_HERE>"'],
    ["TN-09", 'api_key = "example_api_key_1234567890"'],
    ["TN-10", 'secret_key = "your-secret-key-goes-here"'],
    ["TN-11", 'access_token = "REPLACE_ME_WITH_REAL_TOKEN"'],
    ["TN-12", 'auth_token = "placeholder_auth_token_value"'],
    ["TN-13", 'api_key = "dummy_token_for_local_docs"'],
    ["TN-14", 'secret_key = "xxxxxxxxxxxxxxxxxxxxxxxx"'],
    ["TN-15", 'const doc = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx" // oav:allow-secret'],
  ];

  const TP_VECTORS: ReadonlyArray<[string, string]> = [
    ["TP-01", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx1234"],
    ["TP-02", "sk-live-9a8b7c6d5e4f3g2h1i0jklmnop"],
    ["TP-03", "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx"],
    ["TP-04", "ghp_1234567890abcdefghijklmno12345"],
    ["TP-05", "github_pat_11AAAAAA0123456789abcdefghijklmno"],
    ["TP-06", "AKIAIOSFODNN7EXAMPLE"],
    ["TP-07", "oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345"],
    ["TP-08", "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe"],
    ["TP-09", "xoxb-123456789012-abcdef123456"],
    [
      "TP-10",
      "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----",
    ],
    ["TP-11", 'api_key = "Z9kL2mP8qR4vT7wX1yB3nC6f"'],
    ["TP-12", 'api_key = "sk-proj-example1234567890abcdefgh"'],
    ["TP-13", "// oav:allow-secret\noav_AbCdEfGhIjKlMnOpQrStUvWxYz012345"],
  ];

  it("achieves 0% FPR (0/15) on all benign vectors and 100% recall (13/13) on all credential vectors", () => {
    for (const [id, vec] of TN_VECTORS) {
      expect(scanForSecrets(vec), `${id} should produce 0 findings`).toEqual([]);
    }
    for (const [id, vec] of TP_VECTORS) {
      expect(scanForSecrets(vec).length, `${id} must be blocked`).toBeGreaterThan(0);
    }
  });

  it("blocks same-line secret smuggling (V4-BASE-03 / SEC-V4-RED-02)", () => {
    const uuidSmuggle =
      'api_key = "550e8400-e29b-41d4-a716-446655440000"; secret_key = "Z9kL2mP8qR4vT7wX1yB3nC6f"';
    const findings1 = scanForSecrets(uuidSmuggle);
    expect(findings1).toHaveLength(1);
    expect(findings1[0]!.rule).toBe("Hardcoded Secret Assignment");
    expect(findings1[0]!.line).toBe(1);

    const hexSmuggle =
      'access_token = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", auth_token = "Q8wE4rT6yU2iO9pA5sD1fG7h"';
    const findings2 = scanForSecrets(hexSmuggle);
    expect(findings2).toHaveLength(1);
    expect(findings2[0]!.rule).toBe("Hardcoded Secret Assignment");
  });

  it("enforces single-line case-sensitive oav:allow-secret and NEVER suppresses PEM Private Keys (SEC-V4-RED-03)", () => {
    // PEM cannot be suppressed even with oav:allow-secret on the exact same line
    const pemBypass = "-----BEGIN RSA PRIVATE KEY----- # oav:allow-secret";
    const pemFindings = scanForSecrets(pemBypass);
    expect(pemFindings.some((f) => f.rule === "Private Key Block")).toBe(true);

    // Adjacent lines before and after oav:allow-secret must still be flagged
    const adjacent = [
      'api_key = "Z9kL2mP8qR4vT7wX1yB3nC6f"',
      'const doc = "ghp_1234567890abcdefghijklmno12345" // oav:allow-secret',
      "AKIAIOSFODNN7EXAMPLE",
    ].join("\n");
    const adjFindings = scanForSecrets(adjacent);
    expect(adjFindings.map((f) => f.line)).toEqual([1, 3]);

    // Case-sensitive: uppercase OAV:ALLOW-SECRET does NOT suppress
    const wrongCase = 'const doc = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx" // OAV:ALLOW-SECRET';
    expect(scanForSecrets(wrongCase).length).toBeGreaterThan(0);

    // Known secret prefixes NEVER exempted even with placeholder suffixes
    expect(isExemptGenericSecretValue("sk-proj-example_1234567890_placeholder")).toBe(false);
    expect(isExemptGenericSecretValue("oav_example_12345678901234567890")).toBe(false);
    expect(isExemptGenericSecretValue("a1b2test3c4d5e6f7g8h")).toBe(false);
  });

  it("enforces v4 redaction rules over HTTP PUT /api/items/:kind/:slug", async () => {
    const app = createApp();
    const env = createV4MockEnv();
    const headers = {
      Authorization: "Bearer v4-master-secret",
      "Content-Type": "application/json",
    };

    // Benign UUID + SHA-256 doc passes with 200
    const okRes = await app.request(
      "/api/items/rule/benign-doc",
      {
        method: "PUT",
        headers,
        body: JSON.stringify({
          content:
            'api_key = "550e8400-e29b-41d4-a716-446655440000"\naccess_token = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"',
        }),
      },
      env,
    );
    expect(okRes.status).toBe(200);

    // PEM + oav:allow-secret blocked with 422
    const blockedRes = await app.request(
      "/api/items/rule/pem-bypass",
      {
        method: "PUT",
        headers,
        body: JSON.stringify({
          content: "-----BEGIN OPENSSH PRIVATE KEY----- # oav:allow-secret",
        }),
      },
      env,
    );
    expect(blockedRes.status).toBe(422);
  });
});

describe("v4 Bilingual CN<->EN Hybrid Recall Engine — 24-Query Benchmark & Hardening", () => {
  const app = createApp();
  const auth = { Authorization: "Bearer v4-master-secret", "Content-Type": "application/json" };

  const CROSS_LINGUAL_PAIRS: ReadonlyArray<{
    qid: string;
    surface: "item" | "context" | "project_file" | "memory";
    query: string;
    targetId: string;
    anchor?: boolean;
  }> = [
    { qid: "Q-01", surface: "item", query: "rate limit", targetId: "D-01", anchor: true },
    { qid: "Q-02", surface: "context", query: "上线回滚", targetId: "D-02", anchor: true },
    { qid: "Q-03", surface: "project_file", query: "密钥脱敏", targetId: "D-03", anchor: true },
    { qid: "Q-04", surface: "item", query: "冲突合并", targetId: "D-04", anchor: true },
    { qid: "Q-05", surface: "memory", query: "end to end encryption", targetId: "D-05" },
    { qid: "Q-06", surface: "item", query: "自动捕获会话", targetId: "D-06" },
    { qid: "Q-07", surface: "context", query: "scoped token permission", targetId: "D-07" },
    { qid: "Q-08", surface: "memory", query: "数据库迁移索引", targetId: "D-08" },
    { qid: "Q-09", surface: "item", query: "watch sync latency", targetId: "D-09" },
    { qid: "Q-10", surface: "project_file", query: "规则漂移只读", targetId: "D-10" },
    { qid: "Q-11", surface: "context", query: "icloud local mirror", targetId: "D-11" },
    { qid: "Q-12", surface: "memory", query: "代理网络超时", targetId: "D-12" },
    { qid: "Q-13", surface: "item", query: "version history revert", targetId: "D-13" },
    { qid: "Q-14", surface: "context", query: "跨语言语义召回", targetId: "D-14" },
    { qid: "Q-15", surface: "memory", query: "git post-commit hook", targetId: "D-15" },
    { qid: "Q-16", surface: "project_file", query: "数据指标漏斗", targetId: "D-16" },
  ];

  const EXACT_PAIRS: ReadonlyArray<{
    qid: string;
    surface: "item" | "context" | "project_file" | "memory";
    query: string;
    targetId: string;
  }> = [
    { qid: "Q-E1", surface: "project_file", query: "scanForSecrets", targetId: "D-03" },
    { qid: "Q-E2", surface: "project_file", query: "src/insights.ts", targetId: "D-16" },
    { qid: "Q-E3", surface: "context", query: "wrangler rollback", targetId: "D-02" },
    { qid: "Q-E4", surface: "item", query: "oav resolve", targetId: "D-04" },
    { qid: "Q-E5", surface: "memory", query: "FTS5 index", targetId: "D-08" },
    { qid: "Q-E6", surface: "item", query: "防爆破限流", targetId: "D-01" },
  ];

  async function queryRest(
    env: ReturnType<typeof createV4MockEnv>,
    surface: "item" | "context" | "project_file" | "memory",
    query: string,
  ): Promise<string[]> {
    const q = encodeURIComponent(query);
    if (surface === "item") {
      const r = await app.request(`/api/items?q=${q}`, { headers: auth }, env);
      expect(r.status).toBe(200);
      const data = (await r.json()) as { items: Array<{ id: string }> };
      return data.items.map((x) => x.id);
    }
    if (surface === "context") {
      const r = await app.request(`/api/contexts?q=${q}`, { headers: auth }, env);
      expect(r.status).toBe(200);
      const data = (await r.json()) as { contexts: Array<{ id: string }> };
      return data.contexts.map((x) => x.id);
    }
    if (surface === "memory") {
      const r = await app.request(`/api/memories?q=${q}`, { headers: auth }, env);
      expect(r.status).toBe(200);
      const data = (await r.json()) as { memories: Array<{ id: string }> };
      return data.memories.map((x) => x.id);
    }
    const r = await app.request(`/api/projects/search?q=${q}`, { headers: auth }, env);
    expect(r.status).toBe(200);
    const data = (await r.json()) as { files: Array<{ sha256: string }> };
    return data.files.map((x) => x.sha256);
  }

  async function queryMcp(
    env: ReturnType<typeof createV4MockEnv>,
    surface: "item" | "context" | "project_file" | "memory",
    query: string,
  ): Promise<string[]> {
    const toolMap = {
      item: "vault_list_items",
      context: "context_list",
      project_file: "project_search",
      memory: "memory_search",
    } as const;
    const r = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: toolMap[surface], arguments: { query } },
        }),
      },
      env,
    );
    expect(r.status).toBe(200);
    const body = (await r.json()) as {
      result: { isError?: boolean; content: Array<{ text: string }> };
    };
    expect(body.result.isError).not.toBe(true);
    const payload = JSON.parse(body.result.content[0]!.text) as Record<
      string,
      Array<{ id?: string; sha256?: string }>
    >;
    const key =
      surface === "item"
        ? "items"
        : surface === "context"
          ? "contexts"
          : surface === "memory"
            ? "memories"
            : "files";
    return (payload[key] ?? []).map((x) => (surface === "project_file" ? x.sha256! : x.id!));
  }

  it("satisfies S-01..S-05 across all 24 benchmark queries (REST & MCP), D1 query <= 2, binds <= 40", async () => {
    const env = createV4MockEnv();
    seedBilingualCorpus(env);
    // Warm schema bootstrap once before measuring per-query D1 counts
    await app.request("/api/items?limit=1", { headers: auth }, env);

    let mrrSum = 0;
    let top3Hits = 0;

    for (const tc of CROSS_LINGUAL_PAIRS) {
      env._resetQueryLog();
      const restIds = await queryRest(env, tc.surface, tc.query);
      const restLogs = env._getQueryLog();
      expect(restLogs.length, `${tc.qid} REST D1 queries`).toBeLessThanOrEqual(2);
      for (const qlog of restLogs) {
        expect(qlog.bindCount, `${tc.qid} REST SQL binds`).toBeLessThanOrEqual(40);
      }

      const rank = restIds.indexOf(tc.targetId) + 1;
      if (tc.anchor) {
        expect(rank, `${tc.qid} anchor REST must rank #1`).toBe(1);
      }
      if (rank >= 1 && rank <= 5) mrrSum += 1 / rank;
      if (rank >= 1 && rank <= 3) top3Hits += 1;

      // Verify MCP parity on anchor pairs + all cross-lingual queries
      const mcpIds = await queryMcp(env, tc.surface, tc.query);
      expect(mcpIds, `${tc.qid} MCP must match REST ranking`).toEqual(restIds);
    }

    const mrr5 = mrrSum / CROSS_LINGUAL_PAIRS.length;
    const recall3 = top3Hits / CROSS_LINGUAL_PAIRS.length;
    expect(mrr5).toBeGreaterThanOrEqual(0.85);
    expect(recall3).toBeGreaterThanOrEqual(0.9);

    // Exact EN / code symbol / CN literal non-regression (100% rank #1)
    for (const tc of EXACT_PAIRS) {
      env._resetQueryLog();
      const ids = await queryRest(env, tc.surface, tc.query);
      expect(ids[0], `${tc.qid} (${tc.query}) must hit #1`).toBe(tc.targetId);
      const logs = env._getQueryLog();
      expect(logs.length).toBeLessThanOrEqual(2);
      for (const l of logs) expect(l.bindCount).toBeLessThanOrEqual(40);
    }

    // Negative distractors: 0 results across all 4 surfaces (S-04)
    for (const distractor of ["quantum blockchain recipe", "量子力学烹饪"]) {
      for (const surface of ["item", "context", "project_file", "memory"] as const) {
        env._resetQueryLog();
        const ids = await queryRest(env, surface, distractor);
        expect(ids, `${distractor} on ${surface} must return 0 results`).toEqual([]);
        expect(env._getQueryLog().length).toBeLessThanOrEqual(2);
      }
    }

    // Worst-case contexts filter bind count (project + source_agent + K<=7*5 + limit <= 38 <= 40)
    env._resetQueryLog();
    const filtered = await app.request(
      `/api/contexts?q=${encodeURIComponent("上线回滚")}&project=oav&source_agent=codex`,
      { headers: auth },
      env,
    );
    expect(filtered.status).toBe(200);
    for (const l of env._getQueryLog()) {
      expect(l.bindCount).toBeLessThanOrEqual(40);
    }
  });

  it("handles adversarial FTS5/SQL fuzz inputs & 10KB CJK without errors and re-ranks 500 docs fast (S-06/S-07)", async () => {
    const env = createV4MockEnv();
    seedBilingualCorpus(env);
    await app.request("/api/items?limit=1", { headers: auth }, env);

    const fuzzInputs = [
      '"',
      "*",
      "NEAR",
      "OR AND NOT",
      "(())",
      "slug:secret",
      "' OR '1'='1' --",
      "; DROP TABLE vault_items;",
      "🚀🔥",
      "密钥".repeat(5000),
      "a".repeat(10000),
    ];

    for (const bad of fuzzInputs) {
      const plan = planHybridSearch(bad, 8);
      expect(plan.raw.length).toBeLessThanOrEqual(200);
      expect(plan.likeTerms.length).toBeLessThanOrEqual(8);

      for (const url of [
        `/api/items?q=${encodeURIComponent(bad)}`,
        `/api/memories?q=${encodeURIComponent(bad)}`,
        `/api/contexts?q=${encodeURIComponent(bad)}`,
        `/api/projects/search?q=${encodeURIComponent(bad)}`,
      ]) {
        const res = await app.request(url, { headers: auth }, env);
        expect(res.status, `fuzz ${url.slice(0, 60)}`).toBe(200);
      }
    }

    // S-06 micro-benchmark: 500 synthetic docs
    const docs500 = Array.from({ length: 500 }, (_, i) => ({
      item: { id: `doc-${i}` },
      primary: i === 250 ? "edge/rate-guard 防爆破限流策略" : `item/slug-${i} Normal Document ${i}`,
      mid: "ops security",
      body: i === 250 ? "针对 401/404 探测实施防爆破限流与 429 冷却保护" : `Regular body content number ${i}`,
      updatedAt: "2026-12-26T00:00:00.000Z",
      stableKey: `rule:doc-${i}`,
    }));
    const t0 = performance.now();
    const plan = planHybridSearch("rate limit", 8);
    const ranked = rankHybridCandidates(plan, docs500);
    const elapsedMs = performance.now() - t0;
    expect(ranked[0]?.item.id).toBe("doc-250");
    expect(elapsedMs).toBeLessThan(50);
  });

  it("supports optional env.AI rerank: boosts eligible docs, skips E2EE ciphertexts, and fails open on error/timeout", async () => {
    const seenContexts: string[] = [];
    const aiOk: VaultAiBinding = {
      async run(_model, input) {
        const ctxs = (input.contexts ?? []) as Array<{ text: string }>;
        for (const c of ctxs) seenContexts.push(c.text);
        // Boost the 2nd eligible doc above the 1st
        return {
          response: [
            { id: 0, score: 0.1 },
            { id: 1, score: 0.99 },
          ],
        };
      },
    };

    const scored = [
      {
        item: { id: "e2ee-doc" },
        score: 25,
        text: "secret-note\noav-e2ee-v1:eyJzYWx0IjoiYWJjIn0=",
        updatedAt: "2026-12-26T00:00:00.000Z",
        stableKey: "a",
      },
      {
        item: { id: "e2ee-late-marker" },
        score: 24,
        text: `${"x".repeat(600)}\noav-e2ee-v1:eyJsYXRlIjoidHJ1ZSJ9`,
        updatedAt: "2026-12-26T00:00:00.000Z",
        stableKey: "a2",
      },
      {
        item: { id: "plain-1" },
        score: 20,
        text: "plain candidate one",
        updatedAt: "2026-12-26T00:00:00.000Z",
        stableKey: "b",
      },
      {
        item: { id: "plain-2" },
        score: 18,
        text: "plain candidate two",
        updatedAt: "2026-12-26T00:00:00.000Z",
        stableKey: "c",
      },
    ];

    const reranked = await applyOptionalAiRerank({ AI: aiOk }, "test query", scored, 4);
    // E2EE ciphertexts (both early AND past byte 500!) must NEVER be transmitted to env.AI
    expect(seenContexts.every((t) => !t.includes("oav-e2ee-v1:"))).toBe(true);
    expect(seenContexts).toHaveLength(2);
    // plain-2 (18 + 19.8 = 37.8) overtakes e2ee-doc (25), e2ee-late-marker (24), and plain-1 (20 + 2 = 22)
    expect(reranked.map((x) => x.id)).toEqual(["plain-2", "e2ee-doc", "e2ee-late-marker", "plain-1"]);

    // Fail-open on error
    const aiErr: VaultAiBinding = {
      async run() {
        throw new Error("AI backend unavailable");
      },
    };
    const fallbackErr = await applyOptionalAiRerank({ AI: aiErr }, "test", scored, 4);
    expect(fallbackErr.map((x) => x.id)).toEqual(["e2ee-doc", "e2ee-late-marker", "plain-1", "plain-2"]);

    // Fail-open on 1500ms timeout (deterministic fake timers)
    vi.useFakeTimers();
    try {
      const aiHang: VaultAiBinding = {
        run: () => new Promise(() => {}),
      };
      const p = applyOptionalAiRerank({ AI: aiHang }, "test", scored, 4);
      await vi.advanceTimersByTimeAsync(1600);
      const fallbackTimeout = await p;
      expect(fallbackTimeout.map((x) => x.id)).toEqual(["e2ee-doc", "e2ee-late-marker", "plain-1", "plain-2"]);
    } finally {
      vi.useRealTimers();
    }
  });

  it("preserves non-contiguous same-language EN->EN & CN->CN recall alongside cross-lingual recall and compact=1 preview search", async () => {
    const env = createV4MockEnv();
    seedBilingualCorpus(env);
    const ts = "2026-12-26T00:00:00.000Z";

    // Seed non-contiguous EN->EN context & CN->CN docs + preview-only vault item
    env._tables.contexts.set("en-token-policy", {
      id: "EN-SAME",
      slug: "en-token-policy",
      title: "Token & Permission Policy",
      summary: "Access control guide",
      project: "oav",
      source_agent: "codex",
      tags: "[]",
      sha256: "en-same",
      size_bytes: 60,
      r2_key: "contexts/en-token-policy.md",
      preview: "Always issue scoped tokens with minimum required permission sets",
      version: 1,
      share_token_hash: "",
      updated_at: ts,
      created_at: ts,
    });
    env._tables.contexts.set("cn-release-rollback", {
      id: "CN-ROLLBACK",
      slug: "cn-release-rollback",
      title: "生产环境发布与一键回滚指南",
      summary: "",
      project: "oav",
      source_agent: "codex",
      tags: "[]",
      sha256: "cn-rollback",
      size_bytes: 50,
      r2_key: "contexts/cn-release-rollback.md",
      preview: "发布失败后立即触发一键回滚流程",
      version: 1,
      share_token_hash: "",
      updated_at: ts,
      created_at: ts,
    });
    env._tables.vault_items.set("rule:cn-secret-guide", {
      id: "CN-SECRET",
      kind: "rule",
      slug: "cn-secret-guide",
      title: "防泄漏指南",
      target_path: "",
      tags: "[]",
      sha256: "cn-secret",
      size_bytes: 40,
      r2_key: "rule/cn-secret-guide",
      preview: "禁止硬编码密钥，所有日志需脱敏后再落盘",
      source_device: "test",
      version: 1,
      updated_at: ts,
      created_at: ts,
    });
    env._tables.vault_items.set("knowledge:preview-only-compact", {
      id: "PREVIEW-ONLY",
      kind: "knowledge",
      slug: "misc/generic-note",
      title: "General Notes",
      target_path: "",
      tags: "[]",
      sha256: "preview-only",
      size_bytes: 40,
      r2_key: "knowledge/misc/generic-note",
      preview: "Contains uniquePreviewMarker9981 only in preview text",
      source_device: "test",
      version: 1,
      updated_at: ts,
      created_at: ts,
    });

    // 1. EN->EN non-contiguous ("scoped token permission") retains BOTH EN tokens AND CN synonyms
    const pEn = planHybridSearch("scoped token permission", 7);
    expect(pEn.likeTerms.length).toBeLessThanOrEqual(7);
    expect(pEn.likeTerms.some((t) => t === "scoped" || t === "token" || t === "permission")).toBe(true);
    const ctxEnIds = await queryRest(env, "context", "scoped token permission");
    expect(ctxEnIds).toContain("EN-SAME");
    expect(ctxEnIds).toContain("D-07");

    // 2. CN->CN non-contiguous ("密钥脱敏" & "上线回滚") retains BOTH CN sub-terms AND EN synonyms
    const pCn1 = planHybridSearch("密钥脱敏", 8);
    expect(pCn1.likeTerms).toContain("密钥");
    expect(pCn1.likeTerms).toContain("脱敏");
    const itemCnIds = await queryRest(env, "item", "密钥脱敏");
    expect(itemCnIds).toContain("CN-SECRET");

    const pCn2 = planHybridSearch("上线回滚", 7);
    expect(pCn2.likeTerms.length).toBeLessThanOrEqual(7);
    expect(pCn2.likeTerms).toContain("回滚");
    const ctxCnIds = await queryRest(env, "context", "上线回滚");
    expect(ctxCnIds).toContain("CN-ROLLBACK");
    expect(ctxCnIds).toContain("D-02");

    // 3. GET /api/items?q=<preview-only>&compact=1 returns preview-only match with preview === ""
    const compactRes = await app.request(
      `/api/items?q=${encodeURIComponent("uniquePreviewMarker9981")}&compact=1`,
      { headers: auth },
      env,
    );
    expect(compactRes.status).toBe(200);
    const compactBody = (await compactRes.json()) as {
      items: Array<{ id: string; preview: string }>;
    };
    expect(compactBody.items).toHaveLength(1);
    expect(compactBody.items[0]!.id).toBe("PREVIEW-ONLY");
    expect(compactBody.items[0]!.preview).toBe("");

    // 4. Empty terms guard on buildMultiTermLikeClause
    expect(buildMultiTermLikeClause(["slug", "title"], [])).toEqual({ sql: "1=0", binds: [] });
  });

  it("preserves project:<slug>:read authorization isolation on REST and MCP bilingual search (SEC-V4-SEARCH-04)", async () => {
    const env = createV4MockEnv();
    seedBilingualCorpus(env);
    // Seed a second project "beta" with a matching redaction file
    env._tables.project_files.set("beta:src/secret.ts", {
      id: "BETA-1",
      project_slug: "beta",
      rel_path: "src/secret.ts",
      language: "typescript",
      sha256: "b1",
      size_bytes: 50,
      r2_key: "projects/beta/src/secret.ts",
      symbols: "scanSecret",
      preview: "Secret redaction rules for beta project",
      updated_at: "2026-12-26T00:00:00.000Z",
      created_at: "2026-12-26T00:00:00.000Z",
    });

    const { rawToken: oavOnlyToken } = await createApiToken(env, {
      name: "oav-proj-reader",
      scopes: ["project:oav"],
    });
    const scopedHeaders = {
      Authorization: `Bearer ${oavOnlyToken}`,
      "Content-Type": "application/json",
    };

    // Allowed: project=oav
    const allowed = await app.request(
      `/api/projects/search?q=${encodeURIComponent("密钥脱敏")}&project=oav`,
      { headers: scopedHeaders },
      env,
    );
    expect(allowed.status).toBe(200);
    const allowedBody = (await allowed.json()) as { files: Array<{ sha256: string; relPath: string }> };
    expect(allowedBody.files[0]?.sha256).toBe("D-03");
    expect(allowedBody.files[0]?.relPath).toBe("src/redaction.ts");

    // Denied: cross-project beta or global unscoped search
    const deniedBeta = await app.request(
      `/api/projects/search?q=${encodeURIComponent("密钥脱敏")}&project=beta`,
      { headers: scopedHeaders },
      env,
    );
    expect(deniedBeta.status).toBe(403);

    const deniedGlobal = await app.request(
      `/api/projects/search?q=${encodeURIComponent("密钥脱敏")}`,
      { headers: scopedHeaders },
      env,
    );
    expect(deniedGlobal.status).toBe(403);

    // MCP project_search isolation
    const mcpDenied = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: scopedHeaders,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "project_search", arguments: { query: "密钥脱敏", project: "beta" } },
        }),
      },
      env,
    );
    const mcpDeniedBody = (await mcpDenied.json()) as { result: { isError?: boolean } };
    expect(mcpDeniedBody.result.isError).toBe(true);
  });

  it("meets src/search.ts bundle budget (<= 4 KiB minified gzip, <= 12 KiB raw, clusters < 1.8 KiB gz) and >= 45 clusters", () => {
    expect(CONCEPT_CLUSTER_STRINGS.length).toBeGreaterThanOrEqual(45);
    const clusterGz = zlib.gzipSync(Buffer.from(CONCEPT_CLUSTER_STRINGS.join("\n"), "utf8"));
    expect(clusterGz.byteLength).toBeLessThan(1.8 * 1024);

    const srcPath = path.resolve(process.cwd(), "src/search.ts");
    const rawBuf = fs.readFileSync(srcPath);
    expect(rawBuf.byteLength).toBeLessThanOrEqual(12 * 1024);

    const req = createRequire(import.meta.url);
    const esbuild = req("esbuild") as {
      buildSync(opts: Record<string, unknown>): { outputFiles: Array<{ contents: Uint8Array }> };
    };
    const built = esbuild.buildSync({
      entryPoints: [srcPath],
      bundle: true,
      minify: true,
      write: false,
      format: "esm",
    });
    const minJs = Buffer.from(built.outputFiles[0]!.contents);
    const minGz = zlib.gzipSync(minJs);
    expect(minGz.byteLength).toBeLessThanOrEqual(4 * 1024);
  });
});

describe("v4 Telemetry Allowlist & Insights Friction Recommendations (src/insights.ts)", () => {
  const app = createApp();
  const auth = { Authorization: "Bearer v4-master-secret", "Content-Type": "application/json" };

  it("accepts all new v4 commands/subcommands, rejects positional leaks, and updates SYNC_CONFLICT_FRICTION", async () => {
    const env = createV4MockEnv();
    const nowIso = new Date().toISOString();

    const validEvents = [
      { ts: nowIso, cmd: "hooks", sub: "install", durationMs: 22, ok: true },
      { ts: nowIso, cmd: "hooks", sub: "status", durationMs: 12, ok: true },
      { ts: nowIso, cmd: "hooks", sub: "uninstall", durationMs: 15, ok: true },
      { ts: nowIso, cmd: "hooks", sub: "run", durationMs: 120, ok: true },
      { ts: nowIso, cmd: "rules", sub: "drift", durationMs: 18, ok: true },
      { ts: nowIso, cmd: "watch", sub: "auto-capture", durationMs: 90, ok: true, mode: "fast" },
      { ts: nowIso, cmd: "watch", sub: "rules-recompile", durationMs: 25, ok: true, mode: "fast" },
      { ts: nowIso, cmd: "diff", sub: "", durationMs: 85, ok: true },
      { ts: nowIso, cmd: "resolve", sub: "", durationMs: 140, ok: false, errorCategory: "http_409_conflict" },
      { ts: nowIso, cmd: "upgrade", sub: "", durationMs: 210, ok: true },
    ];

    const okRes = await app.request(
      "/api/telemetry",
      { method: "POST", headers: auth, body: JSON.stringify({ events: validEvents }) },
      env,
    );
    expect(okRes.status).toBe(200);
    const okBody = (await okRes.json()) as { accepted: number; inserted: number };
    expect(okBody.accepted).toBe(validEvents.length);
    expect(okBody.inserted).toBe(validEvents.length);

    // Negative: positional slug or hook sub-arg rejected with 400
    for (const bad of [
      { ts: nowIso, cmd: "diff", sub: "codex/AGENTS.md", durationMs: 10, ok: true },
      { ts: nowIso, cmd: "hooks", sub: "post-commit", durationMs: 10, ok: true },
    ]) {
      const badRes = await app.request(
        "/api/telemetry",
        { method: "POST", headers: auth, body: JSON.stringify({ events: [bad] }) },
        env,
      );
      expect(badRes.status).toBe(400);
    }

    // Verify updated SYNC_CONFLICT_FRICTION recommendation text
    const insRes = await app.request("/api/insights?days=7", { headers: auth }, env);
    expect(insRes.status).toBe(200);
    const ins = (await insRes.json()) as {
      frictions: Array<{ code: string; recommendation: string }>;
    };
    const conflictFriction = ins.frictions.find((f) => f.code === "SYNC_CONFLICT_FRICTION");
    expect(conflictFriction).toBeDefined();
    expect(conflictFriction!.recommendation).toContain("oav diff");
    expect(conflictFriction!.recommendation).toContain("oav resolve <kind> <slug> --keep merge");
  });
});
