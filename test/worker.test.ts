import { execFile } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- CLI module is plain ESM JS
import { resolveAllowedProjectTarget, resolveAllowedPullTarget, scanLocalProject } from "../cli/index.mjs";
import { createApp } from "../src/index";
import { scanForSecrets } from "../src/redaction";

const execFileAsync = promisify(execFile);

/**
 * Minimal in-memory D1 + R2 fakes to test Worker routing, auth, MCP, and persistence logic
 * deterministically without external network or Cloudflare credentials.
 */
function createMockEnv(apiKey = "test-secret-token-123456") {
  const r2Store = new Map<string, string>();
  const tables = {
    vault_items: new Map<string, Record<string, unknown>>(),
    memories: new Map<string, Record<string, unknown>>(),
    tasks: new Map<string, Record<string, unknown>>(),
    sync_events: [] as Array<Record<string, unknown>>,
    projects: new Map<string, Record<string, unknown>>(),
    project_files: new Map<string, Record<string, unknown>>(),
    contexts: new Map<string, Record<string, unknown>>(),
    vault_versions: [] as Array<Record<string, unknown>>,
    audit_logs: [] as Array<Record<string, unknown>>,
    api_tokens: new Map<string, Record<string, unknown>>(),
  };
  let batchCalls = 0;
  let failNextBatch = false;

  const VAULT_BUCKET = {
    async put(key: string, value: string) {
      r2Store.set(key, String(value));
      return null;
    },
    async get(key: string) {
      const val = r2Store.get(key);
      if (val === undefined) return null;
      return { text: async () => val };
    },
    async delete(keyOrKeys: string | string[]) {
      if (Array.isArray(keyOrKeys)) {
        for (const k of keyOrKeys) r2Store.delete(k);
      } else {
        r2Store.delete(keyOrKeys);
      }
    },
  } as unknown as R2Bucket;

  const VAULT_DB = {
    async batch(statements: Array<{ _exec: () => Promise<{ results?: unknown[]; meta?: { changes: number } }> }>) {
      batchCalls += 1;
      if (failNextBatch) {
        failNextBatch = false;
        throw new Error("Simulated transient D1 batch failure");
      }
      const out = [];
      for (const s of statements) {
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
          const normalized = sql.replace(/\s+/g, " ").trim();
          if (/^CREATE\s+(TABLE|INDEX)\s+IF\s+NOT\s+EXISTS/i.test(normalized)) {
            return { results: [], meta: { changes: 0 } };
          }
          if (normalized.startsWith("SELECT")) {
            return stmt.all();
          }
          return stmt.run();
        },
        async first<T>() {
          const normalized = sql.replace(/\s+/g, " ").trim();
          if (normalized.startsWith("SELECT * FROM vault_items WHERE kind = ? AND slug = ?")) {
            return (tables.vault_items.get(`${args[0]}:${args[1]}`) ?? null) as T | null;
          }
          if (normalized.startsWith("SELECT id, r2_key FROM vault_items WHERE kind = ? AND slug = ?")) {
            return (tables.vault_items.get(`${args[0]}:${args[1]}`) ?? null) as T | null;
          }
          if (normalized.startsWith("SELECT COUNT(*) as count FROM memories")) {
            return { count: tables.memories.size } as T;
          }
          if (normalized.startsWith("SELECT COUNT(*) as count FROM tasks")) {
            return { count: tables.tasks.size } as T;
          }
          if (normalized.startsWith("SELECT * FROM tasks WHERE id = ?")) {
            return (tables.tasks.get(String(args[0])) ?? null) as T | null;
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM projects WHERE slug = ?")) {
            return (tables.projects.get(String(args[0])) ?? null) as T | null;
          }
          if (normalized.startsWith("SELECT COUNT(*) as file_count")) {
            const slug = String(args[0]);
            let file_count = 0;
            let total_bytes = 0;
            for (const row of tables.project_files.values()) {
              if (row.project_slug === slug) {
                file_count += 1;
                total_bytes += Number(row.size_bytes ?? 0);
              }
            }
            return { file_count, total_bytes } as T;
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM project_files WHERE project_slug = ? AND rel_path = ?")) {
            return (tables.project_files.get(`${args[0]}:${args[1]}`) ?? null) as T | null;
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM contexts WHERE slug = ?")) {
            return (tables.contexts.get(String(args[0])) ?? null) as T | null;
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM contexts WHERE share_token_hash = ?")) {
            const hash = String(args[0]);
            for (const row of tables.contexts.values()) {
              if (row.share_token_hash && row.share_token_hash === hash) return row as T;
            }
            return null;
          }
          if (normalized.startsWith("SELECT * FROM vault_versions WHERE kind = ? AND slug = ? AND version = ?")) {
            const row = tables.vault_versions.find(
              (v) => v.kind === args[0] && v.slug === args[1] && Number(v.version) === Number(args[2]),
            );
            return (row ?? null) as T | null;
          }
          if (normalized.startsWith("SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at = ''")) {
            for (const row of tables.api_tokens.values()) {
              if (row.token_hash === args[0] && !row.revoked_at) return row as T;
            }
            return null;
          }
          return null;
        },
        async all<T>() {
          const normalized = sql.replace(/\s+/g, " ").trim();
          if (normalized.startsWith("SELECT * FROM vault_items WHERE kind = ? AND slug = ?")) {
            const row = tables.vault_items.get(`${args[0]}:${args[1]}`);
            return { results: (row ? [row] : []) as T[] };
          }
          if (normalized.startsWith("SELECT kind, COUNT(*) as count FROM vault_items")) {
            const counts = new Map<string, number>();
            for (const row of tables.vault_items.values()) {
              const k = String(row.kind);
              counts.set(k, (counts.get(k) ?? 0) + 1);
            }
            return {
              results: Array.from(counts.entries()).map(([kind, count]) => ({ kind, count })) as T[],
            };
          }
          if (normalized.startsWith("SELECT COUNT(*) as count FROM memories")) {
            return { results: [{ count: tables.memories.size }] as T[] };
          }
          if (normalized.startsWith("SELECT COUNT(*) as count FROM tasks")) {
            return { results: [{ count: tables.tasks.size }] as T[] };
          }
          if (normalized.startsWith("SELECT COUNT(*) as count FROM projects")) {
            return { results: [{ count: tables.projects.size }] as T[] };
          }
          if (normalized.startsWith("SELECT COUNT(*) as count FROM contexts")) {
            return { results: [{ count: tables.contexts.size }] as T[] };
          }
          if (normalized.startsWith("SELECT * FROM contexts")) {
            let rows = Array.from(tables.contexts.values());
            let idx = 0;
            if (normalized.includes("project = ?")) {
              const proj = String(args[idx++]);
              rows = rows.filter((r) => r.project === proj);
            }
            if (normalized.includes("source_agent = ?")) {
              const agent = String(args[idx++]);
              rows = rows.filter((r) => r.source_agent === agent);
            }
            if (normalized.includes("LIKE ?")) {
              const needle = String(args[idx]).replace(/%/g, "").toLowerCase();
              rows = rows.filter(
                (r) =>
                  String(r.slug).toLowerCase().includes(needle) ||
                  String(r.title).toLowerCase().includes(needle) ||
                  String(r.summary).toLowerCase().includes(needle) ||
                  String(r.preview).toLowerCase().includes(needle),
              );
            }
            return { results: rows as T[] };
          }
          if (normalized.startsWith("SELECT COUNT(*) as file_count")) {
            const slug = String(args[0]);
            let file_count = 0;
            let total_bytes = 0;
            for (const row of tables.project_files.values()) {
              if (row.project_slug === slug) {
                file_count += 1;
                total_bytes += Number(row.size_bytes ?? 0);
              }
            }
            return { results: [{ file_count, total_bytes }] as T[] };
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM projects WHERE slug = ?")) {
            const row = tables.projects.get(String(args[0]));
            return { results: (row ? [row] : []) as T[] };
          }
          if (normalized.startsWith("SELECT * FROM projects")) {
            let rows = Array.from(tables.projects.values());
            if (normalized.includes("LIKE ?")) {
              const needle = String(args[0]).replace(/%/g, "").toLowerCase();
              rows = rows.filter(
                (r) =>
                  String(r.slug).toLowerCase().includes(needle) ||
                  String(r.name).toLowerCase().includes(needle) ||
                  String(r.description).toLowerCase().includes(needle),
              );
            }
            return { results: rows as T[] };
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM project_files WHERE project_slug = ? AND rel_path = ?")) {
            const row = tables.project_files.get(`${args[0]}:${args[1]}`);
            return { results: (row ? [row] : []) as T[] };
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM project_files")) {
            let rows = Array.from(tables.project_files.values());
            let idx = 0;
            if (normalized.includes("project_slug = ?")) {
              const slug = String(args[idx++]);
              rows = rows.filter((r) => r.project_slug === slug);
            }
            if (normalized.includes("LIKE ?")) {
              const needle = String(args[idx]).replace(/%/g, "").toLowerCase();
              rows = rows.filter(
                (r) =>
                  String(r.rel_path).toLowerCase().includes(needle) ||
                  String(r.symbols).toLowerCase().includes(needle) ||
                  String(r.preview).toLowerCase().includes(needle) ||
                  String(r.language).toLowerCase().includes(needle),
              );
            }
            const omitsPreview = !normalized.startsWith("SELECT *") && !normalized.includes("preview");
            if (omitsPreview) {
              rows = rows.map((r) => {
                const copy = { ...r };
                delete copy.preview;
                return copy;
              });
            }
            return { results: rows as T[] };
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM vault_items WHERE kind = ? AND slug = ?")) {
            const row = tables.vault_items.get(`${args[0]}:${args[1]}`);
            return { results: (row ? [row] : []) as T[] };
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM vault_items")) {
            let rows = Array.from(tables.vault_items.values());
            if (normalized.includes("kind = ?")) {
              rows = rows.filter((r) => r.kind === args[0]);
            }
            const omitsPreview = !normalized.startsWith("SELECT *") && !normalized.includes("preview");
            if (omitsPreview) {
              rows = rows.map((r) => {
                const copy = { ...r };
                delete copy.preview;
                return copy;
              });
            }
            return { results: rows as T[] };
          }
          if (normalized.startsWith("SELECT * FROM memories")) {
            let rows = Array.from(tables.memories.values());
            if (normalized.includes("LIKE ?")) {
              const needle = String(args[0]).replace(/%/g, "").toLowerCase();
              rows = rows.filter((r) => String(r.content).toLowerCase().includes(needle));
            }
            return { results: rows as T[] };
          }
          if (normalized.startsWith("SELECT * FROM tasks")) {
            let rows = Array.from(tables.tasks.values());
            if (normalized.includes("status = ?")) {
              rows = rows.filter((r) => r.status === args[0]);
            }
            return { results: rows as T[] };
          }
          if (normalized.startsWith("SELECT * FROM sync_events")) {
            return { results: tables.sync_events as T[] };
          }
          if (normalized.startsWith("SELECT") && normalized.includes("FROM vault_versions WHERE kind = ? AND slug = ?")) {
            const rows = tables.vault_versions
              .filter((v) => v.kind === args[0] && v.slug === args[1])
              .sort((a, b) => Number(b.version) - Number(a.version));
            return { results: rows as T[] };
          }
          if (normalized.startsWith("SELECT * FROM audit_logs")) {
            return { results: [...tables.audit_logs].reverse() as T[] };
          }
          if (normalized.startsWith("SELECT id, name, scopes, created_at, revoked_at, last_used_at FROM api_tokens")) {
            return { results: Array.from(tables.api_tokens.values()) as T[] };
          }
          return { results: [] as T[] };
        },
        async run() {
          const normalized = sql.replace(/\s+/g, " ").trim();
          if (normalized.startsWith("INSERT INTO vault_items")) {
            const [id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, updated_at, created_at] = args;
            tables.vault_items.set(`${kind}:${slug}`, {
              id, kind, slug, title, target_path, tags, sha256, size_bytes,
              r2_key, preview, source_device, version: 1, updated_at, created_at,
            });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("UPDATE vault_items")) {
            const [title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, version, updated_at, id] = args;
            for (const [k, row] of tables.vault_items.entries()) {
              if (row.id === id) {
                tables.vault_items.set(k, {
                  ...row, title, target_path, tags, sha256, size_bytes,
                  r2_key, preview, source_device, version, updated_at,
                });
                break;
              }
            }
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("DELETE FROM vault_items WHERE id = ?")) {
            for (const [k, row] of tables.vault_items.entries()) {
              if (row.id === args[0]) {
                tables.vault_items.delete(k);
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (normalized.startsWith("DELETE FROM vault_versions WHERE kind = ? AND slug = ?")) {
            const before = tables.vault_versions.length;
            tables.vault_versions = tables.vault_versions.filter(
              (v) => !(v.kind === args[0] && v.slug === args[1]),
            );
            return { meta: { changes: before - tables.vault_versions.length } };
          }
          if (normalized.startsWith("INSERT INTO memories")) {
            const [id, category, content, tags, source_agent, importance, updated_at, created_at] = args;
            tables.memories.set(String(id), {
              id, category, content, tags, source_agent, importance, updated_at, created_at,
            });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("DELETE FROM memories WHERE id = ?")) {
            const deleted = tables.memories.delete(String(args[0]));
            return { meta: { changes: deleted ? 1 : 0 } };
          }
          if (normalized.startsWith("INSERT INTO tasks")) {
            const [id, title, status, notes, project, tags, source_agent, updated_at, created_at] = args;
            tables.tasks.set(String(id), {
              id, title, status, notes, project, tags, source_agent, updated_at, created_at,
            });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("DELETE FROM tasks WHERE id = ?")) {
            const deleted = tables.tasks.delete(String(args[0]));
            return { meta: { changes: deleted ? 1 : 0 } };
          }
          if (normalized.startsWith("INSERT INTO sync_events")) {
            const [id, device, action, summary, created_at] = args;
            tables.sync_events.push({ id, device, action, summary, created_at });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("INSERT INTO projects")) {
            const [slug, name, description, root_path, tags, source_device, updated_at, created_at] = args;
            tables.projects.set(String(slug), {
              slug, name, description, root_path, tags, file_count: 0, total_bytes: 0, source_device, updated_at, created_at,
            });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("UPDATE projects")) {
            const [name, description, root_path, tags, file_count, total_bytes, source_device, updated_at, slug] = args;
            const prev = tables.projects.get(String(slug));
            if (prev) {
              tables.projects.set(String(slug), {
                ...prev, name, description, root_path, tags, file_count, total_bytes, source_device, updated_at,
              });
            }
            return { meta: { changes: prev ? 1 : 0 } };
          }
          if (normalized.startsWith("DELETE FROM projects WHERE slug = ?")) {
            const deleted = tables.projects.delete(String(args[0]));
            return { meta: { changes: deleted ? 1 : 0 } };
          }
          if (normalized.startsWith("INSERT INTO project_files")) {
            const [project_slug, rel_path, language, sha256, size_bytes, r2_key, symbols, preview, updated_at] = args;
            tables.project_files.set(`${project_slug}:${rel_path}`, {
              project_slug, rel_path, language, sha256, size_bytes, r2_key, symbols, preview, updated_at,
            });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("DELETE FROM project_files WHERE project_slug = ? AND rel_path = ?")) {
            const deleted = tables.project_files.delete(`${args[0]}:${args[1]}`);
            return { meta: { changes: deleted ? 1 : 0 } };
          }
          if (normalized.startsWith("DELETE FROM project_files WHERE project_slug = ?")) {
            const slug = String(args[0]);
            let changes = 0;
            for (const [k, row] of tables.project_files.entries()) {
              if (row.project_slug === slug) {
                tables.project_files.delete(k);
                changes += 1;
              }
            }
            return { meta: { changes } };
          }
          if (normalized.startsWith("INSERT INTO contexts")) {
            const [id, slug, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, updated_at, created_at] = args;
            tables.contexts.set(String(slug), {
              id, slug, title, summary, project, source_agent, tags, sha256, size_bytes,
              r2_key, preview, version: 1, share_token_hash: "", updated_at, created_at,
            });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("UPDATE contexts SET share_token_hash = '' WHERE slug = ?")) {
            const row = tables.contexts.get(String(args[0]));
            if (!row) return { meta: { changes: 0 } };
            tables.contexts.set(String(args[0]), { ...row, share_token_hash: "" });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("UPDATE contexts SET share_token_hash = ? WHERE id = ?")) {
            const [hash, id] = args;
            for (const [k, row] of tables.contexts.entries()) {
              if (row.id === id) {
                tables.contexts.set(k, { ...row, share_token_hash: hash });
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (normalized.startsWith("UPDATE contexts")) {
            const [title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, version, updated_at, id] = args;
            for (const [k, row] of tables.contexts.entries()) {
              if (row.id === id) {
                tables.contexts.set(k, {
                  ...row, title, summary, project, source_agent, tags, sha256, size_bytes,
                  r2_key, preview, version, updated_at,
                });
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (normalized.startsWith("DELETE FROM contexts WHERE id = ?")) {
            for (const [k, row] of tables.contexts.entries()) {
              if (row.id === args[0]) {
                tables.contexts.delete(k);
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (normalized.startsWith("INSERT INTO vault_versions")) {
            const [id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at] = args;
            tables.vault_versions.push({ id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("INSERT INTO audit_logs")) {
            const [id, actor, action, resource, detail, created_at] = args;
            tables.audit_logs.push({ id, actor, action, resource, detail, created_at });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("INSERT INTO api_tokens")) {
            const [id, name, token_hash, scopes, created_at] = args;
            tables.api_tokens.set(String(id), { id, name, token_hash, scopes, created_at, revoked_at: "", last_used_at: "" });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("UPDATE api_tokens SET revoked_at = ? WHERE id = ?")) {
            const row = tables.api_tokens.get(String(args[1]));
            if (!row || row.revoked_at) return { meta: { changes: 0 } };
            tables.api_tokens.set(String(args[1]), { ...row, revoked_at: args[0] });
            return { meta: { changes: 1 } };
          }
          if (normalized.startsWith("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")) {
            const row = tables.api_tokens.get(String(args[1]));
            if (row) tables.api_tokens.set(String(args[1]), { ...row, last_used_at: args[0] });
            return { meta: { changes: row ? 1 : 0 } };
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
    VAULT_NAME: "Open Agent Vault" as const,
    VAULT_API_KEY: apiKey,
    _r2Store: r2Store,
    _getBatchCalls: () => batchCalls,
    _failNextBatch: () => {
      failNextBatch = true;
    },
  };
}

describe("scanForSecrets", () => {
  it("flags common API keys and private keys", () => {
    const findings = scanForSecrets(
      "OPENAI=sk-proj-1234567890abcdefghijklmnop\n-----BEGIN OPENSSH PRIVATE KEY-----",
    );
    expect(findings.length).toBeGreaterThanOrEqual(2);
  });

  it("allows normal markdown rules and skills", () => {
    expect(scanForSecrets("# AGENTS.md\nPrefer minimal diffs and verifiable tests.")).toEqual([]);
  });
});

describe("Open Agent Vault Worker", () => {
  const app = createApp();

  it("serves health and web dashboard without auth", async () => {
    const env = createMockEnv();
    const health = await app.request("/api/health", {}, env);
    expect(health.status).toBe(200);
    expect(await health.json()).toMatchObject({ ok: true, authConfigured: true });

    const html = await app.request("/", {}, env);
    expect(html.status).toBe(200);
    expect(await html.text()).toContain("Open Agent Vault");
  });

  it("enforces Bearer auth on protected routes", async () => {
    const env = createMockEnv("super-secret");
    const noAuth = await app.request("/api/summary", {}, env);
    expect(noAuth.status).toBe(401);

    const badAuth = await app.request(
      "/api/summary",
      { headers: { Authorization: "Bearer wrong" } },
      env,
    );
    expect(badAuth.status).toBe(401);

    const ok = await app.request(
      "/api/summary",
      { headers: { Authorization: "Bearer super-secret" } },
      env,
    );
    expect(ok.status).toBe(200);
  });

  it("blocks secrets on upload and versions clean assets", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    const blocked = await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "token=ghp_1234567890abcdefghijklmnop" }),
      },
      env,
    );
    expect(blocked.status).toBe(422);

    const first = await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "# Rules v1", targetPath: "~/.codex/AGENTS.md" }),
      },
      env,
    );
    expect(first.status).toBe(200);
    expect(await first.json()).toMatchObject({ unchanged: false, item: { version: 1 } });

    const second = await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "# Rules v1", targetPath: "~/.codex/AGENTS.md" }),
      },
      env,
    );
    expect(await second.json()).toMatchObject({ unchanged: true, item: { version: 1 } });

    const fetched = await app.request("/api/items/rule/codex%2FAGENTS.md", { headers: auth }, env);
    expect(fetched.status).toBe(200);
    expect(await fetched.json()).toMatchObject({ item: { content: "# Rules v1" } });
  });

  it("supports MCP JSON-RPC tools for memories, tasks, and vault items", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    const init = await app.request(
      "/mcp",
      { method: "POST", headers: auth, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }) },
      env,
    );
    expect(init.status).toBe(200);
    expect(await init.json()).toMatchObject({ id: 1, result: { protocolVersion: "2024-11-05" } });

    const saveMem = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "memory_save",
            arguments: { category: "habit", content: "Prefer Karpathy surgical diffs" },
          },
        }),
      },
      env,
    );
    expect(saveMem.status).toBe(200);

    const searchMem = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "memory_search", arguments: { query: "Karpathy" } },
        }),
      },
      env,
    );
    const searchBody = (await searchMem.json()) as { result: { content: Array<{ text: string }> } };
    expect(searchBody.result.content[0]?.text).toContain("Karpathy surgical diffs");

    const logTask = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "task_log",
            arguments: { title: "Deploy Open Agent Vault", status: "done", project: "oav" },
          },
        }),
      },
      env,
    );
    expect(logTask.status).toBe(200);
  });

  it("rejects unsafe targetPath on server REST, batch push, MCP, and CLI pull allowlist", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    for (const badPath of [
      "/etc/passwd",
      "~/../../.zshrc",
      "~/.ssh\\authorized_keys",
      "~/foo\0bar",
      "~/",
    ]) {
      const res = await app.request(
        "/api/items/rule/codex%2FAGENTS.md",
        {
          method: "PUT",
          headers: auth,
          body: JSON.stringify({ content: "# Test", targetPath: badPath }),
        },
        env,
      );
      expect(res.status, `expected 400 for ${badPath}`).toBe(400);
    }

    const mcpBad = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 10,
          method: "tools/call",
          params: {
            name: "vault_put_item",
            arguments: {
              kind: "rule",
              slug: "evil",
              content: "malicious",
              targetPath: "/etc/cron.d/pwn",
            },
          },
        }),
      },
      env,
    );
    expect(mcpBad.status).toBe(200);
    expect(await mcpBad.json()).toMatchObject({ result: { isError: true } });

    // CLI allowlist + real symlink escape protection
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "oav-pull-test-"));
    const fakeHome = path.join(tmpRoot, "home");
    const outsideDir = path.join(tmpRoot, "outside");
    const skillRoot = path.join(fakeHome, ".agents", "skills");
    fs.mkdirSync(skillRoot, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(skillRoot, "escape-link"));
    fs.symlinkSync(path.join(tmpRoot, "nonexistent-outside"), path.join(skillRoot, "dangling-link"));

    try {
      const cfg = {
        rules: [{ slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md" }],
        skillRoots: ["~/.agents/skills"],
        knowledge: [],
      };
      expect(resolveAllowedPullTarget("~/.codex/AGENTS.md", cfg, fakeHome)).toBeTruthy();
      expect(resolveAllowedPullTarget("~/.agents/skills/good-skill/SKILL.md", cfg, fakeHome)).toBeTruthy();
      expect(resolveAllowedPullTarget("~/.zshrc", cfg, fakeHome)).toBeNull();
      expect(resolveAllowedPullTarget("~/.ssh/authorized_keys", cfg, fakeHome)).toBeNull();
      expect(resolveAllowedPullTarget("/etc/passwd", cfg, fakeHome)).toBeNull();
      expect(resolveAllowedPullTarget("~/.agents/skills/../../.zshrc", cfg, fakeHome)).toBeNull();
      expect(resolveAllowedPullTarget("~/.agents/skills/escape-link/SKILL.md", cfg, fakeHome)).toBeNull();
      expect(resolveAllowedPullTarget("~/.agents/skills/dangling-link/SKILL.md", cfg, fakeHome)).toBeNull();
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("prevents silent overwrite via optimistic concurrency, rejects partial invalid batches, and fails loudly on missing R2 blobs", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    // 1. Atomic batch pre-validation: invalid item 2 prevents item 1 from being written
    const badBatch = await app.request(
      "/api/sync/push",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          device: "dev-a",
          items: [
            { kind: "rule", slug: "good.md", content: "# Good", targetPath: "~/.codex/AGENTS.md" },
            { kind: "rule", slug: "bad.md", content: "# Bad", targetPath: "/etc/passwd" },
          ],
        }),
      },
      env,
    );
    expect(badBatch.status).toBe(400);
    const shouldNotExist = await app.request("/api/items/rule/good.md", { headers: auth }, env);
    expect(shouldNotExist.status).toBe(404);

    // 2. Optimistic concurrency on PUT and /api/sync/push
    const putV1 = await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "# Version 1", targetPath: "~/.codex/AGENTS.md" }),
      },
      env,
    );
    const v1Data = (await putV1.json()) as { item: { sha256: string; version: number } };
    expect(v1Data.item.version).toBe(1);

    const putV2 = await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({
          content: "# Version 2 from Device A",
          targetPath: "~/.codex/AGENTS.md",
          expectedSha256: v1Data.item.sha256,
        }),
      },
      env,
    );
    expect(putV2.status).toBe(200);
    const v2Data = (await putV2.json()) as { item: { sha256: string; version: number } };
    expect(v2Data.item.version).toBe(2);

    // Device B tries to overwrite with stale expectedSha256 (v1) -> 409 conflict
    const stalePut = await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({
          content: "# Version 2 from Device B",
          targetPath: "~/.codex/AGENTS.md",
          expectedSha256: v1Data.item.sha256,
        }),
      },
      env,
    );
    expect(stalePut.status).toBe(409);
    expect(await stalePut.json()).toMatchObject({
      conflict: { currentSha256: v2Data.item.sha256, currentVersion: 2 },
    });

    // Batch push also collects conflicts instead of overwriting
    const conflictPush = await app.request(
      "/api/sync/push",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          device: "dev-b",
          items: [
            {
              kind: "rule",
              slug: "codex/AGENTS.md",
              content: "# Stale batch overwrite",
              targetPath: "~/.codex/AGENTS.md",
              expectedSha256: v1Data.item.sha256,
            },
          ],
        }),
      },
      env,
    );
    expect(conflictPush.status).toBe(200);
    expect(await conflictPush.json()).toMatchObject({
      results: [],
      conflicts: [{ slug: "codex/AGENTS.md", currentVersion: 2 }],
    });

    // Force overwrite succeeds
    const forcePut = await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({
          content: "# Forced v3",
          targetPath: "~/.codex/AGENTS.md",
          expectedSha256: v1Data.item.sha256,
          force: true,
        }),
      },
      env,
    );
    expect(forcePut.status).toBe(200);
    expect(await forcePut.json()).toMatchObject({ item: { version: 3 } });

    // 3. Missing R2 blob fails explicitly (502) instead of silently returning truncated preview
    env._r2Store.delete("rule/codex/AGENTS.md");
    const missingBlob = await app.request("/api/items/rule/codex%2FAGENTS.md", { headers: auth }, env);
    expect(missingBlob.status).toBe(502);
  });

  it("prevents stored XSS in dashboard HTML and validates task IDs + scans task secrets", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    // Dashboard escapes quotes and uses zero inline onclick handlers
    const html = await (await app.request("/", {}, env)).text();
    expect(html).not.toContain("onclick=");
    expect(html).toContain("&quot;");
    expect(html).toContain("&#39;");
    expect(html).toContain('data-action="del-task"');

    // Malicious task ID rejected on REST and MCP
    const xssId = 'x" autofocus onfocus="fetch(\'https://evil.test\')" data-x="';
    const badTaskRest = await app.request(
      "/api/tasks",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ id: xssId, title: "Normal task" }),
      },
      env,
    );
    expect(badTaskRest.status).toBe(400);

    const badTaskMcp = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 20,
          method: "tools/call",
          params: {
            name: "task_log",
            arguments: { id: xssId, title: "Normal task" },
          },
        }),
      },
      env,
    );
    expect(await badTaskMcp.json()).toMatchObject({ result: { isError: true } });

    // Secret scan enforced on tasks (REST and MCP)
    const secretTaskRest = await app.request(
      "/api/tasks",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          title: "Rotate key",
          notes: "OPENAI=sk-proj-1234567890abcdefghijklmnop",
        }),
      },
      env,
    );
    expect(secretTaskRest.status).toBe(422);

    const secretTaskMcp = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 21,
          method: "tools/call",
          params: {
            name: "task_log",
            arguments: {
              title: "Rotate key",
              notes: "token=ghp_1234567890abcdefghijklmnop",
            },
          },
        }),
      },
      env,
    );
    expect(await secretTaskMcp.json()).toMatchObject({ result: { isError: true } });

    // Valid task ID works
    const okTask = await app.request(
      "/api/tasks",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ id: "task_valid-01", title: "Clean task", notes: "All good" }),
      },
      env,
    );
    expect(okTask.status).toBe(201);
  });

  it("bootstraps D1 schema once per DB instance after auth and retries after transient failures", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    // Unauthenticated endpoints never trigger D1 bootstrap
    expect((await app.request("/api/health", {}, env)).status).toBe(200);
    expect((await app.request("/api/summary", {}, env)).status).toBe(401);
    expect(env._getBatchCalls()).toBe(0);

    // Transient failure during bootstrap does not poison the WeakMap cache
    env._failNextBatch();
    const failed = await app.request("/api/summary", { headers: auth }, env);
    expect(failed.status).toBe(500);
    expect(env._getBatchCalls()).toBe(1);

    // Next authenticated request retries and succeeds (1 failed bootstrap + 1 succeeded bootstrap + 1 batched summary)
    const ok1 = await app.request("/api/summary", { headers: auth }, env);
    expect(ok1.status).toBe(200);
    expect(env._getBatchCalls()).toBe(3);

    // Subsequent authenticated requests reuse the memoized schema promise
    const ok2 = await app.request("/api/items", { headers: auth }, env);
    expect(ok2.status).toBe(200);
    const mcpPing = await app.request(
      "/mcp",
      { method: "POST", headers: auth, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }) },
      env,
    );
    expect(mcpPing.status).toBe(200);
    expect(env._getBatchCalls()).toBe(3); // 1 failed bootstrap + 1 succeeded bootstrap + 1 batched summary
  });

  it("supports batch /api/sync/pull, compact /api/items?compact=1, and batched /api/sync/push", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    // Batch push 2 clean items + 1 secret-blocked item
    const pushRes = await app.request(
      "/api/sync/push",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          device: "dev-1",
          items: [
            { kind: "rule", slug: "codex/AGENTS.md", content: "# Codex Rule", targetPath: "~/.codex/AGENTS.md" },
            { kind: "skill", slug: "s1/SKILL.md", content: "# Skill 1", targetPath: "~/.agents/skills/s1/SKILL.md" },
            { kind: "rule", slug: "leak.md", content: "token=ghp_1234567890abcdefghijklmnop" },
          ],
        }),
      },
      env,
    );
    expect(pushRes.status).toBe(200);
    expect(await pushRes.json()).toMatchObject({
      results: [
        { kind: "rule", slug: "codex/AGENTS.md", version: 1, unchanged: false },
        { kind: "skill", slug: "s1/SKILL.md", version: 1, unchanged: false },
      ],
      blocked: [{ slug: "leak.md" }],
      conflicts: [],
    });

    // Compact list omits preview; default list preserves preview
    const compactRes = await app.request("/api/items?compact=1", { headers: auth }, env);
    const compactData = (await compactRes.json()) as { items: Array<{ preview: string }> };
    expect(compactData.items).toHaveLength(2);
    expect(compactData.items.every((i) => i.preview === "")).toBe(true);

    const fullRes = await app.request("/api/items", { headers: auth }, env);
    const fullData = (await fullRes.json()) as { items: Array<{ preview: string }> };
    expect(fullData.items.every((i) => i.preview.length > 0)).toBe(true);

    // Summary runs in a single D1 batch call
    const beforeSummary = env._getBatchCalls();
    const summaryRes = await app.request("/api/summary", { headers: auth }, env);
    expect(summaryRes.status).toBe(200);
    expect(await summaryRes.json()).toMatchObject({ counts: { rules: 1, skills: 1 } });
    expect(env._getBatchCalls() - beforeSummary).toBe(1);

    // Batch pull returns found items + missing keys
    const pullRes = await app.request(
      "/api/sync/pull",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          items: [
            { kind: "rule", slug: "codex/AGENTS.md" },
            { kind: "skill", slug: "s1/SKILL.md" },
            { kind: "skill", slug: "nonexistent/SKILL.md" },
          ],
        }),
      },
      env,
    );
    expect(pullRes.status).toBe(200);
    expect(await pullRes.json()).toMatchObject({
      items: [
        { kind: "rule", slug: "codex/AGENTS.md", content: "# Codex Rule" },
        { kind: "skill", slug: "s1/SKILL.md", content: "# Skill 1" },
      ],
      missing: [{ kind: "skill", slug: "nonexistent/SKILL.md" }],
    });

    // Batch pull rejects > 25 items
    const tooMany = await app.request(
      "/api/sync/pull",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          items: Array.from({ length: 26 }, (_, i) => ({ kind: "skill", slug: `s${i}/SKILL.md` })),
        }),
      },
      env,
    );
    expect(tooMany.status).toBe(400);

    // Batch pull fails with 502 if a found row's R2 blob is missing
    env._r2Store.delete("skill/s1/SKILL.md");
    const missingBlob = await app.request(
      "/api/sync/pull",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ items: [{ kind: "skill", slug: "s1/SKILL.md" }] }),
      },
      env,
    );
    expect(missingBlob.status).toBe(502);
  });

  it("supports project cloud storage, symbol indexing, direct recall (REST + MCP), security guards, and CLI ignore/containment", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    // 1. Sync a project with clean files + a secret-bearing file
    const syncRes = await app.request(
      "/api/projects/demo-app/sync",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          name: "Demo App",
          description: "Test cloud project",
          files: [
            {
              relPath: "src/billing.ts",
              content: "export function calculateQuantumSettlement(amount: number) { return amount * 2; }\n",
            },
            {
              relPath: "README.md",
              content: "# Demo App\nCloud indexed repository.\n",
            },
            {
              relPath: "src/leak.ts",
              content: "const k = 'sk-proj-1234567890abcdefghijklmnop';\n",
            },
          ],
        }),
      },
      env,
    );
    expect(syncRes.status).toBe(200);
    expect(await syncRes.json()).toMatchObject({
      uploaded: 2,
      unchanged: 0,
      deleted: 0,
      blocked: [{ relPath: "src/leak.ts" }],
      project: { slug: "demo-app", fileCount: 2 },
    });

    // Summary includes projects count
    const summaryRes = await app.request("/api/summary", { headers: auth }, env);
    expect(await summaryRes.json()).toMatchObject({ counts: { projects: 1 } });

    // 2. Symbol search + direct file recall via REST
    const searchRes = await app.request(
      "/api/projects/search?q=calculateQuantumSettlement",
      { headers: auth },
      env,
    );
    expect(searchRes.status).toBe(200);
    expect(await searchRes.json()).toMatchObject({
      files: [{ projectSlug: "demo-app", relPath: "src/billing.ts" }],
    });

    const fileRes = await app.request(
      "/api/projects/demo-app/file?path=src%2Fbilling.ts",
      { headers: auth },
      env,
    );
    expect(fileRes.status).toBe(200);
    expect(await fileRes.json()).toMatchObject({
      file: {
        relPath: "src/billing.ts",
        content: expect.stringContaining("calculateQuantumSettlement"),
      },
    });

    // 3. MCP tools (17 total: 7 original + 3 project + 3 context + 4 v5 governance/outline tools)
    const toolsRes = await app.request(
      "/mcp",
      { method: "POST", headers: auth, body: JSON.stringify({ jsonrpc: "2.0", id: 30, method: "tools/list" }) },
      env,
    );
    const toolsData = (await toolsRes.json()) as { result: { tools: Array<{ name: string }> } };
    expect(toolsData.result.tools).toHaveLength(17);

    const mcpSearch = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 31,
          method: "tools/call",
          params: { name: "project_search", arguments: { query: "calculateQuantumSettlement" } },
        }),
      },
      env,
    );
    const mcpSearchBody = (await mcpSearch.json()) as { result: { content: Array<{ text: string }> } };
    expect(mcpSearchBody.result.content[0]?.text).toContain("src/billing.ts");

    const mcpGet = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 32,
          method: "tools/call",
          params: { name: "project_get_file", arguments: { project: "demo-app", path: "src/billing.ts" } },
        }),
      },
      env,
    );
    const mcpGetBody = (await mcpGet.json()) as { result: { content: Array<{ text: string }> } };
    expect(mcpGetBody.result.content[0]?.text).toContain("return amount * 2");

    // 4. Security: invalid slug / relPath rejected (400), missing R2 blob returns 502, dashboard stays XSS-safe
    const badSlug = await app.request(
      "/api/projects/bad%20slug!/sync",
      { method: "POST", headers: auth, body: JSON.stringify({ files: [] }) },
      env,
    );
    expect(badSlug.status).toBe(400);

    const badRel = await app.request(
      "/api/projects/demo-app/sync",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ files: [{ relPath: "../escape.ts", content: "x" }] }),
      },
      env,
    );
    expect(badRel.status).toBe(400);

    // 4b. Batch pull omits duplicate preview, caps at 25 paths, and fails 502 on missing R2 blob
    const pullOk = await app.request(
      "/api/projects/demo-app/pull",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ paths: ["src/billing.ts", "missing.ts"] }),
      },
      env,
    );
    expect(pullOk.status).toBe(200);
    expect(await pullOk.json()).toMatchObject({
      items: [{ relPath: "src/billing.ts", preview: "", content: expect.stringContaining("calculateQuantumSettlement") }],
      missing: ["missing.ts"],
    });

    const pullTooMany = await app.request(
      "/api/projects/demo-app/pull",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ paths: Array.from({ length: 26 }, (_, i) => `f${i}.ts`) }),
      },
      env,
    );
    expect(pullTooMany.status).toBe(400);

    env._r2Store.delete("projects/demo-app/README.md");
    const missingBlob = await app.request(
      "/api/projects/demo-app/file?path=README.md",
      { headers: auth },
      env,
    );
    expect(missingBlob.status).toBe(502);

    const html = await (await app.request("/", {}, env)).text();
    expect(html).not.toContain("onclick=");
    expect(html).toContain('data-tab="projects"');

    // 5. Incremental prune + delete
    const pruneRes = await app.request(
      "/api/projects/demo-app/sync",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({ files: [], deletePaths: ["README.md"] }),
      },
      env,
    );
    expect(await pruneRes.json()).toMatchObject({ deleted: 1, project: { fileCount: 1 } });

    const delRes = await app.request("/api/projects/demo-app", { method: "DELETE", headers: auth }, env);
    expect(delRes.status).toBe(200);

    // 5b. Concurrent multi-chunk sync reconciles exact projects.file_count in D1
    await Promise.all([
      app.request(
        "/api/projects/concurrent-app/sync",
        {
          method: "POST",
          headers: auth,
          body: JSON.stringify({
            files: [
              { relPath: "src/a.ts", content: "export const a = 1;\n" },
              { relPath: "src/b.ts", content: "export const b = 2;\n" },
            ],
          }),
        },
        env,
      ),
      app.request(
        "/api/projects/concurrent-app/sync",
        {
          method: "POST",
          headers: auth,
          body: JSON.stringify({
            files: [
              { relPath: "src/c.ts", content: "export const c = 3;\n" },
              { relPath: "src/d.ts", content: "export const d = 4;\n" },
            ],
          }),
        },
        env,
      ),
    ]);
    const listProjectsRes = await app.request("/api/projects", { headers: auth }, env);
    expect(await listProjectsRes.json()).toMatchObject({
      projects: [{ slug: "concurrent-app", fileCount: 4 }],
    });

    // 6. CLI ignore/binary filter + project pull containment & symlink protection
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "oav-proj-test-"));
    const repoDir = path.join(tmpRoot, "repo");
    const outsideDir = path.join(tmpRoot, "outside");
    fs.mkdirSync(path.join(repoDir, ".git"), { recursive: true });
    fs.mkdirSync(path.join(repoDir, "node_modules", "pkg"), { recursive: true });
    fs.mkdirSync(path.join(repoDir, "src"), { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(path.join(repoDir, ".git", "config"), "[core]\n");
    fs.writeFileSync(path.join(repoDir, "node_modules", "pkg", "index.js"), "module.exports = 1;\n");
    fs.writeFileSync(path.join(repoDir, ".env"), "SECRET=123\n");
    fs.writeFileSync(path.join(repoDir, "logo.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]));
    fs.writeFileSync(path.join(repoDir, "src", "app.ts"), "export const ok = true;\n");
    fs.symlinkSync(outsideDir, path.join(repoDir, "escape-link"));
    fs.symlinkSync(path.join(tmpRoot, "nonexistent"), path.join(repoDir, "dangling-link"));

    try {
      const scanned = scanLocalProject(repoDir) as Array<{ relPath: string }>;
      expect(scanned.map((f) => f.relPath)).toEqual(["src/app.ts"]);

      expect(resolveAllowedProjectTarget(repoDir, "src/app.ts")).toBeTruthy();
      expect(resolveAllowedProjectTarget(repoDir, "../outside/pwn.ts")).toBeNull();
      expect(resolveAllowedProjectTarget(repoDir, "/etc/passwd")).toBeNull();
      expect(resolveAllowedProjectTarget(repoDir, "escape-link/pwn.ts")).toBeNull();
      expect(resolveAllowedProjectTarget(repoDir, "dangling-link/pwn.ts")).toBeNull();
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("supports universal AI contexts: CRUD, append, 409 concurrency, 422 secret guard, MCP recall, revocable /c/:token share links, and CLI export", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    // 1. Secret leak guard (422) & invalid slug (400)
    const secretRes = await app.request(
      "/api/contexts/oav-handoff",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({ content: "OPENAI=sk-proj-1234567890abcdefghijklmnop" }),
      },
      env,
    );
    expect(secretRes.status).toBe(422);

    const badSlug = await app.request(
      "/api/contexts/bad%20slug!",
      { method: "PUT", headers: auth, body: JSON.stringify({ content: "hello" }) },
      env,
    );
    expect(badSlug.status).toBe(400);

    // 2. Create, append, optimistic concurrency 409, and summary count
    const createRes = await app.request(
      "/api/contexts/oav-handoff",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({
          title: "OAV Architecture Handoff",
          summary: "Cloudflare Workers + D1 + R2 design",
          project: "oav",
          sourceAgent: "codex",
          tags: ["architecture", "handoff"],
          content: "Initial architectural notes.",
        }),
      },
      env,
    );
    expect(createRes.status).toBe(200);
    const created = (await createRes.json()) as { context: { sha256: string; version: number } };
    expect(created.context.version).toBe(1);

    const appendRes = await app.request(
      "/api/contexts/oav-handoff",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({
          content: "Follow-up decision from Claude.",
          append: true,
          sourceAgent: "claude",
          expectedSha256: created.context.sha256,
        }),
      },
      env,
    );
    expect(appendRes.status).toBe(200);
    const appended = (await appendRes.json()) as { context: { version: number; content: string } };
    expect(appended.context.version).toBe(2);
    expect(appended.context.content).toContain("Initial architectural notes.");
    expect(appended.context.content).toContain("Follow-up decision from Claude.");

    // Stale expectedSha256 triggers 409 conflict
    const conflictRes = await app.request(
      "/api/contexts/oav-handoff",
      {
        method: "PUT",
        headers: auth,
        body: JSON.stringify({
          content: "Conflicting edit",
          expectedSha256: created.context.sha256,
        }),
      },
      env,
    );
    expect(conflictRes.status).toBe(409);
    expect(await conflictRes.json()).toMatchObject({ conflict: true, item: { version: 2 } });

    const summaryRes = await app.request("/api/summary", { headers: auth }, env);
    expect(await summaryRes.json()).toMatchObject({ counts: { contexts: 1 } });

    // 3. MCP tools: context_save, context_list, context_get (markdown & json)
    const mcpSave = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 40,
          method: "tools/call",
          params: {
            name: "context_save",
            arguments: { slug: "mcp-ctx", title: "MCP Context", content: "Saved via MCP." },
          },
        }),
      },
      env,
    );
    expect(mcpSave.status).toBe(200);

    const mcpList = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 41,
          method: "tools/call",
          params: { name: "context_list", arguments: { query: "Handoff" } },
        }),
      },
      env,
    );
    const mcpListBody = (await mcpList.json()) as { result: { content: Array<{ text: string }> } };
    expect(mcpListBody.result.content[0]?.text).toContain("oav-handoff");

    const mcpGetMd = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 42,
          method: "tools/call",
          params: { name: "context_get", arguments: { slug: "oav-handoff" } },
        }),
      },
      env,
    );
    const mcpGetMdBody = (await mcpGetMd.json()) as { result: { content: Array<{ text: string }> } };
    expect(mcpGetMdBody.result.content[0]?.text).toContain("# OAV Architecture Handoff");
    expect(mcpGetMdBody.result.content[0]?.text).toContain("## Summary");

    const mcpGetJson = await app.request(
      "/mcp",
      {
        method: "POST",
        headers: auth,
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 43,
          method: "tools/call",
          params: { name: "context_get", arguments: { slug: "oav-handoff", format: "json" } },
        }),
      },
      env,
    );
    const mcpGetJsonBody = (await mcpGetJson.json()) as { result: { content: Array<{ text: string }> } };
    expect(JSON.parse(mcpGetJsonBody.result.content[0]!.text)).toMatchObject({ slug: "oav-handoff", version: 2 });

    // 4. Public read-only share link lifecycle
    const badTok = await app.request("/c/short-bad", {}, env);
    expect(badTok.status).toBe(404);

    const shareRes = await app.request("/api/contexts/oav-handoff/share", { method: "POST", headers: auth }, env);
    expect(shareRes.status).toBe(200);
    const { token, sharePath } = (await shareRes.json()) as { token: string; sharePath: string };
    expect(sharePath).toBe(`/c/${token}`);

    // Public GET /c/:token works WITHOUT Authorization header
    const publicRes = await app.request(sharePath, {}, env);
    expect(publicRes.status).toBe(200);
    expect(publicRes.headers.get("content-type")).toContain("text/markdown");
    expect(publicRes.headers.get("cache-control")).toBe("no-store");
    expect(publicRes.headers.get("x-robots-tag")).toBe("noindex, nofollow");
    const publicMd = await publicRes.text();
    expect(publicMd).toContain("slug: \"oav-handoff\"");
    expect(publicMd).toContain("Follow-up decision from Claude.");

    // Revoke share link -> old token returns 404
    const revokeRes = await app.request("/api/contexts/oav-handoff/share", { method: "DELETE", headers: auth }, env);
    expect(revokeRes.status).toBe(200);
    const revokedFetch = await app.request(sharePath, {}, env);
    expect(revokedFetch.status).toBe(404);

    // 5. CLI `oav context export <dir>` writes <slug>.md + _INDEX.md and blocks symlink escape
    const server = http.createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const port = (server.address() as { port: number }).port;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers.set(k, v);
      }
      const r = await app.fetch(
        new Request(`http://127.0.0.1:${port}${req.url}`, {
          method: req.method,
          headers,
          body: req.method === "GET" || req.method === "HEAD" ? undefined : Buffer.concat(chunks),
        }),
        env,
      );
      res.writeHead(r.status, Object.fromEntries(r.headers.entries()));
      res.end(Buffer.from(await r.arrayBuffer()));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "oav-ctx-export-"));
    const fakeHome = path.join(tmpRoot, "home");
    const exportDir = path.join(tmpRoot, "icloud-contexts");
    const outsideDir = path.join(tmpRoot, "outside");
    fs.mkdirSync(fakeHome, { recursive: true });
    fs.mkdirSync(exportDir, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    fs.writeFileSync(
      path.join(fakeHome, ".open-agent-vault.json"),
      JSON.stringify({ url: `http://127.0.0.1:${port}`, token: "tok", device: "test" }),
    );
    // Plant a symlink at mcp-ctx.md pointing outside exportDir to verify escape protection
    fs.symlinkSync(path.join(outsideDir, "pwn.md"), path.join(exportDir, "mcp-ctx.md"));

    try {
      await execFileAsync(
        process.execPath,
        [path.resolve("cli/index.mjs"), "context", "export", exportDir],
        { env: { ...process.env, HOME: fakeHome } },
      );
      expect(fs.existsSync(path.join(exportDir, "oav-handoff.md"))).toBe(true);
      expect(fs.readFileSync(path.join(exportDir, "oav-handoff.md"), "utf8")).toContain("OAV Architecture Handoff");
      expect(fs.existsSync(path.join(exportDir, "_INDEX.md"))).toBe(true);
      expect(fs.readFileSync(path.join(exportDir, "_INDEX.md"), "utf8")).toContain("oav-handoff");
      expect(fs.existsSync(path.join(outsideDir, "pwn.md"))).toBe(false);
    } finally {
      server.close();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }

    // 6. Missing R2 blob returns 502 + Dashboard HTML has Contexts tab with zero inline onclick
    env._r2Store.delete("contexts/oav-handoff.md");
    const missingCtx = await app.request("/api/contexts/oav-handoff", { headers: auth }, env);
    expect(missingCtx.status).toBe(502);

    const html = await (await app.request("/", {}, env)).text();
    expect(html).not.toContain("onclick=");
    expect(html).toContain('data-tab="contexts"');

    const delCtx = await app.request("/api/contexts/oav-handoff", { method: "DELETE", headers: auth }, env);
    expect(delCtx.status).toBe(200);
  });

  it("exports full portable AI bundle via GET /api/export/bundle in 1 D1 batch and fails 502 on missing R2 blob", async () => {
    const env = createMockEnv("tok");
    const auth = { Authorization: "Bearer tok", "Content-Type": "application/json" };

    // Protected by default-deny auth
    expect((await app.request("/api/export/bundle", {}, env)).status).toBe(401);

    // Seed 1 item, 1 context, 1 memory, 1 task, 1 project
    await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      { method: "PUT", headers: auth, body: JSON.stringify({ content: "# Rule Content" }) },
      env,
    );
    await app.request(
      "/api/contexts/handoff-1",
      { method: "PUT", headers: auth, body: JSON.stringify({ title: "Handoff 1", content: "Context body" }) },
      env,
    );
    await app.request(
      "/api/memories",
      { method: "POST", headers: auth, body: JSON.stringify({ content: "Prefer batch queries", category: "habit" }) },
      env,
    );
    await app.request(
      "/api/tasks",
      { method: "POST", headers: auth, body: JSON.stringify({ title: "Ship multi-cloud sync", status: "done" }) },
      env,
    );
    await app.request(
      "/api/projects/demo-app/sync",
      { method: "POST", headers: auth, body: JSON.stringify({ files: [{ relPath: "src/index.ts", content: "export const x = 1;" }] }) },
      env,
    );

    const beforeBatch = env._getBatchCalls();
    const res = await app.request("/api/export/bundle?includeProjects=1", { headers: auth }, env);
    expect(res.status).toBe(200);
    expect(env._getBatchCalls() - beforeBatch).toBe(1);

    const bundle = (await res.json()) as {
      items: Array<{ content: string }>;
      contexts: Array<{ slug: string; markdown: string }>;
      memories: unknown[];
      tasks: unknown[];
      projects: Array<{ slug: string; files: Array<{ content: string }> }>;
    };
    expect(bundle.items[0]?.content).toBe("# Rule Content");
    expect(bundle.contexts[0]?.slug).toBe("handoff-1");
    expect(bundle.contexts[0]?.markdown).toContain("# Handoff 1");
    expect(bundle.memories).toHaveLength(1);
    expect(bundle.tasks).toHaveLength(1);
    expect(bundle.projects[0]?.slug).toBe("demo-app");
    expect(bundle.projects[0]?.files[0]?.content).toBe("export const x = 1;");

    // Missing R2 blob fails explicitly with 502
    env._r2Store.delete("contexts/handoff-1.md");
    const broken = await app.request("/api/export/bundle", { headers: auth }, env);
    expect(broken.status).toBe(502);

    // Dashboard Export AI Bundle button exists with zero inline onclick
    const html = await (await app.request("/", {}, env)).text();
    expect(html).not.toContain("onclick=");
    expect(html).toContain('id="exportBundleBtn"');
  });
});
