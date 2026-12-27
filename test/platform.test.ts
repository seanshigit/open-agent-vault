import { describe, expect, it } from "vitest";
import { createApp } from "../src/index";

function createPlatformMockEnv(apiKey = "master-secret-key") {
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
  };

  let r2DeleteCalls = 0;
  let failNextDeleteBatch = false;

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
      r2DeleteCalls += 1;
      if (Array.isArray(keyOrKeys)) {
        for (const k of keyOrKeys) r2Store.delete(k);
      } else {
        r2Store.delete(keyOrKeys);
      }
    },
  } as unknown as R2Bucket;

  const VAULT_DB = {
    async batch(stmts: Array<{ _sql?: string; _exec: () => Promise<{ results?: unknown[]; meta?: { changes: number } }> }>) {
      if (failNextDeleteBatch && stmts.some((s) => s._sql && /^\s*DELETE\s+/i.test(s._sql))) {
        failNextDeleteBatch = false;
        throw new Error("Simulated transient D1 delete failure");
      }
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
        _sql: sql,
        bind(...values: unknown[]) {
          args = values;
          return stmt;
        },
        async _exec() {
          const n = sql.replace(/\s+/g, " ").trim();
          if (/^CREATE\s+(TABLE|INDEX)/i.test(n)) return { results: [], meta: { changes: 0 } };
          if (n.startsWith("SELECT")) return stmt.all();
          return stmt.run();
        },
        async first<T>() {
          const n = sql.replace(/\s+/g, " ").trim();
          if (n.includes("MATCH ?")) throw new Error("FTS5 not supported in mock");
          if (n.startsWith("SELECT * FROM vault_items WHERE kind = ? AND slug = ?")) {
            return (tables.vault_items.get(`${args[0]}:${args[1]}`) ?? null) as T | null;
          }
          if (n.startsWith("SELECT * FROM vault_versions WHERE kind = ? AND slug = ? AND version = ?")) {
            return (tables.vault_versions.find(
              (v) => v.kind === args[0] && v.slug === args[1] && Number(v.version) === Number(args[2]),
            ) ?? null) as T | null;
          }
          if (n.startsWith("SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at = ''")) {
            for (const row of tables.api_tokens.values()) {
              if (row.token_hash === args[0] && !row.revoked_at) return row as T;
            }
            return null;
          }
          if (n.startsWith("SELECT") && n.includes("FROM contexts WHERE slug = ?")) {
            return (tables.contexts.get(String(args[0])) ?? null) as T | null;
          }
          return null;
        },
        async all<T>() {
          const n = sql.replace(/\s+/g, " ").trim();
          if (n.includes("MATCH ?")) throw new Error("FTS5 not supported in mock");
          if (n.startsWith("SELECT") && n.includes("FROM vault_versions WHERE kind = ? AND slug = ?")) {
            return {
              results: tables.vault_versions
                .filter((v) => v.kind === args[0] && v.slug === args[1])
                .sort((a, b) => Number(b.version) - Number(a.version)) as T[],
            };
          }
          if (n.startsWith("SELECT * FROM audit_logs")) {
            let rows = [...tables.audit_logs].reverse();
            let idx = 0;
            if (n.includes("action = ?")) {
              const act = String(args[idx++]);
              rows = rows.filter((r) => r.action === act);
            }
            if (n.includes("actor = ?")) {
              const actor = String(args[idx++]);
              rows = rows.filter((r) => r.actor === actor);
            }
            return { results: rows as T[] };
          }
          if (n.startsWith("SELECT id, name, scopes, created_at, revoked_at, last_used_at FROM api_tokens")) {
            return { results: Array.from(tables.api_tokens.values()) as T[] };
          }
          if (n.startsWith("SELECT") && n.includes("FROM vault_items WHERE kind = ? AND slug = ?")) {
            const row = tables.vault_items.get(`${args[0]}:${args[1]}`);
            return { results: (row ? [row] : []) as T[] };
          }
          if (n.startsWith("SELECT") && n.includes("FROM vault_items")) {
            let rows = Array.from(tables.vault_items.values());
            if (n.includes("LIKE ?")) {
              const needle = String(args[0]).replace(/%/g, "").toLowerCase();
              rows = rows.filter(
                (r) =>
                  String(r.slug).toLowerCase().includes(needle) ||
                  String(r.title).toLowerCase().includes(needle) ||
                  String(r.preview).toLowerCase().includes(needle),
              );
            }
            return { results: rows as T[] };
          }
          if (n.startsWith("SELECT") && n.includes("FROM projects WHERE slug = ?")) {
            const row = tables.projects.get(String(args[0]));
            return { results: (row ? [row] : []) as T[] };
          }
          if (n.startsWith("SELECT") && n.includes("FROM project_files")) {
            let rows = Array.from(tables.project_files.values());
            if (n.includes("project_slug = ?")) {
              rows = rows.filter((f) => f.project_slug === String(args[0]));
            }
            return { results: rows as T[] };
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
          if (n.startsWith("UPDATE vault_items")) {
            const [title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, version, updated_at, id] = args;
            for (const [k, row] of tables.vault_items.entries()) {
              if (row.id === id) {
                tables.vault_items.set(k, { ...row, title, target_path, tags, sha256, size_bytes, r2_key, preview, source_device, version, updated_at });
                return { meta: { changes: 1 } };
              }
            }
          }
          if (n.startsWith("INSERT INTO vault_versions")) {
            const [id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at] = args;
            tables.vault_versions.push({ id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at });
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
          if (n.startsWith("UPDATE api_tokens SET revoked_at = ? WHERE id = ?")) {
            const row = tables.api_tokens.get(String(args[1]));
            if (!row || row.revoked_at) return { meta: { changes: 0 } };
            tables.api_tokens.set(String(args[1]), { ...row, revoked_at: args[0] });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")) {
            const row = tables.api_tokens.get(String(args[1]));
            if (row) tables.api_tokens.set(String(args[1]), { ...row, last_used_at: args[0] });
            return { meta: { changes: row ? 1 : 0 } };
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
          if (n.startsWith("INSERT INTO contexts")) {
            const [id, slug, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, updated_at, created_at] = args;
            tables.contexts.set(String(slug), {
              id, slug, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, version: 1, share_token_hash: "", updated_at, created_at,
            });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("INSERT INTO projects")) {
            const [slug, name, description, root_path, tags, source_device, updated_at, created_at] = args;
            tables.projects.set(String(slug), { slug, name, description, root_path, tags, file_count: 0, total_bytes: 0, source_device, updated_at, created_at });
            return { meta: { changes: 1 } };
          }
          if (n.startsWith("DELETE FROM vault_items WHERE id = ?")) {
            for (const [k, row] of tables.vault_items.entries()) {
              if (row.id === args[0]) {
                tables.vault_items.delete(k);
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
          }
          if (n.startsWith("DELETE FROM vault_versions WHERE kind = ? AND slug = ?")) {
            const before = tables.vault_versions.length;
            tables.vault_versions = tables.vault_versions.filter(
              (v) => !(v.kind === args[0] && v.slug === args[1]),
            );
            return { meta: { changes: before - tables.vault_versions.length } };
          }
          if (n.startsWith("DELETE FROM project_files WHERE project_slug = ?")) {
            let changes = 0;
            for (const [k, row] of tables.project_files.entries()) {
              if (row.project_slug === String(args[0])) {
                tables.project_files.delete(k);
                changes += 1;
              }
            }
            return { meta: { changes } };
          }
          if (n.startsWith("DELETE FROM projects WHERE slug = ?")) {
            const deleted = tables.projects.delete(String(args[0]));
            return { meta: { changes: deleted ? 1 : 0 } };
          }
          if (n.startsWith("DELETE FROM contexts WHERE id = ?")) {
            for (const [k, row] of tables.contexts.entries()) {
              if (row.id === args[0]) {
                tables.contexts.delete(k);
                return { meta: { changes: 1 } };
              }
            }
            return { meta: { changes: 0 } };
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
    VAULT_NAME: "Open Agent Vault",
    VAULT_API_KEY: apiKey,
    _r2Store: r2Store,
    _tables: tables,
    _getR2DeleteCalls: () => r2DeleteCalls,
    _failNextDeleteBatch: () => {
      failNextDeleteBatch = true;
    },
  };
}

describe("v2 Platform: Versions, Audit Logs, Scoped Tokens, Webhooks, FTS5 Fallback & E2EE UI", () => {
  const app = createApp();

  it("snapshots vault_items versions, reverts byte-identically, and logs audit events", async () => {
    const env = createPlatformMockEnv();
    const auth = { Authorization: "Bearer master-secret-key", "Content-Type": "application/json" };

    await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      { method: "PUT", headers: auth, body: JSON.stringify({ content: "# Rules v1" }) },
      env,
    );
    await app.request(
      "/api/items/rule/codex%2FAGENTS.md",
      { method: "PUT", headers: auth, body: JSON.stringify({ content: "# Rules v2" }) },
      env,
    );

    const hist = await app.request("/api/versions/rule/codex%2FAGENTS.md", { headers: auth }, env);
    expect(hist.status).toBe(200);
    expect(await hist.json()).toMatchObject({
      versions: [{ version: 2 }, { version: 1 }],
    });

    const rev = await app.request("/api/versions/rule/codex%2FAGENTS.md/1/revert", { method: "POST", headers: auth }, env);
    expect(rev.status).toBe(200);
    expect(await rev.json()).toMatchObject({ revertedFromVersion: 1, item: { version: 3 } });

    const current = await app.request("/api/items/rule/codex%2FAGENTS.md", { headers: auth }, env);
    expect(await current.json()).toMatchObject({ item: { content: "# Rules v1", version: 3 } });

    // Audit log records upserts + revert
    const audit = await app.request("/api/audit?limit=10", { headers: auth }, env);
    expect(audit.status).toBe(200);
    const auditData = (await audit.json()) as { logs: Array<{ action: string }> };
    expect(auditData.logs.some((l) => l.action === "version.revert")).toBe(true);
    expect(auditData.logs.some((l) => l.action === "item.upsert")).toBe(true);
  });

  it("enforces scoped API tokens (read, project:<slug>, webhook, admin) and revocation", async () => {
    const env = createPlatformMockEnv();
    const adminAuth = { Authorization: "Bearer master-secret-key", "Content-Type": "application/json" };

    const readTokRes = await app.request(
      "/api/tokens",
      { method: "POST", headers: adminAuth, body: JSON.stringify({ name: "ci-reader", scopes: ["read"] }) },
      env,
    );
    expect(readTokRes.status).toBe(201);
    const { token: readMeta, rawToken: readTok } = (await readTokRes.json()) as {
      token: { id: string };
      rawToken: string;
    };

    const projTokRes = await app.request(
      "/api/tokens",
      { method: "POST", headers: adminAuth, body: JSON.stringify({ name: "alpha-bot", scopes: ["project:alpha"] }) },
      env,
    );
    const { rawToken: alphaTok } = (await projTokRes.json()) as { rawToken: string };

    // Read token can GET items, blocked (403) on PUT items and /api/tokens
    expect((await app.request("/api/items", { headers: { Authorization: `Bearer ${readTok}` } }, env)).status).toBe(200);
    expect(
      (
        await app.request(
          "/api/items/rule/test.md",
          { method: "PUT", headers: { Authorization: `Bearer ${readTok}`, "Content-Type": "application/json" }, body: JSON.stringify({ content: "x" }) },
          env,
        )
      ).status,
    ).toBe(403);
    expect((await app.request("/api/tokens", { headers: { Authorization: `Bearer ${readTok}` } }, env)).status).toBe(403);

    // Project-scoped token allowed on project:alpha, blocked (403) on project:beta
    expect(
      (
        await app.request(
          "/api/projects/alpha/sync",
          { method: "POST", headers: { Authorization: `Bearer ${alphaTok}`, "Content-Type": "application/json" }, body: JSON.stringify({ files: [] }) },
          env,
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await app.request(
          "/api/projects/beta/sync",
          { method: "POST", headers: { Authorization: `Bearer ${alphaTok}`, "Content-Type": "application/json" }, body: JSON.stringify({ files: [] }) },
          env,
        )
      ).status,
    ).toBe(403);

    // Revoking token immediately returns 401
    expect((await app.request(`/api/tokens/${readMeta.id}`, { method: "DELETE", headers: adminAuth }, env)).status).toBe(200);
    expect((await app.request("/api/items", { headers: { Authorization: `Bearer ${readTok}` } }, env)).status).toBe(401);
  });

  it("handles iOS/Telegram/Feishu webhooks, blocks secrets (422), and serves E2EE decrypt UI safely", async () => {
    const env = createPlatformMockEnv();
    const adminAuth = { Authorization: "Bearer master-secret-key", "Content-Type": "application/json" };

    const whTokRes = await app.request(
      "/api/tokens",
      { method: "POST", headers: adminAuth, body: JSON.stringify({ name: "mobile-hook", scopes: ["webhook"] }) },
      env,
    );
    const { rawToken: whTok } = (await whTokRes.json()) as { rawToken: string };
    const whAuth = { Authorization: `Bearer ${whTok}`, "Content-Type": "application/json" };

    // Feishu URL challenge
    const challenge = await app.request(
      "/api/ingress/webhook",
      { method: "POST", headers: whAuth, body: JSON.stringify({ type: "url_verification", challenge: "xyz-123" }) },
      env,
    );
    expect(challenge.status).toBe(200);
    expect(await challenge.json()).toEqual({ challenge: "xyz-123" });

    // iOS Shortcut -> task
    const ios = await app.request(
      "/api/ingress/webhook",
      { method: "POST", headers: whAuth, body: JSON.stringify({ text: "Buy coffee", kind: "task", project: "life" }) },
      env,
    );
    expect(ios.status).toBe(201);

    // Telegram Bot -> memory
    const tg = await app.request(
      "/api/ingress/webhook",
      { method: "POST", headers: whAuth, body: JSON.stringify({ message: { text: "Remember to benchmark FTS5", from: { username: "sean" } } }) },
      env,
    );
    expect(tg.status).toBe(201);

    // Feishu event -> memory
    const feishu = await app.request(
      "/api/ingress/webhook",
      { method: "POST", headers: whAuth, body: JSON.stringify({ event: { message: { content: JSON.stringify({ text: "Ship v2 platform" }) } } }) },
      env,
    );
    expect(feishu.status).toBe(201);

    // Secret blocked with 422
    const leak = await app.request(
      "/api/ingress/webhook",
      { method: "POST", headers: whAuth, body: JSON.stringify({ text: "OPENAI=sk-proj-1234567890abcdefghijklmnop" }) },
      env,
    );
    expect(leak.status).toBe(422);

    // Dashboard has E2EE decrypt button and zero inline onclick
    const html = await (await app.request("/", {}, env)).text();
    expect(html).toContain('id="e2eeDecryptBtn"');
    expect(html).not.toContain("onclick=");
  });

  it("enforces scoped RBAC & audit logging on /mcp and supports manifestOnly + chunked /api/export/blobs", async () => {
    const env = createPlatformMockEnv();
    const adminAuth = { Authorization: "Bearer master-secret-key", "Content-Type": "application/json" };

    const mkTok = async (name: string, scopes: string[]) => {
      const r = await app.request(
        "/api/tokens",
        { method: "POST", headers: adminAuth, body: JSON.stringify({ name, scopes }) },
        env,
      );
      return ((await r.json()) as { rawToken: string }).rawToken;
    };

    const readTok = await mkTok("r", ["read"]);
    const alphaTok = await mkTok("a", ["project:alpha"]);
    const whTok = await mkTok("w", ["webhook"]);
    const writeTok = await mkTok("rw", ["read", "write"]);

    const mcpCall = async (tok: string, name: string, args: Record<string, unknown>) => {
      const r = await app.request(
        "/mcp",
        {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}`, "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }),
        },
        env,
      );
      return (await r.json()) as { result: { isError: boolean; content: Array<{ text: string }> } };
    };

    // Unauthorized MCP calls blocked
    expect((await mcpCall(readTok, "vault_put_item", { kind: "rule", slug: "x.md", content: "hi" })).result.isError).toBe(true);
    expect((await mcpCall(alphaTok, "project_get_file", { project: "beta", path: "a.ts" })).result.isError).toBe(true);
    expect((await mcpCall(whTok, "vault_list_items", {})).result.isError).toBe(true);

    // Authorized MCP write succeeds and writes audit_logs
    const okWrite = await mcpCall(writeTok, "vault_put_item", { kind: "rule", slug: "mcp-ok.md", content: "# MCP OK" });
    expect(okWrite.result.isError).toBe(false);

    const audit = (await (await app.request("/api/audit?limit=20", { headers: adminAuth }, env)).json()) as {
      logs: Array<{ actor: string; action: string }>;
    };
    expect(audit.logs.some((l) => l.actor === "token:rw" && l.action === "mcp.vault_put_item")).toBe(true);

    // Chunked export: manifestOnly=1 returns metadata + r2Key without content, POST /api/export/blobs fetches blobs
    const manifestRes = await app.request(
      "/api/export/bundle?manifestOnly=1",
      { headers: { Authorization: `Bearer ${readTok}` } },
      env,
    );
    expect(manifestRes.status).toBe(200);
    const manifest = (await manifestRes.json()) as { manifestOnly: boolean; items: Array<{ r2Key: string; content?: string }> };
    expect(manifest.manifestOnly).toBe(true);
    expect(manifest.items[0]?.r2Key).toBe("rule/mcp-ok.md");
    expect(manifest.items[0]?.content).toBeUndefined();

    const blobsRes = await app.request(
      "/api/export/blobs",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${readTok}`, "Content-Type": "application/json" },
        body: JSON.stringify({ keys: ["rule/mcp-ok.md"] }),
      },
      env,
    );
    expect(blobsRes.status).toBe(200);
    expect(await blobsRes.json()).toEqual({ blobs: { "rule/mcp-ok.md": "# MCP OK" } });

    // webhook and project:alpha tokens are blocked (403) on /api/export/bundle and /api/export/blobs
    for (const deniedTok of [whTok, alphaTok]) {
      expect(
        (await app.request("/api/export/bundle?manifestOnly=1", { headers: { Authorization: `Bearer ${deniedTok}` } }, env)).status,
      ).toBe(403);
      expect(
        (
          await app.request(
            "/api/export/blobs",
            {
              method: "POST",
              headers: { Authorization: `Bearer ${deniedTok}`, "Content-Type": "application/json" },
              body: JSON.stringify({ keys: ["rule/mcp-ok.md"] }),
            },
            env,
          )
        ).status,
      ).toBe(403);
    }

    // >25 keys rejected with 400
    const tooMany = await app.request(
      "/api/export/blobs",
      {
        method: "POST",
        headers: { Authorization: `Bearer ${readTok}`, "Content-Type": "application/json" },
        body: JSON.stringify({ keys: Array.from({ length: 26 }, (_, i) => `rule/k${i}.md`) }),
      },
      env,
    );
    expect(tooMany.status).toBe(400);

    // Scope-filtered MCP tools/list: admin=13, read=9, project:alpha=2, webhook=0
    const listTools = async (tok: string) => {
      const r = await app.request(
        "/mcp",
        {
          method: "POST",
          headers: { Authorization: `Bearer ${tok}`, "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
        },
        env,
      );
      return ((await r.json()) as { result: { tools: Array<{ name: string }> } }).result.tools;
    };
    expect(await listTools("master-secret-key")).toHaveLength(17);
    expect(await listTools(readTok)).toHaveLength(12);
    expect((await listTools(alphaTok)).map((t) => t.name).sort()).toEqual(["project_get_file", "project_search"]);
    expect(await listTools(whTok)).toHaveLength(0);

    // Batched MCP audits on memory_save, task_log, and context_save
    expect((await mcpCall(writeTok, "memory_save", { content: "Batched MCP memory", category: "habit" })).result.isError).toBe(false);
    expect((await mcpCall(writeTok, "task_log", { title: "Batched MCP task", status: "done" })).result.isError).toBe(false);
    expect((await mcpCall(writeTok, "context_save", { slug: "mcp-batched-ctx", content: "Batched MCP context" })).result.isError).toBe(false);

    const auditAfter = (await (await app.request("/api/audit?limit=30", { headers: adminAuth }, env)).json()) as {
      logs: Array<{ actor: string; action: string }>;
    };
    expect(auditAfter.logs.some((l) => l.actor === "token:rw" && l.action === "mcp.memory_save")).toBe(true);
    expect(auditAfter.logs.some((l) => l.actor === "token:rw" && l.action === "mcp.task_log")).toBe(true);
    expect(auditAfter.logs.some((l) => l.actor === "token:rw" && l.action === "mcp.context_save")).toBe(true);

    // /api/sync/push rejects >20 items (Free-tier 50-subrequest safety cap)
    const tooManyPush = await app.request(
      "/api/sync/push",
      {
        method: "POST",
        headers: adminAuth,
        body: JSON.stringify({
          items: Array.from({ length: 21 }, (_, i) => ({ kind: "rule", slug: `r${i}.md`, content: "ok" })),
        }),
      },
      env,
    );
    expect(tooManyPush.status).toBe(400);
  });

  it("deletes versioned items and 60-file projects leak-free with R2 batching, audit logs, and chunked UI export", async () => {
    const env = createPlatformMockEnv();
    const auth = { Authorization: "Bearer master-secret-key", "Content-Type": "application/json" };

    // 1. Create a rule item updated 10x (10 version rows + 11 R2 blobs)
    for (let v = 1; v <= 10; v += 1) {
      const r = await app.request(
        "/api/items/rule/purge-me.md",
        { method: "PUT", headers: auth, body: JSON.stringify({ content: `# Version ${v}` }) },
        env,
      );
      expect(r.status).toBe(200);
    }
    expect(env._tables.vault_versions.filter((v) => v.slug === "purge-me.md")).toHaveLength(10);
    expect([...env._r2Store.keys()].filter((k) => k.includes("purge-me.md"))).toHaveLength(11);

    const delItem = await app.request("/api/items/rule/purge-me.md", { method: "DELETE", headers: auth }, env);
    expect(delItem.status).toBe(200);
    expect(env._tables.vault_versions.filter((v) => v.slug === "purge-me.md")).toHaveLength(0);
    expect([...env._r2Store.keys()].filter((k) => k.includes("purge-me.md"))).toHaveLength(0);
    expect(env._getR2DeleteCalls()).toBe(1);

    // Reverting a deleted item's version must 404 (no resurrection)
    const rev = await app.request("/api/versions/rule/purge-me.md/1/revert", { method: "POST", headers: auth }, env);
    expect(rev.status).toBe(404);
    expect(env._tables.audit_logs.some((l) => l.action === "item.delete" && l.resource === "rule/purge-me.md")).toBe(true);

    // 2. Seed 60-file project and delete it in 1 R2 batch op (Cloudflare Free-tier safe)
    const now = new Date().toISOString();
    env._tables.projects.set("big-proj", {
      slug: "big-proj", name: "Big Proj", description: "", root_path: "/tmp/big", tags: "[]",
      file_count: 60, total_bytes: 6000, source_device: "test", updated_at: now, created_at: now,
    });
    for (let i = 1; i <= 60; i += 1) {
      const r2Key = `projects/big-proj/src/f${i}.ts`;
      env._tables.project_files.set(`big-proj:src/f${i}.ts`, {
        project_slug: "big-proj", rel_path: `src/f${i}.ts`, language: "typescript",
        sha256: "abc", size_bytes: 100, r2_key: r2Key, symbols: "", preview: "", updated_at: now,
      });
      env._r2Store.set(r2Key, `export const f${i} = ${i};`);
    }

    const r2DeletesBefore = env._getR2DeleteCalls();
    const delProj = await app.request("/api/projects/big-proj", { method: "DELETE", headers: auth }, env);
    expect(delProj.status).toBe(200);
    expect(env._getR2DeleteCalls() - r2DeletesBefore).toBe(1);
    expect([...env._r2Store.keys()].filter((k) => k.startsWith("projects/big-proj/"))).toHaveLength(0);
    expect(env._tables.audit_logs.some((l) => l.action === "project.delete" && l.resource === "project/big-proj")).toBe(true);

    // 3. Context delete records batched audit log
    await app.request(
      "/api/contexts/tmp-ctx",
      { method: "PUT", headers: auth, body: JSON.stringify({ content: "ephemeral" }) },
      env,
    );
    const delCtx = await app.request("/api/contexts/tmp-ctx", { method: "DELETE", headers: auth }, env);
    expect(delCtx.status).toBe(200);
    expect(env._tables.audit_logs.some((l) => l.action === "context.delete" && l.resource === "context/tmp-ctx")).toBe(true);

    // 3b. D1-first delete safety: if D1 DELETE fails transiently, R2 blobs remain untouched (no dangling 502)
    await app.request(
      "/api/items/rule/d1-first.md",
      { method: "PUT", headers: auth, body: JSON.stringify({ content: "# Keep safe" }) },
      env,
    );
    const r2DeletesBeforeFail = env._getR2DeleteCalls();
    env._failNextDeleteBatch();
    const failedDel = await app.request("/api/items/rule/d1-first.md", { method: "DELETE", headers: auth }, env);
    expect(failedDel.status).toBe(500);
    expect(env._getR2DeleteCalls()).toBe(r2DeletesBeforeFail);
    expect(env._r2Store.has("rule/d1-first.md")).toBe(true);
    const stillReadable = await app.request("/api/items/rule/d1-first.md", { headers: auth }, env);
    expect(stillReadable.status).toBe(200);

    // 4. Web UI uses Free-tier-safe parallel chunked export (manifestOnly=1 + /api/export/blobs) and zero inline onclick=
    const uiRes = await app.request("/", {}, env);
    expect(uiRes.status).toBe(200);
    const html = await uiRes.text();
    expect(html).toContain("/api/export/bundle?manifestOnly=1");
    expect(html).toContain("/api/export/blobs");
    expect(html).toContain("Promise.all(");
    expect(html).not.toMatch(/\sonclick\s*=/i);
  });
});
