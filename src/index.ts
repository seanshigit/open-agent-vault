import { Hono, type MiddlewareHandler } from "hono";
import { cors } from "hono/cors";
import { extractBearerToken, timingSafeEqualStrings } from "./auth";
import {
  VaultConflictError,
  VaultInputError,
  VaultStorageError,
  createMemory,
  deleteMemory,
  deleteTask,
  deleteVaultItem,
  ensureSchema,
  getVaultItem,
  getVaultSummary,
  isKind,
  isTaskStatus,
  listMemories,
  listTasks,
  listVaultItems,
  normalizeSlug,
  recordSyncEvent,
  upsertTask,
  upsertVaultItem,
  validateTargetPath,
  type TaskStatus,
  type VaultEnv,
  type VaultItemKind,
} from "./db";
import { handleMcpRequest } from "./mcp";
import { VaultSecretError, assertNoSecrets, scanForSecrets } from "./redaction";
import { renderDashboardHtml } from "./ui";

type AppBindings = Cloudflare.Env & {
  VAULT_API_KEY?: string;
};

export function createApp() {
  const app = new Hono<{ Bindings: AppBindings }>();

  app.use("/api/*", cors());
  app.use("/mcp", cors());

  app.get("/", (c) => {
    return c.html(renderDashboardHtml(c.env.VAULT_NAME || "Open Agent Vault"));
  });

  app.get("/api/health", (c) => {
    return c.json({
      ok: true,
      service: c.env.VAULT_NAME || "open-agent-vault",
      version: "0.1.0",
      authConfigured: Boolean(c.env.VAULT_API_KEY),
    });
  });

  // Bearer token guard for all mutating/private API and MCP endpoints.
  const requireAuth: MiddlewareHandler<{ Bindings: AppBindings }> = async (c, next) => {
    const expected = c.env.VAULT_API_KEY;
    if (!expected) {
      return c.json(
        { error: "VAULT_API_KEY secret is not configured on this Worker" },
        503,
      );
    }
    const provided = extractBearerToken(c.req.header("Authorization"));
    if (!provided || !(await timingSafeEqualStrings(provided, expected))) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    await next();
  };

  app.use("/api/*", async (c, next) =>
    c.req.path === "/api/health" ? next() : requireAuth(c, next),
  );
  app.use("/mcp", requireAuth);

  // Bootstrap D1 schema once per isolate after auth succeeds so unauthenticated traffic never hits D1.
  const ensureDb: MiddlewareHandler<{ Bindings: AppBindings }> = async (c, next) => {
    await ensureSchema(c.env.VAULT_DB);
    await next();
  };
  app.use("/api/*", async (c, next) =>
    c.req.path === "/api/health" ? next() : ensureDb(c, next),
  );
  app.use("/mcp", ensureDb);

  app.get("/api/summary", async (c) => {
    const summary = await getVaultSummary(c.env as VaultEnv);
    return c.json(summary);
  });

  app.get("/api/items", async (c) => {
    const kindParam = c.req.query("kind");
    if (kindParam && !isKind(kindParam)) {
      return c.json({ error: "Invalid kind (expected skill, rule, or knowledge)" }, 400);
    }
    const items = await listVaultItems(c.env as VaultEnv, {
      kind: isKind(kindParam) ? kindParam : undefined,
      query: c.req.query("q"),
      limit: Number(c.req.query("limit") || 100),
    });
    return c.json({ items });
  });

  app.get("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind");
    const slug = decodeURIComponent(c.req.param("slug"));
    if (!isKind(kind)) return c.json({ error: "Invalid kind" }, 400);
    const item = await getVaultItem(c.env as VaultEnv, kind, slug);
    if (!item) return c.json({ error: "Not found" }, 404);
    return c.json({ item });
  });

  app.put("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind");
    const slug = decodeURIComponent(c.req.param("slug"));
    if (!isKind(kind)) return c.json({ error: "Invalid kind" }, 400);

    const body = await c.req.json<{
      title?: string;
      content?: string;
      targetPath?: string;
      tags?: string[];
      sourceDevice?: string;
      allowSecrets?: boolean;
      expectedSha256?: string;
      force?: boolean;
    }>();

    if (typeof body.content !== "string") {
      return c.json({ error: "content (string) is required" }, 400);
    }
    assertNoSecrets(body.content, body.allowSecrets, "Upload blocked: secret patterns detected");

    const result = await upsertVaultItem(c.env as VaultEnv, {
      kind,
      slug,
      title: body.title,
      content: body.content,
      targetPath: body.targetPath,
      tags: body.tags,
      sourceDevice: body.sourceDevice,
      expectedSha256: body.expectedSha256,
      force: body.force,
    });
    return c.json(result);
  });

  app.delete("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind");
    const slug = decodeURIComponent(c.req.param("slug"));
    if (!isKind(kind)) return c.json({ error: "Invalid kind" }, 400);
    const deleted = await deleteVaultItem(c.env as VaultEnv, kind, slug);
    if (!deleted) return c.json({ error: "Not found" }, 404);
    return c.json({ deleted: true });
  });

  app.post("/api/sync/push", async (c) => {
    const body = await c.req.json<{
      device?: string;
      allowSecrets?: boolean;
      force?: boolean;
      items?: Array<{
        kind: VaultItemKind;
        slug: string;
        title?: string;
        content: string;
        targetPath?: string;
        tags?: string[];
        expectedSha256?: string;
      }>;
    }>();

    const items = body.items ?? [];
    if (!Array.isArray(items) || items.length === 0) {
      return c.json({ error: "items array is required" }, 400);
    }

    // Validate the entire batch before writing any item to R2/D1.
    for (const entry of items) {
      if (
        !isKind(entry?.kind) ||
        typeof entry.slug !== "string" ||
        !normalizeSlug(entry.slug) ||
        typeof entry.content !== "string"
      ) {
        return c.json({ error: "Each item requires valid kind, slug, and content" }, 400);
      }
      validateTargetPath(entry.targetPath);
    }

    const device = body.device?.trim() || "cli";
    const blocked: Array<{ slug: string; secrets: ReturnType<typeof scanForSecrets> }> = [];
    const conflicts: Array<{
      slug: string;
      kind: VaultItemKind;
      currentSha256: string;
      currentVersion: number;
    }> = [];
    const results: Array<{ slug: string; kind: VaultItemKind; version: number; unchanged: boolean }> = [];

    for (const entry of items) {
      if (!body.allowSecrets) {
        const secrets = scanForSecrets(entry.content);
        if (secrets.length > 0) {
          blocked.push({ slug: entry.slug, secrets });
          continue;
        }
      }
      try {
        const saved = await upsertVaultItem(c.env as VaultEnv, {
          kind: entry.kind,
          slug: entry.slug,
          title: entry.title,
          content: entry.content,
          targetPath: entry.targetPath,
          tags: entry.tags,
          sourceDevice: device,
          expectedSha256: entry.expectedSha256,
          force: Boolean(body.force),
        });
        results.push({
          slug: saved.item.slug,
          kind: saved.item.kind,
          version: saved.item.version,
          unchanged: saved.unchanged,
        });
      } catch (err) {
        if (err instanceof VaultConflictError) {
          conflicts.push({
            slug: err.slug,
            kind: err.kind,
            currentSha256: err.currentSha256,
            currentVersion: err.currentVersion,
          });
          continue;
        }
        throw err;
      }
    }

    const updatedCount = results.filter((r) => !r.unchanged).length;
    await recordSyncEvent(
      c.env as VaultEnv,
      device,
      "push",
      `updated=${updatedCount}, unchanged=${results.length - updatedCount}, blocked=${blocked.length}, conflicts=${conflicts.length}`,
    );

    console.log(
      JSON.stringify({
        event: "vault_sync_push",
        device,
        updatedCount,
        unchangedCount: results.length - updatedCount,
        blockedCount: blocked.length,
        conflictCount: conflicts.length,
      }),
    );

    return c.json({ results, blocked, conflicts });
  });

  app.get("/api/memories", async (c) => {
    const memories = await listMemories(c.env as VaultEnv, {
      category: c.req.query("category"),
      query: c.req.query("q"),
      limit: Number(c.req.query("limit") || 100),
    });
    return c.json({ memories });
  });

  app.post("/api/memories", async (c) => {
    const body = await c.req.json<{
      content?: string;
      category?: string;
      tags?: string[];
      sourceAgent?: string;
      importance?: number;
      allowSecrets?: boolean;
    }>();
    if (!body.content?.trim()) {
      return c.json({ error: "content is required" }, 400);
    }
    assertNoSecrets(body.content, body.allowSecrets, "Save blocked: secret patterns detected");
    const memory = await createMemory(c.env as VaultEnv, {
      content: body.content,
      category: body.category,
      tags: body.tags,
      sourceAgent: body.sourceAgent,
      importance: body.importance,
    });
    return c.json({ memory }, 201);
  });

  app.delete("/api/memories/:id", async (c) => {
    const deleted = await deleteMemory(c.env as VaultEnv, c.req.param("id"));
    if (!deleted) return c.json({ error: "Not found" }, 404);
    return c.json({ deleted: true });
  });

  app.get("/api/tasks", async (c) => {
    const statusParam = c.req.query("status");
    const tasks = await listTasks(c.env as VaultEnv, {
      status: isTaskStatus(statusParam) ? statusParam : undefined,
      project: c.req.query("project"),
      query: c.req.query("q"),
      limit: Number(c.req.query("limit") || 100),
    });
    return c.json({ tasks });
  });

  app.post("/api/tasks", async (c) => {
    const body = await c.req.json<{
      id?: string;
      title?: string;
      status?: TaskStatus;
      notes?: string;
      project?: string;
      tags?: string[];
      sourceAgent?: string;
      allowSecrets?: boolean;
    }>();
    if (!body.title?.trim()) {
      return c.json({ error: "title is required" }, 400);
    }
    assertNoSecrets(
      [body.title, body.notes ?? ""].join("\n"),
      body.allowSecrets,
      "Save blocked: secret patterns detected",
    );
    const task = await upsertTask(c.env as VaultEnv, {
      id: body.id,
      title: body.title,
      status: isTaskStatus(body.status) ? body.status : undefined,
      notes: body.notes,
      project: body.project,
      tags: body.tags,
      sourceAgent: body.sourceAgent,
    });
    return c.json({ task }, 201);
  });

  app.delete("/api/tasks/:id", async (c) => {
    const deleted = await deleteTask(c.env as VaultEnv, c.req.param("id"));
    if (!deleted) return c.json({ error: "Not found" }, 404);
    return c.json({ deleted: true });
  });

  app.post("/mcp", async (c) => {
    const payload = await c.req.json();
    const response = await handleMcpRequest(c.env as VaultEnv, payload);
    if (response === null) {
      return c.body(null, 202);
    }
    return c.json(response);
  });

  app.onError((err, c) => {
    if (err instanceof VaultInputError) {
      return c.json({ error: err.message }, 400);
    }
    if (err instanceof VaultSecretError) {
      return c.json({ error: err.message, secrets: err.secrets }, 422);
    }
    if (err instanceof VaultConflictError) {
      return c.json(
        {
          error: err.message,
          conflict: {
            kind: err.kind,
            slug: err.slug,
            currentSha256: err.currentSha256,
            currentVersion: err.currentVersion,
          },
        },
        409,
      );
    }
    if (err instanceof VaultStorageError) {
      console.error(JSON.stringify({ event: "storage_error", message: err.message }));
      return c.json({ error: err.message }, 502);
    }
    console.error(JSON.stringify({ event: "unhandled_error", message: err.message }));
    return c.json({ error: "Internal server error" }, 500);
  });

  return app;
}

const app = createApp();

export default app;
