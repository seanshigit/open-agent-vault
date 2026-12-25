import { Hono, type MiddlewareHandler } from "hono";
import { extractBearerToken, timingSafeEqualStrings } from "./auth";
import {
  VaultConflictError,
  VaultInputError,
  VaultStorageError,
  batchGetVaultItems,
  batchUpsertVaultItems,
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
  upsertTask,
  upsertVaultItem,
  validateTargetPath,
  type TaskStatus,
  type VaultEnv,
  type VaultItemKind,
} from "./db";
import {
  createContextShare,
  deleteContext,
  formatContextMarkdown,
  getContext,
  getSharedContextByToken,
  isValidShareToken,
  listContexts,
  revokeContextShare,
  upsertContext,
} from "./contexts";
import { exportVaultBlobs, exportVaultBundle } from "./export";
import { getVaultInsights, ingestTelemetryEvents } from "./insights";
import { handleMcpRequest } from "./mcp";
import {
  authenticateScopedToken,
  createApiToken,
  getVaultItemVersion,
  handleWebhookIngress,
  hasScope,
  listApiTokens,
  listAuditLogs,
  listItemVersions,
  recordAudit,
  revertItemToVersion,
  revokeApiToken,
  type AuthPrincipal,
} from "./platform";
import {
  deleteProject,
  getProject,
  getProjectFile,
  listProjects,
  pullProjectFiles,
  searchProjectFiles,
  syncProjectFiles,
} from "./projects";
import { VaultSecretError, assertNoSecrets, scanForSecrets } from "./redaction";
import {
  VaultPayloadTooLargeError,
  applyNonceToHtml,
  applySecurityHeaders,
  createCspNonce,
  createEdgeRateLimiter,
  createStrictCorsMiddleware,
  safeDecodeURIComponent,
  type RateLimiterOptions,
} from "./security";
import { renderDashboardHtml } from "./ui";

type AppBindings = Cloudflare.Env & {
  VAULT_API_KEY?: string;
  CORS_ALLOWED_ORIGINS?: string;
};

type AppVariables = {
  auth: AuthPrincipal;
  cspNonce?: string;
};

export interface CreateAppOptions {
  rateLimit?: RateLimiterOptions;
}

function validateVersionSlug(rawEncoded: string): string {
  const decoded = safeDecodeURIComponent(rawEncoded);
  if (
    decoded.includes("\0") ||
    decoded.includes("\\") ||
    decoded.split("/").some((seg) => seg === "..") ||
    decoded.length > 256
  ) {
    throw new VaultInputError("Invalid slug");
  }
  const clean = normalizeSlug(decoded);
  if (!clean) throw new VaultInputError("Invalid slug");
  return clean;
}

export function createApp(options: CreateAppOptions = {}) {
  const app = new Hono<{ Bindings: AppBindings; Variables: AppVariables }>();
  const rateLimiter = createEdgeRateLimiter(options.rateLimit);
  const strictCors = createStrictCorsMiddleware<{ Bindings: AppBindings; Variables: AppVariables }>();

  function makeBackgroundScheduler(c: { executionCtx: { waitUntil(promise: Promise<unknown>): void } }) {
    const pending: Promise<unknown>[] = [];
    const schedule = (p: Promise<unknown>) => {
      const safe = p.catch(() => {});
      try {
        c.executionCtx.waitUntil(safe);
      } catch {
        pending.push(safe);
      }
    };
    const flush = async () => {
      if (pending.length > 0) await Promise.all(pending);
    };
    return { schedule, flush };
  }

  // Global hardened response headers on ALL routes & statuses (200/400/401/403/404/429/500).
  app.use("*", async (c, next) => {
    const isRootDoc = (c.req.method === "GET" || c.req.method === "HEAD") && c.req.path === "/";
    if (isRootDoc) {
      c.set("cspNonce", createCspNonce());
    }
    await next();
    const isDashboard = isRootDoc && c.res.status < 400;
    applySecurityHeaders(c.res.headers, {
      dashboardNonce: isDashboard ? c.get("cspNonce") : undefined,
      isShare: c.req.path.startsWith("/c/"),
    });
  });

  app.use("/api/*", strictCors);
  app.use("/mcp", strictCors);

  app.get("/", (c) => {
    const nonce = c.get("cspNonce") || createCspNonce();
    c.set("cspNonce", nonce);
    const html = applyNonceToHtml(
      renderDashboardHtml(c.env.VAULT_NAME || "Open Agent Vault"),
      nonce,
    );
    return c.html(html);
  });

  app.get("/api/health", (c) => {
    return c.json({
      ok: true,
      service: c.env.VAULT_NAME || "open-agent-vault",
      version: "0.1.0",
      authConfigured: Boolean(c.env.VAULT_API_KEY),
    });
  });

  // Public revocable read-only share endpoint for any web/CLI AI (ChatGPT, Gemini, Claude, curl).
  app.get("/c/:token", async (c) => {
    const blocked = await rateLimiter.checkBlocked(c.req.raw, "share");
    if (blocked) {
      return c.json(
        { error: "Too many invalid share requests", retryAfterSeconds: blocked.retryAfterSeconds },
        429,
        { "Retry-After": String(blocked.retryAfterSeconds), "Cache-Control": "no-store" },
      );
    }

    const bg = makeBackgroundScheduler(c);
    const token = c.req.param("token");
    if (!isValidShareToken(token)) {
      const fail = await rateLimiter.recordFailure(c.req.raw, "share", c.env.VAULT_DB, bg.schedule);
      await bg.flush();
      if (fail.alreadyBlocked) {
        return c.json(
          { error: "Too many invalid share requests", retryAfterSeconds: fail.retryAfterSeconds },
          429,
          { "Retry-After": String(fail.retryAfterSeconds), "Cache-Control": "no-store" },
        );
      }
      return c.json({ error: "Not found" }, 404);
    }
    await ensureSchema(c.env.VAULT_DB);
    const ctx = await getSharedContextByToken(c.env as VaultEnv, token);
    if (!ctx) {
      const fail = await rateLimiter.recordFailure(c.req.raw, "share", c.env.VAULT_DB, bg.schedule);
      await bg.flush();
      if (fail.alreadyBlocked) {
        return c.json(
          { error: "Too many invalid share requests", retryAfterSeconds: fail.retryAfterSeconds },
          429,
          { "Retry-After": String(fail.retryAfterSeconds), "Cache-Control": "no-store" },
        );
      }
      return c.json({ error: "Not found" }, 404);
    }

    c.header("Cache-Control", "no-store");
    c.header("X-Robots-Tag", "noindex, nofollow");
    if (c.req.query("format") === "json") {
      return c.json({ context: ctx });
    }
    return c.text(formatContextMarkdown(ctx), 200, {
      "Content-Type": "text/markdown; charset=utf-8",
    });
  });

  // Bearer token guard supporting master VAULT_API_KEY (admin) and scoped api_tokens.
  const requireAuth: MiddlewareHandler<{ Bindings: AppBindings; Variables: AppVariables }> = async (
    c,
    next,
  ) => {
    const expected = c.env.VAULT_API_KEY;
    if (!expected) {
      return c.json(
        { error: "VAULT_API_KEY secret is not configured on this Worker" },
        503,
      );
    }

    // Pre-D1 rate-limit short-circuit (0 D1/R2 subrequests when locked).
    const blocked = await rateLimiter.checkBlocked(c.req.raw, "auth");
    if (blocked) {
      return c.json(
        { error: "Too many failed authentication attempts", retryAfterSeconds: blocked.retryAfterSeconds },
        429,
        { "Retry-After": String(blocked.retryAfterSeconds), "Cache-Control": "no-store" },
      );
    }

    const bg = makeBackgroundScheduler(c);
    const failAuth = async () => {
      const fail = await rateLimiter.recordFailure(c.req.raw, "auth", c.env.VAULT_DB, bg.schedule);
      await bg.flush();
      if (fail.alreadyBlocked) {
        return c.json(
          { error: "Too many failed authentication attempts", retryAfterSeconds: fail.retryAfterSeconds },
          429,
          { "Retry-After": String(fail.retryAfterSeconds), "Cache-Control": "no-store" },
        );
      }
      return c.json({ error: "Unauthorized" }, 401);
    };

    const provided = extractBearerToken(c.req.header("Authorization"));
    if (!provided) {
      return failAuth();
    }
    if (await timingSafeEqualStrings(provided, expected)) {
      await rateLimiter.resetOnSuccess(c.req.raw, "auth");
      c.set("auth", { actor: "master", scopes: ["admin"] });
      await next();
      return;
    }
    if (provided.startsWith("oav_")) {
      await ensureSchema(c.env.VAULT_DB);
      const principal = await authenticateScopedToken(c.env as VaultEnv, provided);
      if (principal) {
        await rateLimiter.resetOnSuccess(c.req.raw, "auth");
        c.set("auth", principal);
        await next();
        return;
      }
    }
    return failAuth();
  };

  function checkScope(
    c: { get: (k: "auth") => AuthPrincipal; json: (body: unknown, status: 403) => Response },
    required: string,
  ): Response | null {
    const auth = c.get("auth");
    if (!hasScope(auth.scopes, required)) {
      return c.json({ error: "Forbidden: insufficient token scope" }, 403);
    }
    return null;
  }

  app.use("/api/*", async (c, next) =>
    c.req.path === "/api/health" ? next() : requireAuth(c, next),
  );
  app.use("/mcp", requireAuth);

  // Bootstrap D1 schema once per isolate after auth succeeds so unauthenticated traffic never hits D1.
  const ensureDb: MiddlewareHandler<{ Bindings: AppBindings; Variables: AppVariables }> = async (
    c,
    next,
  ) => {
    await ensureSchema(c.env.VAULT_DB);
    await next();
  };
  app.use("/api/*", async (c, next) =>
    c.req.path === "/api/health" ? next() : ensureDb(c, next),
  );
  app.use("/mcp", ensureDb);

  // Default scope guard across /api/* (fine-grained project/admin/webhook checks also enforced per route).
  app.use("/api/*", async (c, next) => {
    if (c.req.path === "/api/health") return next();
    const path = c.req.path;
    const method = c.req.method;
    if (path.startsWith("/api/tokens") || path.startsWith("/api/audit")) {
      const denied = checkScope(c, "admin");
      if (denied) return denied;
    } else if (path === "/api/ingress/webhook") {
      const denied = checkScope(c, "webhook");
      if (denied) return denied;
    } else if (path.startsWith("/api/projects/")) {
      const seg = path.slice("/api/projects/".length).split("/")[0] || "";
      if (seg === "search") {
        const proj = c.req.query("project");
        const reqScope = proj ? `project:${proj}:read` : "read";
        const denied = checkScope(c, reqScope);
        if (denied) return denied;
      } else if (seg) {
        const mode = method === "GET" || path.endsWith("/pull") ? "read" : "write";
        const denied = checkScope(c, `project:${safeDecodeURIComponent(seg)}:${mode}`);
        if (denied) return denied;
      }
    } else if (method === "GET" || path === "/api/sync/pull" || path === "/api/export/blobs") {
      const denied = checkScope(c, "read");
      if (denied) return denied;
    } else {
      const denied = checkScope(c, "write");
      if (denied) return denied;
    }
    await next();
  });

  app.get("/api/summary", async (c) => {
    const summary = await getVaultSummary(c.env as VaultEnv);
    const auth = c.get("auth");
    return c.json({
      ...summary,
      principal: {
        actor: auth.actor,
        scopes: auth.scopes,
        isAdmin: hasScope(auth.scopes, "admin"),
      },
    });
  });

  app.get("/api/insights", async (c) => {
    const insights = await getVaultInsights(c.env as VaultEnv, c.get("auth"), {
      days: c.req.query("days"),
    });
    return c.json(insights);
  });

  app.post("/api/telemetry", async (c) => {
    const contentLength = c.req.header("Content-Length");
    const declaredLen = contentLength ? Number(contentLength) : 0;
    if (Number.isFinite(declaredLen) && declaredLen > 16_384) {
      throw new VaultPayloadTooLargeError("Telemetry payload exceeds 16 KB limit");
    }
    const rawBody = await c.req.text();
    const res = await ingestTelemetryEvents(
      c.env as VaultEnv,
      rawBody,
      contentLength,
      c.get("auth").actor,
    );
    return c.json(res);
  });

  app.get("/api/export/bundle", async (c) => {
    const inc = c.req.query("includeProjects");
    const manifest = c.req.query("manifestOnly");
    const bundle = await exportVaultBundle(c.env as VaultEnv, {
      includeProjects: inc === "1" || inc === "true",
      manifestOnly: manifest === "1" || manifest === "true",
    });
    return c.json(bundle);
  });

  app.post("/api/export/blobs", async (c) => {
    const body = await c.req.json<{ keys?: string[] }>();
    const blobs = await exportVaultBlobs(c.env as VaultEnv, body.keys ?? []);
    return c.json({ blobs });
  });

  app.get("/api/items", async (c) => {
    const kindParam = c.req.query("kind");
    if (kindParam && !isKind(kindParam)) {
      return c.json({ error: "Invalid kind (expected skill, rule, or knowledge)" }, 400);
    }
    const compactParam = c.req.query("compact");
    const items = await listVaultItems(c.env as VaultEnv, {
      kind: isKind(kindParam) ? kindParam : undefined,
      query: c.req.query("q"),
      limit: Number(c.req.query("limit") || 100),
      compact: compactParam === "1" || compactParam === "true",
    });
    return c.json({ items });
  });

  app.get("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind");
    const slug = safeDecodeURIComponent(c.req.param("slug"));
    if (!isKind(kind)) return c.json({ error: "Invalid kind" }, 400);
    const item = await getVaultItem(c.env as VaultEnv, kind, slug);
    if (!item) return c.json({ error: "Not found" }, 404);
    return c.json({ item });
  });

  app.put("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind");
    const slug = safeDecodeURIComponent(c.req.param("slug"));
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
      audit: {
        actor: c.get("auth").actor,
        action: "item.upsert",
        resource: `${kind}/${slug}`,
      },
    });
    return c.json(result);
  });

  app.delete("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind");
    const slug = safeDecodeURIComponent(c.req.param("slug"));
    if (!isKind(kind)) return c.json({ error: "Invalid kind" }, 400);
    const deleted = await deleteVaultItem(c.env as VaultEnv, kind, slug, {
      actor: c.get("auth").actor,
      action: "item.delete",
      resource: `${kind}/${slug}`,
    });
    if (!deleted) return c.json({ error: "Not found" }, 404);
    return c.json({ deleted: true });
  });

  app.post("/api/sync/pull", async (c) => {
    const body = await c.req.json<{
      items?: Array<{ kind: VaultItemKind; slug: string }>;
    }>();

    const items = body.items ?? [];
    if (!Array.isArray(items) || items.length === 0) {
      return c.json({ error: "items array is required" }, 400);
    }
    if (items.length > 25) {
      return c.json({ error: "Maximum 25 items per /api/sync/pull request" }, 400);
    }

    for (const entry of items) {
      if (!isKind(entry?.kind) || typeof entry.slug !== "string" || !normalizeSlug(entry.slug)) {
        return c.json({ error: "Each item requires valid kind and slug" }, 400);
      }
    }

    const result = await batchGetVaultItems(c.env as VaultEnv, items);
    return c.json(result);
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
    if (items.length > 20) {
      return c.json({ error: "Batch size exceeds Free-tier safe limit of 20 items per request" }, 400);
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
    const cleanItems: typeof items = [];

    for (const entry of items) {
      if (!body.allowSecrets) {
        const secrets = scanForSecrets(entry.content);
        if (secrets.length > 0) {
          blocked.push({ slug: entry.slug, secrets });
          continue;
        }
      }
      cleanItems.push(entry);
    }

    const { results, conflicts } = await batchUpsertVaultItems(c.env as VaultEnv, cleanItems, {
      device,
      force: Boolean(body.force),
      blockedCount: blocked.length,
    });

    const updatedCount = results.filter((r) => !r.unchanged).length;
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

  app.get("/api/projects", async (c) => {
    const projects = await listProjects(c.env as VaultEnv, {
      query: c.req.query("q"),
      limit: Number(c.req.query("limit") || 100),
    });
    return c.json({ projects });
  });

  app.get("/api/projects/search", async (c) => {
    const q = c.req.query("q") ?? "";
    const files = await searchProjectFiles(c.env as VaultEnv, {
      query: q,
      project: c.req.query("project"),
      limit: Number(c.req.query("limit") || 30),
    });
    return c.json({ files });
  });

  app.get("/api/projects/:slug/file", async (c) => {
    const relPath = c.req.query("path");
    if (!relPath) return c.json({ error: "path query parameter is required" }, 400);
    const file = await getProjectFile(c.env as VaultEnv, c.req.param("slug"), relPath);
    if (!file) return c.json({ error: "Not found" }, 404);
    return c.json({ file });
  });

  app.post("/api/projects/:slug/sync", async (c) => {
    const body = await c.req.json<{
      name?: string;
      description?: string;
      rootPath?: string;
      tags?: string[];
      device?: string;
      allowSecrets?: boolean;
      files?: Array<{ relPath: string; content: string }>;
      deletePaths?: string[];
    }>();

    if (!Array.isArray(body.files)) {
      return c.json({ error: "files array is required" }, 400);
    }

    const slug = c.req.param("slug");
    const result = await syncProjectFiles(c.env as VaultEnv, {
      slug,
      name: body.name,
      description: body.description,
      rootPath: body.rootPath,
      tags: body.tags,
      device: body.device,
      allowSecrets: Boolean(body.allowSecrets),
      files: body.files,
      deletePaths: body.deletePaths,
      audit: {
        actor: c.get("auth").actor,
        action: "project.sync",
        resource: `project/${slug}`,
      },
    });
    return c.json(result);
  });

  app.post("/api/projects/:slug/pull", async (c) => {
    const body = await c.req.json<{ paths?: string[] }>();
    const paths = body.paths ?? [];
    if (!Array.isArray(paths) || paths.length === 0) {
      return c.json({ error: "paths array is required" }, 400);
    }
    if (paths.length > 25) {
      return c.json({ error: "Maximum 25 paths per /api/projects/:slug/pull request" }, 400);
    }
    const result = await pullProjectFiles(c.env as VaultEnv, c.req.param("slug"), paths);
    return c.json(result);
  });

  app.get("/api/projects/:slug", async (c) => {
    const compact = c.req.query("compact") === "1" || c.req.query("compact") === "true";
    const result = await getProject(c.env as VaultEnv, c.req.param("slug"), { compact });
    if (!result) return c.json({ error: "Not found" }, 404);
    return c.json(result);
  });

  app.delete("/api/projects/:slug", async (c) => {
    const slug = c.req.param("slug");
    const deleted = await deleteProject(c.env as VaultEnv, slug, {
      actor: c.get("auth").actor,
      action: "project.delete",
      resource: `project/${slug}`,
    });
    if (!deleted) return c.json({ error: "Not found" }, 404);
    return c.json({ deleted: true });
  });

  app.get("/api/contexts", async (c) => {
    const contexts = await listContexts(c.env as VaultEnv, {
      query: c.req.query("q"),
      project: c.req.query("project"),
      sourceAgent: c.req.query("agent"),
      limit: Number(c.req.query("limit") || 100),
    });
    return c.json({ contexts });
  });

  app.get("/api/contexts/:slug", async (c) => {
    const ctx = await getContext(c.env as VaultEnv, c.req.param("slug"));
    if (!ctx) return c.json({ error: "Not found" }, 404);
    if (c.req.query("format") === "markdown") {
      return c.text(formatContextMarkdown(ctx), 200, {
        "Content-Type": "text/markdown; charset=utf-8",
      });
    }
    return c.json({ context: ctx });
  });

  app.put("/api/contexts/:slug", async (c) => {
    const body = await c.req.json<{
      title?: string;
      summary?: string;
      content?: string;
      append?: boolean;
      project?: string;
      sourceAgent?: string;
      tags?: string[];
      expectedSha256?: string;
      force?: boolean;
      allowSecrets?: boolean;
    }>();

    const slug = c.req.param("slug");
    const result = await upsertContext(c.env as VaultEnv, {
      slug,
      title: body.title,
      summary: body.summary,
      content: body.content ?? "",
      append: Boolean(body.append),
      project: body.project,
      sourceAgent: body.sourceAgent,
      tags: body.tags,
      expectedSha256: body.expectedSha256,
      force: Boolean(body.force),
      allowSecrets: Boolean(body.allowSecrets),
      audit: {
        actor: c.get("auth").actor,
        action: "context.upsert",
        resource: `context/${slug}`,
      },
    });
    if (result.conflict) {
      return c.json(result, 409);
    }
    return c.json(result);
  });

  app.post("/api/contexts/:slug/share", async (c) => {
    const shared = await createContextShare(c.env as VaultEnv, c.req.param("slug"));
    if (!shared) return c.json({ error: "Not found" }, 404);
    return c.json({ ...shared, sharePath: `/c/${shared.token}` });
  });

  app.delete("/api/contexts/:slug/share", async (c) => {
    const revoked = await revokeContextShare(c.env as VaultEnv, c.req.param("slug"));
    if (!revoked) return c.json({ error: "Not found" }, 404);
    return c.json({ revoked: true });
  });

  app.delete("/api/contexts/:slug", async (c) => {
    const slug = c.req.param("slug");
    const deleted = await deleteContext(c.env as VaultEnv, slug, {
      actor: c.get("auth").actor,
      action: "context.delete",
      resource: `context/${slug}`,
    });
    if (!deleted) return c.json({ error: "Not found" }, 404);
    return c.json({ deleted: true });
  });

  // --- v2/v3 Platform: Version History (+ Snapshot Read), Audit Logs, Scoped Tokens, Webhook ---
  app.get("/api/versions/:kind/*", async (c) => {
    const kind = c.req.param("kind");
    if (!isKind(kind)) return c.json({ error: "Invalid kind" }, 400);

    const prefix = `/api/versions/${kind}/`;
    const tail = c.req.path.startsWith(prefix) ? c.req.path.slice(prefix.length) : "";
    if (!tail) return c.json({ error: "Invalid slug" }, 400);

    const segments = tail.split("/");
    if (segments.some((s) => s.length === 0)) {
      return c.json({ error: "Invalid version path" }, 400);
    }

    if (segments.length === 1) {
      const slug = validateVersionSlug(segments[0]!);
      const versions = await listItemVersions(c.env as VaultEnv, kind, slug);
      return c.json({ versions });
    }

    const last = segments[segments.length - 1]!;
    const headSegments = segments.slice(0, -1);

    if (/^[1-9]\d{0,8}$/.test(last)) {
      const slug = validateVersionSlug(headSegments.join("/"));
      const version = Number(last);
      const snap = await getVaultItemVersion(c.env as VaultEnv, kind, slug, version);
      if (!snap) return c.json({ error: "Version not found" }, 404);
      return c.json({ version: snap });
    }

    const looksLikeUnencodedPathSlug =
      !/^[-+]?\d+(?:\.\d+)?$/.test(last) &&
      last.includes(".") &&
      !headSegments.some((s) => s.includes(".") || /%2f/i.test(s));
    if (looksLikeUnencodedPathSlug) {
      const slug = validateVersionSlug(tail);
      const versions = await listItemVersions(c.env as VaultEnv, kind, slug);
      return c.json({ versions });
    }

    return c.json({ error: "Invalid version (must be a positive integer)" }, 400);
  });

  app.post("/api/versions/:kind/*", async (c) => {
    const match = /^\/api\/versions\/(skill|rule|knowledge)\/(.+)\/([1-9]\d{0,8})\/revert$/.exec(
      c.req.path,
    );
    if (!match) {
      return c.json(
        { error: "Invalid revert path (expected /api/versions/:kind/:slug/:version/revert)" },
        400,
      );
    }
    const kind = match[1] as VaultItemKind;
    const slug = validateVersionSlug(match[2]!);
    const version = Number(match[3]);
    const reverted = await revertItemToVersion(
      c.env as VaultEnv,
      kind,
      slug,
      version,
      c.get("auth").actor,
    );
    if (!reverted) return c.json({ error: "Version not found" }, 404);
    return c.json(reverted);
  });

  app.get("/api/audit", async (c) => {
    const logs = await listAuditLogs(c.env as VaultEnv, {
      limit: Number(c.req.query("limit") || 50),
      action: c.req.query("action"),
      actor: c.req.query("actor"),
    });
    return c.json({ logs });
  });

  app.post("/api/tokens", async (c) => {
    const body = await c.req.json<{ name?: string; scopes?: string[] }>();
    const created = await createApiToken(c.env as VaultEnv, {
      name: body.name ?? "",
      scopes: body.scopes ?? [],
      actor: c.get("auth").actor,
    });
    return c.json(created, 201);
  });

  app.get("/api/tokens", async (c) => {
    const tokens = await listApiTokens(c.env as VaultEnv);
    return c.json({ tokens });
  });

  app.delete("/api/tokens/:id", async (c) => {
    const id = c.req.param("id");
    const revoked = await revokeApiToken(c.env as VaultEnv, id);
    if (!revoked) return c.json({ error: "Not found" }, 404);
    await recordAudit(c.env as VaultEnv, {
      actor: c.get("auth").actor,
      action: "token.revoke",
      resource: `token/${id}`,
    });
    return c.json({ revoked: true });
  });

  app.post("/api/ingress/webhook", async (c) => {
    const payload = await c.req.json<Record<string, unknown>>();
    const res = await handleWebhookIngress(c.env as VaultEnv, payload, c.get("auth").actor);
    if (res.challenge !== undefined) {
      return c.json({ challenge: res.challenge }, 200);
    }
    return c.json(res, 201);
  });

  app.post("/mcp", async (c) => {
    const payload = await c.req.json();
    const bg = makeBackgroundScheduler(c);
    const response = await handleMcpRequest(c.env as VaultEnv, payload, c.get("auth"), {
      waitUntil: bg.schedule,
    });
    await bg.flush();
    if (response === null) {
      return c.body(null, 202);
    }
    return c.json(response);
  });

  app.onError((err, c) => {
    let res: Response;
    if (err instanceof VaultPayloadTooLargeError) {
      res = c.json({ error: err.message }, 413);
    } else if (err instanceof VaultInputError) {
      res = c.json({ error: err.message }, 400);
    } else if (err instanceof VaultSecretError) {
      res = c.json({ error: err.message, secrets: err.secrets }, 422);
    } else if (err instanceof VaultConflictError) {
      res = c.json(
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
    } else if (err instanceof VaultStorageError) {
      console.error(JSON.stringify({ event: "storage_error", message: err.message }));
      res = c.json({ error: err.message }, 502);
    } else {
      console.error(JSON.stringify({ event: "unhandled_error", message: err.message }));
      res = c.json({ error: "Internal server error" }, 500);
    }
    applySecurityHeaders(res.headers, { isShare: c.req.path.startsWith("/c/") });
    return res;
  });

  return app;
}

const app = createApp();

export default app;
