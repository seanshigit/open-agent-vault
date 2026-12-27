import { Hono, type Context, type MiddlewareHandler } from "hono";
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
  patchMemory,
  reconcileMemories,
  recordGovernanceFeedback,
  upsertTask,
  upsertVaultItem,
  validateTargetPath,
  type GovernanceStatus,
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
  patchContext,
  reconcileContexts,
  revokeContextShare,
  upsertContext,
} from "./contexts";
import { exportVaultBlobs, exportVaultBundle } from "./export";
import { getVaultInsights, ingestTelemetryEvents } from "./insights";
import { parseMarkdownOutline, readMarkdownSection } from "./markdown";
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

type AppBindings = Cloudflare.Env & { VAULT_API_KEY?: string; CORS_ALLOWED_ORIGINS?: string };
type AppVariables = { auth: AuthPrincipal; cspNonce?: string };
type Ctx = Context<{ Bindings: AppBindings; Variables: AppVariables }>;
export interface CreateAppOptions { rateLimit?: RateLimiterOptions; }

const SHA_RE = /^[a-f0-9]{64}$/i, MAX_REC = 65_536, MAX_REC_RAW = 131_072, utf8Enc = new TextEncoder();
const REC_BIG = "Reconcile payload exceeds 64 KiB limit", SEC_BLK = "Save blocked: secret patterns detected";
const bq = (v: string | undefined) => v === "1" || v === "true";
const nq = (raw: string | undefined, name: string, min: number): number | undefined => {
  if (!raw) return undefined;
  const n = /^\d+$/.test(raw) ? Number(raw) : NaN;
  if (!Number.isSafeInteger(n) || n < min) throw new VaultInputError(`Invalid ${name}`);
  return n;
};

const readBoundedReconcileBody = async (c: Ctx) => {
  const cl = Number(c.req.header("Content-Length") || 0);
  if (Number.isFinite(cl) && cl > MAX_REC_RAW) throw new VaultPayloadTooLargeError(REC_BIG);
  const raw = await c.req.text();
  if (utf8Enc.encode(raw).byteLength > MAX_REC_RAW) throw new VaultPayloadTooLargeError(REC_BIG);
  let parsed: unknown;
  try { parsed = JSON.parse(raw); } catch { throw new VaultInputError("Invalid JSON body"); }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new VaultInputError("Invalid JSON body");
  const b = parsed as Record<string, unknown>;
  if (typeof b.content === "string" && utf8Enc.encode(b.content).byteLength > MAX_REC) throw new VaultPayloadTooLargeError(REC_BIG);
  return {
    content: typeof b.content === "string" ? b.content : "",
    title: typeof b.title === "string" ? b.title : undefined,
    project: typeof b.project === "string" ? b.project : typeof b.projectSlug === "string" ? b.projectSlug : undefined,
    tags: Array.isArray(b.tags) ? b.tags.filter((x): x is string => typeof x === "string") : undefined,
    limit: typeof b.limit === "number" ? b.limit : undefined,
  };
}

const maybeServeDocumentView = (
  c: Ctx,
  doc: { slug: string; title: string; sha256: string; version: number; content: string },
  kind: string,
  extraMeta?: Record<string, unknown>,
): Response | null => {
  const view = c.req.query("view");
  if (!view || view === "full") return null;
  if (view !== "outline" && view !== "section") throw new VaultInputError("Invalid view");
  const exp = c.req.query("expectedSha256")?.trim();
  if (exp) {
    if (!SHA_RE.test(exp)) throw new VaultInputError("Invalid expectedSha256");
    if (exp.toLowerCase() !== doc.sha256.toLowerCase()) {
      return c.json({ error: "Document changed since outline was fetched", currentSha256: doc.sha256, currentVersion: doc.version }, 409);
    }
  }
  if (view === "outline") {
    return c.json({ outline: { kind, slug: doc.slug, title: doc.title, sha256: doc.sha256, version: doc.version, ...parseMarkdownOutline(doc.content, doc.sha256), ...extraMeta } });
  }
  const sec = readMarkdownSection(doc.content, {
    sectionId: c.req.query("sectionId") ?? "",
    offset: nq(c.req.query("offset"), "offset", 0),
    maxBytes: nq(c.req.query("maxBytes"), "maxBytes", 1),
  });
  return sec ? c.json({ section: { kind, slug: doc.slug, sha256: doc.sha256, version: doc.version, ...sec } }) : c.json({ error: "Section not found" }, 404);
}

const validateVersionSlug = (rawEncoded: string): string => {
  const decoded = safeDecodeURIComponent(rawEncoded);
  if (decoded.includes("\0") || decoded.includes("\\") || decoded.split("/").some((s) => s === "..") || decoded.length > 256) throw new VaultInputError("Invalid slug");
  const clean = normalizeSlug(decoded);
  if (!clean) throw new VaultInputError("Invalid slug");
  return clean;
}

export function createApp(options: CreateAppOptions = {}) {
  const app = new Hono<{ Bindings: AppBindings; Variables: AppVariables }>();
  const rateLimiter = createEdgeRateLimiter(options.rateLimit);
  const strictCors = createStrictCorsMiddleware<{ Bindings: AppBindings; Variables: AppVariables }>();

  const nf = (c: Ctx) => c.json({ error: "Not found" }, 404);
  const bad = (c: Ctx, error: string) => c.json({ error }, 400);
  const aud = (c: Ctx, action: string, resource = "") => ({ actor: c.get("auth").actor, action, resource });
  const envOf = (c: Ctx) => c.env as VaultEnv;
  const q = (c: Ctx, k: string) => c.req.query(k);
  const lim = (c: Ctx, d = 100) => Number(q(c, "limit") || d);
  const rl429 = (c: Ctx, error: string, retryAfterSeconds: number) =>
    c.json({ error, retryAfterSeconds }, 429, { "Retry-After": String(retryAfterSeconds), "Cache-Control": "no-store" });
  const govQ = (c: Ctx) => ({
    query: q(c, "q"), project: q(c, "project") ?? q(c, "projectSlug"), status: q(c, "status"),
    includeInactive: bq(q(c, "includeInactive") ?? q(c, "includeOutdated")), includeCrossProject: bq(q(c, "includeCrossProject")), limit: lim(c),
  });
  const bgOf = (c: Ctx) => {
    const pending: Promise<unknown>[] = [];
    return {
      schedule: (p: Promise<unknown>) => { const safe = p.catch(() => {}); try { c.executionCtx.waitUntil(safe); } catch { pending.push(safe); } },
      flush: async () => { if (pending.length) await Promise.all(pending); },
    };
  };

  app.use("*", async (c, next) => {
    const isRoot = (c.req.method === "GET" || c.req.method === "HEAD") && c.req.path === "/";
    if (isRoot) c.set("cspNonce", createCspNonce());
    await next();
    applySecurityHeaders(c.res.headers, { dashboardNonce: isRoot && c.res.status < 400 ? c.get("cspNonce") : undefined, isShare: c.req.path.startsWith("/c/") });
  });
  app.use("/api/*", strictCors);
  app.use("/mcp", strictCors);

  app.get("/", (c) => {
    const nonce = c.get("cspNonce") || createCspNonce();
    c.set("cspNonce", nonce);
    return c.html(applyNonceToHtml(renderDashboardHtml(c.env.VAULT_NAME || "Open Agent Vault"), nonce));
  });
  app.get("/api/health", (c) => c.json({ ok: true, service: c.env.VAULT_NAME || "open-agent-vault", version: "0.1.0", authConfigured: Boolean(c.env.VAULT_API_KEY) }));

  app.get("/c/:token", async (c) => {
    const blocked = await rateLimiter.checkBlocked(c.req.raw, "share");
    if (blocked) return rl429(c, "Too many invalid share requests", blocked.retryAfterSeconds);
    const bg = bgOf(c), token = c.req.param("token");
    const failShare = async () => {
      const f = await rateLimiter.recordFailure(c.req.raw, "share", c.env.VAULT_DB, bg.schedule);
      await bg.flush();
      return f.alreadyBlocked ? rl429(c, "Too many invalid share requests", f.retryAfterSeconds) : nf(c);
    };
    if (!isValidShareToken(token)) return failShare();
    await ensureSchema(c.env.VAULT_DB);
    const ctx = await getSharedContextByToken(envOf(c), token);
    if (!ctx) return failShare();
    c.header("Cache-Control", "no-store");
    c.header("X-Robots-Tag", "noindex, nofollow");
    return q(c, "format") === "json" ? c.json({ context: ctx }) : c.text(formatContextMarkdown(ctx), 200, { "Content-Type": "text/markdown; charset=utf-8" });
  });

  const requireAuth: MiddlewareHandler<{ Bindings: AppBindings; Variables: AppVariables }> = async (c, next) => {
    const expected = c.env.VAULT_API_KEY;
    if (!expected) return c.json({ error: "VAULT_API_KEY secret is not configured on this Worker" }, 503);
    const blocked = await rateLimiter.checkBlocked(c.req.raw, "auth");
    if (blocked) return rl429(c, "Too many failed authentication attempts", blocked.retryAfterSeconds);
    const bg = bgOf(c);
    const failAuth = async () => {
      const f = await rateLimiter.recordFailure(c.req.raw, "auth", c.env.VAULT_DB, bg.schedule);
      await bg.flush();
      return f.alreadyBlocked ? rl429(c, "Too many failed authentication attempts", f.retryAfterSeconds) : c.json({ error: "Unauthorized" }, 401);
    };
    const provided = extractBearerToken(c.req.header("Authorization"));
    if (!provided) return failAuth();
    let principal: AuthPrincipal | null = null;
    if (await timingSafeEqualStrings(provided, expected)) principal = { actor: "master", scopes: ["admin"] };
    else if (provided.startsWith("oav_")) { await ensureSchema(c.env.VAULT_DB); principal = await authenticateScopedToken(envOf(c), provided); }
    if (!principal) return failAuth();
    await rateLimiter.resetOnSuccess(c.req.raw, "auth");
    c.set("auth", principal);
    await ensureSchema(c.env.VAULT_DB);
    await next();
  };

  app.use("/api/*", async (c, next) => (c.req.path === "/api/health" ? next() : requireAuth(c, next)));
  app.use("/mcp", requireAuth);

  app.use("/api/*", async (c, next) => {
    const path = c.req.path, method = c.req.method;
    if (path === "/api/health") return next();
    let reqScope = "write";
    if (path.startsWith("/api/tokens") || path.startsWith("/api/audit")) reqScope = "admin";
    else if (path === "/api/ingress/webhook") reqScope = "webhook";
    else if (path.startsWith("/api/projects/")) {
      const seg = path.slice("/api/projects/".length).split("/")[0] || "";
      if (seg === "search") { const p = q(c, "project"); reqScope = p ? `project:${p}:read` : "read"; }
      else if (seg) reqScope = `project:${safeDecodeURIComponent(seg)}:${method === "GET" || (method === "POST" && path.endsWith("/pull")) ? "read" : "write"}`;
    } else if (method === "GET" || (method === "POST" && (path === "/api/sync/pull" || path === "/api/export/blobs" || path === "/api/memories/reconcile" || path === "/api/contexts/reconcile"))) {
      reqScope = "read";
    }
    if (!hasScope(c.get("auth").scopes, reqScope)) return c.json({ error: "Forbidden: insufficient token scope" }, 403);
    await next();
  });

  app.get("/api/summary", async (c) => {
    const auth = c.get("auth");
    return c.json({ ...(await getVaultSummary(envOf(c))), principal: { actor: auth.actor, scopes: auth.scopes, isAdmin: hasScope(auth.scopes, "admin") } });
  });
  app.get("/api/insights", async (c) => c.json(await getVaultInsights(envOf(c), c.get("auth"), { days: q(c, "days") })));
  app.post("/api/telemetry", async (c) => {
    const cl = c.req.header("Content-Length"), n = cl ? Number(cl) : 0;
    if (Number.isFinite(n) && n > 16_384) throw new VaultPayloadTooLargeError("Telemetry payload exceeds 16 KB limit");
    return c.json(await ingestTelemetryEvents(envOf(c), await c.req.text(), cl, c.get("auth").actor));
  });
  app.get("/api/export/bundle", async (c) => c.json(await exportVaultBundle(envOf(c), { includeProjects: bq(q(c, "includeProjects")), manifestOnly: bq(q(c, "manifestOnly")) })));
  app.post("/api/export/blobs", async (c) => c.json({ blobs: await exportVaultBlobs(envOf(c), (await c.req.json<{ keys?: string[] }>()).keys ?? []) }));

  app.get("/api/items", async (c) => {
    const kind = q(c, "kind");
    if (kind && !isKind(kind)) return bad(c, "Invalid kind (expected skill, rule, or knowledge)");
    return c.json({ items: await listVaultItems(envOf(c), { kind: isKind(kind) ? kind : undefined, query: q(c, "q"), limit: lim(c), compact: bq(q(c, "compact")) }) });
  });
  app.get("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind"), slug = safeDecodeURIComponent(c.req.param("slug"));
    if (!isKind(kind)) return bad(c, "Invalid kind");
    const item = await getVaultItem(envOf(c), kind, slug);
    return item ? (maybeServeDocumentView(c, item, kind) ?? c.json({ item })) : nf(c);
  });
  app.put("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind"), slug = safeDecodeURIComponent(c.req.param("slug"));
    if (!isKind(kind)) return bad(c, "Invalid kind");
    const b = await c.req.json<{ title?: string; content?: string; targetPath?: string; tags?: string[]; sourceDevice?: string; allowSecrets?: boolean; expectedSha256?: string; force?: boolean }>();
    if (typeof b.content !== "string") return bad(c, "content (string) is required");
    assertNoSecrets(b.content, b.allowSecrets, "Upload blocked: secret patterns detected");
    return c.json(await upsertVaultItem(envOf(c), { kind, slug, title: b.title, content: b.content, targetPath: b.targetPath, tags: b.tags, sourceDevice: b.sourceDevice, expectedSha256: b.expectedSha256, force: b.force, audit: aud(c, "item.upsert", `${kind}/${slug}`) }));
  });
  app.delete("/api/items/:kind/:slug{.+}", async (c) => {
    const kind = c.req.param("kind"), slug = safeDecodeURIComponent(c.req.param("slug"));
    if (!isKind(kind)) return bad(c, "Invalid kind");
    return (await deleteVaultItem(envOf(c), kind, slug, aud(c, "item.delete", `${kind}/${slug}`))) ? c.json({ deleted: true }) : nf(c);
  });

  app.post("/api/sync/pull", async (c) => {
    const items = (await c.req.json<{ items?: Array<{ kind: VaultItemKind; slug: string }> }>()).items ?? [];
    if (!Array.isArray(items) || !items.length) return bad(c, "items array is required");
    if (items.length > 25) return bad(c, "Maximum 25 items per /api/sync/pull request");
    for (const e of items) if (!isKind(e?.kind) || typeof e.slug !== "string" || !normalizeSlug(e.slug)) return bad(c, "Each item requires valid kind and slug");
    return c.json(await batchGetVaultItems(envOf(c), items));
  });
  app.post("/api/sync/push", async (c) => {
    const b = await c.req.json<{ device?: string; allowSecrets?: boolean; force?: boolean; items?: Array<{ kind: VaultItemKind; slug: string; title?: string; content: string; targetPath?: string; tags?: string[]; expectedSha256?: string }> }>();
    const items = b.items ?? [];
    if (!Array.isArray(items) || !items.length) return bad(c, "items array is required");
    if (items.length > 20) return bad(c, "Batch size exceeds Free-tier safe limit of 20 items per request");
    for (const e of items) {
      if (!isKind(e?.kind) || typeof e.slug !== "string" || !normalizeSlug(e.slug) || typeof e.content !== "string") return bad(c, "Each item requires valid kind, slug, and content");
      validateTargetPath(e.targetPath);
    }
    const device = b.device?.trim() || "cli", blocked: Array<{ slug: string; secrets: ReturnType<typeof scanForSecrets> }> = [], clean: typeof items = [];
    for (const e of items) {
      if (!b.allowSecrets) { const s = scanForSecrets(e.content); if (s.length) { blocked.push({ slug: e.slug, secrets: s }); continue; } }
      clean.push(e);
    }
    const { results, conflicts } = await batchUpsertVaultItems(envOf(c), clean, { device, force: Boolean(b.force), blockedCount: blocked.length });
    const updatedCount = results.filter((r) => !r.unchanged).length;
    console.log(JSON.stringify({ event: "vault_sync_push", device, updatedCount, unchangedCount: results.length - updatedCount, blockedCount: blocked.length, conflictCount: conflicts.length }));
    return c.json({ results, blocked, conflicts });
  });

  app.get("/api/memories", async (c) => c.json({ memories: await listMemories(envOf(c), { category: q(c, "category"), ...govQ(c) }) }));
  app.post("/api/memories/reconcile", async (c) => c.json(await reconcileMemories(envOf(c), await readBoundedReconcileBody(c))));
  app.post("/api/memories", async (c) => {
    const b = await c.req.json<{ content?: string; category?: string; tags?: string[]; sourceAgent?: string; importance?: number; projectSlug?: string; project?: string; status?: GovernanceStatus; supersededBy?: string; allowSecrets?: boolean }>();
    if (!b.content?.trim()) return bad(c, "content is required");
    assertNoSecrets(b.content, b.allowSecrets, SEC_BLK);
    return c.json({ memory: await createMemory(envOf(c), { content: b.content, category: b.category, tags: b.tags, sourceAgent: b.sourceAgent, importance: b.importance, projectSlug: b.projectSlug ?? b.project, status: b.status, supersededBy: b.supersededBy, audit: aud(c, "memory.create") }) }, 201);
  });
  app.patch("/api/memories/:id", async (c) => {
    const id = c.req.param("id"), b = await c.req.json<Record<string, unknown>>();
    const memory = await patchMemory(envOf(c), id, { status: b.status, projectSlug: b.projectSlug !== undefined ? b.projectSlug : b.project, supersededBy: b.supersededBy, content: b.content, category: b.category, tags: b.tags, importance: b.importance, verify: b.verify, allowSecrets: Boolean(b.allowSecrets) }, aud(c, "memory.patch", `memory/${id}`));
    return memory ? c.json({ memory }) : nf(c);
  });
  app.delete("/api/memories/:id", async (c) => (await deleteMemory(envOf(c), c.req.param("id"))) ? c.json({ deleted: true }) : nf(c));

  app.get("/api/tasks", async (c) => { const st = q(c, "status"); return c.json({ tasks: await listTasks(envOf(c), { status: isTaskStatus(st) ? st : undefined, project: q(c, "project"), query: q(c, "q"), limit: lim(c) }) }); });
  app.post("/api/tasks", async (c) => {
    const b = await c.req.json<{ id?: string; title?: string; status?: TaskStatus; notes?: string; project?: string; tags?: string[]; sourceAgent?: string; allowSecrets?: boolean }>();
    if (!b.title?.trim()) return bad(c, "title is required");
    assertNoSecrets([b.title, b.notes ?? ""].join("\n"), b.allowSecrets, SEC_BLK);
    return c.json({ task: await upsertTask(envOf(c), { id: b.id, title: b.title, status: isTaskStatus(b.status) ? b.status : undefined, notes: b.notes, project: b.project, tags: b.tags, sourceAgent: b.sourceAgent }) }, 201);
  });
  app.delete("/api/tasks/:id", async (c) => (await deleteTask(envOf(c), c.req.param("id"))) ? c.json({ deleted: true }) : nf(c));

  app.get("/api/projects", async (c) => c.json({ projects: await listProjects(envOf(c), { query: q(c, "q"), limit: lim(c) }) }));
  app.get("/api/projects/search", async (c) => c.json({ files: await searchProjectFiles(envOf(c), { query: q(c, "q") ?? "", project: q(c, "project"), limit: lim(c, 30) }) }));
  app.get("/api/projects/:slug/file", async (c) => {
    const p = q(c, "path");
    if (!p) return bad(c, "path query parameter is required");
    const file = await getProjectFile(envOf(c), c.req.param("slug"), p);
    return file ? c.json({ file }) : nf(c);
  });
  app.post("/api/projects/:slug/sync", async (c) => {
    const b = await c.req.json<{ name?: string; description?: string; rootPath?: string; tags?: string[]; device?: string; allowSecrets?: boolean; files?: Array<{ relPath: string; content: string }>; deletePaths?: string[] }>();
    if (!Array.isArray(b.files)) return bad(c, "files array is required");
    const slug = c.req.param("slug");
    return c.json(await syncProjectFiles(envOf(c), { slug, name: b.name, description: b.description, rootPath: b.rootPath, tags: b.tags, device: b.device, allowSecrets: Boolean(b.allowSecrets), files: b.files, deletePaths: b.deletePaths, audit: aud(c, "project.sync", `project/${slug}`) }));
  });
  app.post("/api/projects/:slug/pull", async (c) => {
    const paths = (await c.req.json<{ paths?: string[] }>()).paths ?? [];
    if (!Array.isArray(paths) || !paths.length) return bad(c, "paths array is required");
    if (paths.length > 25) return bad(c, "Maximum 25 paths per /api/projects/:slug/pull request");
    return c.json(await pullProjectFiles(envOf(c), c.req.param("slug"), paths));
  });
  app.get("/api/projects/:slug", async (c) => { const r = await getProject(envOf(c), c.req.param("slug"), { compact: bq(q(c, "compact")) }); return r ? c.json(r) : nf(c); });
  app.delete("/api/projects/:slug", async (c) => { const slug = c.req.param("slug"); return (await deleteProject(envOf(c), slug, aud(c, "project.delete", `project/${slug}`))) ? c.json({ deleted: true }) : nf(c); });

  app.get("/api/contexts", async (c) => c.json({ contexts: await listContexts(envOf(c), { sourceAgent: q(c, "agent"), ...govQ(c) }) }));
  app.post("/api/contexts/reconcile", async (c) => c.json(await reconcileContexts(envOf(c), await readBoundedReconcileBody(c))));
  app.get("/api/contexts/:slug", async (c) => {
    const ctx = await getContext(envOf(c), c.req.param("slug"), { project: q(c, "project") ?? q(c, "projectSlug") });
    if (!ctx) return nf(c);
    const v = maybeServeDocumentView(c, ctx, "context", { status: ctx.status, project: ctx.project, scopeStatus: ctx.scopeStatus, canAuthorizeAction: ctx.canAuthorizeAction, referenceOnly: ctx.referenceOnly, analogyOnly: ctx.analogyOnly });
    return v ?? (q(c, "format") === "markdown" ? c.text(formatContextMarkdown(ctx), 200, { "Content-Type": "text/markdown; charset=utf-8" }) : c.json({ context: ctx }));
  });
  app.put("/api/contexts/:slug", async (c) => {
    const b = await c.req.json<{ title?: string; summary?: string; content?: string; append?: boolean; project?: string; projectSlug?: string; sourceAgent?: string; tags?: string[]; expectedSha256?: string; force?: boolean; allowSecrets?: boolean; status?: GovernanceStatus; supersededBy?: string }>();
    const slug = c.req.param("slug");
    const r = await upsertContext(envOf(c), { slug, title: b.title, summary: b.summary, content: b.content ?? "", append: Boolean(b.append), project: b.project ?? b.projectSlug, sourceAgent: b.sourceAgent, tags: b.tags, expectedSha256: b.expectedSha256, force: Boolean(b.force), allowSecrets: Boolean(b.allowSecrets), status: b.status, supersededBy: b.supersededBy, audit: aud(c, "context.upsert", `context/${slug}`) });
    return r.conflict ? c.json(r, 409) : c.json(r);
  });
  app.patch("/api/contexts/:slug", async (c) => {
    const slug = c.req.param("slug"), b = await c.req.json<Record<string, unknown>>();
    const context = await patchContext(envOf(c), slug, { status: b.status, project: b.project !== undefined ? b.project : b.projectSlug, supersededBy: b.supersededBy, verify: b.verify }, aud(c, "context.patch", `context/${slug}`));
    return context ? c.json({ context }) : nf(c);
  });
  app.post("/api/feedback", async (c) => {
    const b = await c.req.json<Record<string, unknown>>();
    const r = await recordGovernanceFeedback(envOf(c), { kind: b.kind, id: b.id, outcome: b.outcome, verify: b.verify, supersededBy: b.supersededBy }, { actor: c.get("auth").actor });
    return r ? c.json(r) : nf(c);
  });
  app.post("/api/contexts/:slug/share", async (c) => { const s = await createContextShare(envOf(c), c.req.param("slug")); return s ? c.json({ ...s, sharePath: `/c/${s.token}` }) : nf(c); });
  app.delete("/api/contexts/:slug/share", async (c) => (await revokeContextShare(envOf(c), c.req.param("slug"))) ? c.json({ revoked: true }) : nf(c));
  app.delete("/api/contexts/:slug", async (c) => { const slug = c.req.param("slug"); return (await deleteContext(envOf(c), slug, aud(c, "context.delete", `context/${slug}`))) ? c.json({ deleted: true }) : nf(c); });

  app.get("/api/versions/:kind/*", async (c) => {
    const kind = c.req.param("kind");
    if (!isKind(kind)) return bad(c, "Invalid kind");
    const prefix = `/api/versions/${kind}/`, tail = c.req.path.startsWith(prefix) ? c.req.path.slice(prefix.length) : "";
    if (!tail) return bad(c, "Invalid slug");
    const segs = tail.split("/");
    if (segs.some((s) => !s.length)) return bad(c, "Invalid version path");
    if (segs.length === 1) return c.json({ versions: await listItemVersions(envOf(c), kind, validateVersionSlug(segs[0]!)) });
    const last = segs[segs.length - 1]!, head = segs.slice(0, -1);
    if (/^[1-9]\d{0,8}$/.test(last)) {
      const snap = await getVaultItemVersion(envOf(c), kind, validateVersionSlug(head.join("/")), Number(last));
      return snap ? c.json({ version: snap }) : c.json({ error: "Version not found" }, 404);
    }
    if (!/^[-+]?\d+(?:\.\d+)?$/.test(last) && last.includes(".") && !head.some((s) => s.includes(".") || /%2f/i.test(s))) {
      return c.json({ versions: await listItemVersions(envOf(c), kind, validateVersionSlug(tail)) });
    }
    return bad(c, "Invalid version (must be a positive integer)");
  });
  app.post("/api/versions/:kind/*", async (c) => {
    const m = /^\/api\/versions\/(skill|rule|knowledge)\/(.+)\/([1-9]\d{0,8})\/revert$/.exec(c.req.path);
    if (!m) return bad(c, "Invalid revert path (expected /api/versions/:kind/:slug/:version/revert)");
    const reverted = await revertItemToVersion(envOf(c), m[1] as VaultItemKind, validateVersionSlug(m[2]!), Number(m[3]), c.get("auth").actor);
    return reverted ? c.json(reverted) : c.json({ error: "Version not found" }, 404);
  });

  app.get("/api/audit", async (c) => c.json({ logs: await listAuditLogs(envOf(c), { limit: lim(c, 50), action: q(c, "action"), actor: q(c, "actor") }) }));
  app.post("/api/tokens", async (c) => { const b = await c.req.json<{ name?: string; scopes?: string[] }>(); return c.json(await createApiToken(envOf(c), { name: b.name ?? "", scopes: b.scopes ?? [], actor: c.get("auth").actor }), 201); });
  app.get("/api/tokens", async (c) => c.json({ tokens: await listApiTokens(envOf(c)) }));
  app.delete("/api/tokens/:id", async (c) => {
    const id = c.req.param("id");
    if (!(await revokeApiToken(envOf(c), id))) return nf(c);
    await recordAudit(envOf(c), aud(c, "token.revoke", `token/${id}`));
    return c.json({ revoked: true });
  });
  app.post("/api/ingress/webhook", async (c) => {
    const r = await handleWebhookIngress(envOf(c), await c.req.json<Record<string, unknown>>(), c.get("auth").actor);
    return r.challenge !== undefined ? c.json({ challenge: r.challenge }, 200) : c.json(r, 201);
  });
  app.post("/mcp", async (c) => {
    const bg = bgOf(c);
    const response = await handleMcpRequest(envOf(c), await c.req.json(), c.get("auth"), { waitUntil: bg.schedule });
    await bg.flush();
    return response === null ? c.body(null, 202) : c.json(response);
  });

  app.onError((err, c) => {
    let res: Response;
    if (err instanceof VaultPayloadTooLargeError) res = c.json({ error: err.message }, 413);
    else if (err instanceof VaultInputError) res = bad(c, err.message);
    else if (err instanceof VaultSecretError) res = c.json({ error: err.message, secrets: err.secrets }, 422);
    else if (err instanceof VaultConflictError) res = c.json({ error: err.message, conflict: { kind: err.kind, slug: err.slug, currentSha256: err.currentSha256, currentVersion: err.currentVersion } }, 409);
    else if (err instanceof VaultStorageError) { console.error(JSON.stringify({ event: "storage_error", message: err.message })); res = c.json({ error: err.message }, 502); }
    else { console.error(JSON.stringify({ event: "unhandled_error", message: err.message })); res = c.json({ error: "Internal server error" }, 500); }
    applySecurityHeaders(res.headers, { isShare: c.req.path.startsWith("/c/") });
    return res;
  });

  return app;
}

const app = createApp();
export default app;
