import { formatContextMarkdown, getContext, listContexts, reconcileContexts, upsertContext } from "./contexts";
import {
  GOVERNANCE_STATUSES,
  createMemory,
  getVaultItem,
  isKind,
  isTaskStatus,
  listMemories,
  listTasks,
  listVaultItems,
  reconcileMemories,
  recordGovernanceFeedback,
  upsertTask,
  upsertVaultItem,
  type GovernanceStatus,
  type VaultEnv,
} from "./db";
import { recordMcpUsage } from "./insights";
import { parseMarkdownOutline, readMarkdownSection } from "./markdown";
import { hasScope, type AuthPrincipal } from "./platform";
import { getProjectFile, listProjects, searchProjectFiles } from "./projects";
import { VaultSecretError, assertNoSecrets } from "./redaction";

interface JsonRpcRequest { jsonrpc: "2.0"; id?: string | number | null; method: string; params?: Record<string, unknown>; }
interface JsonRpcResponse { jsonrpc: "2.0"; id: string | number | null; result?: unknown; error?: { code: number; message: string; data?: unknown }; }

const S = { type: "string" }, N = { type: "number" }, B = { type: "boolean" }, SA = { type: "array", items: S };
const E = (e: readonly string[]) => ({ type: "string", enum: [...e] });
const K3 = E(["skill", "rule", "knowledge"]), K4 = E(["skill", "rule", "knowledge", "context"]);
const TS = E(["open", "in_progress", "done", "cancelled"]), GS = E(GOVERNANCE_STATUSES), MK = E(["memory", "context"]);
const DEF_P: Record<string, unknown> = {
  limit: N, offset: N, maxBytes: N, tags: SA, append: B, force: B, verify: B,
  includeInactive: B, includeOutdated: B, includeCrossProject: B,
  importance: { type: "number", minimum: 1, maximum: 5 },
  view: E(["full", "outline", "section"]), format: E(["markdown", "json"]),
  outcome: E(["used", "rejected", "outdated"]), status: GS, kind: K3,
};
const mkProps = (keys: string, ov?: Record<string, unknown>) => {
  const out: Record<string, unknown> = {};
  for (const k of keys.split(" ")) out[k] = ov && k in ov ? ov[k] : (DEF_P[k] ?? S);
  return out;
};
const VP = "view sectionId offset maxBytes expectedSha256";
const GQ = "status includeInactive includeOutdated includeCrossProject";

const MCP_TOOLS = (
  [
    ["vault_list_items", "List items", "kind query limit"],
    ["vault_get_item", "Read item", `kind slug ${VP}`, "kind slug"],
    ["vault_get_outline", "Item outline", "kind slug project", "kind slug", { kind: K4 }],
    ["vault_get_section", "Section slice", "kind slug sectionId offset maxBytes expectedSha256", "kind slug sectionId", { kind: K4 }],
    ["vault_put_item", "Save item", "kind slug title content targetPath tags", "kind slug content"],
    ["memory_save", "Save memory", "content category tags sourceAgent importance projectSlug project status supersededBy", "content"],
    ["memory_search", "Search memories", `query limit category project projectSlug currentProject ${GQ}`],
    ["memory_reconcile", "Check conflicts", "kind content title project tags limit", "kind content", { kind: MK }],
    ["memory_feedback", "Record feedback", "kind id outcome verify supersededBy", "kind id outcome", { kind: MK }],
    ["task_log", "Upsert task", "id title status notes project tags sourceAgent", "title", { status: TS }],
    ["task_list", "List tasks", "status project query limit", "", { status: TS }],
    ["project_list", "List projects", "query limit"],
    ["project_search", "Search project", "query limit project", "query"],
    ["project_get_file", "Read file", "project path", "project path"],
    ["context_save", "Save context", "slug content title summary project tags sourceAgent append status supersededBy expectedSha256 force", "slug content"],
    ["context_list", "List contexts", `query limit project sourceAgent ${GQ}`],
    ["context_get", "Read context", `slug format ${VP} project`, "slug"],
  ] as ReadonlyArray<readonly [string, string, string, string?, Record<string, unknown>?]>
).map(([name, description, keys, req, ov]) => ({
  name,
  description,
  inputSchema: req
    ? { type: "object", required: req.split(" "), properties: mkProps(keys, ov) }
    : { type: "object", properties: mkProps(keys, ov) },
}));

const textResult = (data: unknown, isError = false) => ({
  content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }],
  isError,
});
const asStr = (v: unknown) => (typeof v === "string" ? v : undefined);
const asNum = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const asBool = (v: unknown) => (typeof v === "boolean" ? v : undefined);
const asArr = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : undefined);
const optNum = (v: unknown) => (v === undefined ? undefined : typeof v === "number" && Number.isFinite(v) ? v : Number.NaN);

const SHA_RE = /^[a-f0-9]{64}$/i;

const ctxExtra = (c: { status?: unknown; project?: unknown; scopeStatus?: unknown; canAuthorizeAction?: unknown; referenceOnly?: unknown; analogyOnly?: unknown }) =>
  ({ status: c.status, project: c.project, scopeStatus: c.scopeStatus, canAuthorizeAction: c.canAuthorizeAction, referenceOnly: c.referenceOnly, analogyOnly: c.analogyOnly });

const renderMcpView = (
  doc: { slug: string; title: string; sha256: string; version: number; content: string },
  kind: string,
  view: string,
  args: Record<string, unknown>,
  extra?: Record<string, unknown>,
) => {
  const exp = asStr(args.expectedSha256)?.trim();
  if (exp) {
    if (!SHA_RE.test(exp)) return textResult("Invalid expectedSha256", true);
    if (exp.toLowerCase() !== doc.sha256.toLowerCase()) {
      return textResult({ error: "Document changed since outline was fetched", currentSha256: doc.sha256, currentVersion: doc.version }, true);
    }
  }
  if (view === "outline") return textResult({ outline: { kind, slug: doc.slug, title: doc.title, sha256: doc.sha256, version: doc.version, ...parseMarkdownOutline(doc.content, doc.sha256), ...extra } });
  if (view === "section") {
    const sec = readMarkdownSection(doc.content, { sectionId: asStr(args.sectionId) ?? "", offset: optNum(args.offset), maxBytes: optNum(args.maxBytes) });
    return sec ? textResult({ section: { kind, slug: doc.slug, sha256: doc.sha256, version: doc.version, ...sec } }) : textResult("Section not found", true);
  }
  return textResult("Invalid view", true);
}

const READ_T = new Set("vault_list_items vault_get_item vault_get_outline vault_get_section memory_search memory_reconcile task_list context_list context_get project_list".split(" "));
const WRITE_T = new Set("vault_put_item memory_save memory_feedback task_log context_save".split(" "));
const PROJ_T = new Set(["project_search", "project_get_file"]);

const reqScopeOf = (t: string | undefined, args: Record<string, unknown>) =>
  !t ? null : READ_T.has(t) ? "read" : WRITE_T.has(t) ? "write" : PROJ_T.has(t) ? (asStr(args.project)?.trim() ? `project:${asStr(args.project)!.trim()}:read` : "read") : null;

const isToolVisible = (t: string, scopes: string[]) =>
  scopes.includes("admin") || (WRITE_T.has(t) ? hasScope(scopes, "write") : READ_T.has(t) ? hasScope(scopes, "read") : PROJ_T.has(t) && (hasScope(scopes, "read") || scopes.some((x) => x.startsWith("project:"))));

const toolMode = (t: string | undefined): "read" | "write" | null =>
  !t ? null : WRITE_T.has(t) ? "write" : READ_T.has(t) || PROJ_T.has(t) ? "read" : null;

export async function handleMcpRequest(
  env: VaultEnv,
  req: JsonRpcRequest,
  auth: AuthPrincipal = { actor: "master", scopes: ["admin"] },
  opts?: { waitUntil?: (p: Promise<unknown>) => void },
): Promise<JsonRpcResponse | null> {
  const id = req.id ?? null;
  if (req.method === "notifications/initialized") return null;
  if (req.method === "initialize") return { jsonrpc: "2.0", id, result: { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: env.VAULT_NAME || "open-agent-vault", version: "0.1.0" } } };
  if (req.method === "ping") return { jsonrpc: "2.0", id, result: {} };
  if (req.method === "tools/list") return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS.filter((t) => isToolVisible(t.name, auth.scopes)) } };
  if (req.method !== "tools/call") return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${req.method}` } };

  const name = asStr(req.params?.name), args = (req.params?.arguments ?? {}) as Record<string, unknown>;
  const ok = (res: ReturnType<typeof textResult>): JsonRpcResponse => ({ jsonrpc: "2.0", id, result: res });
  const j = (d: unknown) => ok(textResult(d)), fail = (m: unknown) => ok(textResult(m, true));
  const reqScope = reqScopeOf(name, args);
  if (reqScope && !hasScope(auth.scopes, reqScope)) return fail("Forbidden: insufficient token scope");

  const s = (k: string) => asStr(args[k]), n = (k: string) => asNum(args[k]), b = (k: string) => asBool(args[k]), a = (k: string) => asArr(args[k]);
  const gov = () => ({ query: s("query"), status: s("status"), includeInactive: b("includeInactive") ?? b("includeOutdated"), includeCrossProject: b("includeCrossProject"), limit: n("limit") });

  const run = async (): Promise<JsonRpcResponse> => {
    try {
      switch (name) {
        case "vault_list_items":
          return j({ items: await listVaultItems(env, { kind: isKind(args.kind) ? args.kind : undefined, query: s("query"), limit: n("limit") }) });
        case "vault_get_item": {
          if (!isKind(args.kind) || !s("slug")) return fail("kind and slug are required");
          const item = await getVaultItem(env, args.kind, s("slug")!);
          if (!item) return fail("Item not found");
          const v = s("view");
          return v && v !== "full" ? ok(renderMcpView(item, args.kind, v, args)) : j(item);
        }
        case "vault_get_outline":
        case "vault_get_section": {
          const rk = s("kind"), slug = s("slug"), view = name === "vault_get_outline" ? "outline" : "section";
          if (!slug || (!isKind(rk) && rk !== "context")) return fail("kind and slug are required");
          if (rk === "context") {
            const ctx = await getContext(env, slug, { project: s("project") });
            return ctx ? ok(renderMcpView(ctx, "context", view, args, ctxExtra(ctx))) : fail("Context not found");
          }
          const item = await getVaultItem(env, rk, slug);
          return item ? ok(renderMcpView(item, rk, view, args)) : fail("Item not found");
        }
        case "vault_put_item": {
          const content = s("content");
          if (!isKind(args.kind) || !s("slug") || content === undefined) return fail("kind, slug, and content are required");
          assertNoSecrets(content, false, "Upload blocked: secret patterns detected");
          return j(await upsertVaultItem(env, { kind: args.kind, slug: s("slug")!, title: s("title"), content, targetPath: s("targetPath"), tags: a("tags"), sourceDevice: "mcp", audit: { actor: auth.actor, action: "mcp.vault_put_item", resource: `${args.kind}/${args.slug}` } }));
        }
        case "memory_save": {
          const content = s("content");
          if (!content?.trim()) return fail("content is required");
          assertNoSecrets(content, false, "Save blocked: secret patterns detected");
          return j(await createMemory(env, { content, category: s("category"), tags: a("tags"), importance: n("importance"), sourceAgent: s("sourceAgent") || "mcp", projectSlug: s("projectSlug") ?? s("project"), status: args.status as GovernanceStatus | undefined, supersededBy: s("supersededBy"), audit: { actor: auth.actor, action: "mcp.memory_save", resource: "" } }));
        }
        case "memory_search":
          return j({ memories: await listMemories(env, { category: s("category"), project: s("project") ?? s("projectSlug") ?? s("currentProject"), ...gov() }) });
        case "memory_reconcile": {
          const k = s("kind"), content = s("content");
          if ((k !== "memory" && k !== "context") || !content?.trim()) return fail("kind and content are required");
          const inp = { content, title: s("title"), project: s("project") ?? s("projectSlug"), tags: a("tags"), limit: n("limit") };
          return j(k === "memory" ? await reconcileMemories(env, inp) : await reconcileContexts(env, inp));
        }
        case "memory_feedback": {
          const r = await recordGovernanceFeedback(env, { kind: args.kind, id: args.id, outcome: args.outcome, verify: args.verify, supersededBy: args.supersededBy }, { actor: auth.actor });
          return r ? j(r) : fail("Record not found");
        }
        case "task_log": {
          const title = s("title");
          if (!title?.trim()) return fail("title is required");
          assertNoSecrets([title, s("notes") ?? ""].join("\n"), false, "Save blocked: secret patterns detected");
          return j(await upsertTask(env, { id: s("id"), title, status: isTaskStatus(args.status) ? args.status : undefined, notes: s("notes"), project: s("project"), tags: a("tags"), sourceAgent: s("sourceAgent") || "mcp", audit: { actor: auth.actor, action: "mcp.task_log", resource: "" } }));
        }
        case "task_list":
          return j({ tasks: await listTasks(env, { status: isTaskStatus(args.status) ? args.status : undefined, project: s("project"), query: s("query"), limit: n("limit") }) });
        case "project_list":
          return j({ projects: await listProjects(env, { query: s("query"), limit: n("limit") }) });
        case "project_search":
          return s("query")?.trim() ? j({ files: await searchProjectFiles(env, { query: s("query")!, project: s("project"), limit: n("limit") }) }) : fail("query is required");
        case "project_get_file": {
          const project = s("project"), relPath = s("path");
          if (!project || !relPath) return fail("project and path are required");
          const file = await getProjectFile(env, project, relPath);
          return file ? j(file) : fail("Project file not found");
        }
        case "context_save": {
          const slug = s("slug"), content = s("content");
          if (!slug || !content?.trim()) return fail("slug and content are required");
          return j(await upsertContext(env, { slug, title: s("title"), summary: s("summary"), content, append: Boolean(args.append), project: s("project"), sourceAgent: s("sourceAgent") || "mcp", tags: a("tags"), status: args.status as GovernanceStatus | undefined, supersededBy: s("supersededBy"), expectedSha256: s("expectedSha256"), force: Boolean(args.force), allowSecrets: false, audit: { actor: auth.actor, action: "mcp.context_save", resource: `context/${slug}` } }));
        }
        case "context_list":
          return j({ contexts: await listContexts(env, { project: s("project"), sourceAgent: s("sourceAgent"), ...gov() }) });
        case "context_get": {
          const slug = s("slug");
          if (!slug) return fail("slug is required");
          const ctx = await getContext(env, slug, { project: s("project") });
          if (!ctx) return fail("Context not found");
          const v = s("view");
          return v && v !== "full" ? ok(renderMcpView(ctx, "context", v, args, ctxExtra(ctx))) : j(s("format") === "json" ? ctx : formatContextMarkdown(ctx));
        }
        default:
          return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name ?? "(missing)"}` } };
      }
    } catch (err) {
      if (err instanceof VaultSecretError) return fail({ error: err.message, secrets: err.secrets });
      return fail(err instanceof Error ? err.message : "Tool execution failed");
    }
  };

  const res = await run();
  const mode = toolMode(name);
  if (name && mode) {
    const p = recordMcpUsage(env, name, mode, auth.actor, Boolean((res.result as { isError?: boolean } | undefined)?.isError || res.error)).catch(() => {});
    if (opts?.waitUntil) opts.waitUntil(p);
    else await p;
  }
  return res;
}
