import {
  formatContextMarkdown,
  getContext,
  listContexts,
  upsertContext,
} from "./contexts";
import {
  createMemory,
  getVaultItem,
  isKind,
  isTaskStatus,
  listMemories,
  listTasks,
  listVaultItems,
  upsertTask,
  upsertVaultItem,
  type VaultEnv,
} from "./db";
import { recordMcpUsage } from "./insights";
import { hasScope, type AuthPrincipal } from "./platform";
import { getProjectFile, listProjects, searchProjectFiles } from "./projects";
import { VaultSecretError, assertNoSecrets } from "./redaction";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

const MCP_TOOLS = [
  {
    name: "vault_list_items",
    description: "List synced skills, rules (AGENTS.md/CLAUDE.md), or knowledge documents from the cloud vault.",
    inputSchema: {
      type: "object",
      properties: {
        kind: { type: "string", enum: ["skill", "rule", "knowledge"] },
        query: { type: "string", description: "Optional keyword filter" },
        limit: { type: "number", description: "Max items to return (default 50)" },
      },
    },
  },
  {
    name: "vault_get_item",
    description: "Read the full content of a synced skill, rule, or knowledge document.",
    inputSchema: {
      type: "object",
      required: ["kind", "slug"],
      properties: {
        kind: { type: "string", enum: ["skill", "rule", "knowledge"] },
        slug: { type: "string" },
      },
    },
  },
  {
    name: "vault_put_item",
    description: "Save or update a skill, rule, or knowledge document in the cloud vault (blocks raw secrets).",
    inputSchema: {
      type: "object",
      required: ["kind", "slug", "content"],
      properties: {
        kind: { type: "string", enum: ["skill", "rule", "knowledge"] },
        slug: { type: "string" },
        title: { type: "string" },
        content: { type: "string" },
        targetPath: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
      },
    },
  },
  {
    name: "memory_save",
    description: "Save a durable user habit, coding preference, or architectural decision to cloud memory.",
    inputSchema: {
      type: "object",
      required: ["content"],
      properties: {
        content: { type: "string" },
        category: { type: "string", description: "e.g. habit, preference, decision, workflow" },
        tags: { type: "array", items: { type: "string" } },
        importance: { type: "number", minimum: 1, maximum: 5 },
        sourceAgent: { type: "string" },
      },
    },
  },
  {
    name: "memory_search",
    description: "Search synced user habits, preferences, and long-term memories.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        category: { type: "string" },
        limit: { type: "number" },
      },
    },
  },
  {
    name: "task_log",
    description: "Create or update a cloud-synced task record or retrospective.",
    inputSchema: {
      type: "object",
      required: ["title"],
      properties: {
        id: { type: "string", description: "Provide existing task ID to update" },
        title: { type: "string" },
        status: { type: "string", enum: ["open", "in_progress", "done", "cancelled"] },
        notes: { type: "string" },
        project: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
        sourceAgent: { type: "string" },
      },
    },
  },
  {
    name: "task_list",
    description: "List synced task records filtered by status, project, or keyword.",
    inputSchema: {
      type: "object",
      properties: {
        status: { type: "string", enum: ["open", "in_progress", "done", "cancelled"] },
        project: { type: "string" },
        query: { type: "string" },
        limit: { type: "number" },
      },
    },
  },
  {
    name: "project_list",
    description: "List cloud-archived local projects with file counts and metadata.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Optional keyword filter on slug, name, or description" },
        limit: { type: "number" },
      },
    },
  },
  {
    name: "project_search",
    description: "Search indexed files, symbols, and previews across cloud-archived projects.",
    inputSchema: {
      type: "object",
      required: ["query"],
      properties: {
        query: { type: "string", description: "Symbol name, file path, or keyword" },
        project: { type: "string", description: "Optional project slug filter" },
        limit: { type: "number" },
      },
    },
  },
  {
    name: "project_get_file",
    description: "Directly recall the full source content of a file from a cloud-archived project.",
    inputSchema: {
      type: "object",
      required: ["project", "path"],
      properties: {
        project: { type: "string", description: "Project slug" },
        path: { type: "string", description: "Relative file path inside the project" },
      },
    },
  },
  {
    name: "context_save",
    description: "Save, update, or append a universal AI working context or conversation handoff (blocks raw secrets).",
    inputSchema: {
      type: "object",
      required: ["slug", "content"],
      properties: {
        slug: { type: "string", description: "Context identifier (e.g. oav-architecture-handoff)" },
        content: { type: "string", description: "Context body in Markdown or plain text" },
        title: { type: "string" },
        summary: { type: "string" },
        project: { type: "string" },
        sourceAgent: { type: "string" },
        tags: { type: "array", items: { type: "string" } },
        append: { type: "boolean", description: "Append to existing context instead of replacing" },
      },
    },
  },
  {
    name: "context_list",
    description: "List or search saved universal AI contexts across projects and agents.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        project: { type: "string" },
        sourceAgent: { type: "string" },
        limit: { type: "number" },
      },
    },
  },
  {
    name: "context_get",
    description: "Recall a saved universal AI context as ready-to-use Markdown (default) or JSON.",
    inputSchema: {
      type: "object",
      required: ["slug"],
      properties: {
        slug: { type: "string" },
        format: { type: "string", enum: ["markdown", "json"] },
      },
    },
  },
] as const;

function textResult(data: unknown, isError = false) {
  return {
    content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }],
    isError,
  };
}

function asString(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined;
}

function asNumber(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) ? value : undefined;
}

function asStringArray(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  return value.filter((x): x is string => typeof x === "string");
}

const MCP_READ_TOOLS = new Set([
  "vault_list_items",
  "vault_get_item",
  "memory_search",
  "task_list",
  "context_list",
  "context_get",
  "project_list",
]);
const MCP_WRITE_TOOLS = new Set([
  "vault_put_item",
  "memory_save",
  "task_log",
  "context_save",
]);

function requiredMcpScope(toolName: string | undefined, args: Record<string, unknown>): string | null {
  if (!toolName) return null;
  if (MCP_READ_TOOLS.has(toolName)) return "read";
  if (MCP_WRITE_TOOLS.has(toolName)) return "write";
  if (toolName === "project_search" || toolName === "project_get_file") {
    const project = asString(args.project)?.trim();
    return project ? `project:${project}:read` : "read";
  }
  return null;
}

function isToolVisible(toolName: string, scopes: string[]): boolean {
  if (scopes.includes("admin")) return true;
  if (MCP_WRITE_TOOLS.has(toolName)) return hasScope(scopes, "write");
  if (MCP_READ_TOOLS.has(toolName)) return hasScope(scopes, "read");
  if (toolName === "project_search" || toolName === "project_get_file") {
    return hasScope(scopes, "read") || scopes.some((s) => s.startsWith("project:"));
  }
  return false;
}

function getMcpToolMode(toolName: string | undefined): "read" | "write" | null {
  if (!toolName) return null;
  if (MCP_WRITE_TOOLS.has(toolName)) return "write";
  if (MCP_READ_TOOLS.has(toolName) || toolName === "project_search" || toolName === "project_get_file") {
    return "read";
  }
  return null;
}

export async function handleMcpRequest(
  env: VaultEnv,
  req: JsonRpcRequest,
  auth: AuthPrincipal = { actor: "master", scopes: ["admin"] },
  opts?: { waitUntil?: (p: Promise<unknown>) => void },
): Promise<JsonRpcResponse | null> {
  const id = req.id ?? null;

  if (req.method === "notifications/initialized") {
    return null;
  }

  if (req.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: {
          name: env.VAULT_NAME || "open-agent-vault",
          version: "0.1.0",
        },
      },
    };
  }

  if (req.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (req.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS.filter((t) => isToolVisible(t.name, auth.scopes)) },
    };
  }

  if (req.method === "tools/call") {
    const toolName = asString(req.params?.name);
    const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

    const reqScope = requiredMcpScope(toolName, args);
    if (reqScope && !hasScope(auth.scopes, reqScope)) {
      return {
        jsonrpc: "2.0",
        id,
        result: textResult("Forbidden: insufficient token scope", true),
      };
    }

    const toolMode = getMcpToolMode(toolName);
    const finish = async (res: JsonRpcResponse): Promise<JsonRpcResponse> => {
      if (toolName && toolMode) {
        const isError = Boolean(
          (res.result as { isError?: boolean } | undefined)?.isError || res.error,
        );
        const p = recordMcpUsage(env, toolName, toolMode, auth.actor, isError).catch(() => {});
        if (opts?.waitUntil) {
          opts.waitUntil(p);
        } else {
          await p;
        }
      }
      return res;
    };

    const runTool = async (): Promise<JsonRpcResponse> => {
      try {
        switch (toolName) {
          case "vault_list_items": {
            const items = await listVaultItems(env, {
              kind: isKind(args.kind) ? args.kind : undefined,
              query: asString(args.query),
              limit: asNumber(args.limit),
            });
            return { jsonrpc: "2.0", id, result: textResult({ items }) };
          }

          case "vault_get_item": {
            if (!isKind(args.kind) || !asString(args.slug)) {
              return { jsonrpc: "2.0", id, result: textResult("kind and slug are required", true) };
            }
            const item = await getVaultItem(env, args.kind, args.slug as string);
            if (!item) {
              return { jsonrpc: "2.0", id, result: textResult("Item not found", true) };
            }
            return { jsonrpc: "2.0", id, result: textResult(item) };
          }

          case "vault_put_item": {
            const content = asString(args.content);
            if (!isKind(args.kind) || !asString(args.slug) || content === undefined) {
              return {
                jsonrpc: "2.0",
                id,
                result: textResult("kind, slug, and content are required", true),
              };
            }
            assertNoSecrets(content, false, "Upload blocked: secret patterns detected");
            const saved = await upsertVaultItem(env, {
              kind: args.kind,
              slug: args.slug as string,
              title: asString(args.title),
              content,
              targetPath: asString(args.targetPath),
              tags: asStringArray(args.tags),
              sourceDevice: "mcp",
              audit: {
                actor: auth.actor,
                action: "mcp.vault_put_item",
                resource: `${args.kind}/${args.slug}`,
              },
            });
            return { jsonrpc: "2.0", id, result: textResult(saved) };
          }

          case "memory_save": {
            const content = asString(args.content);
            if (!content?.trim()) {
              return { jsonrpc: "2.0", id, result: textResult("content is required", true) };
            }
            assertNoSecrets(content, false, "Save blocked: secret patterns detected");
            const memory = await createMemory(env, {
              content,
              category: asString(args.category),
              tags: asStringArray(args.tags),
              importance: asNumber(args.importance),
              sourceAgent: asString(args.sourceAgent) || "mcp",
              audit: { actor: auth.actor, action: "mcp.memory_save", resource: "" },
            });
            return { jsonrpc: "2.0", id, result: textResult(memory) };
          }

          case "memory_search": {
            const memories = await listMemories(env, {
              category: asString(args.category),
              query: asString(args.query),
              limit: asNumber(args.limit),
            });
            return { jsonrpc: "2.0", id, result: textResult({ memories }) };
          }

          case "task_log": {
            const title = asString(args.title);
            if (!title?.trim()) {
              return { jsonrpc: "2.0", id, result: textResult("title is required", true) };
            }
            const notes = asString(args.notes);
            assertNoSecrets([title, notes ?? ""].join("\n"), false, "Save blocked: secret patterns detected");
            const task = await upsertTask(env, {
              id: asString(args.id),
              title,
              status: isTaskStatus(args.status) ? args.status : undefined,
              notes,
              project: asString(args.project),
              tags: asStringArray(args.tags),
              sourceAgent: asString(args.sourceAgent) || "mcp",
              audit: { actor: auth.actor, action: "mcp.task_log", resource: "" },
            });
            return { jsonrpc: "2.0", id, result: textResult(task) };
          }

          case "task_list": {
            const tasks = await listTasks(env, {
              status: isTaskStatus(args.status) ? args.status : undefined,
              project: asString(args.project),
              query: asString(args.query),
              limit: asNumber(args.limit),
            });
            return { jsonrpc: "2.0", id, result: textResult({ tasks }) };
          }

          case "project_list": {
            const projects = await listProjects(env, {
              query: asString(args.query),
              limit: asNumber(args.limit),
            });
            return { jsonrpc: "2.0", id, result: textResult({ projects }) };
          }

          case "project_search": {
            const query = asString(args.query);
            if (!query?.trim()) {
              return { jsonrpc: "2.0", id, result: textResult("query is required", true) };
            }
            const files = await searchProjectFiles(env, {
              query,
              project: asString(args.project),
              limit: asNumber(args.limit),
            });
            return { jsonrpc: "2.0", id, result: textResult({ files }) };
          }

          case "project_get_file": {
            const project = asString(args.project);
            const relPath = asString(args.path);
            if (!project || !relPath) {
              return { jsonrpc: "2.0", id, result: textResult("project and path are required", true) };
            }
            const file = await getProjectFile(env, project, relPath);
            if (!file) {
              return { jsonrpc: "2.0", id, result: textResult("Project file not found", true) };
            }
            return { jsonrpc: "2.0", id, result: textResult(file) };
          }

          case "context_save": {
            const slug = asString(args.slug);
            const content = asString(args.content);
            if (!slug || !content?.trim()) {
              return { jsonrpc: "2.0", id, result: textResult("slug and content are required", true) };
            }
            const saved = await upsertContext(env, {
              slug,
              title: asString(args.title),
              summary: asString(args.summary),
              content,
              append: Boolean(args.append),
              project: asString(args.project),
              sourceAgent: asString(args.sourceAgent) || "mcp",
              tags: asStringArray(args.tags),
              allowSecrets: false,
              audit: { actor: auth.actor, action: "mcp.context_save", resource: `context/${slug}` },
            });
            return { jsonrpc: "2.0", id, result: textResult(saved) };
          }

          case "context_list": {
            const contexts = await listContexts(env, {
              query: asString(args.query),
              project: asString(args.project),
              sourceAgent: asString(args.sourceAgent),
              limit: asNumber(args.limit),
            });
            return { jsonrpc: "2.0", id, result: textResult({ contexts }) };
          }

          case "context_get": {
            const slug = asString(args.slug);
            if (!slug) {
              return { jsonrpc: "2.0", id, result: textResult("slug is required", true) };
            }
            const ctx = await getContext(env, slug);
            if (!ctx) {
              return { jsonrpc: "2.0", id, result: textResult("Context not found", true) };
            }
            const fmt = asString(args.format) === "json" ? "json" : "markdown";
            return {
              jsonrpc: "2.0",
              id,
              result: textResult(fmt === "json" ? ctx : formatContextMarkdown(ctx)),
            };
          }

          default:
            return {
              jsonrpc: "2.0",
              id,
              error: { code: -32601, message: `Unknown tool: ${toolName ?? "(missing)"}` },
            };
        }
      } catch (err) {
        if (err instanceof VaultSecretError) {
          return {
            jsonrpc: "2.0",
            id,
            result: textResult({ error: err.message, secrets: err.secrets }, true),
          };
        }
        return {
          jsonrpc: "2.0",
          id,
          result: textResult(err instanceof Error ? err.message : "Tool execution failed", true),
        };
      }
    };

    return finish(await runTool());
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}
