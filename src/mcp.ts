import {
  createMemory,
  getVaultItem,
  listMemories,
  listTasks,
  listVaultItems,
  upsertTask,
  upsertVaultItem,
  type TaskStatus,
  type VaultEnv,
  type VaultItemKind,
} from "./db";
import { scanForSecrets } from "./redaction";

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

function isKind(value: unknown): value is VaultItemKind {
  return value === "skill" || value === "rule" || value === "knowledge";
}

function isTaskStatus(value: unknown): value is TaskStatus {
  return value === "open" || value === "in_progress" || value === "done" || value === "cancelled";
}

export async function handleMcpRequest(
  env: VaultEnv,
  req: JsonRpcRequest,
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
    return { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } };
  }

  if (req.method === "tools/call") {
    const toolName = asString(req.params?.name);
    const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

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
          const secrets = scanForSecrets(content);
          if (secrets.length > 0) {
            return {
              jsonrpc: "2.0",
              id,
              result: textResult({ error: "Upload blocked: secret patterns detected", secrets }, true),
            };
          }
          const saved = await upsertVaultItem(env, {
            kind: args.kind,
            slug: args.slug as string,
            title: asString(args.title),
            content,
            targetPath: asString(args.targetPath),
            tags: asStringArray(args.tags),
            sourceDevice: "mcp",
          });
          return { jsonrpc: "2.0", id, result: textResult(saved) };
        }

        case "memory_save": {
          const content = asString(args.content);
          if (!content?.trim()) {
            return { jsonrpc: "2.0", id, result: textResult("content is required", true) };
          }
          const secrets = scanForSecrets(content);
          if (secrets.length > 0) {
            return {
              jsonrpc: "2.0",
              id,
              result: textResult({ error: "Save blocked: secret patterns detected", secrets }, true),
            };
          }
          const memory = await createMemory(env, {
            content,
            category: asString(args.category),
            tags: asStringArray(args.tags),
            importance: asNumber(args.importance),
            sourceAgent: asString(args.sourceAgent) || "mcp",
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
          const secrets = scanForSecrets([title, notes ?? ""].join("\n"));
          if (secrets.length > 0) {
            return {
              jsonrpc: "2.0",
              id,
              result: textResult({ error: "Save blocked: secret patterns detected", secrets }, true),
            };
          }
          const task = await upsertTask(env, {
            id: asString(args.id),
            title,
            status: isTaskStatus(args.status) ? args.status : undefined,
            notes,
            project: asString(args.project),
            tags: asStringArray(args.tags),
            sourceAgent: asString(args.sourceAgent) || "mcp",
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

        default:
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown tool: ${toolName ?? "(missing)"}` },
          };
      }
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: textResult(err instanceof Error ? err.message : "Tool execution failed", true),
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${req.method}` },
  };
}
