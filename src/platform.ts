import { sha256Hex } from "./auth";
import { upsertContext } from "./contexts";
import {
  VaultInputError,
  VaultStorageError,
  buildAuditStatement,
  clampLimit,
  normalizeSlug,
  parseTags,
  upsertVaultItem,
  type VaultEnv,
  type VaultItemKind,
  type VaultItemMeta,
} from "./db";
import { assertNoSecrets } from "./redaction";

export interface VaultVersionRecord {
  version: number;
  sha256: string;
  sizeBytes: number;
  sourceDevice: string;
  createdAt: string;
}

export interface VaultVersionWithContent extends VaultVersionRecord {
  kind: VaultItemKind;
  slug: string;
  encrypted: boolean;
  content: string;
}

export interface AuditLogRecord {
  id: string;
  actor: string;
  action: string;
  resource: string;
  detail: string;
  createdAt: string;
}

export interface ApiTokenRecord {
  id: string;
  name: string;
  scopes: string[];
  createdAt: string;
  revokedAt: string;
  lastUsedAt: string;
}

export interface AuthPrincipal {
  actor: string;
  scopes: string[];
}

interface VersionRow {
  id: string;
  kind: VaultItemKind;
  slug: string;
  version: number;
  sha256: string;
  size_bytes: number;
  r2_key: string;
  source_device: string;
  created_at: string;
}

interface AuditRow {
  id: string;
  actor: string;
  action: string;
  resource: string;
  detail: string;
  created_at: string;
}

interface TokenRow {
  id: string;
  name: string;
  token_hash: string;
  scopes: string;
  created_at: string;
  revoked_at: string;
  last_used_at: string;
}

const STATIC_SCOPES = new Set(["read", "write", "webhook", "admin"]);
const PROJECT_SCOPE_RE = /^project:[a-zA-Z0-9._-]{1,64}$/;

export function validateScopes(scopes: unknown): string[] {
  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new VaultInputError("scopes must be a non-empty array of valid scope strings");
  }
  const cleaned = new Set<string>();
  for (const s of scopes) {
    if (typeof s !== "string") throw new VaultInputError("Each scope must be a string");
    const trimmed = s.trim();
    if (!STATIC_SCOPES.has(trimmed) && !PROJECT_SCOPE_RE.test(trimmed)) {
      throw new VaultInputError(
        `Invalid scope '${trimmed}': expected read, write, webhook, admin, or project:<slug>`,
      );
    }
    cleaned.add(trimmed);
  }
  return Array.from(cleaned);
}

export function hasScope(scopes: string[], required: string): boolean {
  if (scopes.includes("admin")) return true;
  if (required === "admin") return false;
  if (required === "webhook") return scopes.includes("webhook");
  if (required === "write") return scopes.includes("write");
  if (required === "read") return scopes.includes("read") || scopes.includes("write");
  if (required.startsWith("project:")) {
    const [prefix, slug, mode] = required.split(":");
    const projectScope = `${prefix}:${slug}`;
    if (scopes.includes(projectScope)) return true;
    if (mode === "read") return scopes.includes("read") || scopes.includes("write");
    if (mode === "write") return scopes.includes("write");
    return false;
  }
  return scopes.includes(required);
}

function generateRawToken(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return "oav_" + btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function createApiToken(
  env: VaultEnv,
  input: { name: string; scopes: string[]; actor?: string },
): Promise<{ token: { id: string; name: string; scopes: string[]; createdAt: string }; rawToken: string }> {
  const name = input.name?.trim();
  if (!name || name.length > 64) {
    throw new VaultInputError("Token name is required (1-64 chars)");
  }
  const scopes = validateScopes(input.scopes);
  const id = crypto.randomUUID();
  const rawToken = generateRawToken();
  const tokenHash = await sha256Hex(rawToken);
  const now = new Date().toISOString();

  const stmts: D1PreparedStatement[] = [
    env.VAULT_DB.prepare(
      `INSERT INTO api_tokens (id, name, token_hash, scopes, created_at, revoked_at, last_used_at)
       VALUES (?, ?, ?, ?, ?, '', '')`,
    ).bind(id, name, tokenHash, JSON.stringify(scopes), now),
  ];
  if (input.actor) {
    stmts.push(
      buildAuditStatement(
        env.VAULT_DB,
        {
          actor: input.actor,
          action: "token.create",
          resource: `token/${id}`,
          detail: `name=${name}, scopes=${scopes.join(",")}`,
        },
        now,
      ),
    );
  }
  await env.VAULT_DB.batch(stmts);

  return {
    token: { id, name, scopes, createdAt: now },
    rawToken,
  };
}

export async function listApiTokens(env: VaultEnv): Promise<ApiTokenRecord[]> {
  const res = await env.VAULT_DB.prepare(
    "SELECT id, name, scopes, created_at, revoked_at, last_used_at FROM api_tokens ORDER BY created_at DESC",
  ).all<TokenRow>();

  return (res.results ?? []).map((r) => ({
    id: r.id,
    name: r.name,
    scopes: parseTags(r.scopes),
    createdAt: r.created_at,
    revokedAt: r.revoked_at ?? "",
    lastUsedAt: r.last_used_at ?? "",
  }));
}

export async function revokeApiToken(env: VaultEnv, id: string): Promise<boolean> {
  const now = new Date().toISOString();
  const res = await env.VAULT_DB.prepare(
    "UPDATE api_tokens SET revoked_at = ? WHERE id = ? AND revoked_at = ''",
  )
    .bind(now, id)
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

const LAST_USED_THROTTLE_MS = 60_000;

export async function authenticateScopedToken(
  env: VaultEnv,
  rawToken: string,
): Promise<AuthPrincipal | null> {
  const tokenHash = await sha256Hex(rawToken);
  const row = await env.VAULT_DB.prepare(
    "SELECT * FROM api_tokens WHERE token_hash = ? AND revoked_at = ''",
  )
    .bind(tokenHash)
    .first<TokenRow>();
  if (!row) return null;

  const nowMs = Date.now();
  const lastMs = row.last_used_at ? Date.parse(row.last_used_at) : 0;
  if (!lastMs || Number.isNaN(lastMs) || nowMs - lastMs >= LAST_USED_THROTTLE_MS) {
    await env.VAULT_DB.prepare("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")
      .bind(new Date(nowMs).toISOString(), row.id)
      .run();
  }

  return {
    actor: `token:${row.name}`,
    scopes: parseTags(row.scopes),
  };
}

export async function recordAudit(
  env: VaultEnv,
  input: { actor: string; action: string; resource: string; detail?: string },
): Promise<void> {
  await buildAuditStatement(env.VAULT_DB, input).run();
}

export async function listAuditLogs(
  env: VaultEnv,
  opts: { limit?: number; action?: string; actor?: string } = {},
): Promise<AuditLogRecord[]> {
  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (opts.action?.trim()) {
    clauses.push("action = ?");
    binds.push(opts.action.trim());
  }
  if (opts.actor?.trim()) {
    clauses.push("actor = ?");
    binds.push(opts.actor.trim());
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  binds.push(clampLimit(opts.limit ?? 50));

  const res = await env.VAULT_DB.prepare(
    `SELECT * FROM audit_logs ${where} ORDER BY created_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<AuditRow>();

  return (res.results ?? []).map((r) => ({
    id: r.id,
    actor: r.actor,
    action: r.action,
    resource: r.resource,
    detail: r.detail,
    createdAt: r.created_at,
  }));
}

export async function listItemVersions(
  env: VaultEnv,
  kind: VaultItemKind,
  slug: string,
): Promise<VaultVersionRecord[]> {
  const cleanSlug = normalizeSlug(slug);
  const res = await env.VAULT_DB.prepare(
    "SELECT * FROM vault_versions WHERE kind = ? AND slug = ? ORDER BY version DESC",
  )
    .bind(kind, cleanSlug)
    .all<VersionRow>();

  return (res.results ?? []).map((r) => ({
    version: Number(r.version),
    sha256: r.sha256,
    sizeBytes: Number(r.size_bytes ?? 0),
    sourceDevice: r.source_device,
    createdAt: r.created_at,
  }));
}

export async function getVaultItemVersion(
  env: VaultEnv,
  kind: VaultItemKind,
  slug: string,
  version: number,
): Promise<VaultVersionWithContent | null> {
  const cleanSlug = normalizeSlug(slug);
  if (!cleanSlug || cleanSlug.length > 256) {
    throw new VaultInputError("Invalid slug");
  }
  if (!Number.isSafeInteger(version) || version < 1 || version > 999_999_999) {
    throw new VaultInputError("Invalid version (must be a positive integer)");
  }
  const row = await env.VAULT_DB.prepare(
    "SELECT * FROM vault_versions WHERE kind = ? AND slug = ? AND version = ?",
  )
    .bind(kind, cleanSlug, version)
    .first<VersionRow>();
  if (!row) return null;

  if (
    !row.r2_key.startsWith("versions/") ||
    row.r2_key.includes("..") ||
    row.r2_key.includes("\0")
  ) {
    throw new VaultStorageError(
      `Invalid version blob key for ${kind}/${cleanSlug} v${version}`,
    );
  }
  const obj = await env.VAULT_BUCKET.get(row.r2_key);
  if (!obj) {
    throw new VaultStorageError(
      `Missing version blob in R2 for ${kind}/${cleanSlug} v${version} (${row.r2_key})`,
    );
  }
  const content = await obj.text();
  return {
    kind: row.kind,
    slug: row.slug,
    version: Number(row.version),
    sha256: row.sha256,
    sizeBytes: Number(row.size_bytes ?? 0),
    sourceDevice: row.source_device,
    createdAt: row.created_at,
    encrypted: content.startsWith("oav-e2ee-v1:"),
    content,
  };
}

export async function revertItemToVersion(
  env: VaultEnv,
  kind: VaultItemKind,
  slug: string,
  version: number,
  actor: string,
): Promise<{ item: VaultItemMeta; revertedFromVersion: number } | null> {
  const cleanSlug = normalizeSlug(slug);
  const row = await env.VAULT_DB.prepare(
    "SELECT * FROM vault_versions WHERE kind = ? AND slug = ? AND version = ?",
  )
    .bind(kind, cleanSlug, version)
    .first<VersionRow>();
  if (!row) return null;

  if (
    !row.r2_key.startsWith("versions/") ||
    row.r2_key.includes("..") ||
    row.r2_key.includes("\0")
  ) {
    throw new VaultStorageError(
      `Invalid version blob key for ${kind}/${cleanSlug} v${version}`,
    );
  }
  const obj = await env.VAULT_BUCKET.get(row.r2_key);
  if (!obj) {
    throw new VaultStorageError(
      `Missing version blob in R2 for ${kind}/${cleanSlug} v${version} (${row.r2_key})`,
    );
  }
  const content = await obj.text();
  const saved = await upsertVaultItem(env, {
    kind,
    slug: cleanSlug,
    content,
    sourceDevice: actor,
    force: true,
    audit: {
      actor,
      action: "version.revert",
      resource: `${kind}/${cleanSlug}`,
      detail: `revertedFrom=v${version}`,
    },
  });

  return { item: saved.item, revertedFromVersion: version };
}

export interface WebhookResult {
  challenge?: string;
  ok?: true;
  kind?: "memory" | "context" | "task";
  record?: unknown;
}

export async function handleWebhookIngress(
  env: VaultEnv,
  payload: Record<string, unknown>,
  actor: string,
): Promise<WebhookResult> {
  // 1. Feishu / Lark URL verification challenge
  if (payload.type === "url_verification" && typeof payload.challenge === "string") {
    return { challenge: payload.challenge };
  }

  let text = "";
  let kind: "memory" | "context" | "task" = "memory";
  let category = "inbox";
  let title = "";
  let project = "";
  let slug = "";
  let sourceAgent = "webhook";

  // 2. Telegram Bot webhook payload
  const tgMsg = payload.message as Record<string, unknown> | undefined;
  if (tgMsg && typeof tgMsg.text === "string") {
    text = tgMsg.text.trim();
    const from = tgMsg.from as Record<string, unknown> | undefined;
    const uname = typeof from?.username === "string" ? from.username : "bot";
    sourceAgent = `telegram:${uname}`;
  } else if (payload.event && typeof payload.event === "object") {
    // 3. Feishu / Lark event v2 payload
    const ev = payload.event as Record<string, unknown>;
    const msg = ev.message as Record<string, unknown> | undefined;
    const rawContent = typeof msg?.content === "string" ? msg.content : "";
    try {
      const parsed = JSON.parse(rawContent) as Record<string, unknown>;
      text = typeof parsed.text === "string" ? parsed.text.trim() : rawContent.trim();
    } catch {
      text = rawContent.trim();
    }
    sourceAgent = "feishu";
  } else if (typeof payload.text === "string") {
    // 4. Generic / iOS Shortcuts payload
    text = payload.text.trim();
    if (payload.kind === "context" || payload.kind === "task" || payload.kind === "memory") {
      kind = payload.kind;
    }
    if (typeof payload.category === "string" && payload.category.trim()) category = payload.category.trim();
    if (typeof payload.title === "string") title = payload.title.trim();
    if (typeof payload.project === "string") project = payload.project.trim();
    if (typeof payload.slug === "string") slug = payload.slug.trim();
    sourceAgent = "ios-shortcut";
  }

  if (!text) {
    throw new VaultInputError("Webhook payload requires text content");
  }

  assertNoSecrets([title, text].join("\n"), false, "Ingress blocked: secret patterns detected");

  const now = new Date().toISOString();
  const detail = `source=${sourceAgent}, kind=${kind}`;
  let record: unknown;

  if (kind === "context") {
    const ctxSlug = slug || `inbox-${Date.now()}`;
    const res = await upsertContext(env, {
      slug: ctxSlug,
      title: title || ctxSlug,
      project,
      sourceAgent,
      content: text,
      append: Boolean(slug),
      allowSecrets: false,
    });
    record = "context" in res ? res.context : res;
    await recordAudit(env, {
      actor,
      action: "webhook.ingress",
      resource: `context/${ctxSlug}`,
      detail,
    });
  } else if (kind === "task") {
    const id = crypto.randomUUID();
    const taskTitle = (title || text.slice(0, 120)).trim();
    const notes = title ? text : "";
    await env.VAULT_DB.batch([
      env.VAULT_DB.prepare(
        `INSERT INTO tasks (id, title, status, notes, project, tags, source_agent, updated_at, created_at)
         VALUES (?, ?, 'open', ?, ?, '[]', ?, ?, ?)`,
      ).bind(id, taskTitle, notes, project, sourceAgent, now, now),
      buildAuditStatement(
        env.VAULT_DB,
        { actor, action: "webhook.ingress", resource: `task/${id}`, detail },
        now,
      ),
    ]);
    record = {
      id,
      title: taskTitle,
      status: "open",
      notes,
      project,
      tags: [],
      sourceAgent,
      updatedAt: now,
      createdAt: now,
    };
  } else {
    const id = crypto.randomUUID();
    const tags = project ? [project] : [];
    await env.VAULT_DB.batch([
      env.VAULT_DB.prepare(
        `INSERT INTO memories (id, category, content, tags, source_agent, importance, updated_at, created_at)
         VALUES (?, ?, ?, ?, ?, 3, ?, ?)`,
      ).bind(id, category, text, JSON.stringify(tags), sourceAgent, now, now),
      buildAuditStatement(
        env.VAULT_DB,
        { actor, action: "webhook.ingress", resource: `memory/${id}`, detail },
        now,
      ),
    ]);
    record = {
      id,
      category,
      content: text,
      tags,
      sourceAgent,
      importance: 3,
      updatedAt: now,
      createdAt: now,
    };
  }

  return { ok: true, kind, record };
}
