import { sha256Hex } from "./auth";
import {
  VaultInputError,
  VaultStorageError,
  buildAuditStatement,
  clampLimit,
  isFtsAvailable,
  markFtsUnavailable,
  parseTags,
  type AuditInput,
  type VaultEnv,
} from "./db";
import { assertNoSecrets } from "./redaction";
import {
  applyOptionalAiRerank,
  buildMultiTermLikeClause,
  hybridCandidateLimit,
  planHybridSearch,
  rankHybridCandidates,
} from "./search";

export interface ContextMeta {
  id: string;
  slug: string;
  title: string;
  summary: string;
  project: string;
  sourceAgent: string;
  tags: string[];
  sha256: string;
  sizeBytes: number;
  r2Key: string;
  preview: string;
  version: number;
  shared: boolean;
  updatedAt: string;
  createdAt: string;
}

export interface ContextWithContent extends ContextMeta {
  content: string;
}

interface ContextRow {
  id: string;
  slug: string;
  title: string;
  summary: string;
  project: string;
  source_agent: string;
  tags: string;
  sha256: string;
  size_bytes: number;
  r2_key: string;
  preview: string;
  version: number;
  share_token_hash: string;
  updated_at: string;
  created_at: string;
}

const VALID_CONTEXT_SLUG = /^[a-zA-Z0-9._-]{1,64}$/;
const VALID_SHARE_TOKEN = /^[A-Za-z0-9_-]{24,128}$/;
const textEncoder = new TextEncoder();

export function validateContextSlug(raw: string | undefined): string {
  const slug = raw?.trim() ?? "";
  if (!slug || slug === "." || slug === ".." || !VALID_CONTEXT_SLUG.test(slug)) {
    throw new VaultInputError(
      "Invalid context slug: must match /^[a-zA-Z0-9._-]{1,64}$/",
    );
  }
  return slug;
}

export function isValidShareToken(token: string | undefined): token is string {
  return typeof token === "string" && VALID_SHARE_TOKEN.test(token);
}

function mapContextRow(row: ContextRow): ContextMeta {
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    summary: row.summary ?? "",
    project: row.project ?? "",
    sourceAgent: row.source_agent ?? "",
    tags: parseTags(row.tags),
    sha256: row.sha256,
    sizeBytes: Number(row.size_bytes ?? 0),
    r2Key: row.r2_key,
    preview: row.preview ?? "",
    version: Number(row.version ?? 1),
    shared: Boolean(row.share_token_hash),
    updatedAt: row.updated_at,
    createdAt: row.created_at,
  };
}

function yamlValue(val: string): string {
  return JSON.stringify(val);
}

/**
 * Formats a context as an AI-agnostic Markdown handoff document with YAML frontmatter,
 * readable immediately by any AI (Claude, ChatGPT, Gemini, Codex, DeepSeek, Antigravity, Cursor).
 */
export function formatContextMarkdown(ctx: ContextWithContent): string {
  const lines = [
    "---",
    `slug: ${yamlValue(ctx.slug)}`,
    `title: ${yamlValue(ctx.title)}`,
    `project: ${yamlValue(ctx.project)}`,
    `source_agent: ${yamlValue(ctx.sourceAgent)}`,
    `version: ${ctx.version}`,
    `updated_at: ${yamlValue(ctx.updatedAt)}`,
    `tags: ${JSON.stringify(ctx.tags)}`,
    "---",
    "",
    `# ${ctx.title}`,
  ];
  if (ctx.summary.trim()) {
    lines.push("", "## Summary", "", ctx.summary.trim());
  }
  lines.push("", "## Context", "", ctx.content);
  return lines.join("\n") + "\n";
}

async function readContextBlob(env: VaultEnv, row: ContextRow): Promise<ContextWithContent> {
  const obj = await env.VAULT_BUCKET.get(row.r2_key);
  if (!obj) {
    throw new VaultStorageError(
      `Missing blob in R2 for context ${row.slug} (${row.r2_key})`,
    );
  }
  return { ...mapContextRow(row), content: await obj.text() };
}

export async function listContexts(
  env: VaultEnv,
  opts: { query?: string; project?: string; sourceAgent?: string; limit?: number } = {},
): Promise<ContextMeta[]> {
  const limit = clampLimit(opts.limit);

  if (!opts.query?.trim()) {
    const clauses: string[] = [];
    const binds: unknown[] = [];
    if (opts.project?.trim()) {
      clauses.push("project = ?");
      binds.push(opts.project.trim());
    }
    if (opts.sourceAgent?.trim()) {
      clauses.push("source_agent = ?");
      binds.push(opts.sourceAgent.trim());
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    binds.push(limit);
    const res = await env.VAULT_DB.prepare(
      `SELECT * FROM contexts ${where} ORDER BY updated_at DESC LIMIT ?`,
    )
      .bind(...binds)
      .all<ContextRow>();
    return (res.results ?? []).map(mapContextRow);
  }

  // contexts searches 5 text columns: K <= 7 keeps SQL binds <= 35 + 3 = 38 <= 40
  const plan = planHybridSearch(opts.query, 7);
  const candidateLimit = hybridCandidateLimit(limit);
  const rankContexts = async (rows: ContextRow[], fromFts: boolean): Promise<ContextMeta[]> => {
    const mapped = rows.map(mapContextRow);
    const scored = rankHybridCandidates(
      plan,
      mapped.map((x, idx) => ({
        item: x,
        primary: `${x.slug} ${x.title}`,
        mid: `${x.summary} ${x.tags.join(" ")}`,
        body: x.preview,
        updatedAt: x.updatedAt,
        stableKey: x.slug,
        ftsRankIndex: fromFts ? idx : undefined,
      })),
    );
    return applyOptionalAiRerank(env, plan.raw, scored, limit);
  };

  if (!plan.preferLike && plan.ftsQuery && isFtsAvailable(env.VAULT_DB)) {
    try {
      const extra: string[] = [];
      const binds: unknown[] = [plan.ftsQuery];
      if (opts.project?.trim()) {
        extra.push("AND c.project = ?");
        binds.push(opts.project.trim());
      }
      if (opts.sourceAgent?.trim()) {
        extra.push("AND c.source_agent = ?");
        binds.push(opts.sourceAgent.trim());
      }
      binds.push(candidateLimit);
      const ftsRes = await env.VAULT_DB.prepare(
        `SELECT c.* FROM contexts c
         JOIN contexts_fts f ON f.ctx_id = c.id
         WHERE contexts_fts MATCH ? ${extra.join(" ")}
         ORDER BY bm25(contexts_fts) LIMIT ?`,
      )
        .bind(...binds)
        .all<ContextRow>();
      if (ftsRes.results && ftsRes.results.length > 0) {
        const ranked = await rankContexts(ftsRes.results, true);
        if (ranked.length > 0) return ranked;
      }
    } catch {
      markFtsUnavailable(env.VAULT_DB);
    }
  }

  const clauses: string[] = [];
  const binds: unknown[] = [];
  if (opts.project?.trim()) {
    clauses.push("project = ?");
    binds.push(opts.project.trim());
  }
  if (opts.sourceAgent?.trim()) {
    clauses.push("source_agent = ?");
    binds.push(opts.sourceAgent.trim());
  }
  const like = buildMultiTermLikeClause(
    ["slug", "title", "summary", "preview", "tags"],
    plan.likeTerms,
  );
  clauses.push(like.sql);
  binds.push(...like.binds, candidateLimit);

  const res = await env.VAULT_DB.prepare(
    `SELECT * FROM contexts WHERE ${clauses.join(" AND ")} ORDER BY updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<ContextRow>();

  return rankContexts(res.results ?? [], false);
}

export async function getContext(
  env: VaultEnv,
  rawSlug: string,
): Promise<ContextWithContent | null> {
  const slug = validateContextSlug(rawSlug);
  const row = await env.VAULT_DB.prepare("SELECT * FROM contexts WHERE slug = ?")
    .bind(slug)
    .first<ContextRow>();
  return row ? readContextBlob(env, row) : null;
}

export async function upsertContext(
  env: VaultEnv,
  input: {
    slug: string;
    title?: string;
    summary?: string;
    content: string;
    append?: boolean;
    project?: string;
    sourceAgent?: string;
    tags?: string[];
    expectedSha256?: string;
    force?: boolean;
    allowSecrets?: boolean;
    audit?: AuditInput;
  },
): Promise<
  | { conflict: true; item: ContextMeta }
  | { conflict?: false; context: ContextWithContent; unchanged: boolean }
> {
  const slug = validateContextSlug(input.slug);
  if (typeof input.content !== "string" || !input.content.trim()) {
    throw new VaultInputError("content (non-empty string) is required");
  }

  assertNoSecrets(
    [input.title ?? "", input.summary ?? "", input.content].join("\n"),
    Boolean(input.allowSecrets),
    "Save blocked: secret patterns detected",
  );

  const now = new Date().toISOString();
  const existing = await env.VAULT_DB.prepare("SELECT * FROM contexts WHERE slug = ?")
    .bind(slug)
    .first<ContextRow>();

  const sourceAgent = input.sourceAgent?.trim() || existing?.source_agent || "manual";
  let finalContent = input.content;

  if (input.append && existing) {
    const prev = await readContextBlob(env, existing);
    finalContent = `${prev.content}\n\n---\n<!-- appended ${now} by ${sourceAgent} -->\n\n${input.content}`;
  }

  const digest = await sha256Hex(finalContent);

  if (
    existing &&
    !input.force &&
    input.expectedSha256 !== undefined &&
    existing.sha256 !== input.expectedSha256 &&
    existing.sha256 !== digest
  ) {
    return { conflict: true, item: mapContextRow(existing) };
  }

  const title = input.title?.trim() || existing?.title || slug;
  const summary = input.summary !== undefined ? input.summary.trim() : (existing?.summary ?? "");
  const project = input.project !== undefined ? input.project.trim() : (existing?.project ?? "");
  const tags = input.tags ?? (existing ? parseTags(existing.tags) : []);
  const tagsJson = JSON.stringify(tags);
  const r2Key = `contexts/${slug}.md`;
  const sizeBytes = textEncoder.encode(finalContent).byteLength;
  const preview = finalContent.slice(0, 600);

  if (
    existing &&
    existing.sha256 === digest &&
    existing.title === title &&
    existing.summary === summary &&
    existing.project === project &&
    existing.tags === tagsJson
  ) {
    return {
      context: { ...mapContextRow(existing), content: finalContent },
      unchanged: true,
    };
  }

  await env.VAULT_BUCKET.put(r2Key, finalContent, {
    httpMetadata: { contentType: "text/markdown; charset=utf-8" },
    customMetadata: { slug, sha256: digest },
  });

  const id = existing?.id ?? crypto.randomUUID();
  const version = existing ? existing.version + 1 : 1;
  const createdAt = existing?.created_at ?? now;
  const shareTokenHash = existing?.share_token_hash ?? "";

  const writeStmt = existing
    ? env.VAULT_DB.prepare(
        `UPDATE contexts
         SET title = ?, summary = ?, project = ?, source_agent = ?, tags = ?, sha256 = ?,
             size_bytes = ?, r2_key = ?, preview = ?, version = ?, updated_at = ?
         WHERE id = ?`,
      ).bind(
        title,
        summary,
        project,
        sourceAgent,
        tagsJson,
        digest,
        sizeBytes,
        r2Key,
        preview,
        version,
        now,
        id,
      )
    : env.VAULT_DB.prepare(
        `INSERT INTO contexts (
          id, slug, title, summary, project, source_agent, tags, sha256, size_bytes,
          r2_key, preview, version, share_token_hash, updated_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, '', ?, ?)`,
      ).bind(
        id,
        slug,
        title,
        summary,
        project,
        sourceAgent,
        tagsJson,
        digest,
        sizeBytes,
        r2Key,
        preview,
        now,
        createdAt,
      );

  if (input.audit) {
    await env.VAULT_DB.batch([
      writeStmt,
      buildAuditStatement(
        env.VAULT_DB,
        { ...input.audit, detail: input.audit.detail ?? `v${version}` },
        now,
      ),
    ]);
  } else {
    await writeStmt.run();
  }

  return {
    context: {
      id,
      slug,
      title,
      summary,
      project,
      sourceAgent,
      tags,
      sha256: digest,
      sizeBytes,
      r2Key,
      preview,
      version,
      shared: Boolean(shareTokenHash),
      updatedAt: now,
      createdAt,
      content: finalContent,
    },
    unchanged: false,
  };
}

export async function deleteContext(
  env: VaultEnv,
  rawSlug: string,
  audit?: AuditInput,
): Promise<boolean> {
  const slug = validateContextSlug(rawSlug);
  const existing = await env.VAULT_DB.prepare(
    "SELECT id, r2_key FROM contexts WHERE slug = ?",
  )
    .bind(slug)
    .first<{ id: string; r2_key: string }>();

  if (!existing) return false;

  const deleteStmts: D1PreparedStatement[] = [
    env.VAULT_DB.prepare("DELETE FROM contexts WHERE id = ?").bind(existing.id),
  ];
  if (audit) {
    deleteStmts.push(buildAuditStatement(env.VAULT_DB, audit));
  }
  await env.VAULT_DB.batch(deleteStmts);
  await env.VAULT_BUCKET.delete(existing.r2_key);
  return true;
}

function generateShareToken(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export async function createContextShare(
  env: VaultEnv,
  rawSlug: string,
): Promise<{ slug: string; token: string } | null> {
  const slug = validateContextSlug(rawSlug);
  const existing = await env.VAULT_DB.prepare("SELECT id FROM contexts WHERE slug = ?")
    .bind(slug)
    .first<{ id: string }>();
  if (!existing) return null;

  const token = generateShareToken();
  const tokenHash = await sha256Hex(token);
  await env.VAULT_DB.prepare("UPDATE contexts SET share_token_hash = ? WHERE id = ?")
    .bind(tokenHash, existing.id)
    .run();
  return { slug, token };
}

export async function revokeContextShare(env: VaultEnv, rawSlug: string): Promise<boolean> {
  const slug = validateContextSlug(rawSlug);
  const res = await env.VAULT_DB.prepare(
    "UPDATE contexts SET share_token_hash = '' WHERE slug = ?",
  )
    .bind(slug)
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function getSharedContextByToken(
  env: VaultEnv,
  token: string,
): Promise<ContextWithContent | null> {
  if (!isValidShareToken(token)) return null;
  const tokenHash = await sha256Hex(token);
  const row = await env.VAULT_DB.prepare(
    "SELECT * FROM contexts WHERE share_token_hash = ?",
  )
    .bind(tokenHash)
    .first<ContextRow>();
  return row ? readContextBlob(env, row) : null;
}
