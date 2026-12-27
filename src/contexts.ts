import { sha256Hex } from "./auth";
import {
  VaultInputError,
  VaultStorageError,
  assertGovernanceStatus,
  buildAuditStatement,
  computeGovernanceMeta,
  govRank,
  isValidGovernanceStatus,
  parseGovQuery,
  parseTags,
  passGovStatus,
  pushStatusSql,
  resolveGovPatch,
  runHybridList,
  runReconcileQuery,
  validateOptionalSlug,
  type AuditInput,
  type ContextMeta,
  type GovQueryOpts,
  type GovernanceStatus,
  type ReconcileResult,
  type VaultEnv,
} from "./db";
import { isEncryptedContent } from "./markdown";
import { evaluateReconcileCandidates, type ReconcileInput } from "./reconcile";
import { assertNoSecrets } from "./redaction";

export type { ContextMeta };
export interface ContextWithContent extends ContextMeta { content: string; }

interface ContextRow {
  id: string; slug: string; title: string; summary: string; project: string; source_agent: string;
  tags: string; sha256: string; size_bytes: number; r2_key: string; preview: string; version: number;
  share_token_hash: string; status?: GovernanceStatus; verified_at?: string; superseded_by?: string;
  use_count?: number; reject_count?: number; last_used_at?: string; updated_at: string; created_at: string;
}

const SLUG_RE = /^[a-zA-Z0-9._-]{1,64}$/, TOKEN_RE = /^[A-Za-z0-9_-]{24,128}$/, enc = new TextEncoder();

export function validateContextSlug(raw: string | undefined): string {
  const s = raw?.trim() ?? "";
  if (!s || s === "." || s === ".." || !SLUG_RE.test(s)) throw new VaultInputError("Invalid context slug: must match /^[a-zA-Z0-9._-]{1,64}$/");
  return s;
}

export const isValidShareToken = (t: string | undefined): t is string => typeof t === "string" && TOKEN_RE.test(t);

const mapContextRow = (r: ContextRow, curProj: string | null = null): ContextMeta => {
  const status: GovernanceStatus = isValidGovernanceStatus(r.status) ? r.status : "active", project = r.project ?? "";
  return {
    id: r.id, slug: r.slug, title: r.title, summary: r.summary ?? "", project, sourceAgent: r.source_agent ?? "",
    tags: parseTags(r.tags), sha256: r.sha256, sizeBytes: Number(r.size_bytes ?? 0), r2Key: r.r2_key,
    preview: r.preview ?? "", version: Number(r.version ?? 1), shared: Boolean(r.share_token_hash), status,
    verifiedAt: r.verified_at ?? "", supersededBy: r.superseded_by ?? "", useCount: Number(r.use_count ?? 0),
    rejectCount: Number(r.reject_count ?? 0), lastUsedAt: r.last_used_at ?? "",
    ...computeGovernanceMeta(status, project, curProj), updatedAt: r.updated_at, createdAt: r.created_at,
  };
}

export function formatContextMarkdown(ctx: ContextWithContent): string {
  const J = JSON.stringify;
  const lines = [
    "---", `slug: ${J(ctx.slug)}`, `title: ${J(ctx.title)}`, `project: ${J(ctx.project)}`,
    `source_agent: ${J(ctx.sourceAgent)}`, `version: ${ctx.version}`, `updated_at: ${J(ctx.updatedAt)}`,
    `tags: ${J(ctx.tags)}`, "---", "", `# ${ctx.title}`,
  ];
  if (ctx.summary.trim()) lines.push("", "## Summary", "", ctx.summary.trim());
  lines.push("", "## Context", "", ctx.content);
  return `${lines.join("\n")}\n`;
}

const readContextBlob = async (env: VaultEnv, r: ContextRow, curProj: string | null = null): Promise<ContextWithContent> => {
  const obj = await env.VAULT_BUCKET.get(r.r2_key);
  if (!obj) throw new VaultStorageError(`Missing blob in R2 for context ${r.slug} (${r.r2_key})`);
  return { ...mapContextRow(r, curProj), content: await obj.text() };
}

export async function listContexts(env: VaultEnv, opts: GovQueryOpts & { query?: string; sourceAgent?: string } = {}): Promise<ContextMeta[]> {
  const { limit, statusFilter, curProj, incInactive, incCross } = parseGovQuery(opts);
  const agent = opts.sourceAgent?.trim() || "";
  const filterMap = (rows: ContextRow[]) =>
    rows.map((r) => mapContextRow(r, curProj || null)).filter((c) => passGovStatus(c.status ?? "active", statusFilter, incInactive) && (!curProj || incCross || c.project === curProj));
  const baseFilters = (c: string[], b: unknown[], a = "") => {
    const col = (k: string) => (a ? `${a}.${k}` : k);
    if (curProj && !incCross) { c.push(`${col("project")} = ?`); b.push(curProj); }
    if (agent) { c.push(`${col("source_agent")} = ?`); b.push(agent); }
  };
  const postFilters = (c: string[], b: unknown[], a = "") => pushStatusSql(c, b, statusFilter, incInactive, a);

  if (!opts.query?.trim()) {
    const c: string[] = [], b: unknown[] = [];
    baseFilters(c, b); postFilters(c, b); b.push(limit);
    const res = await env.VAULT_DB.prepare(`SELECT * FROM contexts ${c.length ? `WHERE ${c.join(" AND ")}` : ""} ORDER BY updated_at DESC LIMIT ?`).bind(...b).all<ContextRow>();
    return filterMap(res.results ?? []).sort((a, b2) => govRank(a) - govRank(b2) || b2.updatedAt.localeCompare(a.updatedAt) || a.slug.localeCompare(b2.slug)).slice(0, limit);
  }
  return runHybridList<ContextRow, ContextMeta>(
    env, opts.query, 7, limit, "contexts", "c", "contexts_fts", "ctx_id", ["slug", "title", "summary", "preview", "tags"],
    "updated_at DESC", baseFilters, postFilters, filterMap,
    (x, i, f) => ({ item: x, primary: `${x.slug} ${x.title}`, mid: `${x.summary} ${x.tags.join(" ")}`, body: x.preview, updatedAt: x.updatedAt, stableKey: x.slug, ftsRankIndex: f ? i : undefined }),
  );
}

export async function getContext(env: VaultEnv, rawSlug: string, opts: { project?: string } = {}): Promise<ContextWithContent | null> {
  const slug = validateContextSlug(rawSlug), curProj = validateOptionalSlug(opts.project, "project");
  const row = await env.VAULT_DB.prepare("SELECT * FROM contexts WHERE slug = ?").bind(slug).first<ContextRow>();
  return row ? readContextBlob(env, row, curProj || null) : null;
}

export async function upsertContext(
  env: VaultEnv,
  input: {
    slug: string; title?: string; summary?: string; content: string; append?: boolean;
    project?: string; sourceAgent?: string; tags?: string[]; expectedSha256?: string;
    force?: boolean; allowSecrets?: boolean; status?: GovernanceStatus; supersededBy?: string; audit?: AuditInput;
  },
): Promise<{ conflict: true; item: ContextMeta } | { conflict?: false; context: ContextWithContent; unchanged: boolean }> {
  const slug = validateContextSlug(input.slug);
  if (typeof input.content !== "string" || !input.content.trim()) throw new VaultInputError("content (non-empty string) is required");
  if (input.status !== undefined) assertGovernanceStatus(input.status, "status");
  const vProj = input.project !== undefined ? validateOptionalSlug(input.project, "project") : undefined;
  const vSup = input.supersededBy !== undefined ? validateOptionalSlug(input.supersededBy, "supersededBy") : undefined;
  assertNoSecrets([input.title ?? "", input.summary ?? "", input.content].join("\n"), Boolean(input.allowSecrets), "Save blocked: secret patterns detected");

  const now = new Date().toISOString();
  const ex = await env.VAULT_DB.prepare("SELECT * FROM contexts WHERE slug = ?").bind(slug).first<ContextRow>();
  if (vSup && (vSup === slug || (ex && vSup === ex.id))) throw new VaultInputError("Self-supersede forbidden");

  const sourceAgent = input.sourceAgent?.trim() || ex?.source_agent || "manual";
  let finalContent = input.content;
  if (input.append && ex) {
    const prev = await readContextBlob(env, ex);
    if (isEncryptedContent(prev.content)) throw new VaultInputError("Cannot append plaintext to an E2EE encrypted context (oav-e2ee-v1:); decrypt locally first.");
    finalContent = `${prev.content}\n\n---\n<!-- appended ${now} by ${sourceAgent} -->\n\n${input.content}`;
  }

  const digest = await sha256Hex(finalContent);
  if (ex && !input.force && input.expectedSha256 !== undefined && ex.sha256 !== input.expectedSha256 && ex.sha256 !== digest) {
    return { conflict: true, item: mapContextRow(ex) };
  }

  const title = input.title?.trim() || ex?.title || slug, summary = input.summary !== undefined ? input.summary.trim() : (ex?.summary ?? "");
  const project = vProj !== undefined ? vProj : (ex?.project ?? ""), tags = input.tags ?? (ex ? parseTags(ex.tags) : []), tagsJson = JSON.stringify(tags);
  const r2Key = `contexts/${slug}.md`, sizeBytes = enc.encode(finalContent).byteLength, preview = finalContent.slice(0, 600);
  const prevSt: GovernanceStatus = ex && isValidGovernanceStatus(ex.status) ? ex.status : "active";
  const nextSt: GovernanceStatus = input.status ?? prevSt;
  const nextVer = nextSt === "active" && (!ex || prevSt !== "active") ? now : (ex?.verified_at ?? "");
  const nextSup = vSup !== undefined ? vSup : (ex?.superseded_by ?? "");
  const govChanged = Boolean(ex) && (nextSt !== prevSt || nextSup !== (ex?.superseded_by ?? ""));

  if (ex && ex.sha256 === digest && ex.title === title && ex.summary === summary && ex.project === project && ex.tags === tagsJson && !govChanged) {
    return { context: { ...mapContextRow(ex, project || null), content: finalContent }, unchanged: true };
  }

  await env.VAULT_BUCKET.put(r2Key, finalContent, { httpMetadata: { contentType: "text/markdown; charset=utf-8" }, customMetadata: { slug, sha256: digest } });
  const id = ex?.id ?? crypto.randomUUID(), version = ex ? ex.version + 1 : 1, createdAt = ex?.created_at ?? now;
  const writeStmt = ex
    ? env.VAULT_DB.prepare("UPDATE contexts SET title = ?, summary = ?, project = ?, source_agent = ?, tags = ?, sha256 = ?, size_bytes = ?, r2_key = ?, preview = ?, version = ?, updated_at = ? WHERE id = ?")
        .bind(title, summary, project, sourceAgent, tagsJson, digest, sizeBytes, r2Key, preview, version, now, id)
    : env.VAULT_DB.prepare("INSERT INTO contexts (id, slug, title, summary, project, source_agent, tags, sha256, size_bytes, r2_key, preview, version, share_token_hash, updated_at, created_at, status, verified_at, superseded_by, use_count, reject_count, last_used_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, '', ?, ?, ?, ?, ?, 0, 0, '')")
        .bind(id, slug, title, summary, project, sourceAgent, tagsJson, digest, sizeBytes, r2Key, preview, now, createdAt, nextSt, nextVer, nextSup);

  const stmts: D1PreparedStatement[] = [writeStmt];
  if (ex && govChanged) stmts.push(env.VAULT_DB.prepare("UPDATE contexts SET status = ?, verified_at = ?, superseded_by = ?, updated_at = ? WHERE id = ?").bind(nextSt, nextVer, nextSup, now, id));
  if (input.audit) stmts.push(buildAuditStatement(env.VAULT_DB, { ...input.audit, detail: input.audit.detail ?? `v${version}` }, now));
  if (stmts.length > 1) await env.VAULT_DB.batch(stmts);
  else await writeStmt.run();

  return {
    context: {
      ...mapContextRow({ id, slug, title, summary, project, source_agent: sourceAgent, tags: tagsJson, sha256: digest, size_bytes: sizeBytes, r2_key: r2Key, preview, version, share_token_hash: ex?.share_token_hash ?? "", status: nextSt, verified_at: nextVer, superseded_by: nextSup, use_count: ex?.use_count ?? 0, reject_count: ex?.reject_count ?? 0, last_used_at: ex?.last_used_at ?? "", updated_at: now, created_at: createdAt }, project || null),
      content: finalContent,
    },
    unchanged: false,
  };
}

export async function patchContext(
  env: VaultEnv,
  rawSlug: string,
  patch: { status?: unknown; project?: unknown; supersededBy?: unknown; verify?: unknown },
  audit: AuditInput,
): Promise<ContextMeta | null> {
  const slug = validateContextSlug(rawSlug), { status, project, supersededBy, verify } = patch;
  if ([status, project, supersededBy, verify].every((v) => v === undefined)) throw new VaultInputError("At least one patch field is required");
  const ex = await env.VAULT_DB.prepare("SELECT * FROM contexts WHERE slug = ?").bind(slug).first<ContextRow>();
  if (!ex) return null;
  const now = new Date().toISOString();
  const gov = resolveGovPatch(ex.status, ex.verified_at, ex.superseded_by, { status, supersededBy, verify }, [slug, ex.id], now);
  const nextProj = project !== undefined ? validateOptionalSlug(project, "project") : (ex.project ?? "");
  await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("UPDATE contexts SET status = ?, project = ?, verified_at = ?, superseded_by = ?, updated_at = ? WHERE id = ?").bind(gov.next, nextProj, gov.verifiedAt, gov.supersededBy, now, ex.id),
    buildAuditStatement(env.VAULT_DB, { actor: audit.actor, action: audit.action || "context.patch", resource: audit.resource || `context/${slug}`, detail: `status=${gov.prev}->${gov.next}` }, now),
  ]);
  return mapContextRow({ ...ex, status: gov.next, project: nextProj, verified_at: gov.verifiedAt, superseded_by: gov.supersededBy, updated_at: now }, nextProj || null);
}

export async function reconcileContexts(env: VaultEnv, input: ReconcileInput): Promise<ReconcileResult> {
  const { project, rows } = await runReconcileQuery<ContextRow>(env.VAULT_DB, "contexts", "project", ["slug", "title", "summary", "preview", "tags"], input, 7);
  return evaluateReconcileCandidates(
    { ...input, project: project || null },
    rows.map((r) => { const c = mapContextRow(r, project || null); return { kind: "context" as const, id: c.id, slug: c.slug, title: c.title, summary: c.summary, content: c.preview, tags: c.tags, status: c.status ?? "active", project: c.project, updatedAt: c.updatedAt }; }),
  );
}

export async function deleteContext(env: VaultEnv, rawSlug: string, audit?: AuditInput): Promise<boolean> {
  const ex = await env.VAULT_DB.prepare("SELECT id, r2_key FROM contexts WHERE slug = ?").bind(validateContextSlug(rawSlug)).first<{ id: string; r2_key: string }>();
  if (!ex) return false;
  const del = env.VAULT_DB.prepare("DELETE FROM contexts WHERE id = ?").bind(ex.id);
  if (audit) await env.VAULT_DB.batch([del, buildAuditStatement(env.VAULT_DB, audit, new Date().toISOString())]);
  else await del.run();
  await env.VAULT_BUCKET.delete(ex.r2_key);
  return true;
}

export async function createContextShare(env: VaultEnv, rawSlug: string): Promise<{ token: string; slug: string } | null> {
  const slug = validateContextSlug(rawSlug);
  const ex = await env.VAULT_DB.prepare("SELECT id FROM contexts WHERE slug = ?").bind(slug).first<{ id: string }>();
  if (!ex) return null;
  const token = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(24)))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  await env.VAULT_DB.prepare("UPDATE contexts SET share_token_hash = ? WHERE id = ?").bind(await sha256Hex(token), ex.id).run();
  return { token, slug };
}

export const revokeContextShare = async (env: VaultEnv, rawSlug: string): Promise<boolean> =>
  ((await env.VAULT_DB.prepare("UPDATE contexts SET share_token_hash = '' WHERE slug = ?").bind(validateContextSlug(rawSlug)).run()).meta?.changes ?? 0) > 0;

export async function getSharedContextByToken(env: VaultEnv, token: string): Promise<ContextWithContent | null> {
  if (!isValidShareToken(token)) return null;
  const row = await env.VAULT_DB.prepare("SELECT * FROM contexts WHERE share_token_hash = ?").bind(await sha256Hex(token)).first<ContextRow>();
  return row ? readContextBlob(env, row) : null;
}
