import { sha256Hex } from "../auth";
import {
  applyOptionalAiRerank,
  buildMultiTermLikeClause,
  hybridCandidateLimit,
  planHybridSearch,
  rankHybridCandidates,
} from "../search";
import { isFtsAvailable, markFtsUnavailable } from "./schema";
import {
  type AuditInput,
  type BatchUpsertInput,
  type VaultEnv,
  type VaultItemKind,
  type VaultItemMeta,
  type VaultItemRow,
  type VaultItemWithContent,
  VaultConflictError,
  VaultInputError,
  VaultStorageError,
  buildAuditStatement,
  clampLimit,
  mapItemRow,
  normalizeSlug,
  validateTargetPath,
} from "./types";

const COMPACT_ITEM_COLUMNS =
  "id, kind, slug, title, target_path, tags, sha256, size_bytes, r2_key, source_device, version, updated_at, created_at";

const R2_DELETE_CHUNK_SIZE = 1000;
const textEncoder = new TextEncoder();

interface PreparedUpsert {
  kind: VaultItemKind;
  cleanSlug: string;
  title: string;
  content: string;
  targetPath: string;
  tags: string[];
  tagsJson: string;
  digest: string;
  sizeBytes: number;
  r2Key: string;
  preview: string;
  expectedSha256?: string;
}

export async function listVaultItems(
  env: VaultEnv,
  opts: { kind?: VaultItemKind; query?: string; limit?: number; compact?: boolean } = {},
): Promise<VaultItemMeta[]> {
  const limit = clampLimit(opts.limit);
  const cols = opts.compact ? COMPACT_ITEM_COLUMNS : "*";

  if (!opts.query?.trim()) {
    const clauses: string[] = [];
    const binds: unknown[] = [];
    if (opts.kind) {
      clauses.push("kind = ?");
      binds.push(opts.kind);
    }
    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    binds.push(limit);
    const result = await env.VAULT_DB.prepare(
      `SELECT ${cols} FROM vault_items ${where} ORDER BY updated_at DESC LIMIT ?`,
    )
      .bind(...binds)
      .all<VaultItemRow>();
    return (result.results ?? []).map(mapItemRow);
  }

  const plan = planHybridSearch(opts.query, 8);
  const candidateLimit = hybridCandidateLimit(limit);
  const rankItems = async (rows: VaultItemRow[], fromFts: boolean): Promise<VaultItemMeta[]> => {
    const mapped = rows.map(mapItemRow);
    const scored = rankHybridCandidates(
      plan,
      mapped.map((x, idx) => ({
        item: x,
        primary: `${x.slug} ${x.title}`,
        mid: x.tags.join(" "),
        body: x.preview,
        updatedAt: x.updatedAt,
        stableKey: `${x.kind}:${x.slug}`,
        ftsRankIndex: fromFts ? idx : undefined,
      })),
    );
    const ranked = await applyOptionalAiRerank(env, plan.raw, scored, limit);
    return opts.compact ? ranked.map((x) => ({ ...x, preview: "" })) : ranked;
  };

  if (!plan.preferLike && plan.ftsQuery && isFtsAvailable(env.VAULT_DB)) {
    try {
      const kindClause = opts.kind ? "AND v.kind = ?" : "";
      const binds: unknown[] = opts.kind
        ? [plan.ftsQuery, opts.kind, candidateLimit]
        : [plan.ftsQuery, candidateLimit];
      const ftsRes = await env.VAULT_DB.prepare(
        `SELECT v.* FROM vault_items v
         JOIN vault_items_fts f ON f.item_id = v.id
         WHERE vault_items_fts MATCH ? ${kindClause}
         ORDER BY bm25(vault_items_fts) LIMIT ?`,
      )
        .bind(...binds)
        .all<VaultItemRow>();
      if (ftsRes.results && ftsRes.results.length > 0) {
        const ranked = await rankItems(ftsRes.results, true);
        if (ranked.length > 0) return ranked;
      }
    } catch {
      markFtsUnavailable(env.VAULT_DB);
    }
  }

  const clauses: string[] = [];
  const binds: unknown[] = [];
  if (opts.kind) {
    clauses.push("kind = ?");
    binds.push(opts.kind);
  }
  const like = buildMultiTermLikeClause(["slug", "title", "preview", "tags"], plan.likeTerms);
  clauses.push(like.sql);
  binds.push(...like.binds, candidateLimit);

  const result = await env.VAULT_DB.prepare(
    `SELECT * FROM vault_items WHERE ${clauses.join(" AND ")} ORDER BY updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<VaultItemRow>();

  return rankItems(result.results ?? [], false);
}

async function readR2Blob(env: VaultEnv, row: VaultItemRow): Promise<VaultItemWithContent> {
  const obj = await env.VAULT_BUCKET.get(row.r2_key);
  if (!obj) {
    throw new VaultStorageError(
      `Missing blob in R2 for ${row.kind}/${row.slug} (${row.r2_key})`,
    );
  }
  return { ...mapItemRow(row), content: await obj.text() };
}

export async function batchGetVaultItems(
  env: VaultEnv,
  keys: Array<{ kind: VaultItemKind; slug: string }>,
): Promise<{
  items: VaultItemWithContent[];
  missing: Array<{ kind: VaultItemKind; slug: string }>;
}> {
  if (keys.length === 0) return { items: [], missing: [] };

  const normalized = keys.map((k) => ({ kind: k.kind, slug: normalizeSlug(k.slug) }));
  const batchRes = await env.VAULT_DB.batch<VaultItemRow>(
    normalized.map((k) =>
      env.VAULT_DB.prepare("SELECT * FROM vault_items WHERE kind = ? AND slug = ?").bind(
        k.kind,
        k.slug,
      ),
    ),
  );

  const found: VaultItemRow[] = [];
  const missing: Array<{ kind: VaultItemKind; slug: string }> = [];
  for (let i = 0; i < normalized.length; i += 1) {
    const row = batchRes[i]?.results?.[0];
    if (row) found.push(row);
    else missing.push(normalized[i]!);
  }

  const items = await Promise.all(found.map((row) => readR2Blob(env, row)));
  return { items, missing };
}

export async function getVaultItem(
  env: VaultEnv,
  kind: VaultItemKind,
  slug: string,
): Promise<VaultItemWithContent | null> {
  const cleanSlug = normalizeSlug(slug);
  const row = await env.VAULT_DB.prepare(
    "SELECT * FROM vault_items WHERE kind = ? AND slug = ?",
  )
    .bind(kind, cleanSlug)
    .first<VaultItemRow>();

  return row ? readR2Blob(env, row) : null;
}

async function prepareUpsert(entry: BatchUpsertInput): Promise<PreparedUpsert> {
  const cleanSlug = normalizeSlug(entry.slug);
  if (!cleanSlug) throw new VaultInputError("slug is required");
  const targetPath = validateTargetPath(entry.targetPath);
  const digest = await sha256Hex(entry.content);
  const tags = entry.tags ?? [];
  return {
    kind: entry.kind,
    cleanSlug,
    title: entry.title?.trim() || cleanSlug,
    content: entry.content,
    targetPath,
    tags,
    tagsJson: JSON.stringify(tags),
    digest,
    sizeBytes: textEncoder.encode(entry.content).byteLength,
    r2Key: `${entry.kind}/${cleanSlug}`,
    preview: entry.content.slice(0, 600),
    expectedSha256: entry.expectedSha256,
  };
}

function putR2Blob(bucket: R2Bucket, item: PreparedUpsert): Promise<R2Object | null> {
  return bucket.put(item.r2Key, item.content, {
    httpMetadata: { contentType: "text/markdown; charset=utf-8" },
    customMetadata: { kind: item.kind, slug: item.cleanSlug, sha256: item.digest },
  });
}

function putVersionBlob(
  bucket: R2Bucket,
  item: PreparedUpsert,
  version: number,
): Promise<R2Object | null> {
  return bucket.put(`versions/${item.kind}/${item.cleanSlug}/v${version}`, item.content, {
    httpMetadata: { contentType: "text/markdown; charset=utf-8" },
    customMetadata: {
      kind: item.kind,
      slug: item.cleanSlug,
      version: String(version),
      sha256: item.digest,
    },
  });
}

function buildVersionStatement(
  db: D1Database,
  item: PreparedUpsert,
  version: number,
  device: string,
  now: string,
): D1PreparedStatement {
  return db
    .prepare(
      `INSERT INTO vault_versions (id, kind, slug, version, sha256, size_bytes, r2_key, source_device, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      crypto.randomUUID(),
      item.kind,
      item.cleanSlug,
      version,
      item.digest,
      item.sizeBytes,
      `versions/${item.kind}/${item.cleanSlug}/v${version}`,
      device,
      now,
    );
}

function buildUpsertStatement(
  db: D1Database,
  item: PreparedUpsert,
  existing: VaultItemRow | null | undefined,
  id: string,
  version: number,
  device: string,
  now: string,
): D1PreparedStatement {
  if (existing) {
    return db
      .prepare(
        `UPDATE vault_items
         SET title = ?, target_path = ?, tags = ?, sha256 = ?, size_bytes = ?,
             r2_key = ?, preview = ?, source_device = ?, version = ?, updated_at = ?
         WHERE id = ?`,
      )
      .bind(
        item.title,
        item.targetPath,
        item.tagsJson,
        item.digest,
        item.sizeBytes,
        item.r2Key,
        item.preview,
        device,
        version,
        now,
        id,
      );
  }
  return db
    .prepare(
      `INSERT INTO vault_items (
        id, kind, slug, title, target_path, tags, sha256, size_bytes,
        r2_key, preview, source_device, version, updated_at, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
    )
    .bind(
      id,
      item.kind,
      item.cleanSlug,
      item.title,
      item.targetPath,
      item.tagsJson,
      item.digest,
      item.sizeBytes,
      item.r2Key,
      item.preview,
      device,
      now,
      now,
    );
}

function isUpsertConflict(
  existing: VaultItemRow,
  item: PreparedUpsert,
  force?: boolean,
): boolean {
  return (
    !force &&
    item.expectedSha256 !== undefined &&
    existing.sha256 !== item.expectedSha256 &&
    existing.sha256 !== item.digest
  );
}

export async function upsertVaultItem(
  env: VaultEnv,
  input: BatchUpsertInput & {
    sourceDevice?: string;
    force?: boolean;
    audit?: { actor: string; action: string; resource: string; detail?: string };
  },
): Promise<{ item: VaultItemMeta; unchanged: boolean }> {
  const item = await prepareUpsert(input);
  const device = input.sourceDevice?.trim() || "web";
  const now = new Date().toISOString();

  const existing = await env.VAULT_DB.prepare(
    "SELECT * FROM vault_items WHERE kind = ? AND slug = ?",
  )
    .bind(item.kind, item.cleanSlug)
    .first<VaultItemRow>();

  if (existing && isUpsertConflict(existing, item, input.force)) {
    throw new VaultConflictError(item.kind, item.cleanSlug, existing.sha256, existing.version);
  }
  if (existing && existing.sha256 === item.digest && existing.target_path === item.targetPath) {
    return { item: mapItemRow(existing), unchanged: true };
  }

  const id = existing?.id ?? crypto.randomUUID();
  const version = existing ? existing.version + 1 : 1;
  const createdAt = existing?.created_at ?? now;

  await Promise.all([
    putR2Blob(env.VAULT_BUCKET, item),
    putVersionBlob(env.VAULT_BUCKET, item, version),
  ]);

  const writeStmts: D1PreparedStatement[] = [
    buildUpsertStatement(env.VAULT_DB, item, existing, id, version, device, now),
    buildVersionStatement(env.VAULT_DB, item, version, device, now),
  ];

  if (input.audit) {
    writeStmts.push(
      buildAuditStatement(
        env.VAULT_DB,
        { ...input.audit, detail: input.audit.detail ?? `v${version}` },
        now,
      ),
    );
  }

  await env.VAULT_DB.batch(writeStmts);

  return {
    item: {
      id,
      kind: item.kind,
      slug: item.cleanSlug,
      title: item.title,
      targetPath: item.targetPath,
      tags: item.tags,
      sha256: item.digest,
      sizeBytes: item.sizeBytes,
      r2Key: item.r2Key,
      preview: item.preview,
      sourceDevice: device,
      version,
      updatedAt: now,
      createdAt,
    },
    unchanged: false,
  };
}

export async function batchUpsertVaultItems(
  env: VaultEnv,
  entries: BatchUpsertInput[],
  opts: { device: string; force?: boolean; blockedCount?: number },
): Promise<{
  results: Array<{
    slug: string;
    kind: VaultItemKind;
    version: number;
    sha256: string;
    unchanged: boolean;
  }>;
  conflicts: Array<{
    slug: string;
    kind: VaultItemKind;
    currentSha256: string;
    currentVersion: number;
  }>;
}> {
  const now = new Date().toISOString();
  const results: Array<{
    slug: string;
    kind: VaultItemKind;
    version: number;
    sha256: string;
    unchanged: boolean;
  }> = [];
  const conflicts: Array<{
    slug: string;
    kind: VaultItemKind;
    currentSha256: string;
    currentVersion: number;
  }> = [];

  const prepared = await Promise.all(entries.map(prepareUpsert));
  const existingByIndex =
    prepared.length > 0
      ? await env.VAULT_DB.batch<VaultItemRow>(
          prepared.map((p) =>
            env.VAULT_DB.prepare("SELECT * FROM vault_items WHERE kind = ? AND slug = ?").bind(
              p.kind,
              p.cleanSlug,
            ),
          ),
        )
      : [];

  const toWrite: Array<{
    item: PreparedUpsert;
    existing: VaultItemRow | undefined;
    id: string;
    version: number;
  }> = [];

  for (let i = 0; i < prepared.length; i += 1) {
    const p = prepared[i]!;
    const existing = existingByIndex[i]?.results?.[0];

    if (existing && isUpsertConflict(existing, p, opts.force)) {
      conflicts.push({
        slug: p.cleanSlug,
        kind: p.kind,
        currentSha256: existing.sha256,
        currentVersion: existing.version,
      });
      continue;
    }
    if (existing && existing.sha256 === p.digest && existing.target_path === p.targetPath) {
      results.push({
        slug: existing.slug,
        kind: existing.kind,
        version: existing.version,
        sha256: existing.sha256,
        unchanged: true,
      });
      continue;
    }

    const id = existing?.id ?? crypto.randomUUID();
    const version = existing ? existing.version + 1 : 1;
    toWrite.push({ item: p, existing, id, version });
    results.push({
      slug: p.cleanSlug,
      kind: p.kind,
      version,
      sha256: p.digest,
      unchanged: false,
    });
  }

  if (toWrite.length > 0) {
    await Promise.all(
      toWrite.flatMap(({ item, version }) => [
        putR2Blob(env.VAULT_BUCKET, item),
        putVersionBlob(env.VAULT_BUCKET, item, version),
      ]),
    );
  }

  const syncSummary = `updated=${toWrite.length}, unchanged=${results.length - toWrite.length}, blocked=${opts.blockedCount ?? 0}, conflicts=${conflicts.length}`;
  const writeStmts = toWrite.flatMap(({ item, existing, id, version }) => [
    buildUpsertStatement(env.VAULT_DB, item, existing, id, version, opts.device, now),
    buildVersionStatement(env.VAULT_DB, item, version, opts.device, now),
  ]);
  writeStmts.push(
    env.VAULT_DB.prepare(
      "INSERT INTO sync_events (id, device, action, summary, created_at) VALUES (?, ?, ?, ?, ?)",
    ).bind(crypto.randomUUID(), opts.device, "push", syncSummary, now),
  );

  await env.VAULT_DB.batch(writeStmts);
  return { results, conflicts };
}

/**
 * Deletes R2 objects in native batches of up to 1,000 keys so deleting large
 * version histories or multi-file projects stays within Cloudflare Free-tier limits.
 */
export async function deleteR2KeysBatch(bucket: R2Bucket, keys: string[]): Promise<void> {
  const unique = Array.from(new Set(keys.filter(Boolean)));
  if (unique.length === 0) return;
  if (unique.length === 1) {
    await bucket.delete(unique[0]!);
    return;
  }
  for (let i = 0; i < unique.length; i += R2_DELETE_CHUNK_SIZE) {
    await bucket.delete(unique.slice(i, i + R2_DELETE_CHUNK_SIZE));
  }
}

export async function deleteVaultItem(
  env: VaultEnv,
  kind: VaultItemKind,
  slug: string,
  audit?: AuditInput,
): Promise<boolean> {
  const cleanSlug = normalizeSlug(slug);
  const [itemRes, verRes] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("SELECT id, r2_key FROM vault_items WHERE kind = ? AND slug = ?").bind(
      kind,
      cleanSlug,
    ),
    env.VAULT_DB.prepare("SELECT r2_key FROM vault_versions WHERE kind = ? AND slug = ?").bind(
      kind,
      cleanSlug,
    ),
  ]);

  const existing = (itemRes?.results?.[0] ?? null) as { id: string; r2_key: string } | null;
  if (!existing) return false;

  const versionKeys = ((verRes?.results ?? []) as Array<{ r2_key: string }>).map((v) => v.r2_key);

  const deleteStmts: D1PreparedStatement[] = [
    env.VAULT_DB.prepare("DELETE FROM vault_items WHERE id = ?").bind(existing.id),
    env.VAULT_DB.prepare("DELETE FROM vault_versions WHERE kind = ? AND slug = ?").bind(
      kind,
      cleanSlug,
    ),
  ];
  if (audit) {
    deleteStmts.push(buildAuditStatement(env.VAULT_DB, audit));
  }
  await env.VAULT_DB.batch(deleteStmts);
  await deleteR2KeysBatch(env.VAULT_BUCKET, [existing.r2_key, ...versionKeys]);
  return true;
}
