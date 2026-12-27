import { sha256Hex } from "./auth";
import {
  VaultInputError,
  VaultStorageError,
  buildAuditStatement,
  clampLimit,
  deleteR2KeysBatch,
  parseTags,
  type AuditInput,
  type VaultEnv,
} from "./db";
import { scanForSecrets, type SecretFinding } from "./redaction";
import {
  applyOptionalAiRerank,
  buildMultiTermLikeClause,
  hybridCandidateLimit,
  planHybridSearch,
  rankHybridCandidates,
} from "./search";

export interface ProjectMeta {
  slug: string;
  name: string;
  description: string;
  rootPath: string;
  tags: string[];
  fileCount: number;
  totalBytes: number;
  sourceDevice: string;
  updatedAt: string;
  createdAt: string;
}

export interface ProjectFileMeta {
  projectSlug: string;
  relPath: string;
  language: string;
  sha256: string;
  sizeBytes: number;
  r2Key: string;
  symbols: string;
  preview: string;
  updatedAt: string;
}

export interface ProjectFileWithContent extends ProjectFileMeta {
  content: string;
}

interface ProjectRow {
  slug: string;
  name: string;
  description: string;
  root_path: string;
  tags: string;
  file_count: number;
  total_bytes: number;
  source_device: string;
  updated_at: string;
  created_at: string;
}

interface ProjectFileRow {
  project_slug: string;
  rel_path: string;
  language: string;
  sha256: string;
  size_bytes: number;
  r2_key: string;
  symbols: string;
  preview: string;
  updated_at: string;
}

const VALID_PROJECT_SLUG = /^[a-zA-Z0-9._-]{1,64}$/;
const textEncoder = new TextEncoder();

export function validateProjectSlug(raw: string | undefined): string {
  const slug = raw?.trim() ?? "";
  if (!slug || slug === "." || slug === ".." || !VALID_PROJECT_SLUG.test(slug)) {
    throw new VaultInputError(
      "Invalid project slug: must match /^[a-zA-Z0-9._-]{1,64}$/",
    );
  }
  return slug;
}

export function validateRelPath(raw: string | undefined): string {
  const rel = raw?.trim() ?? "";
  if (
    !rel ||
    rel.startsWith("/") ||
    rel.includes("\\") ||
    rel.includes("\0") ||
    rel.split("/").some((seg) => seg === "" || seg === "." || seg === "..")
  ) {
    throw new VaultInputError(
      "Invalid relPath: must be a clean relative POSIX path without '..', leading '/', '\\\\', or null bytes",
    );
  }
  return rel;
}

function mapProjectRow(row: ProjectRow): ProjectMeta {
  return {
    slug: row.slug,
    name: row.name,
    description: row.description,
    rootPath: row.root_path,
    tags: parseTags(row.tags),
    fileCount: Number(row.file_count ?? 0),
    totalBytes: Number(row.total_bytes ?? 0),
    sourceDevice: row.source_device,
    updatedAt: row.updated_at,
    createdAt: row.created_at,
  };
}

function mapProjectFileRow(row: ProjectFileRow): ProjectFileMeta {
  return {
    projectSlug: row.project_slug,
    relPath: row.rel_path,
    language: row.language,
    sha256: row.sha256,
    sizeBytes: Number(row.size_bytes ?? 0),
    r2Key: row.r2_key,
    symbols: row.symbols ?? "",
    preview: row.preview ?? "",
    updatedAt: row.updated_at,
  };
}

const EXT_LANG: Record<string, string> = {
  ts: "typescript",
  tsx: "typescript",
  mts: "typescript",
  js: "javascript",
  jsx: "javascript",
  mjs: "javascript",
  cjs: "javascript",
  py: "python",
  go: "go",
  rs: "rust",
  md: "markdown",
  json: "json",
  jsonc: "json",
  sql: "sql",
  yml: "yaml",
  yaml: "yaml",
  toml: "toml",
  sh: "shell",
  css: "css",
  html: "html",
};

export function detectLanguage(relPath: string): string {
  const dot = relPath.lastIndexOf(".");
  if (dot < 0) return "text";
  const ext = relPath.slice(dot + 1).toLowerCase();
  return EXT_LANG[ext] ?? (ext || "text");
}

export function extractSymbols(content: string, language: string): string {
  const found = new Set<string>();
  const addMatches = (re: RegExp) => {
    for (const m of content.matchAll(re)) {
      const sym = m[1]?.trim();
      if (sym && sym.length >= 2 && sym.length <= 80) {
        found.add(sym);
        if (found.size >= 40) break;
      }
    }
  };

  if (language === "markdown") {
    addMatches(/^#{1,3}\s+([^\n#]{2,60})/gm);
  } else {
    addMatches(/^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)/gm);
    addMatches(/^\s*(?:export\s+)?(?:abstract\s+)?(?:class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/gm);
    addMatches(/^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)/gm);
    addMatches(/^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)/gm);
    addMatches(/^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)/gm);
    addMatches(/^\s*(?:pub\s+)?(?:async\s+)?(?:fn|struct|trait|enum)\s+([A-Za-z_][A-Za-z0-9_]*)/gm);
  }

  return Array.from(found).join(" ").slice(0, 800);
}

export async function listProjects(
  env: VaultEnv,
  opts: { query?: string; limit?: number } = {},
): Promise<ProjectMeta[]> {
  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (opts.query?.trim()) {
    const like = `%${opts.query.trim()}%`;
    clauses.push("(slug LIKE ? OR name LIKE ? OR description LIKE ? OR tags LIKE ?)");
    binds.push(like, like, like, like);
  }

  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  binds.push(clampLimit(opts.limit));

  const res = await env.VAULT_DB.prepare(
    `SELECT * FROM projects ${where} ORDER BY updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<ProjectRow>();

  return (res.results ?? []).map(mapProjectRow);
}

const COMPACT_PROJECT_FILE_COLUMNS =
  "project_slug, rel_path, language, sha256, size_bytes, r2_key, symbols, updated_at";

export async function getProject(
  env: VaultEnv,
  rawSlug: string,
  opts: { compact?: boolean } = {},
): Promise<{ project: ProjectMeta; files: ProjectFileMeta[] } | null> {
  const slug = validateProjectSlug(rawSlug);
  const cols = opts.compact ? COMPACT_PROJECT_FILE_COLUMNS : "*";

  const [projRes, filesRes] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("SELECT * FROM projects WHERE slug = ?").bind(slug),
    env.VAULT_DB.prepare(
      `SELECT ${cols} FROM project_files WHERE project_slug = ? ORDER BY rel_path ASC`,
    ).bind(slug),
  ]);

  const row = (projRes?.results?.[0] as ProjectRow | undefined) ?? null;
  if (!row) return null;

  return {
    project: mapProjectRow(row),
    files: ((filesRes?.results ?? []) as ProjectFileRow[]).map(mapProjectFileRow),
  };
}

async function readProjectBlob(
  env: VaultEnv,
  slug: string,
  row: ProjectFileRow,
  omitPreview = false,
): Promise<ProjectFileWithContent> {
  const obj = await env.VAULT_BUCKET.get(row.r2_key);
  if (!obj) {
    throw new VaultStorageError(
      `Missing blob in R2 for project ${slug}/${row.rel_path} (${row.r2_key})`,
    );
  }
  const meta = mapProjectFileRow(row);
  return { ...meta, preview: omitPreview ? "" : meta.preview, content: await obj.text() };
}

export async function getProjectFile(
  env: VaultEnv,
  rawSlug: string,
  rawRelPath: string,
): Promise<ProjectFileWithContent | null> {
  const slug = validateProjectSlug(rawSlug);
  const relPath = validateRelPath(rawRelPath);

  const row = await env.VAULT_DB.prepare(
    "SELECT * FROM project_files WHERE project_slug = ? AND rel_path = ?",
  )
    .bind(slug, relPath)
    .first<ProjectFileRow>();
  return row ? readProjectBlob(env, slug, row) : null;
}

export async function pullProjectFiles(
  env: VaultEnv,
  rawSlug: string,
  rawPaths: string[],
): Promise<{ items: ProjectFileWithContent[]; missing: string[] }> {
  const slug = validateProjectSlug(rawSlug);
  const paths = rawPaths.map((p) => validateRelPath(p));
  if (paths.length === 0) return { items: [], missing: [] };

  const batchRes = await env.VAULT_DB.batch<ProjectFileRow>(
    paths.map((relPath) =>
      env.VAULT_DB.prepare(
        `SELECT ${COMPACT_PROJECT_FILE_COLUMNS} FROM project_files WHERE project_slug = ? AND rel_path = ?`,
      ).bind(slug, relPath),
    ),
  );

  const found: ProjectFileRow[] = [];
  const missing: string[] = [];
  for (let i = 0; i < paths.length; i += 1) {
    const row = batchRes[i]?.results?.[0];
    if (row) found.push(row);
    else missing.push(paths[i]!);
  }

  const items = await Promise.all(found.map((row) => readProjectBlob(env, slug, row, true)));
  return { items, missing };
}

export interface SyncProjectFileInput {
  relPath: string;
  content: string;
}

export async function syncProjectFiles(
  env: VaultEnv,
  input: {
    slug: string;
    name?: string;
    description?: string;
    rootPath?: string;
    tags?: string[];
    device?: string;
    allowSecrets?: boolean;
    files: SyncProjectFileInput[];
    deletePaths?: string[];
    audit?: AuditInput;
  },
): Promise<{
  project: ProjectMeta;
  uploaded: number;
  unchanged: number;
  deleted: number;
  blocked: Array<{ relPath: string; secrets: SecretFinding[] }>;
}> {
  const slug = validateProjectSlug(input.slug);
  const now = new Date().toISOString();
  const device = input.device?.trim() || "cli";

  // Single pre-validation + secret-scan pass before touching R2/D1
  const blocked: Array<{ relPath: string; secrets: SecretFinding[] }> = [];
  const cleanFiles: Array<{ relPath: string; content: string }> = [];
  for (const f of input.files) {
    if (typeof f?.content !== "string") {
      throw new VaultInputError("Each project file requires relPath and string content");
    }
    const relPath = validateRelPath(f.relPath);
    if (!input.allowSecrets) {
      const secrets = scanForSecrets(f.content);
      if (secrets.length > 0) {
        blocked.push({ relPath, secrets });
        continue;
      }
    }
    cleanFiles.push({ relPath, content: f.content });
  }
  const cleanDeletes = (input.deletePaths ?? []).map((p) => validateRelPath(p));

  // Prepare hashes, languages, symbols, and previews in parallel
  const prepared = await Promise.all(
    cleanFiles.map(async (file) => {
      const digest = await sha256Hex(file.content);
      const language = detectLanguage(file.relPath);
      return {
        relPath: file.relPath,
        content: file.content,
        digest,
        sizeBytes: textEncoder.encode(file.content).byteLength,
        r2Key: `projects/${slug}/${file.relPath}`,
        language,
        symbols: extractSymbols(file.content, language),
        preview: file.content.slice(0, 600),
      };
    }),
  );

  // 1 D1 batch read: project row + existing file rows + rows to delete
  const readStmts: D1PreparedStatement[] = [
    env.VAULT_DB.prepare("SELECT * FROM projects WHERE slug = ?").bind(slug),
    ...prepared.map((f) =>
      env.VAULT_DB.prepare(
        "SELECT sha256, size_bytes FROM project_files WHERE project_slug = ? AND rel_path = ?",
      ).bind(slug, f.relPath),
    ),
    ...cleanDeletes.map((delPath) =>
      env.VAULT_DB.prepare(
        "SELECT r2_key, size_bytes FROM project_files WHERE project_slug = ? AND rel_path = ?",
      ).bind(slug, delPath),
    ),
  ];
  const readRes = await env.VAULT_DB.batch(readStmts);
  const existingProject = (readRes[0]?.results?.[0] as ProjectRow | undefined) ?? null;

  const name = input.name?.trim() || existingProject?.name || slug;
  const description = input.description ?? existingProject?.description ?? "";
  const rootPath = input.rootPath?.trim() ?? existingProject?.root_path ?? "";
  const tags = input.tags ?? (existingProject ? parseTags(existingProject.tags) : []);
  const createdAt = existingProject?.created_at ?? now;

  let unchanged = 0;
  let deltaFiles = 0;
  let deltaBytes = 0;
  const toWrite: typeof prepared = [];

  for (let i = 0; i < prepared.length; i += 1) {
    const f = prepared[i]!;
    const existing = readRes[1 + i]?.results?.[0] as
      | { sha256: string; size_bytes: number }
      | undefined;
    if (existing && existing.sha256 === f.digest) {
      unchanged += 1;
      continue;
    }
    toWrite.push(f);
    if (existing) {
      deltaBytes += f.sizeBytes - Number(existing.size_bytes ?? 0);
    } else {
      deltaFiles += 1;
      deltaBytes += f.sizeBytes;
    }
  }

  const toDelete: Array<{ relPath: string; r2Key: string }> = [];
  for (let i = 0; i < cleanDeletes.length; i += 1) {
    const row = readRes[1 + prepared.length + i]?.results?.[0] as
      | { r2_key: string; size_bytes: number }
      | undefined;
    if (row) {
      toDelete.push({ relPath: cleanDeletes[i]!, r2Key: row.r2_key });
      deltaFiles -= 1;
      deltaBytes -= Number(row.size_bytes ?? 0);
    }
  }

  // Parallel R2 puts and deletes
  if (toWrite.length > 0 || toDelete.length > 0) {
    await Promise.all([
      ...toWrite.map((f) =>
        env.VAULT_BUCKET.put(f.r2Key, f.content, {
          httpMetadata: { contentType: "text/plain; charset=utf-8" },
          customMetadata: { project: slug, relPath: f.relPath, sha256: f.digest },
        }),
      ),
      ...toDelete.map((d) => env.VAULT_BUCKET.delete(d.r2Key)),
    ]);
  }

  const estFileCount = Math.max(0, Number(existingProject?.file_count ?? 0) + deltaFiles);
  const estTotalBytes = Math.max(0, Number(existingProject?.total_bytes ?? 0) + deltaBytes);

  // 1 D1 batch write: upsert project + upsert/delete project_files + exact stats query
  const writeStmts: D1PreparedStatement[] = [];
  if (!existingProject) {
    writeStmts.push(
      env.VAULT_DB.prepare(
        `INSERT INTO projects (
          slug, name, description, root_path, tags, file_count, total_bytes, source_device, updated_at, created_at
        ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?)
        ON CONFLICT(slug) DO NOTHING`,
      ).bind(slug, name, description, rootPath, JSON.stringify(tags), device, now, createdAt),
    );
  }
  for (const f of toWrite) {
    writeStmts.push(
      env.VAULT_DB.prepare(
        `INSERT INTO project_files (
          project_slug, rel_path, language, sha256, size_bytes, r2_key, symbols, preview, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(project_slug, rel_path) DO UPDATE SET
          language = excluded.language,
          sha256 = excluded.sha256,
          size_bytes = excluded.size_bytes,
          r2_key = excluded.r2_key,
          symbols = excluded.symbols,
          preview = excluded.preview,
          updated_at = excluded.updated_at`,
      ).bind(slug, f.relPath, f.language, f.digest, f.sizeBytes, f.r2Key, f.symbols, f.preview, now),
    );
  }
  for (const d of toDelete) {
    writeStmts.push(
      env.VAULT_DB.prepare(
        "DELETE FROM project_files WHERE project_slug = ? AND rel_path = ?",
      ).bind(slug, d.relPath),
    );
  }
  writeStmts.push(
    env.VAULT_DB.prepare(
      `UPDATE projects
       SET name = ?, description = ?, root_path = ?, tags = ?, file_count = ?, total_bytes = ?, source_device = ?, updated_at = ?
       WHERE slug = ?`,
    ).bind(name, description, rootPath, JSON.stringify(tags), estFileCount, estTotalBytes, device, now, slug),
  );
  if (input.audit) {
    writeStmts.push(
      buildAuditStatement(
        env.VAULT_DB,
        {
          ...input.audit,
          detail:
            input.audit.detail ??
            `uploaded=${toWrite.length},unchanged=${unchanged},deleted=${toDelete.length}`,
        },
        now,
      ),
    );
  }
  writeStmts.push(
    env.VAULT_DB.prepare(
      "SELECT COUNT(*) as file_count, COALESCE(SUM(size_bytes), 0) as total_bytes FROM project_files WHERE project_slug = ?",
    ).bind(slug),
  );

  const writeRes = await env.VAULT_DB.batch(writeStmts);
  const stats = writeRes[writeRes.length - 1]?.results?.[0] as
    | { file_count: number; total_bytes: number }
    | undefined;
  const fileCount = Number(stats?.file_count ?? estFileCount);
  const totalBytes = Number(stats?.total_bytes ?? estTotalBytes);

  // Reconcile projects table stats if concurrent chunks shifted the count/bytes
  if (fileCount !== estFileCount || totalBytes !== estTotalBytes) {
    await env.VAULT_DB.prepare(
      `UPDATE projects
       SET name = ?, description = ?, root_path = ?, tags = ?, file_count = ?, total_bytes = ?, source_device = ?, updated_at = ?
       WHERE slug = ?`,
    )
      .bind(name, description, rootPath, JSON.stringify(tags), fileCount, totalBytes, device, now, slug)
      .run();
  }

  return {
    project: {
      slug,
      name,
      description,
      rootPath,
      tags,
      fileCount,
      totalBytes,
      sourceDevice: device,
      updatedAt: now,
      createdAt,
    },
    uploaded: toWrite.length,
    unchanged,
    deleted: toDelete.length,
    blocked,
  };
}

export async function searchProjectFiles(
  env: VaultEnv,
  opts: { query: string; project?: string; limit?: number },
): Promise<ProjectFileMeta[]> {
  const q = opts.query.trim();
  if (!q) return [];

  const limit = clampLimit(opts.limit ?? 30);
  const plan = planHybridSearch(q, 8);
  const candidateLimit = hybridCandidateLimit(limit);

  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (opts.project?.trim()) {
    clauses.push("project_slug = ?");
    binds.push(validateProjectSlug(opts.project));
  }

  const like = buildMultiTermLikeClause(
    ["rel_path", "symbols", "preview", "language"],
    plan.likeTerms,
  );
  clauses.push(like.sql);
  binds.push(...like.binds, candidateLimit);

  const res = await env.VAULT_DB.prepare(
    `SELECT * FROM project_files WHERE ${clauses.join(" AND ")} ORDER BY updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<ProjectFileRow>();

  const mapped = (res.results ?? []).map(mapProjectFileRow);
  const scored = rankHybridCandidates(
    plan,
    mapped.map((f) => ({
      item: f,
      primary: `${f.relPath} ${f.symbols}`,
      mid: `${f.language} ${f.projectSlug}`,
      body: f.preview,
      updatedAt: f.updatedAt,
      stableKey: `${f.projectSlug}:${f.relPath}`,
    })),
  );
  return applyOptionalAiRerank(env, plan.raw, scored, limit);
}

export async function deleteProject(
  env: VaultEnv,
  rawSlug: string,
  audit?: AuditInput,
): Promise<boolean> {
  const slug = validateProjectSlug(rawSlug);
  const [projRes, filesRes] = await env.VAULT_DB.batch([
    env.VAULT_DB.prepare("SELECT slug FROM projects WHERE slug = ?").bind(slug),
    env.VAULT_DB.prepare("SELECT r2_key FROM project_files WHERE project_slug = ?").bind(slug),
  ]);

  if (!projRes?.results?.[0]) return false;

  const files = (filesRes?.results ?? []) as Array<{ r2_key: string }>;

  const deleteStmts: D1PreparedStatement[] = [
    env.VAULT_DB.prepare("DELETE FROM project_files WHERE project_slug = ?").bind(slug),
    env.VAULT_DB.prepare("DELETE FROM projects WHERE slug = ?").bind(slug),
  ];
  if (audit) {
    deleteStmts.push(buildAuditStatement(env.VAULT_DB, audit));
  }
  await env.VAULT_DB.batch(deleteStmts);
  await deleteR2KeysBatch(
    env.VAULT_BUCKET,
    files.map((f) => f.r2_key),
  );
  return true;
}
