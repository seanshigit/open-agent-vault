import { sha256Hex } from "./auth";
import {
  VaultInputError,
  VaultStorageError,
  clampLimit,
  type VaultEnv,
} from "./db";
import { scanForSecrets, type SecretFinding } from "./redaction";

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

function parseTags(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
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

export async function getProject(
  env: VaultEnv,
  rawSlug: string,
  opts: { compact?: boolean } = {},
): Promise<{ project: ProjectMeta; files: ProjectFileMeta[] } | null> {
  const slug = validateProjectSlug(rawSlug);
  const row = await env.VAULT_DB.prepare("SELECT * FROM projects WHERE slug = ?")
    .bind(slug)
    .first<ProjectRow>();
  if (!row) return null;

  const cols = opts.compact
    ? "project_slug, rel_path, language, sha256, size_bytes, r2_key, symbols, updated_at"
    : "*";
  const fileRows = await env.VAULT_DB.prepare(
    `SELECT ${cols} FROM project_files WHERE project_slug = ? ORDER BY rel_path ASC`,
  )
    .bind(slug)
    .all<ProjectFileRow>();

  return {
    project: mapProjectRow(row),
    files: (fileRows.results ?? []).map(mapProjectFileRow),
  };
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
  if (!row) return null;

  const obj = await env.VAULT_BUCKET.get(row.r2_key);
  if (!obj) {
    throw new VaultStorageError(
      `Missing blob in R2 for project ${slug}/${relPath} (${row.r2_key})`,
    );
  }
  return { ...mapProjectFileRow(row), content: await obj.text() };
}

export async function pullProjectFiles(
  env: VaultEnv,
  rawSlug: string,
  rawPaths: string[],
): Promise<{ items: ProjectFileWithContent[]; missing: string[] }> {
  const slug = validateProjectSlug(rawSlug);
  const paths = rawPaths.map((p) => validateRelPath(p));
  const items: ProjectFileWithContent[] = [];
  const missing: string[] = [];

  for (const relPath of paths) {
    const file = await getProjectFile(env, slug, relPath);
    if (file) items.push(file);
    else missing.push(relPath);
  }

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

  // Pre-validate all paths before touching R2/D1
  const cleanFiles = input.files.map((f) => {
    if (typeof f?.content !== "string") {
      throw new VaultInputError("Each project file requires relPath and string content");
    }
    return { relPath: validateRelPath(f.relPath), content: f.content };
  });
  const cleanDeletes = (input.deletePaths ?? []).map((p) => validateRelPath(p));

  const existingProject = await env.VAULT_DB.prepare("SELECT * FROM projects WHERE slug = ?")
    .bind(slug)
    .first<ProjectRow>();

  const name = input.name?.trim() || existingProject?.name || slug;
  const description = input.description ?? existingProject?.description ?? "";
  const rootPath = input.rootPath?.trim() ?? existingProject?.root_path ?? "";
  const tags = input.tags ?? (existingProject ? parseTags(existingProject.tags) : []);
  const createdAt = existingProject?.created_at ?? now;

  if (!existingProject) {
    await env.VAULT_DB.prepare(
      `INSERT INTO projects (
        slug, name, description, root_path, tags, file_count, total_bytes, source_device, updated_at, created_at
      ) VALUES (?, ?, ?, ?, ?, 0, 0, ?, ?, ?)`,
    )
      .bind(slug, name, description, rootPath, JSON.stringify(tags), device, now, createdAt)
      .run();
  }

  const blocked: Array<{ relPath: string; secrets: SecretFinding[] }> = [];
  let uploaded = 0;
  let unchanged = 0;
  let deleted = 0;

  for (const file of cleanFiles) {
    if (!input.allowSecrets) {
      const secrets = scanForSecrets(file.content);
      if (secrets.length > 0) {
        blocked.push({ relPath: file.relPath, secrets });
        continue;
      }
    }

    const digest = await sha256Hex(file.content);
    const existingFile = await env.VAULT_DB.prepare(
      "SELECT sha256 FROM project_files WHERE project_slug = ? AND rel_path = ?",
    )
      .bind(slug, file.relPath)
      .first<{ sha256: string }>();

    if (existingFile && existingFile.sha256 === digest) {
      unchanged += 1;
      continue;
    }

    const r2Key = `projects/${slug}/${file.relPath}`;
    const sizeBytes = textEncoder.encode(file.content).byteLength;
    const language = detectLanguage(file.relPath);
    const symbols = extractSymbols(file.content, language);
    const preview = file.content.slice(0, 600);

    await env.VAULT_BUCKET.put(r2Key, file.content, {
      httpMetadata: { contentType: "text/plain; charset=utf-8" },
      customMetadata: { project: slug, relPath: file.relPath, sha256: digest },
    });

    await env.VAULT_DB.prepare(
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
    )
      .bind(slug, file.relPath, language, digest, sizeBytes, r2Key, symbols, preview, now)
      .run();

    uploaded += 1;
  }

  for (const delPath of cleanDeletes) {
    const row = await env.VAULT_DB.prepare(
      "SELECT r2_key FROM project_files WHERE project_slug = ? AND rel_path = ?",
    )
      .bind(slug, delPath)
      .first<{ r2_key: string }>();
    if (row) {
      await env.VAULT_BUCKET.delete(row.r2_key);
      await env.VAULT_DB.prepare(
        "DELETE FROM project_files WHERE project_slug = ? AND rel_path = ?",
      )
        .bind(slug, delPath)
        .run();
      deleted += 1;
    }
  }

  const stats = await env.VAULT_DB.prepare(
    "SELECT COUNT(*) as file_count, COALESCE(SUM(size_bytes), 0) as total_bytes FROM project_files WHERE project_slug = ?",
  )
    .bind(slug)
    .first<{ file_count: number; total_bytes: number }>();

  const fileCount = Number(stats?.file_count ?? 0);
  const totalBytes = Number(stats?.total_bytes ?? 0);

  await env.VAULT_DB.prepare(
    `UPDATE projects
     SET name = ?, description = ?, root_path = ?, tags = ?, file_count = ?, total_bytes = ?, source_device = ?, updated_at = ?
     WHERE slug = ?`,
  )
    .bind(name, description, rootPath, JSON.stringify(tags), fileCount, totalBytes, device, now, slug)
    .run();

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
    uploaded,
    unchanged,
    deleted,
    blocked,
  };
}

export async function searchProjectFiles(
  env: VaultEnv,
  opts: { query: string; project?: string; limit?: number },
): Promise<ProjectFileMeta[]> {
  const q = opts.query.trim();
  if (!q) return [];

  const clauses: string[] = [];
  const binds: unknown[] = [];

  if (opts.project?.trim()) {
    clauses.push("project_slug = ?");
    binds.push(validateProjectSlug(opts.project));
  }

  const like = `%${q}%`;
  clauses.push("(rel_path LIKE ? OR symbols LIKE ? OR preview LIKE ? OR language LIKE ?)");
  binds.push(like, like, like, like);
  binds.push(clampLimit(opts.limit ?? 30));

  const res = await env.VAULT_DB.prepare(
    `SELECT * FROM project_files WHERE ${clauses.join(" AND ")} ORDER BY updated_at DESC LIMIT ?`,
  )
    .bind(...binds)
    .all<ProjectFileRow>();

  const needle = q.toLowerCase();
  const mapped = (res.results ?? []).map(mapProjectFileRow);
  // Rank exact symbol / path hits above preview-only hits
  mapped.sort((a, b) => {
    const score = (f: ProjectFileMeta) =>
      (f.symbols.toLowerCase().includes(needle) ? 4 : 0) +
      (f.relPath.toLowerCase().includes(needle) ? 2 : 0) +
      (f.preview.toLowerCase().includes(needle) ? 1 : 0);
    return score(b) - score(a);
  });
  return mapped;
}

export async function deleteProject(env: VaultEnv, rawSlug: string): Promise<boolean> {
  const slug = validateProjectSlug(rawSlug);
  const existing = await env.VAULT_DB.prepare("SELECT slug FROM projects WHERE slug = ?")
    .bind(slug)
    .first<{ slug: string }>();
  if (!existing) return false;

  const files = await env.VAULT_DB.prepare(
    "SELECT r2_key FROM project_files WHERE project_slug = ?",
  )
    .bind(slug)
    .all<{ r2_key: string }>();

  for (const f of files.results ?? []) {
    await env.VAULT_BUCKET.delete(f.r2_key);
  }
  await env.VAULT_DB.prepare("DELETE FROM project_files WHERE project_slug = ?").bind(slug).run();
  await env.VAULT_DB.prepare("DELETE FROM projects WHERE slug = ?").bind(slug).run();
  return true;
}
