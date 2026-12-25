import { formatContextMarkdown, type ContextMeta, type ContextWithContent } from "./contexts";
import {
  VaultInputError,
  VaultStorageError,
  mapItemRow,
  mapMemoryRow,
  mapTaskRow,
  parseTags,
  type MemoryRecord,
  type TaskRecord,
  type VaultEnv,
  type VaultItemMeta,
  type VaultItemWithContent,
} from "./db";
import type { ProjectFileMeta, ProjectFileWithContent, ProjectMeta } from "./projects";

export interface ExportedContext extends ContextMeta {
  content?: string;
  markdown?: string;
}

export interface ExportedProject extends ProjectMeta {
  files: Array<ProjectFileMeta & { content?: string }>;
}

export interface VaultExportBundle {
  exportedAt: string;
  vaultName: string;
  manifestOnly?: boolean;
  items: Array<VaultItemMeta & { content?: string }>;
  contexts: ExportedContext[];
  memories: MemoryRecord[];
  tasks: TaskRecord[];
  projects?: ExportedProject[];
}

interface CtxRow {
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

interface ProjRow {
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

interface ProjFileRow {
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

const ALLOWED_BLOB_PREFIXES = ["skill/", "rule/", "knowledge/", "contexts/", "projects/"];

async function readRequiredBlob(bucket: R2Bucket, r2Key: string, label: string): Promise<string> {
  const obj = await bucket.get(r2Key);
  if (!obj) {
    throw new VaultStorageError(`Missing blob in R2 for ${label} (${r2Key})`);
  }
  return obj.text();
}

/**
 * Fetches up to 25 R2 blobs in parallel for chunked Free-tier-safe export.
 */
export async function exportVaultBlobs(
  env: VaultEnv,
  keys: string[],
): Promise<Record<string, string>> {
  if (!Array.isArray(keys) || keys.length === 0 || keys.length > 25) {
    throw new VaultInputError("keys must be an array of 1 to 25 R2 keys");
  }
  const uniqueKeys = Array.from(new Set(keys));
  for (const k of uniqueKeys) {
    if (
      typeof k !== "string" ||
      !k ||
      k.includes("\0") ||
      k.includes("..") ||
      !ALLOWED_BLOB_PREFIXES.some((p) => k.startsWith(p))
    ) {
      throw new VaultInputError(`Invalid R2 blob key: ${String(k)}`);
    }
  }

  const entries = await Promise.all(
    uniqueKeys.map(async (key): Promise<[string, string]> => [
      key,
      await readRequiredBlob(env.VAULT_BUCKET, key, key),
    ]),
  );
  return Object.fromEntries(entries);
}

/**
 * Exports the entire vault in 1 D1 batch round-trip + parallel R2 blob reads
 * (or 0 R2 ops when manifestOnly=true for Free-tier-safe chunked export).
 */
export async function exportVaultBundle(
  env: VaultEnv,
  opts: { includeProjects?: boolean; manifestOnly?: boolean } = {},
): Promise<VaultExportBundle> {
  const includeProjects = Boolean(opts.includeProjects);
  const manifestOnly = Boolean(opts.manifestOnly);
  const stmts: D1PreparedStatement[] = [
    env.VAULT_DB.prepare("SELECT * FROM vault_items ORDER BY updated_at DESC"),
    env.VAULT_DB.prepare("SELECT * FROM contexts ORDER BY updated_at DESC"),
    env.VAULT_DB.prepare("SELECT * FROM memories ORDER BY importance DESC, updated_at DESC"),
    env.VAULT_DB.prepare("SELECT * FROM tasks ORDER BY updated_at DESC"),
  ];
  if (includeProjects) {
    stmts.push(
      env.VAULT_DB.prepare("SELECT * FROM projects ORDER BY updated_at DESC"),
      env.VAULT_DB.prepare("SELECT * FROM project_files ORDER BY project_slug ASC, rel_path ASC"),
    );
  }

  const batchRes = await env.VAULT_DB.batch(stmts);
  const itemMetas = ((batchRes[0]?.results ?? []) as Parameters<typeof mapItemRow>[0][]).map(mapItemRow);
  const ctxMetas = ((batchRes[1]?.results ?? []) as CtxRow[]).map((r): ContextMeta => ({
    id: r.id,
    slug: r.slug,
    title: r.title,
    summary: r.summary ?? "",
    project: r.project ?? "",
    sourceAgent: r.source_agent ?? "",
    tags: parseTags(r.tags),
    sha256: r.sha256,
    sizeBytes: Number(r.size_bytes ?? 0),
    r2Key: r.r2_key,
    preview: r.preview ?? "",
    version: Number(r.version ?? 1),
    shared: Boolean(r.share_token_hash),
    updatedAt: r.updated_at,
    createdAt: r.created_at,
  }));
  const memories = ((batchRes[2]?.results ?? []) as Parameters<typeof mapMemoryRow>[0][]).map(mapMemoryRow);
  const tasks = ((batchRes[3]?.results ?? []) as Parameters<typeof mapTaskRow>[0][]).map(mapTaskRow);
  const projRows = includeProjects ? ((batchRes[4]?.results ?? []) as ProjRow[]) : [];
  const projFileMetas = includeProjects
    ? ((batchRes[5]?.results ?? []) as ProjFileRow[]).map((r): ProjectFileMeta => ({
        projectSlug: r.project_slug,
        relPath: r.rel_path,
        language: r.language,
        sha256: r.sha256,
        sizeBytes: Number(r.size_bytes ?? 0),
        r2Key: r.r2_key,
        symbols: r.symbols ?? "",
        preview: r.preview ?? "",
        updatedAt: r.updated_at,
      }))
    : [];

  let items: Array<VaultItemMeta & { content?: string }> = itemMetas;
  let contexts: ExportedContext[] = ctxMetas;
  let projectFiles: Array<ProjectFileMeta & { content?: string }> = projFileMetas;

  if (!manifestOnly) {
    [items, contexts, projectFiles] = await Promise.all([
      Promise.all(
        itemMetas.map(async (meta): Promise<VaultItemWithContent> => ({
          ...meta,
          content: await readRequiredBlob(env.VAULT_BUCKET, meta.r2Key, `${meta.kind}/${meta.slug}`),
        })),
      ),
      Promise.all(
        ctxMetas.map(async (meta): Promise<ExportedContext> => {
          const ctx: ContextWithContent = {
            ...meta,
            content: await readRequiredBlob(env.VAULT_BUCKET, meta.r2Key, `context ${meta.slug}`),
          };
          return { ...ctx, markdown: formatContextMarkdown(ctx) };
        }),
      ),
      Promise.all(
        projFileMetas.map(async (meta): Promise<ProjectFileWithContent> => ({
          ...meta,
          content: await readRequiredBlob(env.VAULT_BUCKET, meta.r2Key, `project ${meta.projectSlug}/${meta.relPath}`),
        })),
      ),
    ]);
  }

  const bundle: VaultExportBundle = {
    exportedAt: new Date().toISOString(),
    vaultName: env.VAULT_NAME || "Open Agent Vault",
    ...(manifestOnly ? { manifestOnly: true } : {}),
    items,
    contexts,
    memories,
    tasks,
  };

  if (includeProjects) {
    const filesByProject = new Map<string, Array<ProjectFileMeta & { content?: string }>>();
    for (const f of projectFiles) {
      const list = filesByProject.get(f.projectSlug) ?? [];
      list.push(f);
      filesByProject.set(f.projectSlug, list);
    }
    bundle.projects = projRows.map((r) => ({
      slug: r.slug,
      name: r.name,
      description: r.description,
      rootPath: r.root_path,
      tags: parseTags(r.tags),
      fileCount: Number(r.file_count ?? 0),
      totalBytes: Number(r.total_bytes ?? 0),
      sourceDevice: r.source_device,
      updatedAt: r.updated_at,
      createdAt: r.created_at,
      files: filesByProject.get(r.slug) ?? [],
    }));
  }

  return bundle;
}
