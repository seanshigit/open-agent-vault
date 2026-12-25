import { formatContextMarkdown, type ContextMeta, type ContextWithContent } from "./contexts";
import {
  VaultInputError,
  VaultStorageError,
  parseTags,
  type MemoryRecord,
  type TaskRecord,
  type VaultEnv,
  type VaultItemKind,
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

interface RawRow {
  [key: string]: unknown;
}

function asStr(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

function asNum(v: unknown, fallback = 0): number {
  const n = Number(v);
  return Number.isFinite(n) ? n : fallback;
}

async function readRequiredBlob(bucket: R2Bucket, r2Key: string, label: string): Promise<string> {
  const obj = await bucket.get(r2Key);
  if (!obj) {
    throw new VaultStorageError(`Missing blob in R2 for ${label} (${r2Key})`);
  }
  return obj.text();
}

const ALLOWED_BLOB_PREFIXES = ["skill/", "rule/", "knowledge/", "contexts/", "projects/"];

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
  const itemRows = (batchRes[0]?.results ?? []) as RawRow[];
  const ctxRows = (batchRes[1]?.results ?? []) as RawRow[];
  const memRows = (batchRes[2]?.results ?? []) as RawRow[];
  const taskRows = (batchRes[3]?.results ?? []) as RawRow[];
  const projRows = includeProjects ? ((batchRes[4]?.results ?? []) as RawRow[]) : [];
  const projFileRows = includeProjects ? ((batchRes[5]?.results ?? []) as RawRow[]) : [];

  const mapItemMeta = (r: RawRow): VaultItemMeta => ({
    id: asStr(r.id),
    kind: r.kind as VaultItemKind,
    slug: asStr(r.slug),
    title: asStr(r.title),
    targetPath: asStr(r.target_path),
    tags: parseTags(asStr(r.tags, "[]")),
    sha256: asStr(r.sha256),
    sizeBytes: asNum(r.size_bytes),
    r2Key: asStr(r.r2_key),
    preview: asStr(r.preview),
    sourceDevice: asStr(r.source_device),
    version: asNum(r.version, 1),
    updatedAt: asStr(r.updated_at),
    createdAt: asStr(r.created_at),
  });

  const mapCtxMeta = (r: RawRow): ContextMeta => ({
    id: asStr(r.id),
    slug: asStr(r.slug),
    title: asStr(r.title),
    summary: asStr(r.summary),
    project: asStr(r.project),
    sourceAgent: asStr(r.source_agent),
    tags: parseTags(asStr(r.tags, "[]")),
    sha256: asStr(r.sha256),
    sizeBytes: asNum(r.size_bytes),
    r2Key: asStr(r.r2_key),
    preview: asStr(r.preview),
    version: asNum(r.version, 1),
    shared: Boolean(r.share_token_hash),
    updatedAt: asStr(r.updated_at),
    createdAt: asStr(r.created_at),
  });

  const mapProjFileMeta = (r: RawRow): ProjectFileMeta => ({
    projectSlug: asStr(r.project_slug),
    relPath: asStr(r.rel_path),
    language: asStr(r.language),
    sha256: asStr(r.sha256),
    sizeBytes: asNum(r.size_bytes),
    r2Key: asStr(r.r2_key),
    symbols: asStr(r.symbols),
    preview: asStr(r.preview),
    updatedAt: asStr(r.updated_at),
  });

  let items: Array<VaultItemMeta & { content?: string }>;
  let contexts: ExportedContext[];
  let projectFiles: Array<ProjectFileMeta & { content?: string }>;

  if (manifestOnly) {
    items = itemRows.map(mapItemMeta);
    contexts = ctxRows.map(mapCtxMeta);
    projectFiles = projFileRows.map(mapProjFileMeta);
  } else {
    [items, contexts, projectFiles] = await Promise.all([
      Promise.all(
        itemRows.map(async (r): Promise<VaultItemWithContent> => {
          const meta = mapItemMeta(r);
          return { ...meta, content: await readRequiredBlob(env.VAULT_BUCKET, meta.r2Key, `${meta.kind}/${meta.slug}`) };
        }),
      ),
      Promise.all(
        ctxRows.map(async (r): Promise<ExportedContext> => {
          const meta = mapCtxMeta(r);
          const ctx: ContextWithContent = {
            ...meta,
            content: await readRequiredBlob(env.VAULT_BUCKET, meta.r2Key, `context ${meta.slug}`),
          };
          return { ...ctx, markdown: formatContextMarkdown(ctx) };
        }),
      ),
      includeProjects
        ? Promise.all(
            projFileRows.map(async (r): Promise<ProjectFileWithContent> => {
              const meta = mapProjFileMeta(r);
              return {
                ...meta,
                content: await readRequiredBlob(env.VAULT_BUCKET, meta.r2Key, `project ${meta.projectSlug}/${meta.relPath}`),
              };
            }),
          )
        : Promise.resolve([] as ProjectFileWithContent[]),
    ]);
  }

  const memories: MemoryRecord[] = memRows.map((r) => ({
    id: asStr(r.id),
    category: asStr(r.category),
    content: asStr(r.content),
    tags: parseTags(asStr(r.tags, "[]")),
    sourceAgent: asStr(r.source_agent),
    importance: asNum(r.importance, 3),
    updatedAt: asStr(r.updated_at),
    createdAt: asStr(r.created_at),
  }));

  const tasks: TaskRecord[] = taskRows.map((r) => ({
    id: asStr(r.id),
    title: asStr(r.title),
    status: r.status as TaskRecord["status"],
    notes: asStr(r.notes),
    project: asStr(r.project),
    tags: parseTags(asStr(r.tags, "[]")),
    sourceAgent: asStr(r.source_agent),
    updatedAt: asStr(r.updated_at),
    createdAt: asStr(r.created_at),
  }));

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
    bundle.projects = projRows.map((r) => {
      const slug = asStr(r.slug);
      return {
        slug,
        name: asStr(r.name),
        description: asStr(r.description),
        rootPath: asStr(r.root_path),
        tags: parseTags(asStr(r.tags, "[]")),
        fileCount: asNum(r.file_count),
        totalBytes: asNum(r.total_bytes),
        sourceDevice: asStr(r.source_device),
        updatedAt: asStr(r.updated_at),
        createdAt: asStr(r.created_at),
        files: filesByProject.get(slug) ?? [],
      };
    });
  }

  return bundle;
}
