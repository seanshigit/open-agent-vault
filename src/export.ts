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

interface RawVaultItemRow {
  id: string;
  kind: VaultItemKind;
  slug: string;
  title: string;
  target_path: string;
  tags: string;
  sha256: string;
  size_bytes: number;
  r2_key: string;
  preview: string;
  source_device: string;
  version: number;
  updated_at: string;
  created_at: string;
}

interface RawContextRow {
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

interface RawMemoryRow {
  id: string;
  category: string;
  content: string;
  tags: string;
  source_agent: string;
  importance: number;
  updated_at: string;
  created_at: string;
}

interface RawTaskRow {
  id: string;
  title: string;
  status: TaskRecord["status"];
  notes: string;
  project: string;
  tags: string;
  source_agent: string;
  updated_at: string;
  created_at: string;
}

interface RawProjectRow {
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

interface RawProjectFileRow {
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
  const itemRows = (batchRes[0]?.results ?? []) as RawVaultItemRow[];
  const ctxRows = (batchRes[1]?.results ?? []) as RawContextRow[];
  const memRows = (batchRes[2]?.results ?? []) as RawMemoryRow[];
  const taskRows = (batchRes[3]?.results ?? []) as RawTaskRow[];
  const projRows = includeProjects ? ((batchRes[4]?.results ?? []) as RawProjectRow[]) : [];
  const projFileRows = includeProjects ? ((batchRes[5]?.results ?? []) as RawProjectFileRow[]) : [];

  const mapItemMeta = (row: RawVaultItemRow): VaultItemMeta => ({
    id: row.id,
    kind: row.kind,
    slug: row.slug,
    title: row.title,
    targetPath: row.target_path,
    tags: parseTags(row.tags),
    sha256: row.sha256,
    sizeBytes: Number(row.size_bytes ?? 0),
    r2Key: row.r2_key,
    preview: row.preview ?? "",
    sourceDevice: row.source_device,
    version: Number(row.version ?? 1),
    updatedAt: row.updated_at,
    createdAt: row.created_at,
  });

  const mapCtxMeta = (row: RawContextRow): ContextMeta => ({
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
  });

  const mapProjFileMeta = (row: RawProjectFileRow): ProjectFileMeta => ({
    projectSlug: row.project_slug,
    relPath: row.rel_path,
    language: row.language,
    sha256: row.sha256,
    sizeBytes: Number(row.size_bytes ?? 0),
    r2Key: row.r2_key,
    symbols: row.symbols ?? "",
    preview: row.preview ?? "",
    updatedAt: row.updated_at,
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
        itemRows.map(async (row): Promise<VaultItemWithContent> => ({
          ...mapItemMeta(row),
          content: await readRequiredBlob(env.VAULT_BUCKET, row.r2_key, `${row.kind}/${row.slug}`),
        })),
      ),
      Promise.all(
        ctxRows.map(async (row): Promise<ExportedContext> => {
          const ctx: ContextWithContent = {
            ...mapCtxMeta(row),
            content: await readRequiredBlob(env.VAULT_BUCKET, row.r2_key, `context ${row.slug}`),
          };
          return { ...ctx, markdown: formatContextMarkdown(ctx) };
        }),
      ),
      includeProjects
        ? Promise.all(
            projFileRows.map(async (row): Promise<ProjectFileWithContent> => ({
              ...mapProjFileMeta(row),
              content: await readRequiredBlob(
                env.VAULT_BUCKET,
                row.r2_key,
                `project ${row.project_slug}/${row.rel_path}`,
              ),
            })),
          )
        : Promise.resolve([] as ProjectFileWithContent[]),
    ]);
  }

  const memories: MemoryRecord[] = memRows.map((row) => ({
    id: row.id,
    category: row.category,
    content: row.content,
    tags: parseTags(row.tags),
    sourceAgent: row.source_agent,
    importance: Number(row.importance ?? 3),
    updatedAt: row.updated_at,
    createdAt: row.created_at,
  }));

  const tasks: TaskRecord[] = taskRows.map((row) => ({
    id: row.id,
    title: row.title,
    status: row.status,
    notes: row.notes,
    project: row.project,
    tags: parseTags(row.tags),
    sourceAgent: row.source_agent,
    updatedAt: row.updated_at,
    createdAt: row.created_at,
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
    bundle.projects = projRows.map((row) => ({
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
      files: filesByProject.get(row.slug) ?? [],
    }));
  }

  return bundle;
}

export function renderVaultIndexMarkdown(bundle: VaultExportBundle): string {
  const lines = [
    `# ${bundle.vaultName} — Portable AI Index`,
    "",
    `- Exported: \`${bundle.exportedAt}\``,
    `- Assets: **${bundle.items.length}** · Contexts: **${bundle.contexts.length}** · Memories: **${bundle.memories.length}** · Tasks: **${bundle.tasks.length}**${bundle.projects ? ` · Projects: **${bundle.projects.length}**` : ""}`,
    "",
    "## Quick Links",
    "",
    "- [Memories & Habits](./memories.md)",
    "- [Tasks](./tasks.md)",
  ];

  if (bundle.contexts.length > 0) {
    lines.push("", "## AI Contexts", "", "| Slug | Title | Project | Version |", "| :--- | :--- | :--- | :---: |");
    for (const c of bundle.contexts) {
      lines.push(`| [${c.slug}](./contexts/${c.slug}.md) | ${c.title.replace(/\|/g, "\\|")} | ${c.project || "-"} | v${c.version} |`);
    }
  }

  if (bundle.items.length > 0) {
    lines.push("", "## Skills, Rules & Knowledge", "");
    for (const it of bundle.items) {
      const dir = it.kind === "skill" ? "skills" : it.kind === "rule" ? "rules" : "knowledge";
      lines.push(`- \`${it.kind}\` [${it.slug}](./${dir}/${it.slug}) (v${it.version})`);
    }
  }

  if (bundle.projects && bundle.projects.length > 0) {
    lines.push("", "## Projects", "");
    for (const p of bundle.projects) {
      lines.push(`- **${p.slug}** (${p.files.length} files) — \`./projects/${p.slug}/\``);
    }
  }

  return lines.join("\n") + "\n";
}
