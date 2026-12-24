import { formatContextMarkdown, type ContextWithContent } from "./contexts";
import {
  VaultStorageError,
  parseTags,
  type MemoryRecord,
  type TaskRecord,
  type VaultEnv,
  type VaultItemKind,
  type VaultItemWithContent,
} from "./db";
import type { ProjectFileWithContent, ProjectMeta } from "./projects";

export interface ExportedContext extends ContextWithContent {
  markdown: string;
}

export interface ExportedProject extends ProjectMeta {
  files: ProjectFileWithContent[];
}

export interface VaultExportBundle {
  exportedAt: string;
  vaultName: string;
  items: VaultItemWithContent[];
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

/**
 * Exports the entire vault in 1 D1 batch round-trip + parallel R2 blob reads.
 */
export async function exportVaultBundle(
  env: VaultEnv,
  opts: { includeProjects?: boolean } = {},
): Promise<VaultExportBundle> {
  const includeProjects = Boolean(opts.includeProjects);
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

  const [items, contexts, projectFiles] = await Promise.all([
    Promise.all(
      itemRows.map(async (row): Promise<VaultItemWithContent> => ({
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
        content: await readRequiredBlob(env.VAULT_BUCKET, row.r2_key, `${row.kind}/${row.slug}`),
      })),
    ),
    Promise.all(
      ctxRows.map(async (row): Promise<ExportedContext> => {
        const ctx: ContextWithContent = {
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
          content: await readRequiredBlob(env.VAULT_BUCKET, row.r2_key, `context ${row.slug}`),
        };
        return { ...ctx, markdown: formatContextMarkdown(ctx) };
      }),
    ),
    includeProjects
      ? Promise.all(
          projFileRows.map(async (row): Promise<ProjectFileWithContent> => ({
            projectSlug: row.project_slug,
            relPath: row.rel_path,
            language: row.language,
            sha256: row.sha256,
            sizeBytes: Number(row.size_bytes ?? 0),
            r2Key: row.r2_key,
            symbols: row.symbols ?? "",
            preview: row.preview ?? "",
            updatedAt: row.updated_at,
            content: await readRequiredBlob(
              env.VAULT_BUCKET,
              row.r2_key,
              `project ${row.project_slug}/${row.rel_path}`,
            ),
          })),
        )
      : Promise.resolve([] as ProjectFileWithContent[]),
  ]);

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
    items,
    contexts,
    memories,
    tasks,
  };

  if (includeProjects) {
    const filesByProject = new Map<string, ProjectFileWithContent[]>();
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
