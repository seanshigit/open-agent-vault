import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  SUPPORTED_TARGETS,
  captureAgentTranscript,
  checkCompiledRulesDrift,
  compileAllTargets,
  compileRulesForTarget,
  findLatestTranscript,
  parseSessionTranscript,
  syncCompiledRules,
} from "./adapters.mjs";
import {
  VALID_DRIVERS,
  collectChangedBlobKeys,
  detectAvailableDrives,
  formatDriveList,
  mirrorAssetsToLocalDrive,
  pullContextsFromDrive,
  pushToDrive,
  runWithConcurrency,
  validateDriveName,
} from "./drives.mjs";
import {
  createMasterRulesRecompileController,
  getDaemonStatus,
  installDaemon,
  runAutoCaptureScan,
  startVaultWatcher,
  uninstallDaemon,
  validateAutoMirrorTarget,
  validateMasterRulesPath,
} from "./watch.mjs";
import {
  appendTelemetryEvent,
  buildInsightsData,
  classifyError,
  formatInsightsMarkdown,
  readTelemetryEvents,
  uploadTelemetryBatch,
} from "./telemetry.mjs";
import { cmdMcp } from "./mcp-installer.mjs";
import { cmdDoctor } from "./doctor.mjs";
import { cmdHooks } from "./hooks.mjs";
import { cmdDiff, cmdResolve } from "./merge.mjs";
import { cmdFeedback, cmdNote, cmdOutline, cmdSection } from "./note.mjs";
import { cmdUpgrade } from "./upgrade.mjs";

export {
  cmdMcp,
  cmdDoctor,
  cmdHooks,
  cmdDiff,
  cmdResolve,
  cmdUpgrade,
  cmdOutline,
  cmdSection,
  cmdNote,
  cmdFeedback,
};

export const HELP_TEXT = `Open Agent Vault CLI (oav)

Commands:
  oav init --url <worker-url> --token <api-key>   Configure vault connection
  oav status                                       Compare local skills/rules with cloud
  oav push [--force] [--allow-secrets] [--e2ee]    Upload changed local skills & rules
  oav pull [--force] [--no-backup] [--e2ee]        Restore cloud skills & rules locally
  oav diff [kind] [slug] [--e2ee] [--json]         Show unified diffs & conflict status vs cloud
  oav resolve <kind> <slug> --keep <local|remote|merge> [--no-push] [--no-backup] [--e2ee]
                                                   3-way diff3 merge & safe conflict resolution
  oav watch [--debounce 3000] [--auto-mirror all] [--master-rules <path>] [--readonly] [--auto-capture]
                                                   Watch local rules/skills (targeted fast-path)
  oav daemon <install|uninstall|status> [--auto-mirror] [--auto-capture]
                                                   Manage macOS LaunchAgent background sync
  oav hooks <install|status|uninstall|run> [--git [dir]] [--agent claude|codex|antigravity|all] [--all] [--dry-run] [--json]
                                                   Install/manage Git post-commit & Claude/Codex/Antigravity Stop hooks
  oav mcp <install|status|uninstall> --client <c>  One-click MCP setup (codex/claude/antigravity/cursor)
  oav doctor [--json]                              8-point end-to-end health, drift & security diagnostics
  oav rules <compile|sync|drift> [masterPath] [--target <name>] [--readonly] [--dry-run] [--json]
                                                   Compile, sync (0444 readonly), & check rules drift
  oav outline <kind> <slug> [--json]               Fetch progressive Markdown heading outline (skill|rule|knowledge|context)
  oav section <kind> <slug> <sectionId> [--offset N] [--max-bytes N] [--expected-sha256 <sha>] [--json]
                                                   Fetch byte-bounded Markdown section with CAS drift check
  oav note <slug> [--section "<Heading>"] (--stdin|--text "..."|--file <path>) [--project <slug>] [--status active|pending_verification] [--reconcile] [--force] [--json]
                                                   Append secret-scanned, fence-aware note to a context
  oav feedback <used|rejected|outdated> <id> [--kind memory|context] [--verify] [--superseded-by <id>] [--json]
                                                   Record recall adoption feedback & verify pending entries
  oav capture [--file <path>] [--agent <name>] [--slug <slug>] [--project <slug>] [--status active|pending_verification] [--quiet]
                                                   Capture & redact local session transcript
  oav history <kind> <slug>                        List version snapshots of a vault item
  oav revert <kind> <slug> <version>               Roll back a vault item to a prior version
  oav audit [--limit 50] [--action] [--actor]      View agent & API write audit log
  oav token <create|list|revoke> [...]             Manage scoped API tokens
  oav memory add "<text>" [--category habit] [--project <slug>] [--status active|pending_verification]
                                                   Save a habit or preference
  oav memory list [query] [--project <slug>] [--status <state>] [--include-inactive] [--include-cross-project]
                                                   Search cloud memories with governance metadata
  oav task add "<title>" [--status done] [--notes] Log a task record
  oav task list                                    List cloud tasks
  oav project push [dir] [--slug <name>]           Upload & index a local project to cloud
  oav project list [query]                         List cloud-archived projects
  oav project search "<query>" [--project <slug>]  Search indexed symbols & files
  oav project get <slug> <relPath>                 Directly recall a cloud project file
  oav project pull <slug> [targetDir] [--force]    Restore a cloud project locally
  oav context save <slug> [--file|--text] [--project <slug>] [--status active|pending_verification] [--share]
                                                   Save/append universal AI context
  oav context list [query] [--project <slug>] [--status <state>] [--include-inactive] [--include-cross-project]
                                                   List saved AI contexts
  oav context get <slug> [--raw] [--project <slug>] Fetch context JSON or raw Markdown
  oav context share <slug> [--revoke]              Generate or revoke read-only AI URL
  oav context export <dir>                         Export all contexts + _INDEX.md to any cloud drive
  oav drive detect                                 Auto-detect mounted cloud drives & CLIs
  oav drive add <name> --driver <type> [...]       Register a cloud drive bridge
  oav drive list / remove <name>                   Manage configured cloud drives
  oav drive push [name] [--all] [--include-projects] Sync portable AI bundle to cloud drive(s)
  oav drive pull [name]                            Pull contexts from cloud drive into Vault
  oav insights [--days 7] [--json] [--upload-telemetry] [--save-report] Real CLI + cloud insights & funnel
  oav upgrade [--check] [--json]                   Check pinned npm/GitHub releases & safely upgrade CLI`;

export async function cmdStatus(ctx) {
  const cfg = ctx.loadConfig();
  const local = ctx.discoverLocalAssets(cfg);
  const { items: remote } = await ctx.apiRequest(cfg, "/api/items?limit=500&compact=1");
  const remoteMap = new Map(remote.map((r) => [`${r.kind}:${r.slug}`, r]));

  let synced = 0;
  let dirty = 0;
  let localOnly = 0;
  for (const asset of local) {
    const match = remoteMap.get(`${asset.kind}:${asset.slug}`);
    if (!match) {
      localOnly += 1;
      console.log(`  [local-only] ${asset.kind}/${asset.slug}`);
    } else if (match.sha256 !== asset.sha256) {
      dirty += 1;
      console.log(`  [modified]   ${asset.kind}/${asset.slug}`);
    } else {
      synced += 1;
    }
  }
  console.log(
    `\nDiscovered ${local.length} local assets: ${synced} synced, ${dirty} modified, ${localOnly} local-only (remote total: ${remote.length})`,
  );
}

export async function cmdMemory(ctx, sub, rest, flags = {}) {
  const cfg = ctx.loadConfig();
  if (sub === "add") {
    const content = rest.join(" ").trim();
    if (!content) {
      throw new Error(
        'Usage: oav memory add "<text>" [--category habit] [--project <slug>] [--status active|pending_verification]',
      );
    }
    const projectSlug =
      typeof flags.project === "string" && flags.project.trim()
        ? flags.project.trim()
        : typeof flags["project-slug"] === "string" && flags["project-slug"].trim()
          ? flags["project-slug"].trim()
          : undefined;
    const status =
      typeof flags.status === "string" && flags.status.trim() ? flags.status.trim() : undefined;
    const supersededBy =
      typeof flags["superseded-by"] === "string" && flags["superseded-by"].trim()
        ? flags["superseded-by"].trim()
        : undefined;
    const { memory } = await ctx.apiRequest(cfg, "/api/memories", {
      method: "POST",
      body: JSON.stringify({
        content,
        category: typeof flags.category === "string" && flags.category.trim() ? flags.category.trim() : "habit",
        sourceAgent: "cli",
        ...(projectSlug ? { projectSlug } : {}),
        ...(status ? { status } : {}),
        ...(supersededBy ? { supersededBy } : {}),
      }),
    });
    if (flags.json) {
      console.log(JSON.stringify({ memory }, null, 2));
    } else {
      console.log(`Saved memory ${memory.id}${memory.status ? ` [${memory.status}]` : ""}`);
    }
    return memory;
  }
  const q = rest.join(" ").trim();
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (typeof flags.category === "string" && flags.category.trim()) params.set("category", flags.category.trim());
  if (typeof flags.project === "string" && flags.project.trim()) params.set("project", flags.project.trim());
  if (typeof flags.status === "string" && flags.status.trim()) params.set("status", flags.status.trim());
  if (flags["include-inactive"]) params.set("includeInactive", "1");
  if (flags["include-cross-project"]) params.set("includeCrossProject", "1");
  const qs = params.toString() ? `?${params.toString()}` : "";
  const { memories } = await ctx.apiRequest(cfg, `/api/memories${qs}`);
  if (flags.json) {
    console.log(JSON.stringify({ memories }, null, 2));
    return memories;
  }
  for (const m of memories) {
    const meta = [
      m.category,
      m.status && m.status !== "active" ? m.status : "",
      m.projectSlug || "",
      m.analogyOnly ? "analogy-only" : "",
    ]
      .filter(Boolean)
      .join(" · ");
    console.log(`[${meta}] ${m.content} (${m.updatedAt.slice(0, 10)})`);
  }
  return memories;
}

export async function cmdTask(ctx, sub, rest, flags) {
  const cfg = ctx.loadConfig();
  if (sub === "add") {
    const title = rest.join(" ").trim();
    if (!title) throw new Error('Usage: oav task add "<title>" [--status open] [--notes "..."]');
    const { task } = await ctx.apiRequest(cfg, "/api/tasks", {
      method: "POST",
      body: JSON.stringify({
        title,
        status: flags.status || "open",
        project: flags.project || "",
        notes: flags.notes || "",
        sourceAgent: "cli",
      }),
    });
    console.log(`Logged task ${task.id} [${task.status}]`);
    return;
  }
  const { tasks } = await ctx.apiRequest(cfg, "/api/tasks");
  for (const t of tasks) console.log(`[${t.status}] ${t.title}${t.project ? ` (${t.project})` : ""}`);
}

function readStdinUtf8() {
  if (process.stdin.isTTY) return "";
  return fs.readFileSync(0, "utf8");
}

export async function cmdProject(ctx, sub, rest, flags) {
  const cfg = ctx.loadConfig();

  if (sub === "push") {
    const dir = path.resolve(rest[0] || ".");
    const slug = String(flags.slug || path.basename(dir)).replace(/[^a-zA-Z0-9._-]/g, "-");
    const localFiles = ctx.scanLocalProject(dir);
    let remoteFiles = [];
    try {
      const existing = await ctx.apiRequest(cfg, `/api/projects/${encodeURIComponent(slug)}?compact=1`);
      remoteFiles = existing.files || [];
    } catch (err) {
      if (!String(err.message).startsWith("404")) throw err;
    }

    const remoteSha = new Map(remoteFiles.map((f) => [f.relPath, f.sha256]));
    const localPaths = new Set(localFiles.map((f) => f.relPath));
    const changed = localFiles.filter((f) => remoteSha.get(f.relPath) !== f.sha256);
    const deletePaths = remoteFiles.map((f) => f.relPath).filter((p) => !localPaths.has(p));

    if (remoteFiles.length > 0 && changed.length === 0 && deletePaths.length === 0) {
      console.log(`Project '${slug}' is already up to date (${localFiles.length} files).`);
      return;
    }

    const fileChunks = changed.length > 0 ? ctx.chunkArray(changed, ctx.PUSH_CHUNK_SIZE) : [[]];
    const responses = await Promise.all(
      fileChunks.map((chunk, idx) =>
        ctx.apiRequest(cfg, `/api/projects/${encodeURIComponent(slug)}/sync`, {
          method: "POST",
          body: JSON.stringify({
            name: flags.name || slug,
            description: flags.description || "",
            rootPath: dir,
            device: cfg.device || os.hostname(),
            allowSecrets: Boolean(flags["allow-secrets"]),
            files: chunk.map(({ relPath, content }) => ({ relPath, content })),
            deletePaths: idx === 0 ? deletePaths : [],
          }),
        }),
      ),
    );

    const totalUploaded = responses.reduce((s, r) => s + (r.uploaded || 0), 0);
    const totalUnchanged =
      localFiles.length - changed.length + responses.reduce((s, r) => s + (r.unchanged || 0), 0);
    const totalDeleted = responses.reduce((s, r) => s + (r.deleted || 0), 0);
    const allBlocked = responses.flatMap((r) => r.blocked || []);
    const finalCount = responses[responses.length - 1]?.project?.fileCount ?? localFiles.length;

    console.log(
      `Project '${slug}' synced: ${totalUploaded} uploaded, ${totalUnchanged} unchanged, ${totalDeleted} deleted (total ${finalCount} files).`,
    );
    if (allBlocked.length) {
      console.warn(`Blocked ${allBlocked.length} file(s) containing secret patterns:`);
      for (const b of allBlocked) {
        console.warn(`  - ${b.relPath}: ${b.secrets.map((s) => `${s.rule}@L${s.line}`).join(", ")}`);
      }
    }
    return;
  }

  if (sub === "list") {
    const q = rest.join(" ").trim();
    const qs = q ? `?q=${encodeURIComponent(q)}` : "";
    const { projects } = await ctx.apiRequest(cfg, `/api/projects${qs}`);
    for (const p of projects) {
      console.log(`${p.slug} (${p.fileCount} files, ${Math.round(p.totalBytes / 1024)} KB) — ${p.updatedAt.slice(0, 16)}`);
    }
    return;
  }

  if (sub === "search") {
    const q = rest.join(" ").trim();
    if (!q) throw new Error('Usage: oav project search "<query>" [--project <slug>]');
    const params = new URLSearchParams({ q });
    if (flags.project) params.set("project", String(flags.project));
    const { files } = await ctx.apiRequest(cfg, `/api/projects/search?${params.toString()}`);
    for (const f of files) {
      console.log(`${f.projectSlug}/${f.relPath}${f.symbols ? `  [${f.symbols.slice(0, 70)}]` : ""}`);
    }
    return;
  }

  if (sub === "get") {
    const [slug, relPath] = rest;
    if (!slug || !relPath) throw new Error("Usage: oav project get <slug> <relPath>");
    const { file } = await ctx.apiRequest(
      cfg,
      `/api/projects/${encodeURIComponent(slug)}/file?path=${encodeURIComponent(relPath)}`,
    );
    process.stdout.write(file.content);
    return;
  }

  if (sub === "pull") {
    const [slug, targetArg] = rest;
    if (!slug) throw new Error("Usage: oav project pull <slug> [targetDir] [--force]");
    const targetDir = path.resolve(targetArg || slug);
    fs.mkdirSync(targetDir, { recursive: true });

    const { files } = await ctx.apiRequest(cfg, `/api/projects/${encodeURIComponent(slug)}?compact=1`);
    const toFetch = [];
    let skipped = 0;
    let conflicts = 0;
    let blocked = 0;

    for (const f of files) {
      const abs = ctx.resolveAllowedProjectTarget(targetDir, f.relPath);
      if (!abs) {
        blocked += 1;
        console.warn(`  [blocked] Refusing unsafe project path: ${f.relPath}`);
        continue;
      }
      if (fs.existsSync(abs)) {
        const localSha = ctx.sha256(fs.readFileSync(abs, "utf8"));
        if (localSha === f.sha256) {
          skipped += 1;
          continue;
        }
        if (!flags.force) {
          conflicts += 1;
          console.error(`  [conflict] Local file differs at ${f.relPath}. Use --force to overwrite.`);
          continue;
        }
      }
      toFetch.push({ relPath: f.relPath, abs });
    }

    let written = 0;
    if (toFetch.length > 0) {
      const pullResponses = await Promise.all(
        ctx.chunkArray(toFetch, ctx.PULL_CHUNK_SIZE).map((chunk) =>
          ctx.apiRequest(cfg, `/api/projects/${encodeURIComponent(slug)}/pull`, {
            method: "POST",
            body: JSON.stringify({ paths: chunk.map((e) => e.relPath) }),
          }),
        ),
      );
      const fetchedMap = new Map(
        pullResponses.flatMap((res) => res.items || []).map((it) => [it.relPath, it.content]),
      );
      for (const entry of toFetch) {
        const content = fetchedMap.get(entry.relPath);
        if (content === undefined) {
          skipped += 1;
          continue;
        }
        fs.mkdirSync(path.dirname(entry.abs), { recursive: true });
        fs.writeFileSync(entry.abs, content, "utf8");
        written += 1;
      }
    }

    console.log(
      `Project '${slug}' pull complete: ${written} written, ${skipped} skipped${conflicts ? `, ${conflicts} conflict(s)` : ""}${blocked ? `, ${blocked} blocked` : ""}.`,
    );
    if (conflicts > 0) process.exit(1);
    return;
  }

  throw new Error("Usage: oav project <push|list|search|get|pull> ...");
}

export async function cmdContext(ctx, sub, rest, flags) {
  const cfg = ctx.loadConfig();

  if (sub === "save") {
    const slug = rest[0];
    if (!slug) {
      throw new Error(
        'Usage: oav context save <slug> [--file <path> | --text "..." | stdin] [--title "..."] [--summary "..."] [--project "..."] [--agent "..."] [--append] [--share] [--mirror-dir <dir>] [--allow-secrets]',
      );
    }
    let content = "";
    if (flags.file) {
      content = fs.readFileSync(ctx.expandHome(String(flags.file)), "utf8");
    } else if (typeof flags.text === "string") {
      content = flags.text;
    } else if (rest.length > 1) {
      content = rest.slice(1).join(" ");
    } else {
      content = readStdinUtf8();
    }
    if (!content.trim()) {
      throw new Error("Context content is required via --file, --text, or stdin");
    }

    const saved = await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}`, {
      method: "PUT",
      body: JSON.stringify({
        title: typeof flags.title === "string" ? flags.title : undefined,
        summary: typeof flags.summary === "string" ? flags.summary : undefined,
        project: typeof flags.project === "string" ? flags.project : undefined,
        sourceAgent: typeof flags.agent === "string" ? flags.agent : "cli",
        content,
        append: Boolean(flags.append),
        allowSecrets: Boolean(flags["allow-secrets"]),
        ...(typeof flags.status === "string" && flags.status.trim()
          ? { status: flags.status.trim() }
          : {}),
        ...(typeof flags["superseded-by"] === "string" && flags["superseded-by"].trim()
          ? { supersededBy: flags["superseded-by"].trim() }
          : {}),
      }),
    });

    console.log(`Saved context '${slug}' (v${saved.context.version}, ${saved.context.sizeBytes} B).`);

    const mirrorDir = typeof flags["mirror-dir"] === "string" ? flags["mirror-dir"] : cfg.contextMirrorDir;
    if (mirrorDir) {
      const targetRoot = ctx.expandHome(mirrorDir);
      fs.mkdirSync(targetRoot, { recursive: true });
      const dest = ctx.resolveAllowedProjectTarget(targetRoot, `${slug}.md`);
      if (!dest) {
        throw new Error(`Refusing unsafe mirror target for context '${slug}' inside ${targetRoot}`);
      }
      const md = await ctx.apiTextRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}?format=markdown`);
      fs.writeFileSync(dest, md, "utf8");
      console.log(`Mirrored to ${dest}`);
    }

    if (flags.share) {
      const shared = await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}/share`, {
        method: "POST",
      });
      const base = cfg.url.replace(/\/+$/, "");
      console.log(`Read-only AI share URL: ${base}${shared.sharePath}`);
    }
    return;
  }

  if (sub === "list") {
    const q = rest.join(" ").trim();
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (typeof flags.project === "string" && flags.project.trim()) params.set("project", flags.project.trim());
    if (typeof flags.status === "string" && flags.status.trim()) params.set("status", flags.status.trim());
    if (flags["include-inactive"]) params.set("includeInactive", "1");
    if (flags["include-cross-project"]) params.set("includeCrossProject", "1");
    const qs = params.toString() ? `?${params.toString()}` : "";
    const { contexts } = await ctx.apiRequest(cfg, `/api/contexts${qs}`);
    if (flags.json) {
      console.log(JSON.stringify({ contexts }, null, 2));
      return contexts;
    }
    for (const c of contexts) {
      const statusTag = c.status && c.status !== "active" ? ` · ${c.status}` : "";
      console.log(
        `${c.slug} [v${c.version}${statusTag}${c.project ? ` · ${c.project}` : ""}${c.shared ? " · shared" : ""}] ${c.title} (${c.updatedAt.slice(0, 16)})`,
      );
    }
    return contexts;
  }

  if (sub === "get") {
    const slug = rest[0];
    if (!slug) throw new Error("Usage: oav context get <slug> [--raw] [--project <slug>]");
    const projectQs =
      typeof flags.project === "string" && flags.project.trim()
        ? `project=${encodeURIComponent(flags.project.trim())}`
        : "";
    if (flags.raw) {
      const md = await ctx.apiTextRequest(
        cfg,
        `/api/contexts/${encodeURIComponent(slug)}?format=markdown${projectQs ? `&${projectQs}` : ""}`,
      );
      process.stdout.write(md);
    } else {
      const { context } = await ctx.apiRequest(
        cfg,
        `/api/contexts/${encodeURIComponent(slug)}${projectQs ? `?${projectQs}` : ""}`,
      );
      console.log(JSON.stringify(context, null, 2));
    }
    return;
  }

  if (sub === "share") {
    const slug = rest[0];
    if (!slug) throw new Error("Usage: oav context share <slug> [--revoke]");
    if (flags.revoke) {
      await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}/share`, { method: "DELETE" });
      console.log(`Revoked share link for '${slug}'.`);
    } else {
      const shared = await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}/share`, {
        method: "POST",
      });
      const base = cfg.url.replace(/\/+$/, "");
      console.log(`${base}${shared.sharePath}`);
    }
    return;
  }

  if (sub === "export") {
    const dirArg = rest[0];
    if (!dirArg) throw new Error("Usage: oav context export <dir>");
    const targetDir = ctx.expandHome(dirArg);
    fs.mkdirSync(targetDir, { recursive: true });

    const { contexts } = await ctx.apiRequest(cfg, "/api/contexts?limit=500");
    let exported = 0;
    let blocked = 0;
    const indexLines = [
      "# Open Agent Vault — Exported AI Contexts",
      "",
      "| Slug | Title | Project | Version | Updated |",
      "| :--- | :--- | :--- | :---: | :--- |",
    ];

    for (const item of contexts) {
      const dest = ctx.resolveAllowedProjectTarget(targetDir, `${item.slug}.md`);
      if (!dest) {
        blocked += 1;
        console.warn(`  [blocked] Refusing unsafe export target: ${item.slug}.md`);
        continue;
      }
      const md = await ctx.apiTextRequest(cfg, `/api/contexts/${encodeURIComponent(item.slug)}?format=markdown`);
      fs.writeFileSync(dest, md, "utf8");
      exported += 1;
      indexLines.push(
        `| [${item.slug}](./${item.slug}.md) | ${item.title.replace(/\|/g, "\\|")} | ${item.project || "-"} | v${item.version} | ${item.updatedAt.slice(0, 16)} |`,
      );
    }

    const indexDest = ctx.resolveAllowedProjectTarget(targetDir, "_INDEX.md");
    if (!indexDest) {
      throw new Error(`Refusing unsafe _INDEX.md export target inside ${targetDir}`);
    }
    fs.writeFileSync(indexDest, indexLines.join("\n") + "\n", "utf8");
    console.log(
      `Exported ${exported} context(s) + _INDEX.md to ${targetDir}${blocked ? ` (${blocked} blocked)` : ""}.`,
    );
    return;
  }

  throw new Error("Usage: oav context <save|list|get|share|export> ...");
}

export async function fetchExportBundle(ctx, cfg, includeProjects = false, opts = {}) {
  const qs = includeProjects ? "?includeProjects=1&manifestOnly=1" : "?manifestOnly=1";
  const bundle = await ctx.apiRequest(cfg, `/api/export/bundle${qs}`);

  let keys = [];
  if (Array.isArray(opts.drives) && opts.drives.length > 0) {
    const union = new Set();
    for (const drive of opts.drives) {
      for (const k of collectChangedBlobKeys(drive, bundle, opts.homeDir)) union.add(k);
    }
    keys = Array.from(union);
  } else {
    for (const it of bundle.items || []) {
      if (it.content === undefined && it.r2Key) keys.push(it.r2Key);
    }
    for (const c of bundle.contexts || []) {
      if (c.content === undefined && c.r2Key) keys.push(c.r2Key);
    }
    for (const p of bundle.projects || []) {
      for (const f of p.files || []) {
        if (f.content === undefined && f.r2Key) keys.push(f.r2Key);
      }
    }
  }

  if (keys.length === 0) return bundle;

  const chunks = ctx.chunkArray(keys, 25);
  const blobResponses = await Promise.all(
    chunks.map((chunk) =>
      ctx.apiRequest(cfg, "/api/export/blobs", {
        method: "POST",
        body: JSON.stringify({ keys: chunk }),
      }),
    ),
  );
  const blobMap = {};
  for (const br of blobResponses) Object.assign(blobMap, br.blobs || {});

  for (const it of bundle.items || []) {
    if (it.content === undefined && it.r2Key && Object.prototype.hasOwnProperty.call(blobMap, it.r2Key)) {
      it.content = blobMap[it.r2Key];
    }
  }
  for (const c of bundle.contexts || []) {
    if (c.content === undefined && c.r2Key && Object.prototype.hasOwnProperty.call(blobMap, c.r2Key)) {
      c.content = blobMap[c.r2Key];
    }
  }
  for (const p of bundle.projects || []) {
    for (const f of p.files || []) {
      if (f.content === undefined && f.r2Key && Object.prototype.hasOwnProperty.call(blobMap, f.r2Key)) {
        f.content = blobMap[f.r2Key];
      }
    }
  }
  return bundle;
}

export async function cmdDrive(ctx, sub, rest, flags) {
  if (sub === "detect") {
    const detected = detectAvailableDrives();
    if (!detected.length) {
      console.log("No local cloud drives or supported CLIs detected.");
      console.log("You can still connect any WebDAV / Alist / OpenList / 坚果云 / Nextcloud drive:");
      console.log('  oav drive add alist --driver webdav --url "https://alist.example.com/dav/OpenAgentVault" --user admin --pass "<token>"');
      return;
    }
    console.log("Detected cloud drives & open-source CLIs:\n");
    for (const d of detected) {
      console.log(`  [${d.driver}] ${d.label}`);
      console.log(`    ${d.suggestion}\n`);
    }
    return;
  }

  const cfg = ctx.loadConfig();
  cfg.drives = Array.isArray(cfg.drives) ? cfg.drives : [];

  if (sub === "list") {
    console.log(formatDriveList(cfg.drives));
    return;
  }

  if (sub === "add") {
    const name = validateDriveName(rest[0]);
    const driver = String(flags.driver || "");
    if (!VALID_DRIVERS.has(driver)) {
      throw new Error("Usage: oav drive add <name> --driver local|webdav|rclone|aliyunpan|baidupcs [...]");
    }
    const entry = { name, driver };
    if (driver === "local") {
      if (!flags.path) throw new Error("--path <dir> is required for local driver");
      entry.path = String(flags.path);
    } else if (driver === "webdav") {
      if (!flags.url) throw new Error("--url <webdav-url> is required for webdav driver");
      entry.url = String(flags.url).replace(/\/+$/, "");
      if (flags.user) entry.user = String(flags.user);
      if (flags.pass) entry.pass = String(flags.pass);
      if (flags.token) entry.token = String(flags.token);
    } else {
      if (!flags.remote) throw new Error("--remote <remote-path> is required for CLI driver");
      entry.remote = String(flags.remote);
      if (flags.bin) entry.bin = String(flags.bin);
    }
    cfg.drives = cfg.drives.filter((d) => d.name !== name);
    cfg.drives.push(entry);
    ctx.saveConfig(cfg);
    console.log(`Saved drive '${name}' (${driver}).`);
    return;
  }

  if (sub === "remove") {
    const name = validateDriveName(rest[0]);
    const before = cfg.drives.length;
    cfg.drives = cfg.drives.filter((d) => d.name !== name);
    if (cfg.drives.length === before) throw new Error(`Drive '${name}' not found`);
    ctx.saveConfig(cfg);
    console.log(`Removed drive '${name}'.`);
    return;
  }

  if (sub === "push") {
    const targets = flags.all
      ? cfg.drives
      : rest[0]
        ? cfg.drives.filter((d) => d.name === rest[0])
        : cfg.drives.length === 1
          ? cfg.drives
          : [];
    if (!targets.length) {
      throw new Error("Specify a configured drive name or pass --all (run 'oav drive list' to inspect).");
    }
    const bundle = await fetchExportBundle(ctx, cfg, Boolean(flags["include-projects"]), {
      drives: targets,
    });
    for (const drive of targets) {
      const res = await pushToDrive(drive, bundle);
      console.log(
        `Pushed to drive '${drive.name}' (${drive.driver}): ${res.written} written${res.skipped ? `, ${res.skipped} skipped` : ""}.`,
      );
    }
    return;
  }

  if (sub === "pull") {
    const drive = rest[0]
      ? cfg.drives.find((d) => d.name === rest[0])
      : cfg.drives.length === 1
        ? cfg.drives[0]
        : null;
    if (!drive) {
      throw new Error("Specify a configured drive name (run 'oav drive list' to inspect).");
    }
    const pulled = (await pullContextsFromDrive(drive)).filter((item) => Boolean(item.content));
    await runWithConcurrency(pulled, 6, async (item) => {
      await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(item.slug)}`, {
        method: "PUT",
        body: JSON.stringify({
          title: item.title,
          summary: item.summary,
          project: item.project,
          sourceAgent: item.sourceAgent || `drive:${drive.name}`,
          tags: item.tags,
          content: item.content,
        }),
      });
    });
    console.log(`Pulled ${pulled.length} context(s) from drive '${drive.name}' into Cloudflare Vault.`);
    return;
  }

  throw new Error("Usage: oav drive <detect|add|list|remove|push|pull> ...");
}

export function resolveAutoMirrorDrives(cfg, rawTarget) {
  const configuredDrives = Array.isArray(cfg?.drives) ? cfg.drives : [];
  if (configuredDrives.length === 0) return [];
  const target = validateAutoMirrorTarget(rawTarget);
  if (target) {
    if (target === "all") return configuredDrives;
    const match = configuredDrives.find((d) => d.name === target);
    return match ? [match] : [];
  }
  if (Array.isArray(cfg?.autoMirrorDrives) && cfg.autoMirrorDrives.length > 0) {
    const names = new Set(cfg.autoMirrorDrives);
    return configuredDrives.filter((d) => names.has(d.name));
  }
  return [];
}

export async function runWatchSyncBatch(ctx, cfg, changedFiles, flags, autoMirrorTarget, opts = {}) {
  const telemetryOpts = opts.telemetryOpts || {};
  const mirrorFn = opts.mirrorFn || mirrorAssetsToLocalDrive;
  let effectiveFiles = changedFiles;
  let recompiled = false;
  let suppressedCount = 0;

  if (opts.recompileController) {
    const tRec = performance.now();
    try {
      const rc = opts.recompileController.processBatch(changedFiles);
      effectiveFiles = rc.filesToSync;
      recompiled = rc.recompiled;
      suppressedCount = rc.suppressedCount;
      if (rc.recompiled) {
        appendTelemetryEvent(
          {
            cmd: "watch",
            sub: "rules-recompile",
            durationMs: rc.recompileDurationMs,
            ok: true,
            proxyActive: process.env.NODE_USE_ENV_PROXY === "1",
          },
          telemetryOpts,
        );
        console.log(
          `[watch] Recompiled ${rc.recompileResult?.targets?.length ?? 0} rule target(s) from master rules.`,
        );
      }
    } catch (recErr) {
      appendTelemetryEvent(
        {
          cmd: "watch",
          sub: "rules-recompile",
          durationMs: performance.now() - tRec,
          ok: false,
          errorCategory: classifyError(recErr),
          proxyActive: process.env.NODE_USE_ENV_PROXY === "1",
        },
        telemetryOpts,
      );
      console.error(
        `[watch] Master rules recompile error: ${recErr instanceof Error ? recErr.message : String(recErr)}`,
      );
      return { ok: false, error: recErr, recompiled: false, suppressedCount };
    }

    if (effectiveFiles.length === 0) {
      return { ok: true, mode: "noop", pushed: [], recompiled, suppressedCount };
    }
  }

  console.log(`[watch] Detected ${effectiveFiles.length} change(s); syncing...`);
  const t0 = performance.now();
  let pushRes;

  try {
    pushRes = ctx.cmdPushTargeted
      ? await ctx.cmdPushTargeted(effectiveFiles, flags)
      : (await ctx.cmdPush(flags), { mode: "full", pushed: [] });

    const mode = pushRes?.mode || "full";
    appendTelemetryEvent(
      {
        cmd: "watch",
        sub: "sync",
        durationMs: performance.now() - t0,
        ok: true,
        mode,
        proxyActive: process.env.NODE_USE_ENV_PROXY === "1",
      },
      telemetryOpts,
    );
  } catch (err) {
    appendTelemetryEvent(
      {
        cmd: "watch",
        sub: "sync",
        durationMs: performance.now() - t0,
        ok: false,
        errorCategory: classifyError(err),
        proxyActive: process.env.NODE_USE_ENV_PROXY === "1",
      },
      telemetryOpts,
    );
    console.error(`[watch] Sync error (will not overwrite conflicts): ${err.message}`);
    return { ok: false, error: err, recompiled, suppressedCount };
  }

  // Incremental local drive auto-mirror (isolated per drive so I/O failures never taint cloud sync telemetry)
  const pushedAssets = pushRes?.pushed || [];
  if (pushedAssets.length > 0) {
    const drives = resolveAutoMirrorDrives(cfg, autoMirrorTarget);
    if (drives.length > 0 && Boolean(flags.e2ee || cfg.e2ee)) {
      console.warn(
        "[watch] Warning: --auto-mirror mirrors local on-disk plaintext files to local drive(s) while cloud items use E2EE.",
      );
    }
    for (const drive of drives) {
      if (drive.driver !== "local") {
        console.warn(`[watch] Skipping --auto-mirror on non-local drive '${drive.name}' (${drive.driver}).`);
        continue;
      }
      try {
        const mr = mirrorFn(drive, pushedAssets, opts.homeDir);
        if (mr.skipped) {
          console.warn(`[watch] Skipped --auto-mirror on '${drive.name}': ${mr.reason}`);
        } else if (mr.written > 0 || mr.blocked > 0) {
          console.log(
            `[watch] Auto-mirrored ${mr.written} asset(s) to local drive '${drive.name}'${mr.blocked ? ` (${mr.blocked} blocked)` : ""}.`,
          );
        }
      } catch (mirrorErr) {
        console.warn(
          `[watch] Auto-mirror warning for drive '${drive.name}': ${mirrorErr instanceof Error ? mirrorErr.message : String(mirrorErr)}`,
        );
      }
    }
  }
  return { ok: true, mode: pushRes?.mode || "full", pushed: pushedAssets, recompiled, suppressedCount };
}

export async function cmdWatch(ctx, flags) {
  const cfg = ctx.loadConfig();
  const homeDir = ctx.homeDir || os.homedir();
  const cwd = ctx.cwd || process.cwd();
  const debounceMs = flags.debounce ? Number(flags.debounce) : 3000;
  const autoMirrorTarget = validateAutoMirrorTarget(flags["auto-mirror"]);
  const masterRulesRaw =
    typeof flags["master-rules"] === "string"
      ? flags["master-rules"]
      : typeof cfg.masterRulesPath === "string"
        ? cfg.masterRulesPath
        : "";
  const rulesReadonly = Boolean(flags.readonly || cfg.rulesReadonly);
  const autoCapture = Boolean(flags["auto-capture"]);

  let recompileController = null;
  const watchPaths = [
    ...(cfg.rules || ctx.DEFAULT_RULE_FILES).map((r) => r.targetPath),
    ...(cfg.skillRoots || ctx.DEFAULT_SKILL_ROOTS),
    ...(cfg.knowledge || []).map((k) => k.targetPath),
  ];

  if (masterRulesRaw) {
    const validatedMaster = validateMasterRulesPath(masterRulesRaw, homeDir, cwd);
    recompileController = createMasterRulesRecompileController({
      masterPath: validatedMaster.rawPath,
      readonly: rulesReadonly,
      debounceMs,
      homeDir,
      cwd,
    });
    if (fs.existsSync(validatedMaster.absPath)) {
      watchPaths.push(validatedMaster.absPath);
    }
  }

  const watcher = startVaultWatcher(
    watchPaths,
    async (changedFiles) => {
      await runWatchSyncBatch(ctx, cfg, changedFiles, flags, autoMirrorTarget, {
        homeDir,
        recompileController,
      });
    },
    { debounceMs, homeDir },
  );

  let autoCaptureTimer = null;
  let captureInFlight = false;
  if (autoCapture) {
    const intervalMs =
      flags["capture-interval"] && Number.isFinite(Number(flags["capture-interval"]))
        ? Math.max(5_000, Number(flags["capture-interval"]))
        : 60_000;
    autoCaptureTimer = setInterval(async () => {
      if (captureInFlight) return;
      captureInFlight = true;
      try {
        const res = await runAutoCaptureScan(ctx, cfg, { homeDir });
        if (res.captured > 0) {
          console.log(`[watch] Auto-captured ${res.captured} idle session(s): ${res.slugs.join(", ")}`);
        }
      } catch (err) {
        console.warn(`[watch] Auto-capture scan warning: ${err instanceof Error ? err.message : String(err)}`);
      } finally {
        captureInFlight = false;
      }
    }, intervalMs);
  }

  console.log(
    `Watching ${watcher.watchedPaths.length} path(s) (debounce=${debounceMs}ms${autoMirrorTarget ? `, auto-mirror=${autoMirrorTarget}` : ""}${recompileController ? `, master-rules=${recompileController.master.rawPath}` : ""}${autoCapture ? ", auto-capture=on" : ""}). Press Ctrl+C to stop.`,
  );
  const shutdown = () => {
    if (autoCaptureTimer) clearInterval(autoCaptureTimer);
    watcher.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

export async function cmdDaemon(sub, flags) {
  const debounceMs = flags.debounce ? Number(flags.debounce) : 3000;
  if (sub === "install") {
    const autoMirror = validateAutoMirrorTarget(flags["auto-mirror"]);
    const autoCapture = Boolean(flags["auto-capture"]);
    const res = installDaemon({ debounceMs, autoMirror, autoCapture });
    console.log(
      `Installed LaunchAgent ${res.label} at ${res.plistPath} (loaded=${res.loaded}${autoMirror ? `, autoMirror=${autoMirror}` : ""}${autoCapture ? ", autoCapture=true" : ""}).`,
    );
    return;
  }
  if (sub === "uninstall") {
    const res = uninstallDaemon();
    console.log(res.removed ? `Removed LaunchAgent at ${res.plistPath}.` : `LaunchAgent not installed (${res.plistPath}).`);
    return;
  }
  if (sub === "status") {
    const st = getDaemonStatus();
    const runInfo = st.installed
      ? st.running
        ? `running (pid=${st.pid})`
        : `stopped${st.lastExitStatus !== null ? ` (lastExit=${st.lastExitStatus})` : ""}`
      : "not installed";
    const errInfo = st.errLogLines > 0 ? `, errLogLines=${st.errLogLines}` : "";
    console.log(`Daemon ${st.label}: ${st.installed ? "installed" : "not installed"}, ${runInfo}${errInfo} (${st.plistPath})`);
    return;
  }
  throw new Error("Usage: oav daemon <install|uninstall|status> [--debounce 3000] [--auto-mirror <name|all>] [--auto-capture]");
}

export async function cmdRules(ctx, sub, rest, flags = {}) {
  const masterPath = rest[0] || "master/AGENTS.md";
  const homeDir = ctx?.homeDir || os.homedir();
  const cwd = ctx?.cwd || process.cwd();
  const targets =
    typeof flags.target === "string" && flags.target.trim()
      ? [flags.target.trim().toLowerCase()]
      : SUPPORTED_TARGETS;

  if (sub === "compile") {
    const abs = masterPath.startsWith("~/")
      ? ctx.expandHome(masterPath, homeDir)
      : path.resolve(cwd, masterPath);
    if (!fs.existsSync(abs)) throw new Error(`Master rules file not found: ${abs}`);
    const src = fs.readFileSync(abs, "utf8");
    if (flags.target) {
      process.stdout.write(compileRulesForTarget(src, String(flags.target)));
    } else {
      const compiled = compileAllTargets(src, SUPPORTED_TARGETS);
      for (const [target, content] of Object.entries(compiled)) {
        console.log(`=== target: ${target} (${Buffer.byteLength(content, "utf8")} B) ===`);
        process.stdout.write(content + "\n");
      }
    }
    return;
  }
  if (sub === "sync") {
    const readonly = Boolean(flags.readonly);
    const res = syncCompiledRules(masterPath, {
      homeDir,
      cwd,
      targets,
      readonly,
      dryRun: Boolean(flags["dry-run"]),
    });
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      for (const t of res.targets) {
        console.log(
          `  [${flags["dry-run"] ? "dry-run" : "synced"}] ${t.target} -> ${t.path} (${t.bytes} B${readonly ? ", readonly 0444" : ""})`,
        );
      }
    }
    return res;
  }
  if (sub === "drift") {
    const res = checkCompiledRulesDrift(masterPath, { homeDir, cwd, targets });
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Master rules: ${res.masterPath} (sha256:${res.masterSha256.slice(0, 12)})`);
      for (const t of res.targets) {
        const roTag = t.readonly ? " [0444]" : "";
        console.log(`  [${t.status.padEnd(15)}] ${t.target.padEnd(12)} -> ${t.path}${roTag}`);
      }
      if (!res.inSync) {
        console.log("\nDrift detected. Re-sync with: oav rules sync --readonly");
      }
    }
    if (!res.inSync && !ctx?.skipExitCode) {
      process.exitCode = 1;
    }
    return res;
  }
  throw new Error(
    "Usage: oav rules <compile|sync|drift> [masterPath] [--target <name>] [--readonly] [--dry-run] [--json]",
  );
}

export async function cmdCapture(ctx, flags = {}) {
  const homeDir = ctx?.homeDir || os.homedir();
  const quiet = Boolean(flags.quiet);
  let filePath = flags.file ? ctx.expandHome(String(flags.file), homeDir) : null;
  let agent = typeof flags.agent === "string" ? flags.agent : "";
  if (!filePath) {
    const latest = findLatestTranscript(homeDir, { agent: agent || undefined });
    if (!latest) {
      if (quiet) return { skipped: true, reason: "no_transcript" };
      throw new Error("No local session transcript found. Pass --file <path>.");
    }
    filePath = latest.path;
    agent = agent || latest.agent;
  }

  const parsed = captureAgentTranscript(filePath, {
    agent: agent || "local-session",
    title: typeof flags.title === "string" ? flags.title : undefined,
  });

  if (flags["dry-run"]) {
    process.stdout.write(parsed.content);
    return parsed;
  }

  const cfg = ctx.loadConfig();
  const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
  const safeAgent = String(agent || "session").replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 20) || "session";
  const slug = String(
    flags.slug ||
      (quiet
        ? `session-${safeAgent}-${ctx.sha256(filePath).slice(0, 8)}`
        : `capture-${stamp}`),
  );
  const saved = await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}`, {
    method: "PUT",
    body: JSON.stringify({
      title: parsed.title,
      summary: parsed.summary,
      project: typeof flags.project === "string" ? flags.project : "",
      sourceAgent: agent || "capture",
      content: parsed.content,
      ...(typeof flags.status === "string" && flags.status.trim()
        ? { status: flags.status.trim() }
        : {}),
    }),
  });
  if (!quiet) {
    console.log(
      `Captured session to context '${slug}' (v${saved.context.version}, ${parsed.messageCount} msgs, ${parsed.redactedCount} secret(s) redacted).`,
    );
  }
  return { slug, saved, parsed };
}

export async function cmdHistory(ctx, rest) {
  const [kind, slug] = rest;
  if (!kind || !slug) throw new Error("Usage: oav history <kind> <slug>");
  const cfg = ctx.loadConfig();
  const { versions } = await ctx.apiRequest(
    cfg,
    `/api/versions/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}`,
  );
  if (!versions?.length) {
    console.log(`No version history found for ${kind}/${slug}.`);
    return;
  }
  for (const v of versions) {
    console.log(
      `v${v.version}\t${v.createdAt}\t${v.sizeBytes} B\t${String(v.sha256 || "").slice(0, 12)}\t${v.sourceDevice || "-"}`,
    );
  }
}

export async function cmdRevert(ctx, rest) {
  const [kind, slug, version] = rest;
  if (!kind || !slug || !version) throw new Error("Usage: oav revert <kind> <slug> <version>");
  const cfg = ctx.loadConfig();
  const res = await ctx.apiRequest(
    cfg,
    `/api/versions/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}/${encodeURIComponent(version)}/revert`,
    { method: "POST" },
  );
  console.log(`Reverted ${kind}/${slug} from v${res.revertedFromVersion} -> v${res.item.version}.`);
}

export async function cmdAudit(ctx, flags) {
  const cfg = ctx.loadConfig();
  const params = new URLSearchParams();
  if (flags.limit) params.set("limit", String(flags.limit));
  if (flags.action) params.set("action", String(flags.action));
  if (flags.actor) params.set("actor", String(flags.actor));
  const qs = params.toString() ? `?${params.toString()}` : "";
  const { logs } = await ctx.apiRequest(cfg, `/api/audit${qs}`);
  for (const l of logs || []) {
    console.log(`${l.createdAt}  [${l.actor}]  ${l.action}  ${l.resource}${l.detail ? `  ${l.detail}` : ""}`);
  }
}

export async function cmdToken(ctx, sub, rest, flags) {
  const cfg = ctx.loadConfig();
  if (sub === "create") {
    const name = String(flags.name || rest[0] || "").trim();
    const rawScopes = String(flags.scopes || "").trim();
    const scopes = rawScopes
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (!name || scopes.length === 0) {
      throw new Error("Usage: oav token create --name <name> --scopes <read,write,webhook,project:slug,admin>");
    }
    const { token, rawToken } = await ctx.apiRequest(cfg, "/api/tokens", {
      method: "POST",
      body: JSON.stringify({ name, scopes }),
    });
    console.log(`Created token ${token.id} (${token.name}) scopes=[${token.scopes.join(", ")}]`);
    console.log(`Token (shown ONCE, save it now): ${rawToken}`);
    return;
  }
  if (sub === "list") {
    const { tokens } = await ctx.apiRequest(cfg, "/api/tokens");
    for (const t of tokens || []) {
      const state = t.revokedAt ? `revoked:${t.revokedAt.slice(0, 10)}` : "active";
      console.log(`${t.id}\t${t.name}\t[${(t.scopes || []).join(",")}]\t${state}\tcreated=${t.createdAt.slice(0, 10)}`);
    }
    return;
  }
  if (sub === "revoke") {
    const id = rest[0];
    if (!id) throw new Error("Usage: oav token revoke <id>");
    await ctx.apiRequest(cfg, `/api/tokens/${encodeURIComponent(id)}`, { method: "DELETE" });
    console.log(`Revoked token ${id}.`);
    return;
  }
  throw new Error("Usage: oav token <create|list|revoke> ...");
}

export async function cmdInsights(ctx, flags) {
  const days = flags.days ? Math.max(1, Math.min(90, Number(flags.days) || 7)) : 7;
  const events = readTelemetryEvents({ days });
  let cfg = null;
  try {
    cfg = ctx.loadConfig();
  } catch {
    cfg = null;
  }

  let cloudInsights = null;
  let remoteStatus = null;
  let remoteError = "";
  let auditLogs = [];
  let localDrift = null;

  if (cfg && !flags["local-only"]) {
    // Opt-in cloud telemetry upload ONLY when explicitly requested or configured
    const shouldUpload =
      Boolean(flags["upload-telemetry"]) ||
      Boolean(flags["sync-telemetry"]) ||
      cfg.telemetrySync === true ||
      process.env.OAV_CLOUD_TELEMETRY === "1";
    if (shouldUpload && process.env.OAV_TELEMETRY !== "0") {
      try {
        const state = ctx.loadSyncState ? ctx.loadSyncState() : {};
        const up = await uploadTelemetryBatch(cfg, ctx.apiRequest, state);
        if (!up.skipped && up.accepted > 0 && ctx.saveSyncState) {
          ctx.saveSyncState(state);
        }
      } catch (err) {
        console.warn(`[insights] Opt-in telemetry upload skipped: ${err instanceof Error ? err.message : String(err)}`);
      }
    }

    try {
      const local = ctx.discoverLocalAssets(cfg);
      const reqs = [ctx.apiRequest(cfg, `/api/insights?days=${days}`)];
      if (local.length > 0) {
        reqs.push(ctx.apiRequest(cfg, "/api/items?limit=500&compact=1"));
      }
      const [insightsRes, itemsRes] = await Promise.all(reqs);
      cloudInsights = insightsRes;
      if (itemsRes) {
        const remoteMap = new Map((itemsRes?.items || []).map((r) => [`${r.kind}:${r.slug}`, r.sha256]));
        let synced = 0;
        let dirty = 0;
        let localOnly = 0;
        for (const a of local) {
          const remoteSha = remoteMap.get(`${a.kind}:${a.slug}`);
          if (!remoteSha) localOnly += 1;
          else if (remoteSha !== a.sha256) dirty += 1;
          else synced += 1;
        }
        localDrift = { total: local.length, synced, dirty, localOnly };
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/^404\b/.test(msg)) {
        // Fallback for pre-v3 workers without GET /api/insights
        try {
          const [statusRes, auditRes] = await Promise.all([
            ctx.apiRequest(cfg, "/api/summary"),
            ctx.apiRequest(cfg, "/api/audit?limit=100"),
          ]);
          remoteStatus = statusRes;
          auditLogs = auditRes?.logs || [];
        } catch (fallbackErr) {
          remoteError = fallbackErr instanceof Error ? fallbackErr.message : String(fallbackErr);
        }
      } else {
        remoteError = msg;
      }
    }
  }

  const daemon = getDaemonStatus();
  const report = buildInsightsData({
    events,
    cloudInsights,
    remoteStatus,
    remoteError,
    auditLogs,
    localDrift,
    drivesCount: Array.isArray(cfg?.drives) ? cfg.drives.length : 0,
    daemonInstalled: daemon.installed,
    daemonRunning: daemon.running,
    daemonErrLogLines: daemon.errLogLines,
    days,
  });

  const md = formatInsightsMarkdown(report);
  if (typeof flags["save-report"] === "string" && flags["save-report"].trim()) {
    const outPath = path.resolve(flags["save-report"].trim());
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, md, "utf8");
  }

  if (flags.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(md);
  }
  return report;
}
