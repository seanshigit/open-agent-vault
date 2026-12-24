#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  VALID_DRIVERS,
  detectAvailableDrives,
  formatDriveList,
  pullContextsFromDrive,
  pushToDrive,
  validateDriveName,
} from "./drives.mjs";
import {
  SUPPORTED_TARGETS,
  compileAllTargets,
  compileRulesForTarget,
  findLatestTranscript,
  parseSessionTranscript,
  syncCompiledRules,
} from "./adapters.mjs";
import {
  decryptContent,
  encryptContent,
  isEncryptedEnvelope,
  resolvePassphrase,
} from "./e2ee.mjs";
import {
  getDaemonStatus,
  installDaemon,
  startVaultWatcher,
  uninstallDaemon,
} from "./watch.mjs";

const CONFIG_PATH = path.join(os.homedir(), ".open-agent-vault.json");
const STATE_PATH = path.join(os.homedir(), ".open-agent-vault-state.json");

const DEFAULT_RULE_FILES = [
  { slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md" },
  { slug: "antigravity/AGENTS.md", targetPath: "~/.gemini/config/AGENTS.md" },
  { slug: "claude/CLAUDE.md", targetPath: "~/.claude/CLAUDE.md" },
];

const DEFAULT_SKILL_ROOTS = ["~/.agents/skills"];

function expandHome(p, homeDir = os.homedir()) {
  if (p.startsWith("~/")) return path.join(homeDir, p.slice(2));
  return path.resolve(p);
}

function resolveCanonicalPath(targetAbs) {
  const parts = [];
  let cur = path.resolve(targetAbs);
  while (true) {
    try {
      fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        const parent = path.dirname(cur);
        if (parent === cur) return path.resolve(targetAbs);
        parts.push(path.basename(cur));
        cur = parent;
        continue;
      }
      return null;
    }
    try {
      const real = fs.realpathSync(cur);
      return parts.length > 0 ? path.join(real, ...parts.reverse()) : real;
    } catch {
      return null;
    }
  }
}

export function resolveAllowedPullTarget(targetPath, cfg, homeDir = os.homedir()) {
  if (
    typeof targetPath !== "string" ||
    !targetPath.startsWith("~/") ||
    targetPath.includes("\0") ||
    targetPath.includes("\\") ||
    targetPath.split("/").some((seg) => seg === "..")
  ) {
    return null;
  }

  const candidateAbs = expandHome(targetPath, homeDir);
  const candidateReal = resolveCanonicalPath(candidateAbs);
  if (!candidateReal) return null;

  const exactAllowlist = [
    ...(cfg.rules || DEFAULT_RULE_FILES),
    ...(cfg.knowledge || []),
  ];
  for (const entry of exactAllowlist) {
    if (!entry?.targetPath) continue;
    const allowedReal = resolveCanonicalPath(expandHome(entry.targetPath, homeDir));
    if (allowedReal && candidateReal === allowedReal) {
      return candidateReal;
    }
  }

  for (const root of cfg.skillRoots || DEFAULT_SKILL_ROOTS) {
    const rootReal = resolveCanonicalPath(expandHome(root, homeDir));
    if (!rootReal) continue;
    const rel = path.relative(rootReal, candidateReal);
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
      return candidateReal;
    }
  }

  return null;
}

function loadSyncState() {
  if (!fs.existsSync(STATE_PATH)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(STATE_PATH, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function saveSyncState(state) {
  fs.writeFileSync(STATE_PATH, JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
}

function sha256(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        flags[key] = true;
      } else {
        flags[key] = next;
        i += 1;
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

function loadConfig() {
  if (!fs.existsSync(CONFIG_PATH)) {
    throw new Error(
      `Missing config at ${CONFIG_PATH}. Run: oav init --url <worker-url> --token <api-key>`,
    );
  }
  return JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
}

async function apiRequest(cfg, endpoint, options = {}) {
  const base = cfg.url.replace(/\/+$/, "");
  const res = await fetch(`${base}${endpoint}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${cfg.token}`,
      ...(options.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`${res.status} ${data.error || res.statusText}`);
  }
  return data;
}

function discoverLocalAssets(cfg) {
  const assets = [];

  for (const rule of cfg.rules || DEFAULT_RULE_FILES) {
    const abs = expandHome(rule.targetPath);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      const content = fs.readFileSync(abs, "utf8");
      assets.push({
        kind: "rule",
        slug: rule.slug,
        title: path.basename(rule.slug),
        targetPath: rule.targetPath,
        content,
        sha256: sha256(content),
      });
    }
  }

  for (const root of cfg.skillRoots || DEFAULT_SKILL_ROOTS) {
    const absRoot = expandHome(root);
    if (!fs.existsSync(absRoot) || !fs.statSync(absRoot).isDirectory()) continue;
    for (const entry of fs.readdirSync(absRoot, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const skillFile = path.join(absRoot, entry.name, "SKILL.md");
      if (!fs.existsSync(skillFile)) continue;
      const content = fs.readFileSync(skillFile, "utf8");
      assets.push({
        kind: "skill",
        slug: `${entry.name}/SKILL.md`,
        title: entry.name,
        targetPath: `${root.replace(/\/+$/, "")}/${entry.name}/SKILL.md`,
        content,
        sha256: sha256(content),
      });
    }
  }

  for (const doc of cfg.knowledge || []) {
    const abs = expandHome(doc.targetPath);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      const content = fs.readFileSync(abs, "utf8");
      assets.push({
        kind: "knowledge",
        slug: doc.slug,
        title: doc.title || path.basename(doc.slug),
        targetPath: doc.targetPath,
        content,
        sha256: sha256(content),
      });
    }
  }

  return assets;
}

async function cmdInit(flags) {
  if (!flags.url || !flags.token) {
    console.error("Usage: oav init --url https://<worker>.workers.dev --token <VAULT_API_KEY>");
    process.exit(1);
  }
  const cfg = {
    url: String(flags.url).replace(/\/+$/, ""),
    token: String(flags.token),
    device: String(flags.device || os.hostname()),
    rules: DEFAULT_RULE_FILES,
    skillRoots: DEFAULT_SKILL_ROOTS,
    knowledge: [],
  };
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
  const health = await apiRequest(cfg, "/api/health");
  console.log(`Initialized ${CONFIG_PATH} (connected to ${health.service})`);
}

const PUSH_CHUNK_SIZE = 20;
const PULL_CHUNK_SIZE = 25;
const PROJECT_MAX_FILE_BYTES = 256 * 1024;
const PROJECT_IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  ".wrangler",
  ".next",
  ".turbo",
  "__pycache__",
  ".venv",
]);
const PROJECT_IGNORED_FILES = new Set([
  ".env",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  ".DS_Store",
]);

function isIgnoredProjectFile(name) {
  return PROJECT_IGNORED_FILES.has(name) || name.startsWith(".env.");
}

export function resolveAllowedProjectTarget(targetDir, relPath) {
  if (
    typeof relPath !== "string" ||
    !relPath ||
    relPath.startsWith("/") ||
    relPath.includes("\\") ||
    relPath.includes("\0") ||
    relPath.split("/").some((seg) => seg === "" || seg === "." || seg === "..")
  ) {
    return null;
  }
  const rootReal = resolveCanonicalPath(path.resolve(targetDir));
  if (!rootReal) return null;
  const candidateReal = resolveCanonicalPath(path.join(rootReal, ...relPath.split("/")));
  if (!candidateReal) return null;
  const rel = path.relative(rootReal, candidateReal);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return candidateReal;
}

export function scanLocalProject(rootDir) {
  const absRoot = path.resolve(rootDir);
  const files = [];

  function walk(dir, relPrefix) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (PROJECT_IGNORED_DIRS.has(entry.name)) continue;
        walk(full, rel);
      } else if (entry.isFile()) {
        if (isIgnoredProjectFile(entry.name)) continue;
        const stat = fs.statSync(full);
        if (stat.size > PROJECT_MAX_FILE_BYTES) continue;
        const buf = fs.readFileSync(full);
        if (buf.includes(0)) continue; // skip binary files containing null bytes
        const content = buf.toString("utf8");
        files.push({ relPath: rel, content, sha256: sha256(content) });
      }
    }
  }

  walk(absRoot, "");
  return files;
}

function chunkArray(items, size) {
  const chunks = [];
  for (let i = 0; i < items.length; i += size) chunks.push(items.slice(i, i + size));
  return chunks;
}

async function cmdStatus() {
  const cfg = loadConfig();
  const local = discoverLocalAssets(cfg);
  const { items: remote } = await apiRequest(cfg, "/api/items?limit=500&compact=1");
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

async function cmdPush(flags) {
  const cfg = loadConfig();
  const state = loadSyncState();
  const local = discoverLocalAssets(cfg);
  if (local.length === 0) {
    console.log("No local skills, rules, or knowledge files found.");
    return;
  }

  const useE2ee = Boolean(flags.e2ee);
  const passphrase = useE2ee ? resolvePassphrase(flags) : "";
  const { items: remote } = await apiRequest(cfg, "/api/items?limit=500&compact=1");
  const remoteMap = new Map(remote.map((r) => [`${r.kind}:${r.slug}`, r.sha256]));
  const changed = useE2ee
    ? local.filter(
        (a) =>
          state[`${a.kind}:${a.slug}`] !== a.sha256 || !remoteMap.has(`${a.kind}:${a.slug}`),
      )
    : local.filter((a) => remoteMap.get(`${a.kind}:${a.slug}`) !== a.sha256);

  if (changed.length === 0 && !flags.force) {
    for (const a of local) {
      state[`${a.kind}:${a.slug}`] = a.sha256;
    }
    saveSyncState(state);
    console.log(`All ${local.length} assets are already up to date.`);
    return;
  }

  const batch = flags.force ? local : changed;
  const localShaMap = new Map(batch.map((a) => [`${a.kind}:${a.slug}`, a.sha256]));
  const allResults = [];
  const allBlocked = [];
  const allConflicts = [];

  const chunkResponses = await Promise.all(
    chunkArray(batch, PUSH_CHUNK_SIZE).map((chunk) =>
      apiRequest(cfg, "/api/sync/push", {
        method: "POST",
        body: JSON.stringify({
          device: cfg.device || os.hostname(),
          allowSecrets: Boolean(flags["allow-secrets"]),
          force: Boolean(flags.force),
          items: chunk.map(({ kind, slug, title, content, targetPath }) => ({
            kind,
            slug,
            title,
            content: useE2ee ? encryptContent(content, passphrase) : content,
            targetPath,
            expectedSha256: flags.force
              ? undefined
              : useE2ee
                ? (remoteMap.get(`${kind}:${slug}`) ?? "")
                : (state[`${kind}:${slug}`] ?? ""),
          })),
        }),
      }),
    ),
  );
  for (const res of chunkResponses) {
    if (res.results?.length) allResults.push(...res.results);
    if (res.blocked?.length) allBlocked.push(...res.blocked);
    if (res.conflicts?.length) allConflicts.push(...res.conflicts);
  }

  for (const r of allResults) {
    const key = `${r.kind}:${r.slug}`;
    const sha = localShaMap.get(key);
    if (sha) state[key] = sha;
  }
  saveSyncState(state);

  const updated = allResults.filter((r) => !r.unchanged).length;
  console.log(`Pushed ${updated} updated, ${allResults.length - updated} unchanged.`);
  if (allBlocked.length) {
    console.warn(`Blocked ${allBlocked.length} file(s) containing secret patterns:`);
    for (const b of allBlocked) {
      console.warn(`  - ${b.slug}: ${b.secrets.map((s) => `${s.rule}@L${s.line}`).join(", ")}`);
    }
  }
  if (allConflicts.length) {
    console.error(`Conflicts detected on ${allConflicts.length} file(s) (remote changed since last sync):`);
    for (const c of allConflicts) {
      console.error(
        `  - ${c.kind}/${c.slug} (remote v${c.currentVersion}, sha ${c.currentSha256.slice(0, 12)}). Run 'oav pull' or 'oav push --force'.`,
      );
    }
    process.exit(1);
  }
}

async function cmdPull(flags) {
  const cfg = loadConfig();
  const state = loadSyncState();
  const { items } = await apiRequest(cfg, "/api/items?limit=500&compact=1");
  let written = 0;
  let skipped = 0;
  let conflicts = 0;
  let blocked = 0;
  const toFetch = [];

  for (const meta of items) {
    if (!meta.targetPath) {
      skipped += 1;
      continue;
    }
    const abs = resolveAllowedPullTarget(meta.targetPath, cfg);
    if (!abs) {
      blocked += 1;
      console.warn(
        `  [blocked] Refusing unsafe or unconfigured targetPath for ${meta.kind}/${meta.slug}: ${meta.targetPath}`,
      );
      continue;
    }

    const key = `${meta.kind}:${meta.slug}`;
    const exists = fs.existsSync(abs);
    if (exists) {
      const current = fs.readFileSync(abs, "utf8");
      const localSha = sha256(current);
      if (localSha === meta.sha256) {
        state[key] = meta.sha256;
        skipped += 1;
        continue;
      }
      if (!flags.force && localSha !== state[key]) {
        conflicts += 1;
        console.error(
          `  [conflict] Local edits at ${meta.targetPath} (${meta.kind}/${meta.slug}) would be overwritten. Skipping (use --force to overwrite).`,
        );
        continue;
      }
    }

    toFetch.push({ meta, abs, key, exists });
  }

  const pullResponses = await Promise.all(
    chunkArray(toFetch, PULL_CHUNK_SIZE).map((chunk) =>
      apiRequest(cfg, "/api/sync/pull", {
        method: "POST",
        body: JSON.stringify({
          items: chunk.map(({ meta }) => ({ kind: meta.kind, slug: meta.slug })),
        }),
      }),
    ),
  );
  const fetchedMap = new Map(
    pullResponses.flatMap((res) => res.items || []).map((it) => [`${it.kind}:${it.slug}`, it]),
  );

  for (const entry of toFetch) {
    const item = fetchedMap.get(entry.key);
    if (!item) {
      skipped += 1;
      continue;
    }
    let outputContent = item.content;
    if (isEncryptedEnvelope(outputContent) && (flags.e2ee || flags.passphrase || process.env.OAV_E2EE_PASSPHRASE)) {
      outputContent = decryptContent(outputContent, resolvePassphrase(flags));
    }
    if (entry.exists) {
      if (!flags["no-backup"]) {
        fs.copyFileSync(entry.abs, `${entry.abs}.bak`);
      }
    } else {
      fs.mkdirSync(path.dirname(entry.abs), { recursive: true });
    }
    fs.writeFileSync(entry.abs, outputContent, "utf8");
    state[entry.key] = isEncryptedEnvelope(item.content) ? sha256(outputContent) : entry.meta.sha256;
    written += 1;
    console.log(`  [pulled] ${entry.meta.kind}/${entry.meta.slug} -> ${entry.meta.targetPath}`);
  }

  saveSyncState(state);
  console.log(
    `\nPull complete: ${written} written, ${skipped} skipped${conflicts ? `, ${conflicts} conflict(s)` : ""}${blocked ? `, ${blocked} blocked` : ""}.`,
  );
  if (conflicts > 0) {
    process.exit(1);
  }
}

async function cmdMemory(sub, rest, flags) {
  const cfg = loadConfig();
  if (sub === "add") {
    const content = rest.join(" ").trim();
    if (!content) throw new Error("Usage: oav memory add \"<text>\" [--category habit]");
    const { memory } = await apiRequest(cfg, "/api/memories", {
      method: "POST",
      body: JSON.stringify({
        content,
        category: flags.category || "habit",
        sourceAgent: "cli",
      }),
    });
    console.log(`Saved memory ${memory.id}`);
    return;
  }
  const q = rest.join(" ").trim();
  const params = q ? `?q=${encodeURIComponent(q)}` : "";
  const { memories } = await apiRequest(cfg, `/api/memories${params}`);
  for (const m of memories) {
    console.log(`[${m.category}] ${m.content} (${m.updatedAt.slice(0, 10)})`);
  }
}

async function cmdTask(sub, rest, flags) {
  const cfg = loadConfig();
  if (sub === "add") {
    const title = rest.join(" ").trim();
    if (!title) throw new Error("Usage: oav task add \"<title>\" [--status open] [--notes \"...\"]");
    const { task } = await apiRequest(cfg, "/api/tasks", {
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
  const { tasks } = await apiRequest(cfg, "/api/tasks");
  for (const t of tasks) {
    console.log(`[${t.status}] ${t.title}${t.project ? ` (${t.project})` : ""}`);
  }
}

async function cmdProject(sub, rest, flags) {
  const cfg = loadConfig();

  if (sub === "push") {
    const dir = path.resolve(rest[0] || ".");
    const slug = String(flags.slug || path.basename(dir)).replace(/[^a-zA-Z0-9._-]/g, "-");
    const localFiles = scanLocalProject(dir);
    let remoteFiles = [];
    try {
      const existing = await apiRequest(cfg, `/api/projects/${encodeURIComponent(slug)}?compact=1`);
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

    const fileChunks = changed.length > 0 ? chunkArray(changed, PUSH_CHUNK_SIZE) : [[]];
    const responses = await Promise.all(
      fileChunks.map((chunk, idx) =>
        apiRequest(cfg, `/api/projects/${encodeURIComponent(slug)}/sync`, {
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
    const { projects } = await apiRequest(cfg, `/api/projects${qs}`);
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
    const { files } = await apiRequest(cfg, `/api/projects/search?${params.toString()}`);
    for (const f of files) {
      console.log(`${f.projectSlug}/${f.relPath}${f.symbols ? `  [${f.symbols.slice(0, 70)}]` : ""}`);
    }
    return;
  }

  if (sub === "get") {
    const [slug, relPath] = rest;
    if (!slug || !relPath) throw new Error("Usage: oav project get <slug> <relPath>");
    const { file } = await apiRequest(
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

    const { files } = await apiRequest(cfg, `/api/projects/${encodeURIComponent(slug)}?compact=1`);
    const toFetch = [];
    let skipped = 0;
    let conflicts = 0;
    let blocked = 0;

    for (const f of files) {
      const abs = resolveAllowedProjectTarget(targetDir, f.relPath);
      if (!abs) {
        blocked += 1;
        console.warn(`  [blocked] Refusing unsafe project path: ${f.relPath}`);
        continue;
      }
      if (fs.existsSync(abs)) {
        const localSha = sha256(fs.readFileSync(abs, "utf8"));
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
        chunkArray(toFetch, PULL_CHUNK_SIZE).map((chunk) =>
          apiRequest(cfg, `/api/projects/${encodeURIComponent(slug)}/pull`, {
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

async function apiTextRequest(cfg, endpoint, options = {}) {
  const base = cfg.url.replace(/\/+$/, "");
  const res = await fetch(`${base}${endpoint}`, {
    ...options,
    headers: {
      Authorization: `Bearer ${cfg.token}`,
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  if (!res.ok) {
    let msg = res.statusText;
    try {
      const parsed = JSON.parse(text);
      if (parsed.error) msg = parsed.error;
    } catch {}
    throw new Error(`${res.status} ${msg}`);
  }
  return text;
}

function readStdinUtf8() {
  if (process.stdin.isTTY) return "";
  return fs.readFileSync(0, "utf8");
}

async function cmdContext(sub, rest, flags) {
  const cfg = loadConfig();

  if (sub === "save") {
    const slug = rest[0];
    if (!slug) {
      throw new Error(
        'Usage: oav context save <slug> [--file <path> | --text "..." | stdin] [--title "..."] [--summary "..."] [--project "..."] [--agent "..."] [--append] [--share] [--mirror-dir <dir>] [--allow-secrets]',
      );
    }
    let content = "";
    if (flags.file) {
      content = fs.readFileSync(expandHome(String(flags.file)), "utf8");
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

    const saved = await apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}`, {
      method: "PUT",
      body: JSON.stringify({
        title: typeof flags.title === "string" ? flags.title : undefined,
        summary: typeof flags.summary === "string" ? flags.summary : undefined,
        project: typeof flags.project === "string" ? flags.project : undefined,
        sourceAgent: typeof flags.agent === "string" ? flags.agent : "cli",
        content,
        append: Boolean(flags.append),
        allowSecrets: Boolean(flags["allow-secrets"]),
      }),
    });

    console.log(`Saved context '${slug}' (v${saved.context.version}, ${saved.context.sizeBytes} B).`);

    const mirrorDir = typeof flags["mirror-dir"] === "string" ? flags["mirror-dir"] : cfg.contextMirrorDir;
    if (mirrorDir) {
      const targetRoot = expandHome(mirrorDir);
      fs.mkdirSync(targetRoot, { recursive: true });
      const dest = resolveAllowedProjectTarget(targetRoot, `${slug}.md`);
      if (!dest) {
        throw new Error(`Refusing unsafe mirror target for context '${slug}' inside ${targetRoot}`);
      }
      const md = await apiTextRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}?format=markdown`);
      fs.writeFileSync(dest, md, "utf8");
      console.log(`Mirrored to ${dest}`);
    }

    if (flags.share) {
      const shared = await apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}/share`, {
        method: "POST",
      });
      const base = cfg.url.replace(/\/+$/, "");
      console.log(`Read-only AI share URL: ${base}${shared.sharePath}`);
    }
    return;
  }

  if (sub === "list") {
    const q = rest.join(" ").trim();
    const qs = q ? `?q=${encodeURIComponent(q)}` : "";
    const { contexts } = await apiRequest(cfg, `/api/contexts${qs}`);
    for (const c of contexts) {
      console.log(
        `${c.slug} [v${c.version}${c.project ? ` · ${c.project}` : ""}${c.shared ? " · shared" : ""}] ${c.title} (${c.updatedAt.slice(0, 16)})`,
      );
    }
    return;
  }

  if (sub === "get") {
    const slug = rest[0];
    if (!slug) throw new Error("Usage: oav context get <slug> [--raw]");
    if (flags.raw) {
      const md = await apiTextRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}?format=markdown`);
      process.stdout.write(md);
    } else {
      const { context } = await apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}`);
      console.log(JSON.stringify(context, null, 2));
    }
    return;
  }

  if (sub === "share") {
    const slug = rest[0];
    if (!slug) throw new Error("Usage: oav context share <slug> [--revoke]");
    if (flags.revoke) {
      await apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}/share`, { method: "DELETE" });
      console.log(`Revoked share link for '${slug}'.`);
    } else {
      const shared = await apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}/share`, {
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
    const targetDir = expandHome(dirArg);
    fs.mkdirSync(targetDir, { recursive: true });

    const { contexts } = await apiRequest(cfg, "/api/contexts?limit=500");
    let exported = 0;
    let blocked = 0;
    const indexLines = [
      "# Open Agent Vault — Exported AI Contexts",
      "",
      "| Slug | Title | Project | Version | Updated |",
      "| :--- | :--- | :--- | :---: | :--- |",
    ];

    for (const ctx of contexts) {
      const dest = resolveAllowedProjectTarget(targetDir, `${ctx.slug}.md`);
      if (!dest) {
        blocked += 1;
        console.warn(`  [blocked] Refusing unsafe export target: ${ctx.slug}.md`);
        continue;
      }
      const md = await apiTextRequest(cfg, `/api/contexts/${encodeURIComponent(ctx.slug)}?format=markdown`);
      fs.writeFileSync(dest, md, "utf8");
      exported += 1;
      indexLines.push(
        `| [${ctx.slug}](./${ctx.slug}.md) | ${ctx.title.replace(/\|/g, "\\|")} | ${ctx.project || "-"} | v${ctx.version} | ${ctx.updatedAt.slice(0, 16)} |`,
      );
    }

    const indexDest = resolveAllowedProjectTarget(targetDir, "_INDEX.md");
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

function saveConfig(cfg) {
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
}

async function cmdDrive(sub, rest, flags) {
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

  const cfg = loadConfig();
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
    saveConfig(cfg);
    console.log(`Saved drive '${name}' (${driver}).`);
    return;
  }

  if (sub === "remove") {
    const name = validateDriveName(rest[0]);
    const before = cfg.drives.length;
    cfg.drives = cfg.drives.filter((d) => d.name !== name);
    if (cfg.drives.length === before) throw new Error(`Drive '${name}' not found`);
    saveConfig(cfg);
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
    const qs = flags["include-projects"] ? "?includeProjects=1" : "";
    const bundle = await apiRequest(cfg, `/api/export/bundle${qs}`);
    for (const drive of targets) {
      const res = await pushToDrive(drive, bundle);
      console.log(`Pushed to drive '${drive.name}' (${drive.driver}): ${res.written} file(s) synced.`);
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
    const pulled = await pullContextsFromDrive(drive);
    let synced = 0;
    for (const ctx of pulled) {
      if (!ctx.content) continue;
      await apiRequest(cfg, `/api/contexts/${encodeURIComponent(ctx.slug)}`, {
        method: "PUT",
        body: JSON.stringify({
          title: ctx.title,
          summary: ctx.summary,
          project: ctx.project,
          sourceAgent: ctx.sourceAgent || `drive:${drive.name}`,
          tags: ctx.tags,
          content: ctx.content,
        }),
      });
      synced += 1;
    }
    console.log(`Pulled ${synced} context(s) from drive '${drive.name}' into Cloudflare Vault.`);
    return;
  }

  throw new Error("Usage: oav drive <detect|add|list|remove|push|pull> ...");
}

async function cmdWatch(flags) {
  const cfg = loadConfig();
  const debounceMs = flags.debounce ? Number(flags.debounce) : 3000;
  const watchPaths = [
    ...(cfg.rules || DEFAULT_RULE_FILES).map((r) => r.targetPath),
    ...(cfg.skillRoots || DEFAULT_SKILL_ROOTS),
    ...(cfg.knowledge || []).map((k) => k.targetPath),
  ];

  const watcher = startVaultWatcher(
    watchPaths,
    async (changedFiles) => {
      console.log(`[watch] Detected ${changedFiles.length} change(s); syncing...`);
      try {
        await cmdPush(flags);
      } catch (err) {
        console.error(`[watch] Sync error (will not overwrite conflicts): ${err.message}`);
      }
    },
    { debounceMs },
  );

  console.log(`Watching ${watcher.watchedPaths.length} path(s) (debounce=${debounceMs}ms). Press Ctrl+C to stop.`);
  const shutdown = () => {
    watcher.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function cmdDaemon(sub, flags) {
  const debounceMs = flags.debounce ? Number(flags.debounce) : 3000;
  if (sub === "install") {
    const res = installDaemon({ debounceMs });
    console.log(`Installed LaunchAgent ${res.label} at ${res.plistPath} (loaded=${res.loaded}).`);
    return;
  }
  if (sub === "uninstall") {
    const res = uninstallDaemon();
    console.log(res.removed ? `Removed LaunchAgent at ${res.plistPath}.` : `LaunchAgent not installed (${res.plistPath}).`);
    return;
  }
  if (sub === "status") {
    const st = getDaemonStatus();
    console.log(`Daemon ${st.label}: ${st.installed ? "installed" : "not installed"} (${st.plistPath})`);
    return;
  }
  throw new Error("Usage: oav daemon <install|uninstall|status> [--debounce 3000]");
}

async function cmdRules(sub, rest, flags) {
  const masterPath = rest[0] || "master/AGENTS.md";
  if (sub === "compile") {
    const abs = expandHome(masterPath);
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
    const res = syncCompiledRules(masterPath, { dryRun: Boolean(flags["dry-run"]) });
    for (const t of res.targets) {
      console.log(`  [${flags["dry-run"] ? "dry-run" : "synced"}] ${t.target} -> ${t.path} (${t.bytes} B)`);
    }
    return;
  }
  throw new Error("Usage: oav rules <compile|sync> [masterPath] [--target <name>] [--dry-run]");
}

async function cmdCapture(flags) {
  let filePath = flags.file ? expandHome(String(flags.file)) : null;
  let agent = typeof flags.agent === "string" ? flags.agent : "";
  if (!filePath) {
    const latest = findLatestTranscript();
    if (!latest) throw new Error("No local session transcript found. Pass --file <path>.");
    filePath = latest.path;
    agent = agent || latest.agent;
  }
  const raw = fs.readFileSync(filePath, "utf8");
  const parsed = parseSessionTranscript(raw, {
    agent: agent || "local-session",
    title: typeof flags.title === "string" ? flags.title : undefined,
  });

  if (flags["dry-run"]) {
    process.stdout.write(parsed.content);
    return;
  }

  const cfg = loadConfig();
  const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
  const slug = String(flags.slug || `capture-${stamp}`);
  const saved = await apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}`, {
    method: "PUT",
    body: JSON.stringify({
      title: parsed.title,
      summary: parsed.summary,
      project: typeof flags.project === "string" ? flags.project : "",
      sourceAgent: agent || "capture",
      content: parsed.content,
    }),
  });
  console.log(
    `Captured session to context '${slug}' (v${saved.context.version}, ${parsed.messageCount} msgs, ${parsed.redactedCount} secret(s) redacted).`,
  );
}

async function cmdHistory(rest) {
  const [kind, slug] = rest;
  if (!kind || !slug) throw new Error("Usage: oav history <kind> <slug>");
  const cfg = loadConfig();
  const { versions } = await apiRequest(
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

async function cmdRevert(rest) {
  const [kind, slug, version] = rest;
  if (!kind || !slug || !version) throw new Error("Usage: oav revert <kind> <slug> <version>");
  const cfg = loadConfig();
  const res = await apiRequest(
    cfg,
    `/api/versions/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}/${encodeURIComponent(version)}/revert`,
    { method: "POST" },
  );
  console.log(`Reverted ${kind}/${slug} from v${res.revertedFromVersion} -> v${res.item.version}.`);
}

async function cmdAudit(flags) {
  const cfg = loadConfig();
  const params = new URLSearchParams();
  if (flags.limit) params.set("limit", String(flags.limit));
  if (flags.action) params.set("action", String(flags.action));
  if (flags.actor) params.set("actor", String(flags.actor));
  const qs = params.toString() ? `?${params.toString()}` : "";
  const { logs } = await apiRequest(cfg, `/api/audit${qs}`);
  for (const l of logs || []) {
    console.log(`${l.createdAt}  [${l.actor}]  ${l.action}  ${l.resource}${l.detail ? `  ${l.detail}` : ""}`);
  }
}

async function cmdToken(sub, rest, flags) {
  const cfg = loadConfig();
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
    const { token, rawToken } = await apiRequest(cfg, "/api/tokens", {
      method: "POST",
      body: JSON.stringify({ name, scopes }),
    });
    console.log(`Created token ${token.id} (${token.name}) scopes=[${token.scopes.join(", ")}]`);
    console.log(`Token (shown ONCE, save it now): ${rawToken}`);
    return;
  }
  if (sub === "list") {
    const { tokens } = await apiRequest(cfg, "/api/tokens");
    for (const t of tokens || []) {
      const state = t.revokedAt ? `revoked:${t.revokedAt.slice(0, 10)}` : "active";
      console.log(`${t.id}\t${t.name}\t[${(t.scopes || []).join(",")}]\t${state}\tcreated=${t.createdAt.slice(0, 10)}`);
    }
    return;
  }
  if (sub === "revoke") {
    const id = rest[0];
    if (!id) throw new Error("Usage: oav token revoke <id>");
    await apiRequest(cfg, `/api/tokens/${encodeURIComponent(id)}`, { method: "DELETE" });
    console.log(`Revoked token ${id}.`);
    return;
  }
  throw new Error("Usage: oav token <create|list|revoke> ...");
}

async function main() {
  const { positionals, flags } = parseFlags(process.argv.slice(2));
  const [cmd, sub, ...rest] = positionals;

  switch (cmd) {
    case "init":
      await cmdInit(flags);
      break;
    case "status":
      await cmdStatus();
      break;
    case "push":
      await cmdPush(flags);
      break;
    case "pull":
      await cmdPull(flags);
      break;
    case "watch":
      await cmdWatch(flags);
      break;
    case "daemon":
      await cmdDaemon(sub || "status", flags);
      break;
    case "rules":
      await cmdRules(sub || "compile", rest, flags);
      break;
    case "capture":
      await cmdCapture(flags);
      break;
    case "history":
      await cmdHistory([sub, ...rest].filter(Boolean));
      break;
    case "revert":
      await cmdRevert([sub, ...rest].filter(Boolean));
      break;
    case "audit":
      await cmdAudit(flags);
      break;
    case "token":
      await cmdToken(sub || "list", rest, flags);
      break;
    case "memory":
      await cmdMemory(sub || "list", rest, flags);
      break;
    case "task":
      await cmdTask(sub || "list", rest, flags);
      break;
    case "project":
      await cmdProject(sub || "list", rest, flags);
      break;
    case "context":
      await cmdContext(sub || "list", rest, flags);
      break;
    case "drive":
      await cmdDrive(sub || "list", rest, flags);
      break;
    default:
      console.log(`Open Agent Vault CLI (oav)

Commands:
  oav init --url <worker-url> --token <api-key>   Configure vault connection
  oav status                                       Compare local skills/rules with cloud
  oav push [--force] [--allow-secrets] [--e2ee]    Upload changed local skills & rules
  oav pull [--force] [--no-backup] [--e2ee]        Restore cloud skills & rules locally
  oav watch [--debounce 3000]                      Watch local rules/skills and auto-sync
  oav daemon <install|uninstall|status>            Manage macOS LaunchAgent background sync
  oav rules <compile|sync> [masterPath] [--target] Compile & distribute master/AGENTS.md
  oav capture [--file <path>] [--slug <slug>]      Capture & redact local session transcript
  oav history <kind> <slug>                        List version snapshots of a vault item
  oav revert <kind> <slug> <version>               Roll back a vault item to a prior version
  oav audit [--limit 50] [--action] [--actor]      View agent & API write audit log
  oav token <create|list|revoke> [...]             Manage scoped API tokens
  oav memory add "<text>" [--category habit]       Save a habit or preference
  oav memory list [query]                          Search cloud memories
  oav task add "<title>" [--status done] [--notes] Log a task record
  oav task list                                    List cloud tasks
  oav project push [dir] [--slug <name>]           Upload & index a local project to cloud
  oav project list [query]                         List cloud-archived projects
  oav project search "<query>" [--project <slug>]  Search indexed symbols & files
  oav project get <slug> <relPath>                 Directly recall a cloud project file
  oav project pull <slug> [targetDir] [--force]    Restore a cloud project locally
  oav context save <slug> [--file|--text] [--share] Save/append universal AI context
  oav context list [query]                         List saved AI contexts
  oav context get <slug> [--raw]                   Fetch context JSON or raw Markdown
  oav context share <slug> [--revoke]              Generate or revoke read-only AI URL
  oav context export <dir>                         Export all contexts + _INDEX.md to any cloud drive
  oav drive detect                                 Auto-detect mounted cloud drives & CLIs
  oav drive add <name> --driver <type> [...]       Register a cloud drive bridge
  oav drive list / remove <name>                   Manage configured cloud drives
  oav drive push [name] [--all] [--include-projects] Sync portable AI bundle to cloud drive(s)
  oav drive pull [name]                            Pull contexts from cloud drive into Vault`);
  }
}

const isMain =
  process.argv[1] &&
  import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;

if (isMain) {
  main().catch((err) => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
