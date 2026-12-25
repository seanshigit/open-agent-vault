import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const VALID_DRIVE_NAME = /^[a-zA-Z0-9._-]{1,64}$/;
export const VALID_DRIVERS = new Set(["local", "webdav", "rclone", "aliyunpan", "baidupcs"]);
const WEBDAV_CONCURRENCY = 6;
const RETRYABLE_STATUSES = new Set([429, 502, 503, 504]);

function sha256Hex(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

async function fetchWithRetry(url, options = {}, { maxRetries = 2, baseDelayMs = 120 } = {}) {
  const timeoutMs = Number(process.env.OAV_TIMEOUT_MS) || 15_000;
  let lastErr;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      const res = await fetch(url, {
        ...options,
        signal: options.signal ?? AbortSignal.timeout(timeoutMs),
      });
      if (!RETRYABLE_STATUSES.has(res.status) || attempt === maxRetries) {
        return res;
      }
      await res.text().catch(() => {});
    } catch (err) {
      lastErr = err;
      if (attempt === maxRetries) throw err;
    }
    const delay = baseDelayMs * (attempt + 1) + Math.floor(Math.random() * 40);
    await new Promise((r) => setTimeout(r, delay));
  }
  throw lastErr;
}

export async function runWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let nextIdx = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (nextIdx < items.length) {
      const idx = nextIdx;
      nextIdx += 1;
      results[idx] = await worker(items[idx], idx);
    }
  });
  await Promise.all(runners);
  return results;
}

export function validateDriveName(name) {
  if (typeof name !== "string" || !VALID_DRIVE_NAME.test(name) || name === "." || name === "..") {
    throw new Error("Invalid drive name: must match /^[a-zA-Z0-9._-]{1,64}$/");
  }
  return name;
}

function validateSafeRemote(remote) {
  if (typeof remote !== "string" || !remote.trim()) {
    throw new Error("Remote path is required for this driver");
  }
  const trimmed = remote.trim();
  if (trimmed.startsWith("-") || trimmed.includes("\0") || /[\r\n]/.test(trimmed)) {
    throw new Error(`Unsafe remote path: ${trimmed}`);
  }
  return trimmed;
}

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

export function resolveContainedPath(rootDir, relPath) {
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
  const rootReal = resolveCanonicalPath(path.resolve(rootDir));
  if (!rootReal) return null;
  const candidateReal = resolveCanonicalPath(path.join(rootReal, ...relPath.split("/")));
  if (!candidateReal) return null;
  const rel = path.relative(rootReal, candidateReal);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) return null;
  return candidateReal;
}

function formatContextMd(ctx) {
  if (typeof ctx.markdown === "string" && ctx.markdown.trim()) return ctx.markdown;
  const lines = [
    "---",
    `slug: ${JSON.stringify(ctx.slug)}`,
    `title: ${JSON.stringify(ctx.title || ctx.slug)}`,
    `project: ${JSON.stringify(ctx.project || "")}`,
    `source_agent: ${JSON.stringify(ctx.sourceAgent || "")}`,
    `version: ${ctx.version ?? 1}`,
    `updated_at: ${JSON.stringify(ctx.updatedAt || new Date().toISOString())}`,
    `tags: ${JSON.stringify(ctx.tags || [])}`,
    "---",
    "",
    `# ${ctx.title || ctx.slug}`,
  ];
  if (ctx.summary?.trim()) lines.push("", "## Summary", "", ctx.summary.trim());
  lines.push("", "## Context", "", ctx.content || "");
  return lines.join("\n") + "\n";
}

function renderMemoriesMarkdown(memories) {
  const lines = ["# Memories & Habits", ""];
  if (!memories.length) {
    lines.push("_No memories recorded._");
    return lines.join("\n") + "\n";
  }
  const byCategory = new Map();
  for (const m of memories) {
    const cat = m.category || "general";
    if (!byCategory.has(cat)) byCategory.set(cat, []);
    byCategory.get(cat).push(m);
  }
  for (const [cat, list] of byCategory.entries()) {
    lines.push(`## ${cat}`, "");
    for (const m of list) {
      lines.push(`- [P${m.importance ?? 3}] ${m.content} _(${m.sourceAgent || "manual"}, ${(m.updatedAt || "").slice(0, 10)})_`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

function renderTasksMarkdown(tasks) {
  const lines = ["# Tasks", ""];
  if (!tasks.length) {
    lines.push("_No tasks recorded._");
    return lines.join("\n") + "\n";
  }
  const order = ["open", "in_progress", "done", "cancelled"];
  for (const status of order) {
    const group = tasks.filter((t) => t.status === status);
    if (!group.length) continue;
    lines.push(`## ${status}`, "");
    for (const t of group) {
      const box = status === "done" ? "x" : " ";
      const proj = t.project ? ` [${t.project}]` : "";
      const notes = t.notes ? ` — ${t.notes}` : "";
      lines.push(`- [${box}] **${t.title}**${proj}${notes}`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

function renderIndexMarkdown(bundle) {
  const lines = [
    `# ${bundle.vaultName || "Open Agent Vault"} — Portable AI Index`,
    "",
    `- Assets: **${(bundle.items || []).length}** · Contexts: **${(bundle.contexts || []).length}** · Memories: **${(bundle.memories || []).length}** · Tasks: **${(bundle.tasks || []).length}**${bundle.projects ? ` · Projects: **${bundle.projects.length}**` : ""}`,
    "",
    "## Quick Links",
    "",
    "- [Memories & Habits](./memories.md)",
    "- [Tasks](./tasks.md)",
  ];
  if ((bundle.contexts || []).length > 0) {
    lines.push("", "## AI Contexts", "", "| Slug | Title | Project | Version |", "| :--- | :--- | :--- | :---: |");
    for (const c of bundle.contexts) {
      lines.push(`| [${c.slug}](./contexts/${c.slug}.md) | ${(c.title || c.slug).replace(/\|/g, "\\|")} | ${c.project || "-"} | v${c.version ?? 1} |`);
    }
  }
  if ((bundle.items || []).length > 0) {
    lines.push("", "## Skills, Rules & Knowledge", "");
    for (const it of bundle.items) {
      const dir = it.kind === "skill" ? "skills" : it.kind === "rule" ? "rules" : "knowledge";
      lines.push(`- \`${it.kind}\` [${it.slug}](./${dir}/${it.slug}) (v${it.version ?? 1})`);
    }
  }
  if (bundle.projects && bundle.projects.length > 0) {
    lines.push("", "## Projects", "");
    for (const p of bundle.projects) {
      lines.push(`- **${p.slug}** (${(p.files || []).length} files) — \`./projects/${p.slug}/\``);
    }
  }
  return lines.join("\n") + "\n";
}

function getEntrySourceSignature(entryKind, entry) {
  if (!entry?.sha256) return "";
  if (entryKind === "context") {
    return sha256Hex(
      JSON.stringify([
        entry.title || entry.slug,
        entry.summary || "",
        entry.project || "",
        entry.sourceAgent || "",
        Array.isArray(entry.tags) ? entry.tags : [],
        entry.sha256,
      ]),
    );
  }
  return String(entry.sha256);
}

export function renderBundleToFiles(bundle) {
  const files = [
    { relPath: "_INDEX.md", content: renderIndexMarkdown(bundle) },
    { relPath: "memories.md", content: renderMemoriesMarkdown(bundle.memories || []) },
    { relPath: "tasks.md", content: renderTasksMarkdown(bundle.tasks || []) },
  ];

  for (const it of bundle.items || []) {
    const dir = it.kind === "skill" ? "skills" : it.kind === "rule" ? "rules" : "knowledge";
    const sourceSig = getEntrySourceSignature("item", it);
    const content = it.content === undefined && it.r2Key ? undefined : (it.content || "");
    files.push({ relPath: `${dir}/${it.slug}`, content, sourceSig });
  }
  for (const ctx of bundle.contexts || []) {
    const sourceSig = getEntrySourceSignature("context", ctx);
    const content =
      ctx.content === undefined && ctx.markdown === undefined && ctx.r2Key
        ? undefined
        : formatContextMd(ctx);
    files.push({ relPath: `contexts/${ctx.slug}.md`, content, sourceSig });
  }
  for (const proj of bundle.projects || []) {
    for (const f of proj.files || []) {
      const sourceSig = getEntrySourceSignature("projectFile", f);
      const content = f.content === undefined && f.r2Key ? undefined : (f.content || "");
      files.push({ relPath: `projects/${proj.slug}/${f.relPath}`, content, sourceSig });
    }
  }
  return files;
}

export function parseContextMarkdown(slug, rawText) {
  const result = { slug, title: slug, summary: "", project: "", sourceAgent: "drive", tags: [], content: rawText.trim() };
  const fmMatch = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/.exec(rawText);
  if (!fmMatch) return result;

  const fmLines = fmMatch[1].split(/\r?\n/);
  for (const line of fmLines) {
    const idx = line.indexOf(":");
    if (idx < 0) continue;
    const key = line.slice(0, idx).trim();
    const rawVal = line.slice(idx + 1).trim();
    let val = rawVal;
    try {
      val = JSON.parse(rawVal);
    } catch {
      val = rawVal.replace(/^["']|["']$/g, "");
    }
    if (key === "title" && typeof val === "string") result.title = val;
    if (key === "project" && typeof val === "string") result.project = val;
    if (key === "source_agent" && typeof val === "string") result.sourceAgent = val;
    if (key === "tags" && Array.isArray(val)) result.tags = val.filter((x) => typeof x === "string");
  }

  const body = fmMatch[2];
  const sumMatch = /## Summary\r?\n\r?\n([\s\S]*?)\r?\n\r?\n## Context\r?\n\r?\n([\s\S]*)$/.exec(body);
  if (sumMatch) {
    result.summary = sumMatch[1].trim();
    result.content = sumMatch[2].trim();
  } else {
    const ctxMatch = /## Context\r?\n\r?\n([\s\S]*)$/.exec(body);
    result.content = (ctxMatch ? ctxMatch[1] : body).trim();
  }
  return result;
}

export function writeBundleToLocalDir(rootDir, bundle) {
  const absRoot = path.resolve(rootDir);
  fs.mkdirSync(absRoot, { recursive: true });
  const files = renderBundleToFiles(bundle);
  let written = 0;
  let skipped = 0;
  let blocked = 0;

  for (const f of files) {
    const dest = resolveContainedPath(absRoot, f.relPath);
    if (!dest) {
      blocked += 1;
      continue;
    }
    if (f.content === undefined) {
      skipped += 1;
      continue;
    }
    if (fs.existsSync(dest)) {
      try {
        const existing = fs.readFileSync(dest, "utf8");
        if (existing === f.content) {
          skipped += 1;
          continue;
        }
      } catch {
        // Fall through and rewrite if unreadable
      }
    }
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, f.content, "utf8");
    written += 1;
  }
  return { written, skipped, blocked };
}

/**
 * Incrementally mirrors just-pushed vault assets directly into a configured `local` drive
 * with 0 R2 downloads and strict path-containment + symlink guards.
 */
export function mirrorAssetsToLocalDrive(drive, pushedAssets, homeDir = os.homedir()) {
  if (!drive || drive.driver !== "local" || !drive.path) {
    return { skipped: true, reason: "non_local_driver", written: 0, unchanged: 0, blocked: 0, drive: drive?.name || "" };
  }
  const absRoot = expandHome(drive.path, homeDir);
  if (!fs.existsSync(absRoot) && !fs.existsSync(path.dirname(absRoot))) {
    return { skipped: true, reason: "unmounted", written: 0, unchanged: 0, blocked: 0, drive: drive.name };
  }
  fs.mkdirSync(absRoot, { recursive: true });

  let written = 0;
  let unchanged = 0;
  let blocked = 0;
  const mirroredEntries = [];

  for (const asset of pushedAssets || []) {
    if (!asset?.kind || !asset?.slug || typeof asset.content !== "string") continue;
    const dir = asset.kind === "skill" ? "skills" : asset.kind === "rule" ? "rules" : "knowledge";
    const relPath = `${dir}/${asset.slug}`;
    const dest = resolveContainedPath(absRoot, relPath);
    if (!dest) {
      blocked += 1;
      continue;
    }
    try {
      if (fs.lstatSync(dest).isSymbolicLink()) {
        blocked += 1;
        continue;
      }
    } catch {
      // ENOENT: new file
    }
    if (fs.existsSync(dest)) {
      try {
        if (fs.readFileSync(dest, "utf8") === asset.content) {
          unchanged += 1;
          continue;
        }
      } catch {
        // overwrite unreadable file
      }
    }
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, asset.content, "utf8");
    written += 1;
    mirroredEntries.push({ kind: asset.kind, slug: asset.slug, dir, version: asset.version ?? 1 });
  }

  // Append newly added slugs to existing _INDEX.md without rewriting or re-downloading R2 blobs
  if (mirroredEntries.length > 0) {
    const indexDest = resolveContainedPath(absRoot, "_INDEX.md");
    if (indexDest && fs.existsSync(indexDest)) {
      try {
        let indexContent = fs.readFileSync(indexDest, "utf8");
        const toAppend = [];
        for (const e of mirroredEntries) {
          const linkNeedle = `./${e.dir}/${e.slug}`;
          if (!indexContent.includes(linkNeedle)) {
            toAppend.push(`- \`${e.kind}\` [${e.slug}](${linkNeedle}) (v${e.version})`);
          }
        }
        if (toAppend.length > 0) {
          if (!indexContent.endsWith("\n")) indexContent += "\n";
          fs.writeFileSync(indexDest, `${indexContent}${toAppend.join("\n")}\n`, "utf8");
        }
      } catch {
        // Non-fatal index update
      }
    }
  }

  return { skipped: false, written, unchanged, blocked, drive: drive.name };
}

export function readContextsFromLocalDir(rootDir) {
  const absRoot = path.resolve(rootDir);
  const ctxDir = resolveContainedPath(absRoot, "contexts");
  if (!ctxDir || !fs.existsSync(ctxDir)) return [];

  const contexts = [];
  for (const entry of fs.readdirSync(ctxDir, { withFileTypes: true })) {
    if (!entry.isFile() || entry.isSymbolicLink() || !entry.name.endsWith(".md")) continue;
    const slug = entry.name.slice(0, -3);
    const full = resolveContainedPath(absRoot, `contexts/${entry.name}`);
    if (!full) continue;
    contexts.push(parseContextMarkdown(slug, fs.readFileSync(full, "utf8")));
  }
  return contexts;
}

function webDavHeaders(drive) {
  const headers = {};
  if (drive.token) {
    headers.Authorization = `Bearer ${drive.token}`;
  } else if (drive.user !== undefined) {
    const creds = Buffer.from(`${drive.user}:${drive.pass ?? ""}`, "utf8").toString("base64");
    headers.Authorization = `Basic ${creds}`;
  }
  return headers;
}

function joinWebDavUrl(baseUrl, relPath) {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  if (!relPath) return cleanBase;
  const encoded = relPath
    .split("/")
    .filter(Boolean)
    .map((seg) => encodeURIComponent(seg))
    .join("/");
  return `${cleanBase}/${encoded}`;
}

function getWebDavManifestPath(driveUrl, homeDir) {
  const hash = sha256Hex(String(driveUrl).replace(/\/+$/, "")).slice(0, 16);
  return path.join(homeDir, ".open-agent-vault-mirrors", `webdav-${hash}.json`);
}

function loadWebDavManifest(manifestPath) {
  if (!fs.existsSync(manifestPath)) return { files: {}, sourceHashes: {}, dirs: [] };
  try {
    const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    return {
      files: parsed && typeof parsed.files === "object" && parsed.files ? parsed.files : {},
      sourceHashes:
        parsed && typeof parsed.sourceHashes === "object" && parsed.sourceHashes
          ? parsed.sourceHashes
          : {},
      dirs: Array.isArray(parsed?.dirs) ? parsed.dirs : [],
    };
  } catch {
    return { files: {}, sourceHashes: {}, dirs: [] };
  }
}

function saveWebDavManifest(manifestPath, manifest) {
  fs.mkdirSync(path.dirname(manifestPath), { recursive: true });
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", { mode: 0o600 });
}

function isLocalEntryUnchanged(absRoot, entryKind, relPath, entry) {
  if (!entry?.sha256) return false;
  const dest = resolveContainedPath(absRoot, relPath);
  if (!dest || !fs.existsSync(dest)) return false;
  let diskText;
  try {
    diskText = fs.readFileSync(dest, "utf8");
  } catch {
    return false;
  }
  if (entryKind !== "context") {
    return sha256Hex(diskText) === entry.sha256;
  }

  const parsed = parseContextMarkdown(entry.slug, diskText);
  if (
    (parsed.title || entry.slug) !== (entry.title || entry.slug) ||
    (parsed.summary || "") !== (entry.summary || "") ||
    (parsed.project || "") !== (entry.project || "") ||
    (parsed.sourceAgent || "") !== (entry.sourceAgent || "") ||
    JSON.stringify(parsed.tags || []) !== JSON.stringify(Array.isArray(entry.tags) ? entry.tags : [])
  ) {
    return false;
  }

  const ctxMarker = /\r?\n## Context\r?\n\r?\n([\s\S]*)$/.exec(diskText);
  if (ctxMarker) {
    const rawBody = ctxMarker[1].endsWith("\n") ? ctxMarker[1].slice(0, -1) : ctxMarker[1];
    if (sha256Hex(rawBody) === entry.sha256) return true;
  }
  return sha256Hex(parsed.content) === entry.sha256;
}

/**
 * Returns the subset of R2 blob keys in `manifestBundle` that are missing or changed
 * relative to `drive` so callers avoid downloading unchanged blobs from R2.
 */
export function collectChangedBlobKeys(drive, manifestBundle, homeDir = os.homedir()) {
  const needed = new Set();
  const isWebDav = drive?.driver === "webdav";
  const prevSourceHashes = isWebDav
    ? loadWebDavManifest(getWebDavManifestPath(drive.url, homeDir)).sourceHashes
    : null;
  const absRoot = !isWebDav
    ? drive?.driver === "local"
      ? expandHome(drive.path, homeDir)
      : getMirrorDir(drive.name, homeDir)
    : null;

  function check(entryKind, relPath, entry) {
    if (entry.content !== undefined || !entry.r2Key) return;
    if (isWebDav) {
      const sig = getEntrySourceSignature(entryKind, entry);
      if (!sig || prevSourceHashes[relPath] !== sig) needed.add(entry.r2Key);
    } else if (!isLocalEntryUnchanged(absRoot, entryKind, relPath, entry)) {
      needed.add(entry.r2Key);
    }
  }

  for (const it of manifestBundle?.items || []) {
    const dir = it.kind === "skill" ? "skills" : it.kind === "rule" ? "rules" : "knowledge";
    check("item", `${dir}/${it.slug}`, it);
  }
  for (const ctx of manifestBundle?.contexts || []) {
    check("context", `contexts/${ctx.slug}.md`, ctx);
  }
  for (const proj of manifestBundle?.projects || []) {
    for (const f of proj.files || []) {
      check("projectFile", `projects/${proj.slug}/${f.relPath}`, f);
    }
  }
  return Array.from(needed);
}

export async function pushWebDav(drive, bundle, homeDir = os.homedir()) {
  if (!drive.url) throw new Error("WebDAV drive requires 'url'");
  const headers = webDavHeaders(drive);
  const files = renderBundleToFiles(bundle);
  const manifestPath = getWebDavManifestPath(drive.url, homeDir);
  const prevManifest = loadWebDavManifest(manifestPath);
  const createdDirs = new Set(prevManifest.dirs);
  const nextFiles = {};
  const nextSourceHashes = {};

  const toUpload = [];
  let skipped = 0;
  for (const f of files) {
    if (f.content === undefined) {
      if (prevManifest.files[f.relPath]) nextFiles[f.relPath] = prevManifest.files[f.relPath];
      if (f.sourceSig) {
        nextSourceHashes[f.relPath] = f.sourceSig;
      } else if (prevManifest.sourceHashes[f.relPath]) {
        nextSourceHashes[f.relPath] = prevManifest.sourceHashes[f.relPath];
      }
      skipped += 1;
      continue;
    }

    const hash = sha256Hex(f.content);
    if (f.sourceSig) nextSourceHashes[f.relPath] = f.sourceSig;
    if (prevManifest.files[f.relPath] === hash) {
      nextFiles[f.relPath] = hash;
      skipped += 1;
    } else {
      toUpload.push({ ...f, hash });
    }
  }

  // Create any missing parent directories level-by-level in parallel
  const dirsByDepth = new Map();
  for (const f of toUpload) {
    const dir = path.posix.dirname(f.relPath);
    if (!dir || dir === ".") continue;
    const parts = dir.split("/").filter(Boolean);
    let acc = "";
    for (let depth = 0; depth < parts.length; depth += 1) {
      acc = acc ? `${acc}/${parts[depth]}` : parts[depth];
      if (createdDirs.has(acc)) continue;
      if (!dirsByDepth.has(depth)) dirsByDepth.set(depth, new Set());
      dirsByDepth.get(depth).add(acc);
    }
  }

  for (const depth of Array.from(dirsByDepth.keys()).sort((a, b) => a - b)) {
    const levelDirs = Array.from(dirsByDepth.get(depth));
    await runWithConcurrency(levelDirs, WEBDAV_CONCURRENCY, async (acc) => {
      const res = await fetchWithRetry(joinWebDavUrl(drive.url, acc), { method: "MKCOL", headers });
      if (!res.ok && res.status !== 405 && res.status !== 301 && res.status !== 409) {
        throw new Error(`WebDAV MKCOL ${acc} failed: HTTP ${res.status}`);
      }
      createdDirs.add(acc);
    });
  }

  await runWithConcurrency(toUpload, WEBDAV_CONCURRENCY, async (f) => {
    const res = await fetchWithRetry(joinWebDavUrl(drive.url, f.relPath), {
      method: "PUT",
      headers: { ...headers, "Content-Type": "text/markdown; charset=utf-8" },
      body: f.content,
    });
    if (!res.ok) {
      throw new Error(`WebDAV PUT ${f.relPath} failed: HTTP ${res.status}`);
    }
    nextFiles[f.relPath] = f.hash;
  });

  const pruned =
    Object.keys(prevManifest.files).length !== Object.keys(nextFiles).length ||
    Object.keys(prevManifest.sourceHashes).length !== Object.keys(nextSourceHashes).length;
  const sourceHashesUpdated = Object.keys(nextSourceHashes).some(
    (k) => prevManifest.sourceHashes[k] !== nextSourceHashes[k],
  );
  if (toUpload.length > 0 || pruned || sourceHashesUpdated) {
    saveWebDavManifest(manifestPath, {
      url: drive.url,
      files: nextFiles,
      sourceHashes: nextSourceHashes,
      dirs: Array.from(createdDirs),
    });
  }

  return { written: toUpload.length, skipped, blocked: 0 };
}

export async function pullWebDavContexts(drive) {
  if (!drive.url) throw new Error("WebDAV drive requires 'url'");
  const headers = webDavHeaders(drive);
  const ctxUrl = joinWebDavUrl(drive.url, "contexts");
  const propRes = await fetchWithRetry(ctxUrl, {
    method: "PROPFIND",
    headers: { ...headers, Depth: "1" },
  });
  if (propRes.status === 404) return [];
  if (!propRes.ok && propRes.status !== 207) {
    throw new Error(`WebDAV PROPFIND contexts failed: HTTP ${propRes.status}`);
  }
  const xml = await propRes.text();
  const hrefs = Array.from(xml.matchAll(/<(?:[a-zA-Z0-9_-]+:)?href>([^<]+)<\/(?:[a-zA-Z0-9_-]+:)?href>/gi)).map(
    (m) => decodeURIComponent(m[1].trim()),
  );

  const mdNames = new Set();
  for (const href of hrefs) {
    const clean = href.replace(/\/+$/, "");
    const base = path.posix.basename(clean);
    if (base.endsWith(".md") && base !== "_INDEX.md") {
      mdNames.add(base);
    }
  }

  const contexts = [];
  await runWithConcurrency(Array.from(mdNames), WEBDAV_CONCURRENCY, async (fileName) => {
    const slug = fileName.slice(0, -3);
    const getRes = await fetchWithRetry(joinWebDavUrl(drive.url, `contexts/${fileName}`), {
      method: "GET",
      headers,
    });
    if (!getRes.ok) return;
    contexts.push(parseContextMarkdown(slug, await getRes.text()));
  });
  return contexts;
}

export function buildCliDriveCommand(drive, action, localDir) {
  const remote = validateSafeRemote(drive.remote);
  if (drive.bin && (drive.bin.includes("\0") || /[\r\n]/.test(drive.bin))) {
    throw new Error("Unsafe custom binary path");
  }

  if (drive.driver === "rclone") {
    const bin = drive.bin || "rclone";
    const remoteCtx = `${remote.replace(/\/+$/, "")}/contexts`;
    return action === "push"
      ? { bin, args: ["copy", localDir, remote] }
      : { bin, args: ["copy", remoteCtx, path.join(localDir, "contexts")] };
  }
  if (drive.driver === "aliyunpan") {
    const bin = drive.bin || "aliyunpan";
    const remoteCtx = `${remote.replace(/\/+$/, "")}/contexts`;
    return action === "push"
      ? { bin, args: ["upload", localDir, remote] }
      : { bin, args: ["download", remoteCtx, localDir] };
  }
  if (drive.driver === "baidupcs") {
    const bin = drive.bin || "BaiduPCS-Go";
    const remoteCtx = `${remote.replace(/\/+$/, "")}/contexts`;
    return action === "push"
      ? { bin, args: ["upload", localDir, remote] }
      : { bin, args: ["download", remoteCtx, "--saveto", localDir] };
  }
  throw new Error(`Unsupported CLI drive driver: ${drive.driver}`);
}

export function getMirrorDir(name, homeDir = os.homedir()) {
  const cleanName = validateDriveName(name);
  return path.join(homeDir, ".open-agent-vault-mirrors", cleanName);
}

export async function pushToDrive(drive, bundle, homeDir = os.homedir()) {
  if (drive.driver === "local") {
    return writeBundleToLocalDir(expandHome(drive.path, homeDir), bundle);
  }
  if (drive.driver === "webdav") {
    return pushWebDav(drive, bundle, homeDir);
  }
  const mirrorDir = getMirrorDir(drive.name, homeDir);
  const res = writeBundleToLocalDir(mirrorDir, bundle);
  const { bin, args } = buildCliDriveCommand(drive, "push", mirrorDir);
  execFileSync(bin, args, { stdio: "inherit" });
  return res;
}

export async function pullContextsFromDrive(drive, homeDir = os.homedir()) {
  if (drive.driver === "local") {
    return readContextsFromLocalDir(expandHome(drive.path, homeDir));
  }
  if (drive.driver === "webdav") {
    return pullWebDavContexts(drive);
  }
  const mirrorDir = getMirrorDir(drive.name, homeDir);
  fs.mkdirSync(path.join(mirrorDir, "contexts"), { recursive: true });
  const { bin, args } = buildCliDriveCommand(drive, "pull", mirrorDir);
  execFileSync(bin, args, { stdio: "inherit" });
  return readContextsFromLocalDir(mirrorDir);
}

export function formatDriveList(drives) {
  if (!drives || drives.length === 0) return "No cloud drives configured. Run 'oav drive detect' to get started.";
  return drives
    .map((d) => {
      if (d.driver === "local") return `- ${d.name} [local] path=${d.path}`;
      if (d.driver === "webdav") {
        const auth = d.token ? "token=***" : d.user ? `user=${d.user} pass=***` : "auth=none";
        return `- ${d.name} [webdav] url=${d.url} (${auth})`;
      }
      return `- ${d.name} [${d.driver}] remote=${d.remote}${d.bin ? ` bin=${d.bin}` : ""}`;
    })
    .join("\n");
}

function tryExec(bin, args) {
  try {
    return execFileSync(bin, args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return null;
  }
}

export function detectAvailableDrives(homeDir = os.homedir()) {
  const found = [];

  // 1. Local mounted desktop cloud drives
  const icloud = path.join(homeDir, "Library", "Mobile Documents", "com~apple~CloudDocs");
  if (fs.existsSync(icloud)) {
    found.push({
      label: "iCloud Drive",
      driver: "local",
      suggestion: `oav drive add icloud --driver local --path "${path.join(icloud, "OpenAgentVault")}"`,
    });
  }

  const cloudStorage = path.join(homeDir, "Library", "CloudStorage");
  if (fs.existsSync(cloudStorage)) {
    for (const entry of fs.readdirSync(cloudStorage)) {
      const full = path.join(cloudStorage, entry);
      if (entry.startsWith("GoogleDrive")) {
        found.push({
          label: `Google Drive (${entry})`,
          driver: "local",
          suggestion: `oav drive add gdrive --driver local --path "${path.join(full, "My Drive", "OpenAgentVault")}"`,
        });
      } else if (entry.startsWith("OneDrive")) {
        found.push({
          label: `OneDrive (${entry})`,
          driver: "local",
          suggestion: `oav drive add onedrive --driver local --path "${path.join(full, "OpenAgentVault")}"`,
        });
      }
    }
  }

  for (const [label, slug, rel] of [
    ["Dropbox", "dropbox", "Dropbox"],
    ["Google Drive", "gdrive", "Google Drive"],
    ["OneDrive", "onedrive", "OneDrive"],
    ["坚果云 (Nutstore)", "nutstore", "Nutstore Files"],
  ]) {
    const full = path.join(homeDir, rel);
    if (fs.existsSync(full)) {
      found.push({
        label,
        driver: "local",
        suggestion: `oav drive add ${slug} --driver local --path "${path.join(full, "OpenAgentVault")}"`,
      });
    }
  }

  // 2. Installed open-source cloud drive CLIs
  const rcloneRemotes = tryExec("rclone", ["listremotes"]);
  if (rcloneRemotes !== null) {
    const remotes = rcloneRemotes.split(/\r?\n/).map((r) => r.trim()).filter(Boolean);
    if (remotes.length > 0) {
      for (const rem of remotes) {
        const cleanName = rem.replace(/:$/, "").replace(/[^a-zA-Z0-9._-]/g, "-");
        found.push({
          label: `rclone remote (${rem})`,
          driver: "rclone",
          suggestion: `oav drive add ${cleanName} --driver rclone --remote "${rem}OpenAgentVault"`,
        });
      }
    } else {
      found.push({
        label: "rclone (installed, run 'rclone config' to add remotes)",
        driver: "rclone",
        suggestion: `oav drive add mycloud --driver rclone --remote "myremote:OpenAgentVault"`,
      });
    }
  }

  for (const [bin, driver, label, remote] of [
    ["aliyunpan", "aliyunpan", "阿里云盘 CLI (aliyunpan)", "/OpenAgentVault"],
    ["BaiduPCS-Go", "baidupcs", "百度网盘 CLI (BaiduPCS-Go)", "/OpenAgentVault"],
  ]) {
    if (tryExec(bin, ["--version"]) !== null || tryExec(bin, ["-v"]) !== null) {
      found.push({
        label,
        driver,
        suggestion: `oav drive add ${driver} --driver ${driver} --remote "${remote}"`,
      });
    }
  }

  return found;
}
