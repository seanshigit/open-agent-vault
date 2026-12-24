import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const VALID_DRIVE_NAME = /^[a-zA-Z0-9._-]{1,64}$/;
export const VALID_DRIVERS = new Set(["local", "webdav", "rclone", "aliyunpan", "baidupcs"]);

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
    `- Exported: \`${bundle.exportedAt || new Date().toISOString()}\``,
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

export function renderBundleToFiles(bundle) {
  const files = [
    { relPath: "_INDEX.md", content: renderIndexMarkdown(bundle) },
    { relPath: "memories.md", content: renderMemoriesMarkdown(bundle.memories || []) },
    { relPath: "tasks.md", content: renderTasksMarkdown(bundle.tasks || []) },
  ];

  for (const it of bundle.items || []) {
    const dir = it.kind === "skill" ? "skills" : it.kind === "rule" ? "rules" : "knowledge";
    files.push({ relPath: `${dir}/${it.slug}`, content: it.content || "" });
  }
  for (const ctx of bundle.contexts || []) {
    files.push({ relPath: `contexts/${ctx.slug}.md`, content: formatContextMd(ctx) });
  }
  for (const proj of bundle.projects || []) {
    for (const f of proj.files || []) {
      files.push({ relPath: `projects/${proj.slug}/${f.relPath}`, content: f.content || "" });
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
  let blocked = 0;

  for (const f of files) {
    const dest = resolveContainedPath(absRoot, f.relPath);
    if (!dest) {
      blocked += 1;
      continue;
    }
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, f.content, "utf8");
    written += 1;
  }
  return { written, blocked };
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

export async function pushWebDav(drive, bundle) {
  if (!drive.url) throw new Error("WebDAV drive requires 'url'");
  const headers = webDavHeaders(drive);
  const files = renderBundleToFiles(bundle);
  const createdDirs = new Set();

  async function ensureDir(relDir) {
    const parts = relDir.split("/").filter(Boolean);
    let acc = "";
    for (const part of parts) {
      acc = acc ? `${acc}/${part}` : part;
      if (createdDirs.has(acc)) continue;
      const res = await fetch(joinWebDavUrl(drive.url, acc), { method: "MKCOL", headers });
      if (!res.ok && res.status !== 405 && res.status !== 301 && res.status !== 409) {
        throw new Error(`WebDAV MKCOL ${acc} failed: HTTP ${res.status}`);
      }
      createdDirs.add(acc);
    }
  }

  for (const f of files) {
    const dir = path.posix.dirname(f.relPath);
    if (dir && dir !== ".") await ensureDir(dir);
    const res = await fetch(joinWebDavUrl(drive.url, f.relPath), {
      method: "PUT",
      headers: { ...headers, "Content-Type": "text/markdown; charset=utf-8" },
      body: f.content,
    });
    if (!res.ok) {
      throw new Error(`WebDAV PUT ${f.relPath} failed: HTTP ${res.status}`);
    }
  }
  return { written: files.length, blocked: 0 };
}

export async function pullWebDavContexts(drive) {
  if (!drive.url) throw new Error("WebDAV drive requires 'url'");
  const headers = webDavHeaders(drive);
  const ctxUrl = joinWebDavUrl(drive.url, "contexts");
  const propRes = await fetch(ctxUrl, {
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
  for (const fileName of mdNames) {
    const slug = fileName.slice(0, -3);
    const getRes = await fetch(joinWebDavUrl(drive.url, `contexts/${fileName}`), {
      method: "GET",
      headers,
    });
    if (!getRes.ok) continue;
    contexts.push(parseContextMarkdown(slug, await getRes.text()));
  }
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
    return pushWebDav(drive, bundle);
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
