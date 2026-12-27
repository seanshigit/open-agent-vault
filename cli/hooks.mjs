import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  MAX_TRANSCRIPT_READ_BYTES,
  parseSessionTranscript,
  readBoundedTranscript,
  redactSecrets,
} from "./adapters.mjs";

export const OAV_HOOK_START = "# >>> oav-hook:start >>>";
export const OAV_HOOK_END = "# <<< oav-hook:end <<<";

const GIT_EXEC_TIMEOUT_MS = 5000;
const DEFAULT_IDLE_SETTLE_MS = 60_000;
const DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const DEFAULT_MAX_TRANSCRIPT_FILE_BYTES = 10 * 1024 * 1024;
const DEFAULT_MAX_IDLE_DEPTH = 4;
const VALID_SLUG_CHAR_RE = /[^a-zA-Z0-9._-]/g;

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text || ""), "utf8").digest("hex");
}

function assertCleanPathArg(value, label) {
  if (typeof value !== "string" || !value.trim() || /[\x00\r\n]/.test(value)) {
    throw new Error(`Security error: invalid ${label} (empty or contains control characters)`);
  }
  return value;
}

/**
 * POSIX single-quote shell escaping (SEC-V4-HOOKS-01).
 * Rejects NUL/CR/LF; inside single quotes, $(), backticks, ;, ", \, |, & are strictly inert literals.
 */
export function shQuote(value) {
  const str = String(value ?? "");
  if (/[\x00\r\n]/.test(str)) {
    throw new Error("Security error: refusing control characters in POSIX shell argument");
  }
  return `'${str.replace(/'/g, "'\\''")}'`;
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

function assertNotSymlinkFile(filePath, label) {
  let lst;
  try {
    lst = fs.lstatSync(filePath);
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw err;
  }
  if (lst.isSymbolicLink()) {
    throw new Error(`Security error: refusing symlink ${label} (${filePath})`);
  }
  if (!lst.isFile()) {
    throw new Error(`Security error: refusing non-regular ${label} (${filePath})`);
  }
  return lst;
}

function assertNotSymlinkDir(dirPath, label) {
  let lst;
  try {
    lst = fs.lstatSync(dirPath);
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw err;
  }
  if (lst.isSymbolicLink()) {
    throw new Error(`Security error: refusing symlink ${label} (${dirPath})`);
  }
  if (!lst.isDirectory()) {
    throw new Error(`Security error: refusing non-directory ${label} (${dirPath})`);
  }
  return lst;
}

function writeFileAtomically(targetPath, content, { mode = 0o600, backup = true, dirMode = 0o700 } = {}) {
  const existingStat = assertNotSymlinkFile(targetPath, "target file");
  const backupPath = `${targetPath}.bak`;
  if (backup) {
    assertNotSymlinkFile(backupPath, "backup file");
  }

  const dir = path.dirname(targetPath);
  assertNotSymlinkDir(dir, "parent directory");
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: dirMode });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(dir, dirMode);
      } catch {
        // ignore on non-POSIX
      }
    }
  }

  let backedUp = false;
  if (backup && existingStat) {
    const orig = fs.readFileSync(targetPath);
    const bakTmp = `${backupPath}.oav-tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
    try {
      fs.writeFileSync(bakTmp, orig, { flag: "wx", mode: 0o600 });
      if (process.platform !== "win32") {
        try {
          fs.chmodSync(bakTmp, 0o600);
        } catch {
          // ignore
        }
      }
      fs.renameSync(bakTmp, backupPath);
      backedUp = true;
    } catch (err) {
      try {
        if (fs.existsSync(bakTmp)) fs.unlinkSync(bakTmp);
      } catch {
        // ignore cleanup error
      }
      throw err;
    }
  }

  const tmpPath = `${targetPath}.oav-tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: "utf8", flag: "wx", mode });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(tmpPath, mode);
      } catch {
        // ignore on non-POSIX
      }
    }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }

  return { backupPath: backedUp ? backupPath : null };
}

function defaultCliPath() {
  return path.resolve(fileURLToPath(new URL("./index.mjs", import.meta.url)));
}

function runGit(args, cwd) {
  return execFileSync("git", args, {
    cwd,
    encoding: "utf8",
    timeout: GIT_EXEC_TIMEOUT_MS,
    stdio: ["ignore", "pipe", "pipe"],
  });
}

function resolveGitHookPaths(repoDir = process.cwd()) {
  assertCleanPathArg(repoDir, "repoDir");
  const absInput = path.resolve(repoDir);
  if (!fs.existsSync(absInput)) {
    throw new Error(`Repository directory not found: ${absInput}`);
  }
  const realInput = fs.realpathSync(absInput);

  let topLevelRaw;
  try {
    topLevelRaw = runGit(["rev-parse", "--show-toplevel"], realInput).trim();
  } catch {
    throw new Error(`Not a Git repository: ${realInput}`);
  }
  const repoRoot = fs.realpathSync(topLevelRaw);

  const rawHookPath = runGit(["rev-parse", "--git-path", "hooks/post-commit"], repoRoot).trim();
  const hookPath = path.isAbsolute(rawHookPath)
    ? path.normalize(rawHookPath)
    : path.resolve(repoRoot, rawHookPath);
  const hooksDir = path.dirname(hookPath);
  const gitMetaDir = path.dirname(hooksDir);

  // Verify hooks directory (and immediate parent if under repoRoot) are not symlinks
  assertNotSymlinkDir(hooksDir, "git hooks directory");
  if (gitMetaDir !== hooksDir) {
    const metaStat = fs.lstatSync(gitMetaDir);
    if (metaStat.isSymbolicLink()) {
      throw new Error(`Security error: refusing symlink git metadata directory (${gitMetaDir})`);
    }
  }
  assertNotSymlinkFile(hookPath, "git post-commit hook");
  assertNotSymlinkFile(`${hookPath}.bak`, "git post-commit backup");

  return { repoRoot, hooksDir, hookPath };
}

function buildGitManagedBlock(repoRoot, opts = {}) {
  const nodeBin = assertCleanPathArg(opts.nodeBin || process.execPath, "nodeBin");
  const cliPath = assertCleanPathArg(opts.cliPath || defaultCliPath(), "cliPath");
  assertCleanPathArg(repoRoot, "repoRoot");

  return [
    OAV_HOOK_START,
    "# Managed by Open Agent Vault (oav hooks install --git). Detached non-blocking sync.",
    `( ${shQuote(nodeBin)} ${shQuote(cliPath)} hooks run post-commit --repo ${shQuote(repoRoot)} </dev/null >/dev/null 2>&1 & ) || true`,
    OAV_HOOK_END,
  ].join("\n");
}

function stripManagedHookBlock(existingContent) {
  if (!existingContent) return { content: "", found: false };
  const lines = existingContent.split(/\r?\n/);
  const out = [];
  let found = false;

  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].trim() === OAV_HOOK_START) {
      let endIdx = -1;
      for (let j = i + 1; j < lines.length; j += 1) {
        if (lines[j].trim() === OAV_HOOK_END) {
          endIdx = j;
          break;
        }
      }
      if (endIdx !== -1) {
        found = true;
        i = endIdx;
        continue;
      }
    }
    out.push(lines[i]);
  }

  while (out.length > 0 && out[out.length - 1] === "") {
    out.pop();
  }
  const content = out.length > 0 ? `${out.join("\n")}\n` : "";
  return { content, found };
}

/**
 * Installs or updates the idempotent, non-destructive chained Git `post-commit` hook (`0o700`).
 */
export function installGitHook(repoDir = process.cwd(), opts = {}) {
  const { repoRoot, hooksDir, hookPath } = resolveGitHookPaths(repoDir);
  const existing = fs.existsSync(hookPath) ? fs.readFileSync(hookPath, "utf8") : "";
  const { content: preserved, found: alreadyInstalled } = stripManagedHookBlock(existing);
  const managedBlock = buildGitManagedBlock(repoRoot, opts);

  let nextContent;
  if (!preserved.trim()) {
    nextContent = `#!/bin/sh\n\n${managedBlock}\n`;
  } else {
    nextContent = `${preserved.trimEnd()}\n\n${managedBlock}\n`;
  }

  if (opts.dryRun) {
    return {
      installed: false,
      dryRun: true,
      updated: alreadyInstalled,
      repoRoot,
      hooksDir,
      hookPath,
      mode: "0700",
      content: nextContent,
    };
  }

  const { backupPath } = writeFileAtomically(hookPath, nextContent, {
    mode: 0o700,
    backup: true,
    dirMode: 0o700,
  });

  return {
    installed: true,
    dryRun: false,
    updated: alreadyInstalled,
    repoRoot,
    hooksDir,
    hookPath,
    backupPath,
    mode: "0700",
  };
}

/**
 * Removes ONLY the OAV managed marker block from Git `post-commit`, preserving user hooks verbatim.
 * Deletes `post-commit` only if the remaining file is empty or a bare shebang.
 */
export function uninstallGitHook(repoDir = process.cwd(), opts = {}) {
  const { repoRoot, hookPath } = resolveGitHookPaths(repoDir);
  if (!fs.existsSync(hookPath)) {
    return { removed: false, deletedFile: false, repoRoot, hookPath, backupPath: null };
  }

  const existing = fs.readFileSync(hookPath, "utf8");
  const { content: remaining, found } = stripManagedHookBlock(existing);
  if (!found) {
    return { removed: false, deletedFile: false, repoRoot, hookPath, backupPath: null };
  }

  const trimmedRemaining = remaining.trim();
  const isBareOrEmpty = !trimmedRemaining || /^#![^\n]*$/.test(trimmedRemaining);

  if (opts.dryRun) {
    return {
      removed: true,
      dryRun: true,
      deletedFile: isBareOrEmpty,
      repoRoot,
      hookPath,
      backupPath: null,
    };
  }

  const backupPath = `${hookPath}.bak`;
  assertNotSymlinkFile(backupPath, "git post-commit backup");
  const origBytes = fs.readFileSync(hookPath);
  const bakTmp = `${backupPath}.oav-tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  try {
    fs.writeFileSync(bakTmp, origBytes, { flag: "wx", mode: 0o600 });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(bakTmp, 0o600);
      } catch {
        // ignore
      }
    }
    fs.renameSync(bakTmp, backupPath);
  } catch (err) {
    try {
      if (fs.existsSync(bakTmp)) fs.unlinkSync(bakTmp);
    } catch {
      // ignore
    }
    throw err;
  }

  if (isBareOrEmpty) {
    fs.unlinkSync(hookPath);
    return { removed: true, dryRun: false, deletedFile: true, repoRoot, hookPath, backupPath };
  }

  writeFileAtomically(hookPath, remaining, { mode: 0o700, backup: false, dirMode: 0o700 });
  return { removed: true, dryRun: false, deletedFile: false, repoRoot, hookPath, backupPath };
}

function hasExternalHookLines(remainingContent) {
  if (!remainingContent) return false;
  const lines = remainingContent
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return false;
  return lines.some((l, idx) => !(idx === 0 && l.startsWith("#!")));
}

/**
 * Inspects Git `post-commit` hook installation, chaining, & security status without mutating disk.
 */
export function getGitHookStatus(repoDir = process.cwd()) {
  let absInput;
  try {
    assertCleanPathArg(repoDir, "repoDir");
    absInput = fs.realpathSync(path.resolve(repoDir));
  } catch {
    return {
      isGitRepo: false,
      installed: false,
      chained: false,
      state: "not_git_repo",
      repoRoot: null,
      hookPath: null,
      mode: null,
      executable: false,
      symlinkError: null,
    };
  }

  let repoRoot;
  let hookPath;
  try {
    const topRaw = runGit(["rev-parse", "--show-toplevel"], absInput).trim();
    repoRoot = fs.realpathSync(topRaw);
    const rawHook = runGit(["rev-parse", "--git-path", "hooks/post-commit"], repoRoot).trim();
    hookPath = path.isAbsolute(rawHook) ? path.normalize(rawHook) : path.resolve(repoRoot, rawHook);
  } catch {
    return {
      isGitRepo: false,
      installed: false,
      chained: false,
      state: "not_git_repo",
      repoRoot: null,
      hookPath: null,
      mode: null,
      executable: false,
      symlinkError: null,
    };
  }

  try {
    assertNotSymlinkDir(path.dirname(hookPath), "git hooks directory");
    const lst = assertNotSymlinkFile(hookPath, "git post-commit hook");
    if (!lst) {
      return {
        isGitRepo: true,
        installed: false,
        chained: false,
        state: "not_installed",
        repoRoot,
        hookPath,
        mode: null,
        executable: false,
        symlinkError: null,
      };
    }
    const content = fs.readFileSync(hookPath, "utf8");
    const { content: outsideOav, found } = stripManagedHookBlock(content);
    const installed = found;
    const chained = installed && hasExternalHookLines(outsideOav);
    const state = !installed ? "not_installed" : chained ? "external_chained" : "installed";
    const modeOctal =
      process.platform !== "win32" ? (lst.mode & 0o777).toString(8).padStart(4, "0") : null;
    const executable = process.platform !== "win32" ? (lst.mode & 0o100) !== 0 : true;
    return {
      isGitRepo: true,
      installed,
      chained,
      state,
      repoRoot,
      hookPath,
      mode: modeOctal,
      executable,
      symlinkError: null,
    };
  } catch (err) {
    return {
      isGitRepo: true,
      installed: false,
      chained: false,
      state: "symlink_error",
      repoRoot,
      hookPath,
      mode: null,
      executable: false,
      symlinkError: err?.message || "Symlink error",
    };
  }
}

/**
 * Inspects macOS LaunchAgent plist (read-only, symlink-safe) for daemon `--auto-capture` status.
 */
export function getDaemonAutoCaptureStatus(homeDir = os.homedir()) {
  const absHome = path.resolve(homeDir);
  const plistPath = path.join(
    absHome,
    "Library",
    "LaunchAgents",
    "com.open-agent-vault.watch.plist",
  );

  let lst;
  try {
    lst = fs.lstatSync(plistPath);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      return { installed: false, autoCapture: false, plistPath };
    }
    return { installed: false, autoCapture: false, plistPath };
  }

  if (lst.isSymbolicLink() || !lst.isFile()) {
    return {
      installed: false,
      autoCapture: false,
      plistPath,
      symlinkError: `Security error: refusing symlink or non-regular LaunchAgent plist (${plistPath})`,
    };
  }

  const canonHome = resolveCanonicalPath(absHome);
  const canonPlist = resolveCanonicalPath(plistPath);
  const rel = canonHome && canonPlist ? path.relative(canonHome, canonPlist) : "";
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    return {
      installed: false,
      autoCapture: false,
      plistPath,
      symlinkError: `Security error: LaunchAgent plist escapes home directory (${plistPath})`,
    };
  }

  try {
    if (lst.size > 64 * 1024) {
      return { installed: true, autoCapture: false, plistPath };
    }
    const raw = fs.readFileSync(plistPath, "utf8");
    const autoCapture = /<string>\s*--auto-capture\s*<\/string>/.test(raw);
    return { installed: true, autoCapture, plistPath };
  } catch {
    return { installed: true, autoCapture: false, plistPath };
  }
}

/**
 * Spawns the post-commit sync worker in a detached background process via direct argv array.
 */
export function spawnDetachedPostCommit(repoRoot, opts = {}) {
  const cleanRepo = fs.realpathSync(path.resolve(assertCleanPathArg(repoRoot, "repoRoot")));
  const nodeBin = assertCleanPathArg(opts.nodeBin || process.execPath, "nodeBin");
  const cliPath = assertCleanPathArg(opts.cliPath || defaultCliPath(), "cliPath");
  const spawnFn = opts.spawn || spawn;

  const args = [cliPath, "hooks", "run", "post-commit", "--repo", cleanRepo];
  if (typeof opts.slug === "string" && opts.slug.trim()) {
    args.push("--slug", opts.slug.trim());
  }

  const child = spawnFn(nodeBin, args, {
    detached: true,
    stdio: "ignore",
    env: opts.env || process.env,
  });
  if (typeof child?.unref === "function") {
    child.unref();
  }
  return { spawned: true, pid: child?.pid ?? null, repoRoot: cleanRepo };
}

function appendHookErrorLog(err, homeDir = os.homedir()) {
  try {
    const logDir = path.join(homeDir, ".open-agent-vault-logs");
    assertNotSymlinkDir(logDir, "hook logs directory");
    fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
    const logFile = path.join(logDir, "hooks.err.log");
    assertNotSymlinkFile(logFile, "hook error log");
    const rawMsg = err instanceof Error ? err.message : String(err || "Unknown error");
    const safeMsg = redactSecrets(rawMsg).redacted.replace(/[\r\n]+/g, " ").slice(0, 600);
    const line = `[${new Date().toISOString()}] post-commit hook error: ${safeMsg}\n`;
    fs.appendFileSync(logFile, line, { encoding: "utf8", mode: 0o600 });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(logFile, 0o600);
      } catch {
        // ignore
      }
    }
  } catch {
    // Never fail git commit due to logging errors
  }
}

function sanitizeProjectSlug(raw) {
  const cleaned = String(raw || "")
    .replace(VALID_SLUG_CHAR_RE, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
  if (!cleaned || cleaned === "." || cleaned === "..") return "repo";
  return cleaned;
}

function buildRepoCommitContextSlug(projectSlug) {
  const clean = sanitizeProjectSlug(projectSlug);
  const prefix = "repo-";
  const suffix = "-commits";
  const maxBody = 64 - prefix.length - suffix.length;
  return `${prefix}${clean.slice(0, maxBody)}${suffix}`;
}

async function syncProjectIncremental(ctx, cfg, repoRoot, projectSlug) {
  if (typeof ctx.cmdProject === "function") {
    await ctx.cmdProject(ctx, "push", [repoRoot], { slug: projectSlug });
    return { synced: true };
  }
  if (typeof ctx.scanLocalProject !== "function" || typeof ctx.apiRequest !== "function") {
    return { synced: false };
  }

  const localFiles = ctx.scanLocalProject(repoRoot);
  let remoteFiles = [];
  try {
    const existing = await ctx.apiRequest(
      cfg,
      `/api/projects/${encodeURIComponent(projectSlug)}?compact=1`,
    );
    remoteFiles = existing.files || [];
  } catch (err) {
    if (!String(err?.message || "").startsWith("404")) throw err;
  }

  const remoteSha = new Map(remoteFiles.map((f) => [f.relPath, f.sha256]));
  const localPaths = new Set(localFiles.map((f) => f.relPath));
  const changed = localFiles.filter((f) => remoteSha.get(f.relPath) !== f.sha256);
  const deletePaths = remoteFiles.map((f) => f.relPath).filter((p) => !localPaths.has(p));

  if (remoteFiles.length > 0 && changed.length === 0 && deletePaths.length === 0) {
    return { synced: true, uploaded: 0 };
  }

  const chunkSize = ctx.PUSH_CHUNK_SIZE || 20;
  const chunks = [];
  for (let i = 0; i < changed.length; i += chunkSize) {
    chunks.push(changed.slice(i, i + chunkSize));
  }
  if (chunks.length === 0) chunks.push([]);

  for (let idx = 0; idx < chunks.length; idx += 1) {
    await ctx.apiRequest(cfg, `/api/projects/${encodeURIComponent(projectSlug)}/sync`, {
      method: "POST",
      body: JSON.stringify({
        name: projectSlug,
        description: "",
        rootPath: repoRoot,
        device: cfg.device || os.hostname(),
        allowSecrets: false,
        files: chunks[idx].map(({ relPath, content }) => ({ relPath, content })),
        deletePaths: idx === 0 ? deletePaths : [],
      }),
    });
  }
  return { synced: true, uploaded: changed.length, deleted: deletePaths.length };
}

/**
 * Detached background post-commit worker.
 * - Top-level try/catch logs failures to `~/.open-agent-vault-logs/hooks.err.log` and NEVER fails git.
 * - Collects ONLY git metadata (`git log -1`, `git rev-parse --abbrev-ref HEAD`, `git diff-tree --name-status`).
 * - NEVER collects raw `git diff` hunks.
 * - Redacts commit summary before appending to `repo-${slug}-commits`.
 */
export async function runPostCommitHook(ctx, opts = {}) {
  const homeDir = opts.homeDir || ctx?.homeDir || os.homedir();
  try {
    const repoInput = opts.repo || opts.repoDir || process.cwd();
    assertCleanPathArg(repoInput, "repoDir");
    const realInput = fs.realpathSync(path.resolve(repoInput));
    const repoRoot = fs.realpathSync(
      runGit(["rev-parse", "--show-toplevel"], realInput).trim(),
    );

    const logRaw = runGit(["log", "-1", "--format=%H%n%h%n%s%n%an%n%aI"], repoRoot);
    const [fullSha = "", shortSha = "", subject = "", author = "", authorDate = ""] =
      logRaw.replace(/\r\n/g, "\n").split("\n");
    const branch = runGit(["rev-parse", "--abbrev-ref", "HEAD"], repoRoot).trim() || "HEAD";
    const diffTreeRaw = runGit(
      ["diff-tree", "--no-commit-id", "--name-status", "-r", "--root", "HEAD"],
      repoRoot,
    );
    const changedFiles = diffTreeRaw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean)
      .slice(0, 50);

    const projectSlug = sanitizeProjectSlug(opts.slug || path.basename(repoRoot));
    const contextSlug = buildRepoCommitContextSlug(projectSlug);

    const cfg = ctx.loadConfig();

    if (!opts.skipProjectPush) {
      await syncProjectIncremental(ctx, cfg, repoRoot, projectSlug);
    }

    const entryLines = [
      `## ${shortSha || "commit"} (${branch}) — ${subject || "(no subject)"}`,
      `- **Author**: ${author || "unknown"}`,
      `- **Date**: ${authorDate || new Date().toISOString()}`,
      `- **Commit**: \`${fullSha}\``,
    ];
    if (changedFiles.length > 0) {
      entryLines.push(`- **Changed Files (${changedFiles.length})**:`);
      for (const line of changedFiles) {
        entryLines.push(`  - \`${line}\``);
      }
    }
    const rawEntry = `${entryLines.join("\n")}\n`;
    const { redacted, count: redactedCount } = redactSecrets(rawEntry);

    await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(contextSlug)}`, {
      method: "PUT",
      body: JSON.stringify({
        title: `${projectSlug} Commit Log`,
        summary: `Automated commit log for ${projectSlug} (${branch})`,
        project: projectSlug,
        sourceAgent: "git-hook",
        append: true,
        content: redacted,
      }),
    });

    return {
      ok: true,
      repoRoot,
      projectSlug,
      contextSlug,
      shortSha,
      branch,
      changedFileCount: changedFiles.length,
      redactedCount,
    };
  } catch (err) {
    appendHookErrorLog(err, homeDir);
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

function resolveClaudeSettingsPaths(homeDir = os.homedir()) {
  const absHome = path.resolve(homeDir);
  const canonHome = resolveCanonicalPath(absHome);
  if (!canonHome) {
    throw new Error(`Security error: unable to resolve canonical home directory (${absHome})`);
  }

  const claudeDir = path.join(absHome, ".claude");
  const settingsPath = path.join(claudeDir, "settings.json");
  const backupPath = `${settingsPath}.bak`;

  assertNotSymlinkDir(claudeDir, "Claude settings directory");
  assertNotSymlinkFile(settingsPath, "Claude settings.json");
  assertNotSymlinkFile(backupPath, "Claude settings.json.bak");

  const canonSettings = resolveCanonicalPath(settingsPath);
  if (!canonSettings) {
    throw new Error(`Security error: unable to resolve canonical path for ${settingsPath}`);
  }
  const rel = path.relative(canonHome, canonSettings);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Security error: Claude settings path escapes home directory (${settingsPath})`);
  }

  return { claudeDir, settingsPath, backupPath };
}

function parseClaudeSettingsStrict(settingsPath) {
  if (!fs.existsSync(settingsPath)) return {};
  const raw = fs.readFileSync(settingsPath, "utf8");
  if (!raw.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${settingsPath}: ${err.message}. Aborting with 0 writes.`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(
      `Invalid JSON root in ${settingsPath}: expected a plain object. Aborting with 0 writes.`,
    );
  }
  if (
    parsed.hooks !== undefined &&
    (!parsed.hooks || typeof parsed.hooks !== "object" || Array.isArray(parsed.hooks))
  ) {
    throw new Error(
      `Invalid 'hooks' field in ${settingsPath}: expected a plain object. Aborting with 0 writes.`,
    );
  }
  if (parsed.hooks?.Stop !== undefined && !Array.isArray(parsed.hooks.Stop)) {
    throw new Error(
      `Invalid 'hooks.Stop' field in ${settingsPath}: expected an array. Aborting with 0 writes.`,
    );
  }
  return parsed;
}

function buildClaudeStopCommand(opts = {}) {
  const nodeBin = assertCleanPathArg(opts.nodeBin || process.execPath, "nodeBin");
  const cliPath = assertCleanPathArg(opts.cliPath || defaultCliPath(), "cliPath");
  return `${shQuote(nodeBin)} ${shQuote(cliPath)} capture --quiet --agent claude`;
}

function isOavClaudeCommandHook(item) {
  if (!item || typeof item !== "object" || item.type !== "command" || typeof item.command !== "string") {
    return false;
  }
  return /capture\s+--quiet\s+--agent\s+claude\b/.test(item.command);
}

function hasOavClaudeStopHook(settings) {
  const stopList = settings?.hooks?.Stop;
  if (!Array.isArray(stopList)) return false;
  return stopList.some(
    (entry) => Array.isArray(entry?.hooks) && entry.hooks.some((h) => isOavClaudeCommandHook(h)),
  );
}

/**
 * Idempotently installs the Open Agent Vault Claude Code `Stop` hook in `~/.claude/settings.json` (`0o600`).
 * Preserves all unrelated keys and non-OAV hooks; NEVER embeds secrets/tokens.
 */
export function installClaudeHook(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const { claudeDir, settingsPath } = resolveClaudeSettingsPaths(homeDir);
  const settings = parseClaudeSettingsStrict(settingsPath);
  const command = buildClaudeStopCommand(opts);

  const nextSettings = structuredClone(settings);
  if (!nextSettings.hooks) nextSettings.hooks = {};
  if (!Array.isArray(nextSettings.hooks.Stop)) nextSettings.hooks.Stop = [];

  let updated = false;
  for (const entry of nextSettings.hooks.Stop) {
    if (!Array.isArray(entry?.hooks)) continue;
    for (let i = 0; i < entry.hooks.length; i += 1) {
      if (isOavClaudeCommandHook(entry.hooks[i])) {
        entry.hooks[i] = { type: "command", command };
        updated = true;
      }
    }
  }

  if (!updated) {
    nextSettings.hooks.Stop.push({
      matcher: "",
      hooks: [{ type: "command", command }],
    });
  }

  const serialized = `${JSON.stringify(nextSettings, null, 2)}\n`;
  if (opts.dryRun) {
    return {
      installed: false,
      dryRun: true,
      updated,
      claudeDir,
      settingsPath,
      command,
      mode: "0600",
      content: serialized,
    };
  }

  const { backupPath } = writeFileAtomically(settingsPath, serialized, {
    mode: 0o600,
    backup: true,
    dirMode: 0o700,
  });

  return {
    installed: true,
    dryRun: false,
    updated,
    claudeDir,
    settingsPath,
    backupPath,
    command,
    mode: "0600",
  };
}

/**
 * Idempotently removes ONLY the OAV `Stop` hook entry from `~/.claude/settings.json` (`0o600`).
 */
export function uninstallClaudeHook(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const { settingsPath } = resolveClaudeSettingsPaths(homeDir);
  if (!fs.existsSync(settingsPath)) {
    return { removed: false, settingsPath, backupPath: null };
  }

  const settings = parseClaudeSettingsStrict(settingsPath);
  if (!hasOavClaudeStopHook(settings)) {
    return { removed: false, settingsPath, backupPath: null };
  }

  const nextSettings = structuredClone(settings);
  nextSettings.hooks.Stop = nextSettings.hooks.Stop
    .map((entry) => {
      if (!Array.isArray(entry?.hooks)) return entry;
      const kept = entry.hooks.filter((h) => !isOavClaudeCommandHook(h));
      return kept.length > 0 ? { ...entry, hooks: kept } : null;
    })
    .filter(Boolean);

  const serialized = `${JSON.stringify(nextSettings, null, 2)}\n`;
  if (opts.dryRun) {
    return { removed: true, dryRun: true, settingsPath, backupPath: null };
  }

  const { backupPath } = writeFileAtomically(settingsPath, serialized, {
    mode: 0o600,
    backup: true,
    dirMode: 0o700,
  });

  return { removed: true, dryRun: false, settingsPath, backupPath };
}

/**
 * Inspects Claude Code `Stop` hook status safely without writing to disk.
 */
export function getClaudeHookStatus(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const settingsPath = path.join(path.resolve(homeDir), ".claude", "settings.json");
  try {
    resolveClaudeSettingsPaths(homeDir);
  } catch (err) {
    return {
      installed: false,
      exists: fs.existsSync(settingsPath),
      settingsPath,
      mode: null,
      symlinkError: err?.message || "Symlink error",
      parseError: null,
    };
  }

  if (!fs.existsSync(settingsPath)) {
    return {
      installed: false,
      exists: false,
      settingsPath,
      mode: null,
      symlinkError: null,
      parseError: null,
    };
  }

  const lst = fs.lstatSync(settingsPath);
  const modeOctal =
    process.platform !== "win32" ? (lst.mode & 0o777).toString(8).padStart(4, "0") : null;

  try {
    const settings = parseClaudeSettingsStrict(settingsPath);
    return {
      installed: hasOavClaudeStopHook(settings),
      exists: true,
      settingsPath,
      mode: modeOctal,
      symlinkError: null,
      parseError: null,
    };
  } catch (err) {
    return {
      installed: false,
      exists: true,
      settingsPath,
      mode: modeOctal,
      symlinkError: null,
      parseError: err?.message || "Invalid JSON",
    };
  }
}

/**
 * Read-only scanner for idle local agent transcripts (Claude, Codex, Antigravity).
 * - Depth <= 4, canonical $HOME containment, skips symlinks via lstatSync.
 * - Skips files > maxFileBytes (default 10 MiB) and reads bounded <= 2 MiB tail via `readBoundedTranscript`.
 * - Only captures transcripts idle >= settleMs (default 60s) and updated within maxAgeMs (default 24h).
 * - Deduplicates via `state.__capturedTranscripts[absPath] = { mtimeMs, sha256, slug }` (0 file reads on unchanged mtime).
 * - Deterministic upsert slug: `session-${agent}-${sha256(absPath).slice(0, 8)}`.
 */
export function scanIdleTranscripts(homeDir = os.homedir(), state = {}, opts = {}) {
  const absHome = path.resolve(homeDir);
  const canonHome = resolveCanonicalPath(absHome);
  const maxDepth = Number.isInteger(opts.maxDepth) ? Math.min(opts.maxDepth, 4) : DEFAULT_MAX_IDLE_DEPTH;
  const settleMs = Number.isFinite(opts.settleMs) && opts.settleMs >= 0 ? opts.settleMs : DEFAULT_IDLE_SETTLE_MS;
  const maxAgeMs = Number.isFinite(opts.maxAgeMs) && opts.maxAgeMs > 0 ? opts.maxAgeMs : DEFAULT_MAX_AGE_MS;
  const maxFileBytes =
    Number.isFinite(opts.maxFileBytes) && opts.maxFileBytes > 0
      ? opts.maxFileBytes
      : DEFAULT_MAX_TRANSCRIPT_FILE_BYTES;
  const maxReadBytes =
    Number.isFinite(opts.maxReadBytes) && opts.maxReadBytes > 0
      ? Math.min(opts.maxReadBytes, MAX_TRANSCRIPT_READ_BYTES)
      : MAX_TRANSCRIPT_READ_BYTES;
  const maxCandidates = Number.isInteger(opts.maxCandidates) && opts.maxCandidates > 0 ? opts.maxCandidates : 20;
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();

  const capturedMap =
    state && typeof state === "object" && state.__capturedTranscripts && typeof state.__capturedTranscripts === "object"
      ? state.__capturedTranscripts
      : {};

  const roots = Array.isArray(opts.roots)
    ? opts.roots
    : [
        { agent: "claude", root: path.join(absHome, ".claude", "projects") },
        { agent: "codex", root: path.join(absHome, ".codex", "sessions") },
        { agent: "antigravity", root: path.join(absHome, ".gemini", "antigravity", "brain") },
      ];

  const candidates = [];

  function isContainedInHome(targetPath) {
    if (!canonHome) return false;
    const canonTarget = resolveCanonicalPath(targetPath);
    if (!canonTarget) return false;
    const rel = path.relative(canonHome, canonTarget);
    return Boolean(rel && !rel.startsWith("..") && !path.isAbsolute(rel));
  }

  function walk(dir, agent, depth) {
    if (depth > maxDepth || candidates.length >= maxCandidates) return;
    let dirStat;
    try {
      dirStat = fs.lstatSync(dir);
    } catch {
      return;
    }
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return;
    if (!opts.roots && !isContainedInHome(dir)) return;

    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (candidates.length >= maxCandidates) return;
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, agent, depth + 1);
        continue;
      }
      if (!entry.isFile()) continue;
      if (!entry.name.endsWith(".jsonl") && entry.name !== "transcript.jsonl") continue;

      let lst;
      try {
        lst = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (lst.isSymbolicLink() || !lst.isFile()) continue;
      if (lst.size <= 0 || lst.size > maxFileBytes) continue;

      const idleMs = nowMs - lst.mtimeMs;
      if (idleMs < settleMs || idleMs > maxAgeMs) continue;

      const prev = capturedMap[full];
      if (prev && prev.mtimeMs === lst.mtimeMs) {
        // Fast mtime skip: 0 file reads
        continue;
      }

      let readRes;
      try {
        readRes = readBoundedTranscript(full, { maxBytes: maxReadBytes });
      } catch {
        continue;
      }

      const contentSha = sha256Hex(readRes.text);
      if (prev && prev.sha256 === contentSha) {
        // Content hash unchanged: 0 duplicate contexts
        continue;
      }

      const safeAgent = String(agent || "session").replace(VALID_SLUG_CHAR_RE, "-").slice(0, 20) || "session";
      const slug = `session-${safeAgent}-${sha256Hex(full).slice(0, 8)}`;
      const parsed = parseSessionTranscript(readRes.text, { agent: safeAgent });

      candidates.push({
        agent: safeAgent,
        path: full,
        slug,
        mtimeMs: lst.mtimeMs,
        size: lst.size,
        sha256: contentSha,
        truncated: readRes.truncated,
        parsed,
      });
    }
  }

  for (const r of roots) {
    if (!r?.root) continue;
    walk(r.root, r.agent || "session", 0);
  }

  candidates.sort((a, b) => b.mtimeMs - a.mtimeMs);
  return candidates;
}

/**
 * CLI handler for `oav hooks <install|status|uninstall|run> ...`.
 */
export async function cmdHooks(ctx, sub = "status", rest = [], flags = {}) {
  const action = String(sub || "status").trim().toLowerCase();
  const homeDir = ctx?.homeDir || os.homedir();

  if (action === "run") {
    const target = String(rest[0] || "").trim().toLowerCase();
    if (target !== "post-commit") {
      throw new Error("Usage: oav hooks run post-commit [--repo <repoDir>] [--slug <slug>]");
    }
    const repoDir = typeof flags.repo === "string" ? flags.repo : rest[1] || process.cwd();
    const res = await runPostCommitHook(ctx, {
      repoDir,
      slug: typeof flags.slug === "string" ? flags.slug : undefined,
      homeDir,
    });
    if (flags.json) {
      console.log(JSON.stringify(res, null, 2));
    }
    return res;
  }

  const wantAll = Boolean(flags.all);
  const wantGit = Boolean(flags.git) || wantAll;
  const rawAgent = typeof flags.agent === "string" ? flags.agent.trim().toLowerCase() : "";
  if (rawAgent && rawAgent !== "claude" && rawAgent !== "all") {
    throw new Error(`Unsupported hook agent '${rawAgent}'. Valid: claude, all`);
  }
  const wantClaude = Boolean(rawAgent === "claude" || rawAgent === "all" || wantAll);
  const repoDir =
    typeof flags.git === "string"
      ? flags.git
      : rest[0] && !rest[0].startsWith("-")
        ? rest[0]
        : process.cwd();

  if (action === "status") {
    const checkGit = wantGit || (!wantGit && !wantClaude);
    const checkClaude = wantClaude || (!wantGit && !wantClaude);
    const report = {};
    if (checkGit) report.git = getGitHookStatus(repoDir);
    if (checkClaude) report.claude = getClaudeHookStatus({ homeDir });
    report.daemon = getDaemonAutoCaptureStatus(homeDir);

    if (flags.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      if (report.git) {
        const g = report.git;
        if (g.symlinkError) {
          console.log(`Git post-commit: SYMLINK_ERROR (${g.symlinkError})`);
        } else if (!g.isGitRepo) {
          console.log(`Git post-commit: not a git repository (${repoDir})`);
        } else {
          console.log(
            `Git post-commit: ${g.state}${g.mode ? ` (mode ${g.mode})` : ""} (${g.hookPath})`,
          );
        }
      }
      if (report.claude) {
        const c = report.claude;
        if (c.symlinkError) {
          console.log(`Claude Stop hook: SYMLINK_ERROR (${c.symlinkError})`);
        } else if (c.parseError) {
          console.log(`Claude Stop hook: INVALID_JSON (${c.parseError})`);
        } else {
          console.log(
            `Claude Stop hook: ${c.installed ? "installed" : "not installed"}${c.mode ? ` (mode ${c.mode})` : ""} (${c.settingsPath})`,
          );
        }
      }
      if (report.daemon) {
        const d = report.daemon;
        if (d.symlinkError) {
          console.log(`Daemon (--auto-capture): SYMLINK_ERROR (${d.symlinkError})`);
        } else {
          const label = !d.installed
            ? "not installed"
            : d.autoCapture
              ? "enabled"
              : "installed (auto-capture off)";
          console.log(`Daemon (--auto-capture): ${label} (${d.plistPath})`);
        }
      }
    }
    return report;
  }

  if (action === "install" || action === "uninstall") {
    if (!wantGit && !wantClaude) {
      throw new Error(
        `Usage: oav hooks ${action} [--git [repoDir]] [--agent <claude|all>] [--all] [--dry-run] [--json]`,
      );
    }

    const dryRun = Boolean(flags["dry-run"]);
    const results = {};

    if (wantGit) {
      if (wantAll && !flags.git && !getGitHookStatus(repoDir).isGitRepo) {
        results.git = { skipped: true, reason: "not_a_git_repo", repoDir };
      } else {
        results.git =
          action === "install"
            ? installGitHook(repoDir, { dryRun })
            : uninstallGitHook(repoDir, { dryRun });
      }
    }

    if (wantClaude) {
      results.claude =
        action === "install"
          ? installClaudeHook({ homeDir, dryRun })
          : uninstallClaudeHook({ homeDir, dryRun });
    }

    if (flags.json) {
      console.log(JSON.stringify(results, null, 2));
    } else {
      if (results.git) {
        if (results.git.skipped) {
          console.log(`Git post-commit: skipped (not inside a git repository)`);
        } else if (action === "install") {
          console.log(
            `Git post-commit [${dryRun ? "dry-run" : "installed"}]: ${results.git.hookPath} (mode ${results.git.mode})`,
          );
        } else {
          console.log(
            `Git post-commit [${dryRun ? "dry-run" : results.git.removed ? "removed" : "not found"}]: ${results.git.hookPath}`,
          );
        }
      }
      if (results.claude) {
        if (action === "install") {
          console.log(
            `Claude Stop hook [${dryRun ? "dry-run" : "installed"}]: ${results.claude.settingsPath} (mode ${results.claude.mode})`,
          );
        } else {
          console.log(
            `Claude Stop hook [${dryRun ? "dry-run" : results.claude.removed ? "removed" : "not found"}]: ${results.claude.settingsPath}`,
          );
        }
      }
    }
    return results;
  }

  throw new Error(
    "Usage: oav hooks <install|status|uninstall|run> [--git [repoDir]] [--agent <claude|all>] [--all] [--dry-run] [--json]",
  );
}
