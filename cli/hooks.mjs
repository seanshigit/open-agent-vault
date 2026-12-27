import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  MAX_TRANSCRIPT_READ_BYTES,
  findLatestTranscript,
  parseSessionTranscript,
  readBoundedTranscript,
  redactSecrets,
} from "./adapters.mjs";

export const OAV_HOOK_START = "# >>> oav-hook:start >>>";
export const OAV_HOOK_END = "# <<< oav-hook:end <<<";
export const ANTIGRAVITY_PLUGIN_NAME = "open-agent-vault-hook";
export const HOOK_RECEIPTS_DIRNAME = ".open-agent-vault-hook-receipts";

const GIT_EXEC_TIMEOUT_MS = 5000;
const DEFAULT_IDLE_SETTLE_MS = 60_000;
const DEFAULT_MAX_AGE_MS = 24 * 60 * 60 * 1000;
const DEFAULT_MAX_TRANSCRIPT_FILE_BYTES = 10 * 1024 * 1024;
const DEFAULT_MAX_IDLE_DEPTH = 4;
const MAX_STOP_STDIN_BYTES = 64 * 1024;
const STOP_STDIN_TIMEOUT_MS = 150;
const MAX_RECEIPT_FILES = 200;
const MAX_RECEIPT_AGE_MS = 7 * 24 * 60 * 60 * 1000;
const VALID_SLUG_CHAR_RE = /[^a-zA-Z0-9._-]/g;
const SUPPORTED_STOP_AGENTS = new Set(["claude", "codex", "antigravity"]);
const NON_NORMAL_TERMINATION_REASONS = new Set([
  "USER_CANCELED",
  "ERROR",
  "MAX_INVOCATIONS",
  "MAX_FORCED_INVOCATIONS",
  "MAX_TOKEN_BUDGET_EXCEEDED",
]);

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

/**
 * Segment-by-segment symlink refusal + canonical `$HOME` containment guard (V5-BASE-08 / SEC-V5-HOOK-02).
 * Walks EVERY segment from `homeDir` down to the leaf via `fs.lstatSync` BEFORE any read/write/chmod/unlink.
 */
export function assertSafeHomeSubpath(homeDir, relPathOrSegments, opts = {}) {
  const absHome = path.resolve(homeDir || os.homedir());
  const canonHome = resolveCanonicalPath(absHome);
  if (!canonHome) {
    throw new Error(`Security error: unable to resolve canonical home directory (${absHome})`);
  }

  const segments = Array.isArray(relPathOrSegments)
    ? relPathOrSegments
    : String(relPathOrSegments || "")
        .split(/[\\/]/)
        .filter(Boolean);

  if (segments.length === 0) {
    throw new Error("Security error: empty subpath under home directory");
  }

  for (const seg of segments) {
    if (
      typeof seg !== "string" ||
      !seg ||
      seg === "." ||
      seg === ".." ||
      /[\x00\r\n\\/]/.test(seg)
    ) {
      throw new Error(`Security error: invalid path segment '${String(seg)}'`);
    }
  }

  let cur = absHome;
  for (let i = 0; i < segments.length; i += 1) {
    cur = path.join(cur, segments[i]);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") break;
      throw err;
    }
    if (lst.isSymbolicLink()) {
      throw new Error(`Security error: refusing symlink along home subpath (${cur})`);
    }
    const isFinal = i === segments.length - 1;
    if (!isFinal) {
      if (!lst.isDirectory()) {
        throw new Error(`Security error: refusing non-directory parent (${cur})`);
      }
    } else if (opts.expectDir) {
      if (!lst.isDirectory()) {
        throw new Error(`Security error: refusing non-directory path (${cur})`);
      }
    } else if (!lst.isFile()) {
      throw new Error(`Security error: refusing non-regular file (${cur})`);
    }

    const realCur = fs.realpathSync(cur);
    const rel = path.relative(canonHome, realCur);
    if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error(`Security error: path escapes home directory (${cur})`);
    }
  }

  const fullPath = path.join(absHome, ...segments);
  const canonTarget = resolveCanonicalPath(fullPath);
  if (!canonTarget) {
    throw new Error(`Security error: unable to resolve canonical target path (${fullPath})`);
  }
  const relFinal = path.relative(canonHome, canonTarget);
  if (!relFinal || relFinal.startsWith("..") || path.isAbsolute(relFinal)) {
    throw new Error(`Security error: canonical path escapes home directory (${fullPath})`);
  }

  return fullPath;
}

function ensureSafeHomeDir(homeDir, dirSegments, mode = 0o700) {
  const absHome = path.resolve(homeDir || os.homedir());
  assertSafeHomeSubpath(absHome, dirSegments, { expectDir: true });
  let cur = absHome;
  for (let i = 0; i < dirSegments.length; i += 1) {
    cur = path.join(cur, dirSegments[i]);
    if (!fs.existsSync(cur)) {
      fs.mkdirSync(cur, { mode });
      if (process.platform !== "win32") {
        try {
          fs.chmodSync(cur, mode);
        } catch {
          // ignore on non-POSIX
        }
      }
    } else {
      assertNotSymlinkDir(cur, "directory");
    }
  }
  return cur;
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
  const segments = ["Library", "LaunchAgents", "com.open-agent-vault.watch.plist"];
  const fallbackPath = path.join(absHome, ...segments);

  let plistPath;
  try {
    plistPath = assertSafeHomeSubpath(absHome, segments);
  } catch (err) {
    return {
      installed: false,
      autoCapture: false,
      plistPath: fallbackPath,
      symlinkError: err?.message || "Security error",
    };
  }

  let lst;
  try {
    lst = fs.lstatSync(plistPath);
  } catch {
    return { installed: false, autoCapture: false, plistPath };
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

function appendHookErrorLog(err, homeDir = os.homedir(), label = "post-commit") {
  try {
    const absHome = path.resolve(homeDir || os.homedir());
    ensureSafeHomeDir(absHome, [".open-agent-vault-logs"], 0o700);
    const logFile = assertSafeHomeSubpath(absHome, [".open-agent-vault-logs", "hooks.err.log"]);
    const rawMsg = err instanceof Error ? err.message : String(err || "Unknown error");
    const safeMsg = redactSecrets(rawMsg).redacted.replace(/[\r\n]+/g, " ").slice(0, 600);
    const line = `[${new Date().toISOString()}] ${label} hook error: ${safeMsg}\n`;
    fs.appendFileSync(logFile, line, { encoding: "utf8", mode: 0o600 });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(logFile, 0o600);
      } catch {
        // ignore
      }
    }
  } catch {
    // Never fail git commit or agent stop due to logging errors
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
  const claudeDir = assertSafeHomeSubpath(absHome, [".claude"], { expectDir: true });
  const settingsPath = assertSafeHomeSubpath(absHome, [".claude", "settings.json"]);
  const backupPath = assertSafeHomeSubpath(absHome, [".claude", "settings.json.bak"]);
  return { claudeDir, settingsPath, backupPath };
}

function parseHooksJsonStrict(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const raw = fs.readFileSync(filePath, "utf8");
  if (!raw.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${filePath}: ${err.message}. Aborting with 0 writes.`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(
      `Invalid JSON root in ${filePath}: expected a plain object. Aborting with 0 writes.`,
    );
  }
  if (
    parsed.hooks !== undefined &&
    (!parsed.hooks || typeof parsed.hooks !== "object" || Array.isArray(parsed.hooks))
  ) {
    throw new Error(
      `Invalid 'hooks' field in ${filePath}: expected a plain object. Aborting with 0 writes.`,
    );
  }
  if (parsed.hooks?.Stop !== undefined && !Array.isArray(parsed.hooks.Stop)) {
    throw new Error(
      `Invalid 'hooks.Stop' field in ${filePath}: expected an array. Aborting with 0 writes.`,
    );
  }
  return parsed;
}

const parseClaudeSettingsStrict = parseHooksJsonStrict;

function buildStopHookCommand(agent, opts = {}) {
  const nodeBin = assertCleanPathArg(opts.nodeBin || process.execPath, "nodeBin");
  const cliPath = assertCleanPathArg(opts.cliPath || defaultCliPath(), "cliPath");
  return `${shQuote(nodeBin)} ${shQuote(cliPath)} hooks run stop --agent ${agent}`;
}

function buildClaudeStopCommand(opts = {}) {
  return buildStopHookCommand("claude", opts);
}

function isOavClaudeCommandHook(item) {
  if (!item || typeof item !== "object" || item.type !== "command" || typeof item.command !== "string") {
    return false;
  }
  return (
    /capture\s+--quiet\s+--agent\s+claude\b/.test(item.command) ||
    /hooks\s+run\s+stop\s+--agent\s+claude\b/.test(item.command)
  );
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

// ============================================================================
// v5 Multi-Host Stop Hooks: Codex, Antigravity Managed Plugin & Zero-PII Receipts
// ============================================================================

const ANY_TOML_HEADER_RE = /^\s*(?:\[\[[^\]]+\]\]|\[[^\]]+\])\s*(?:#.*)?$/;
const FEATURES_TOML_HEADER_RE = /^\s*\[features\]\s*(?:#.*)?$/;
const HOOKS_TOML_KEY_RE = /^(\s*hooks\s*=\s*)([^#\r\n]*?)(\s*(?:#.*)?)$/;

/**
 * Header-aware (`[table]` AND `[[array_of_tables]]`) TOML patcher ensuring `hooks = true`
 * inside `[features]` without duplicating `[features]` or altering unrelated flags / `[mcp_servers.*]` (V5-BASE-09 / SEC-V5-HOOK-03).
 */
export function patchCodexFeaturesToml(existingContent = "") {
  const raw = String(existingContent ?? "").replace(/\r\n/g, "\n");
  if (!raw.trim()) {
    return "[features]\nhooks = true\n";
  }

  const hasTrailingNl = raw.endsWith("\n");
  const lines = (hasTrailingNl ? raw.slice(0, -1) : raw).split("\n");

  let featStart = -1;
  for (let i = 0; i < lines.length; i += 1) {
    if (FEATURES_TOML_HEADER_RE.test(lines[i])) {
      featStart = i;
      break;
    }
  }

  if (featStart === -1) {
    const trimmed = raw.trimEnd();
    return `${trimmed}\n\n[features]\nhooks = true\n`;
  }

  let featEnd = lines.length;
  for (let i = featStart + 1; i < lines.length; i += 1) {
    if (ANY_TOML_HEADER_RE.test(lines[i])) {
      featEnd = i;
      break;
    }
  }

  for (let i = featStart + 1; i < featEnd; i += 1) {
    const m = HOOKS_TOML_KEY_RE.exec(lines[i]);
    if (m) {
      lines[i] = `${m[1]}true${m[3] || ""}`;
      return `${lines.join("\n")}\n`;
    }
  }

  // Insert `hooks = true` after the last non-blank line inside [features]
  let insertAfter = featStart;
  for (let i = featEnd - 1; i > featStart; i -= 1) {
    if (lines[i].trim() !== "") {
      insertAfter = i;
      break;
    }
  }
  lines.splice(insertAfter + 1, 0, "hooks = true");
  return `${lines.join("\n")}\n`;
}

function isCodexFeaturesHooksEnabled(tomlContent) {
  if (!tomlContent) return false;
  const lines = String(tomlContent).replace(/\r\n/g, "\n").split("\n");
  let inFeatures = false;
  for (const line of lines) {
    if (ANY_TOML_HEADER_RE.test(line)) {
      inFeatures = FEATURES_TOML_HEADER_RE.test(line);
      continue;
    }
    if (inFeatures) {
      const m = HOOKS_TOML_KEY_RE.exec(line);
      if (m) {
        return m[2].trim() === "true";
      }
    }
  }
  return false;
}

function resolveCodexHookPaths(homeDir = os.homedir()) {
  const absHome = path.resolve(homeDir);
  const codexDir = assertSafeHomeSubpath(absHome, [".codex"], { expectDir: true });
  const hooksPath = assertSafeHomeSubpath(absHome, [".codex", "hooks.json"]);
  const hooksBackupPath = assertSafeHomeSubpath(absHome, [".codex", "hooks.json.bak"]);
  const configPath = assertSafeHomeSubpath(absHome, [".codex", "config.toml"]);
  const configBackupPath = assertSafeHomeSubpath(absHome, [".codex", "config.toml.bak"]);
  return { codexDir, hooksPath, hooksBackupPath, configPath, configBackupPath };
}

function isOavCodexCommandHook(item) {
  if (!item || typeof item !== "object" || item.type !== "command" || typeof item.command !== "string") {
    return false;
  }
  return (
    /hooks\s+run\s+stop\s+--agent\s+codex\b/.test(item.command) ||
    /capture\s+--quiet\s+--agent\s+codex\b/.test(item.command)
  );
}

function hasOavCodexStopHook(hooksJson) {
  const stopList = hooksJson?.hooks?.Stop;
  if (!Array.isArray(stopList)) return false;
  return stopList.some(
    (entry) =>
      isOavCodexCommandHook(entry) ||
      (Array.isArray(entry?.hooks) && entry.hooks.some((h) => isOavCodexCommandHook(h))),
  );
}

/**
 * Installs/updates the idempotent Codex `Stop` hook in `~/.codex/hooks.json` (`0o600`)
 * and patches `~/.codex/config.toml` (`0o600`) to ensure `[features] hooks = true`.
 */
export function installCodexHook(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const { codexDir, hooksPath, configPath } = resolveCodexHookPaths(homeDir);
  const existingHooks = parseHooksJsonStrict(hooksPath);
  const command = buildStopHookCommand("codex", opts);

  const nextHooks = structuredClone(existingHooks);
  if (!nextHooks.hooks) nextHooks.hooks = {};
  if (!Array.isArray(nextHooks.hooks.Stop)) nextHooks.hooks.Stop = [];

  let updated = false;
  for (const entry of nextHooks.hooks.Stop) {
    if (!Array.isArray(entry?.hooks)) continue;
    for (let i = 0; i < entry.hooks.length; i += 1) {
      if (isOavCodexCommandHook(entry.hooks[i])) {
        entry.hooks[i] = { type: "command", command };
        updated = true;
      }
    }
  }
  if (!updated) {
    nextHooks.hooks.Stop.push({
      matcher: "",
      hooks: [{ type: "command", command }],
    });
  }

  const serializedHooks = `${JSON.stringify(nextHooks, null, 2)}\n`;
  const existingToml = fs.existsSync(configPath) ? fs.readFileSync(configPath, "utf8") : "";
  const patchedToml = patchCodexFeaturesToml(existingToml);

  if (opts.dryRun) {
    return {
      installed: false,
      dryRun: true,
      updated,
      codexDir,
      hooksPath,
      configPath,
      command,
      mode: "0600",
      hooksContent: serializedHooks,
      tomlContent: patchedToml,
    };
  }

  ensureSafeHomeDir(homeDir, [".codex"], 0o700);
  const { backupPath: hooksBackup } = writeFileAtomically(hooksPath, serializedHooks, {
    mode: 0o600,
    backup: true,
    dirMode: 0o700,
  });
  let configBackup = null;
  if (patchedToml !== existingToml || !fs.existsSync(configPath)) {
    ({ backupPath: configBackup } = writeFileAtomically(configPath, patchedToml, {
      mode: 0o600,
      backup: true,
      dirMode: 0o700,
    }));
  }

  return {
    installed: true,
    dryRun: false,
    updated,
    codexDir,
    hooksPath,
    configPath,
    backupPath: hooksBackup,
    configBackupPath: configBackup,
    command,
    featureEnabled: true,
    mode: "0600",
  };
}

/**
 * Removes ONLY the OAV `Stop` hook entry from `~/.codex/hooks.json` (`0o600`).
 * Preserves `[features] hooks = true` and all unrelated hooks/config verbatim.
 */
export function uninstallCodexHook(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const { hooksPath, configPath } = resolveCodexHookPaths(homeDir);
  if (!fs.existsSync(hooksPath)) {
    return { removed: false, hooksPath, configPath, backupPath: null };
  }

  const parsed = parseHooksJsonStrict(hooksPath);
  if (!hasOavCodexStopHook(parsed)) {
    return { removed: false, hooksPath, configPath, backupPath: null };
  }

  const nextHooks = structuredClone(parsed);
  nextHooks.hooks.Stop = nextHooks.hooks.Stop
    .map((entry) => {
      if (isOavCodexCommandHook(entry)) return null;
      if (!Array.isArray(entry?.hooks)) return entry;
      const kept = entry.hooks.filter((h) => !isOavCodexCommandHook(h));
      return kept.length > 0 ? { ...entry, hooks: kept } : null;
    })
    .filter(Boolean);

  const serialized = `${JSON.stringify(nextHooks, null, 2)}\n`;
  if (opts.dryRun) {
    return { removed: true, dryRun: true, hooksPath, configPath, backupPath: null };
  }

  const { backupPath } = writeFileAtomically(hooksPath, serialized, {
    mode: 0o600,
    backup: true,
    dirMode: 0o700,
  });
  return { removed: true, dryRun: false, hooksPath, configPath, backupPath };
}

/**
 * Inspects Codex `Stop` hook & `[features] hooks` status safely without mutating disk.
 */
export function getCodexHookStatus(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const absHome = path.resolve(homeDir);
  const fallbackHooks = path.join(absHome, ".codex", "hooks.json");
  const fallbackConfig = path.join(absHome, ".codex", "config.toml");

  let hooksPath;
  let configPath;
  try {
    ({ hooksPath, configPath } = resolveCodexHookPaths(absHome));
  } catch (err) {
    return {
      installed: false,
      featureEnabled: false,
      exists: fs.existsSync(fallbackHooks),
      hooksPath: fallbackHooks,
      configPath: fallbackConfig,
      mode: null,
      symlinkError: err?.message || "Symlink error",
      parseError: null,
    };
  }

  const featureEnabled = fs.existsSync(configPath)
    ? isCodexFeaturesHooksEnabled(fs.readFileSync(configPath, "utf8"))
    : false;

  if (!fs.existsSync(hooksPath)) {
    return {
      installed: false,
      featureEnabled,
      exists: false,
      hooksPath,
      configPath,
      mode: null,
      symlinkError: null,
      parseError: null,
    };
  }

  const lst = fs.lstatSync(hooksPath);
  const modeOctal =
    process.platform !== "win32" ? (lst.mode & 0o777).toString(8).padStart(4, "0") : null;

  try {
    const parsed = parseHooksJsonStrict(hooksPath);
    return {
      installed: hasOavCodexStopHook(parsed),
      featureEnabled,
      exists: true,
      hooksPath,
      configPath,
      mode: modeOctal,
      symlinkError: null,
      parseError: null,
    };
  } catch (err) {
    return {
      installed: false,
      featureEnabled,
      exists: true,
      hooksPath,
      configPath,
      mode: modeOctal,
      symlinkError: null,
      parseError: err?.message || "Invalid JSON",
    };
  }
}

function resolveAntigravityPluginPaths(homeDir = os.homedir()) {
  const absHome = path.resolve(homeDir);
  const dirSegments = [".gemini", "config", "plugins", ANTIGRAVITY_PLUGIN_NAME];
  const pluginDir = assertSafeHomeSubpath(absHome, dirSegments, { expectDir: true });
  const pluginJsonPath = assertSafeHomeSubpath(absHome, [...dirSegments, "plugin.json"]);
  const hooksJsonPath = assertSafeHomeSubpath(absHome, [...dirSegments, "hooks.json"]);
  const stopScriptPath = assertSafeHomeSubpath(absHome, [...dirSegments, "stop-hook.mjs"]);
  assertSafeHomeSubpath(absHome, [...dirSegments, "plugin.json.bak"]);
  assertSafeHomeSubpath(absHome, [...dirSegments, "hooks.json.bak"]);
  assertSafeHomeSubpath(absHome, [...dirSegments, "stop-hook.mjs.bak"]);
  return { dirSegments, pluginDir, pluginJsonPath, hooksJsonPath, stopScriptPath };
}

function assertManagedAntigravityPluginDir(pluginDir, pluginJsonPath) {
  if (!fs.existsSync(pluginDir)) return false;
  assertNotSymlinkDir(pluginDir, "Antigravity plugin directory");
  if (!fs.existsSync(pluginJsonPath)) {
    throw new Error(
      `Security error: refusing to modify foreign/unmanaged plugin directory (${pluginDir}: missing plugin.json)`,
    );
  }
  assertNotSymlinkFile(pluginJsonPath, "Antigravity plugin.json");
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(pluginJsonPath, "utf8"));
  } catch (err) {
    throw new Error(
      `Security error: refusing to modify plugin with invalid plugin.json (${pluginJsonPath}): ${err.message}`,
    );
  }
  if (!parsed || typeof parsed !== "object" || parsed.managedBy !== "open-agent-vault") {
    throw new Error(
      `Security error: refusing to modify foreign plugin at ${pluginDir} (plugin.json lacks managedBy: "open-agent-vault")`,
    );
  }
  return true;
}

function buildAntigravityStopHookScript(nodeBin, cliPath) {
  return `#!/usr/bin/env node
import { spawn } from "node:child_process";

const NODE_BIN = ${JSON.stringify(nodeBin)};
const CLI_PATH = ${JSON.stringify(cliPath)};
const MAX_STDIN_BYTES = ${MAX_STOP_STDIN_BYTES};
const STDIN_DEADLINE_MS = ${STOP_STDIN_TIMEOUT_MS};
const SKIP_REASONS = new Set(${JSON.stringify(Array.from(NON_NORMAL_TERMINATION_REASONS))});

function readStdinBounded() {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) {
      resolve("");
      return;
    }
    const chunks = [];
    let total = 0;
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      process.stdin.off("data", onData);
      process.stdin.off("end", finish);
      process.stdin.off("error", finish);
      try { process.stdin.pause(); } catch {}
      try { if (typeof process.stdin.unref === "function") process.stdin.unref(); } catch {}
      resolve(Buffer.concat(chunks).toString("utf8"));
    };
    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
      if (total + buf.byteLength > MAX_STDIN_BYTES) {
        const remain = MAX_STDIN_BYTES - total;
        if (remain > 0) chunks.push(buf.subarray(0, remain));
        finish();
        return;
      }
      total += buf.byteLength;
      chunks.push(buf);
    };
    const timer = setTimeout(finish, STDIN_DEADLINE_MS);
    if (typeof timer.unref === "function") timer.unref();
    process.stdin.on("data", onData);
    process.stdin.on("end", finish);
    process.stdin.on("error", finish);
  });
}

async function main() {
  try {
    const raw = await readStdinBounded();
    let payload = {};
    if (raw.trim()) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) payload = parsed;
      } catch {
        payload = {};
      }
    }

    if (payload.continuationActive === true) return;
    const reason = typeof payload.terminationReason === "string" ? payload.terminationReason.trim() : "";
    if (reason && SKIP_REASONS.has(reason)) return;

    const args = [CLI_PATH, "hooks", "run", "stop", "--agent", "antigravity", "--detached"];
    const sessionId =
      typeof payload.conversationId === "string" && payload.conversationId.trim()
        ? payload.conversationId.trim()
        : typeof payload.sessionId === "string" && payload.sessionId.trim()
          ? payload.sessionId.trim()
          : typeof process.env.ANTIGRAVITY_CONVERSATION_ID === "string" &&
              process.env.ANTIGRAVITY_CONVERSATION_ID.trim()
            ? process.env.ANTIGRAVITY_CONVERSATION_ID.trim()
            : "";
    if (
      sessionId &&
      !sessionId.startsWith("-") &&
      !/[\\x00\\r\\n]/.test(sessionId) &&
      sessionId.length <= 128
    ) {
      args.push("--session", sessionId);
    }
    const transcriptPath =
      typeof payload.transcriptPath === "string" ? payload.transcriptPath.trim() : "";
    if (
      transcriptPath &&
      !transcriptPath.startsWith("-") &&
      !/[\\x00\\r\\n]/.test(transcriptPath) &&
      transcriptPath.length <= 1024
    ) {
      args.push("--transcript", transcriptPath);
    }
    const cwd = typeof payload.cwd === "string" ? payload.cwd.trim() : "";
    if (cwd && !cwd.startsWith("-") && !/[\\x00\\r\\n]/.test(cwd) && cwd.length <= 1024) {
      args.push("--cwd", cwd);
    }

    const child = spawn(NODE_BIN, args, { detached: true, stdio: "ignore" });
    if (typeof child?.unref === "function") child.unref();
  } catch {
    // Always fail open — never deadlock the agent Stop loop
  } finally {
    process.stdout.write('{"decision":"allow"}\\n');
  }
}

main().then(() => process.exit(0), () => process.exit(0));
`;
}

function isAntigravityPluginDisabledInConfig(homeDir) {
  try {
    const configPath = assertSafeHomeSubpath(homeDir, [".gemini", "config", "config.json"]);
    if (!fs.existsSync(configPath)) return false;
    const parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
    if (!parsed || typeof parsed !== "object") return false;
    const disabledLists = [
      parsed.disabledPlugins,
      parsed.plugins?.disabled,
    ];
    for (const list of disabledLists) {
      if (Array.isArray(list) && list.includes(ANTIGRAVITY_PLUGIN_NAME)) return true;
    }
    if (parsed.plugins && typeof parsed.plugins === "object") {
      const entry = parsed.plugins[ANTIGRAVITY_PLUGIN_NAME];
      if (entry === false || (entry && typeof entry === "object" && entry.enabled === false)) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Installs the managed Antigravity `Stop` hook plugin at `~/.gemini/config/plugins/open-agent-vault-hook/`
 * conforming strictly to official Antigravity `hooks.md` (flat `"Stop"` array, `< 50ms` detached script,
 * foreign-plugin protection via `managedBy: "open-agent-vault"`).
 */
export function installAntigravityHook(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const nodeBin = assertCleanPathArg(opts.nodeBin || process.execPath, "nodeBin");
  const cliPath = assertCleanPathArg(opts.cliPath || defaultCliPath(), "cliPath");
  const { dirSegments, pluginDir, pluginJsonPath, hooksJsonPath, stopScriptPath } =
    resolveAntigravityPluginPaths(homeDir);

  const updated = assertManagedAntigravityPluginDir(pluginDir, pluginJsonPath);

  const pluginJson = {
    name: ANTIGRAVITY_PLUGIN_NAME,
    version: "1.0.0",
    description: "Open Agent Vault non-blocking Stop hook for session context capture",
    managedBy: "open-agent-vault",
  };
  const hooksJson = {
    "open-agent-vault-stop": {
      Stop: [
        {
          type: "command",
          command: `${shQuote(nodeBin)} ./stop-hook.mjs`,
          timeout: 10,
        },
      ],
    },
  };
  const pluginContent = `${JSON.stringify(pluginJson, null, 2)}\n`;
  const hooksContent = `${JSON.stringify(hooksJson, null, 2)}\n`;
  const scriptContent = buildAntigravityStopHookScript(nodeBin, cliPath);

  if (opts.dryRun) {
    return {
      installed: false,
      dryRun: true,
      updated,
      pluginDir,
      pluginJsonPath,
      hooksJsonPath,
      stopScriptPath,
      mode: "0600",
      scriptMode: "0700",
      pluginContent,
      hooksContent,
    };
  }

  ensureSafeHomeDir(homeDir, dirSegments, 0o700);
  writeFileAtomically(pluginJsonPath, pluginContent, { mode: 0o600, backup: false, dirMode: 0o700 });
  writeFileAtomically(hooksJsonPath, hooksContent, { mode: 0o600, backup: false, dirMode: 0o700 });
  writeFileAtomically(stopScriptPath, scriptContent, { mode: 0o700, backup: false, dirMode: 0o700 });

  return {
    installed: true,
    dryRun: false,
    updated,
    pluginDir,
    pluginJsonPath,
    hooksJsonPath,
    stopScriptPath,
    disabledInConfig: isAntigravityPluginDisabledInConfig(homeDir),
    mode: "0600",
    scriptMode: "0700",
  };
}

/**
 * Safely uninstalls the managed Antigravity plugin (REFUSES foreign plugins lacking `managedBy: "open-agent-vault"`).
 */
export function uninstallAntigravityHook(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const { pluginDir, pluginJsonPath, hooksJsonPath, stopScriptPath } =
    resolveAntigravityPluginPaths(homeDir);

  if (!fs.existsSync(pluginDir)) {
    return { removed: false, pluginDir };
  }

  assertManagedAntigravityPluginDir(pluginDir, pluginJsonPath);

  if (opts.dryRun) {
    return { removed: true, dryRun: true, pluginDir };
  }

  for (const file of [
    stopScriptPath,
    hooksJsonPath,
    pluginJsonPath,
    `${stopScriptPath}.bak`,
    `${hooksJsonPath}.bak`,
    `${pluginJsonPath}.bak`,
  ]) {
    if (fs.existsSync(file)) {
      assertNotSymlinkFile(file, "managed plugin file");
      fs.unlinkSync(file);
    }
  }

  try {
    if (fs.readdirSync(pluginDir).length === 0) {
      fs.rmdirSync(pluginDir);
    }
  } catch {
    // leave dir if non-empty
  }

  return { removed: true, dryRun: false, pluginDir };
}

/**
 * Inspects Antigravity managed plugin status safely without mutating disk.
 */
export function getAntigravityHookStatus(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const absHome = path.resolve(homeDir);
  const fallbackDir = path.join(absHome, ".gemini", "config", "plugins", ANTIGRAVITY_PLUGIN_NAME);

  let pluginDir;
  let pluginJsonPath;
  let hooksJsonPath;
  let stopScriptPath;
  try {
    ({ pluginDir, pluginJsonPath, hooksJsonPath, stopScriptPath } =
      resolveAntigravityPluginPaths(absHome));
  } catch (err) {
    return {
      installed: false,
      managed: false,
      disabledInConfig: false,
      pluginDir: fallbackDir,
      hooksPath: path.join(fallbackDir, "hooks.json"),
      mode: null,
      symlinkError: err?.message || "Symlink error",
      parseError: null,
    };
  }

  const disabledInConfig = isAntigravityPluginDisabledInConfig(absHome);
  if (!fs.existsSync(pluginDir)) {
    return {
      installed: false,
      managed: false,
      disabledInConfig,
      pluginDir,
      hooksPath: hooksJsonPath,
      mode: null,
      symlinkError: null,
      parseError: null,
    };
  }

  try {
    assertManagedAntigravityPluginDir(pluginDir, pluginJsonPath);
  } catch (err) {
    return {
      installed: false,
      managed: false,
      disabledInConfig,
      pluginDir,
      hooksPath: hooksJsonPath,
      mode: null,
      symlinkError: null,
      parseError: err?.message || "Unmanaged plugin",
    };
  }

  if (!fs.existsSync(hooksJsonPath) || !fs.existsSync(stopScriptPath)) {
    return {
      installed: false,
      managed: true,
      disabledInConfig,
      pluginDir,
      hooksPath: hooksJsonPath,
      mode: null,
      symlinkError: null,
      parseError: null,
    };
  }

  try {
    const hooksParsed = JSON.parse(fs.readFileSync(hooksJsonPath, "utf8"));
    const stopArr = hooksParsed?.["open-agent-vault-stop"]?.Stop;
    const validFlatStop =
      Array.isArray(stopArr) &&
      stopArr.some((h) => h && typeof h === "object" && h.type === "command" && typeof h.command === "string");
    const lst = fs.lstatSync(hooksJsonPath);
    const modeOctal =
      process.platform !== "win32" ? (lst.mode & 0o777).toString(8).padStart(4, "0") : null;
    return {
      installed: validFlatStop,
      managed: true,
      disabledInConfig,
      pluginDir,
      hooksPath: hooksJsonPath,
      stopScriptPath,
      mode: modeOctal,
      symlinkError: null,
      parseError: null,
    };
  } catch (err) {
    return {
      installed: false,
      managed: true,
      disabledInConfig,
      pluginDir,
      hooksPath: hooksJsonPath,
      mode: null,
      symlinkError: null,
      parseError: err?.message || "Invalid hooks.json",
    };
  }
}

/**
 * Validates an untrusted `transcriptPath` received from Stop hook stdin/flags (SEC-V5-HOOK-05):
 * - Rejects control chars, symlinks (segment-by-segment from `$HOME`), non-regular files, non-`.jsonl` files,
 *   oversized files (`> 10 MiB`), and any path outside canonical `$HOME` transcript roots
 *   (`~/.gemini/antigravity`, `~/.claude`, `~/.codex`).
 */
export function validateUntrustedTranscriptPath(rawPath, homeDir = os.homedir()) {
  if (typeof rawPath !== "string" || !rawPath.trim() || /[\x00\r\n]/.test(rawPath)) {
    return null;
  }
  const absHome = path.resolve(homeDir);
  const canonHome = resolveCanonicalPath(absHome);
  if (!canonHome) return null;

  const trimmed = rawPath.trim();
  const absTarget = trimmed.startsWith("~/")
    ? path.join(absHome, trimmed.slice(2))
    : path.resolve(trimmed);

  // Must be lexically under absHome (or canonHome on macOS /var -> /private/var)
  let baseHome = absHome;
  let relFromHome = path.relative(absHome, absTarget);
  if (!relFromHome || relFromHome.startsWith("..") || path.isAbsolute(relFromHome)) {
    relFromHome = path.relative(canonHome, absTarget);
    if (!relFromHome || relFromHome.startsWith("..") || path.isAbsolute(relFromHome)) {
      return null;
    }
    baseHome = canonHome;
  }

  const segments = relFromHome.split(path.sep).filter(Boolean);
  if (segments.length < 2) return null;

  let cur = baseHome;
  let leafStat = null;
  for (let i = 0; i < segments.length; i += 1) {
    cur = path.join(cur, segments[i]);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch {
      return null;
    }
    if (lst.isSymbolicLink()) return null;
    const isFinal = i === segments.length - 1;
    if (!isFinal) {
      if (!lst.isDirectory()) return null;
    } else {
      if (!lst.isFile()) return null;
      leafStat = lst;
    }
  }

  if (!leafStat || leafStat.size <= 0 || leafStat.size > DEFAULT_MAX_TRANSCRIPT_FILE_BYTES) {
    return null;
  }
  const baseName = path.basename(absTarget);
  if (!baseName.endsWith(".jsonl")) return null;

  const canonTarget = resolveCanonicalPath(absTarget);
  if (!canonTarget) return null;

  const allowedRoots = [
    resolveCanonicalPath(path.join(absHome, ".gemini", "antigravity", "brain")),
    resolveCanonicalPath(path.join(absHome, ".claude", "projects")),
    resolveCanonicalPath(path.join(absHome, ".codex", "sessions")),
  ].filter(Boolean);

  const contained = allowedRoots.some((root) => {
    const r = path.relative(root, canonTarget);
    return Boolean(r && !r.startsWith("..") && !path.isAbsolute(r));
  });
  if (!contained) return null;

  return canonTarget;
}

const VALID_RECEIPT_HASH_RE = /^[a-f0-9]{16,64}$/;

/**
 * Reads a zero-PII session receipt from `~/.open-agent-vault-hook-receipts/<sessionHash>.json`.
 */
export function readSessionReceipt(homeDir, sessionHash) {
  if (!VALID_RECEIPT_HASH_RE.test(String(sessionHash || ""))) return null;
  try {
    const filePath = assertSafeHomeSubpath(homeDir, [HOOK_RECEIPTS_DIRNAME, `${sessionHash}.json`]);
    if (!fs.existsSync(filePath)) return null;
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Atomically persists a strict Zero-PII `0600` session receipt inside `0700` `~/.open-agent-vault-hook-receipts/`.
 * NEVER stores `lastUserInput`, prompts, transcript text, repo paths, or tokens (SEC-V5-HOOK-05).
 */
export function writeSessionReceipt(homeDir, receipt) {
  const hash = String(receipt?.sessionHash || "");
  if (!VALID_RECEIPT_HASH_RE.test(hash)) {
    throw new Error("Invalid sessionHash for hook receipt");
  }
  const absHome = path.resolve(homeDir || os.homedir());
  ensureSafeHomeDir(absHome, [HOOK_RECEIPTS_DIRNAME], 0o700);
  const filePath = assertSafeHomeSubpath(absHome, [HOOK_RECEIPTS_DIRNAME, `${hash}.json`]);
  const nowIso = receipt.timestamp || receipt.capturedAt || new Date().toISOString();
  const host = String(receipt.host || receipt.agent || "unknown").replace(VALID_SLUG_CHAR_RE, "-").slice(0, 24);
  const strictZeroPii = {
    host,
    agent: host,
    sessionHash: hash,
    timestamp: nowIso,
    capturedAt: nowIso,
    transcriptSha256: String(receipt.transcriptSha256 || "").slice(0, 64),
    contextSlug: String(receipt.contextSlug || "").slice(0, 64),
    status: String(receipt.status || "pending_verification").slice(0, 32),
  };
  writeFileAtomically(filePath, `${JSON.stringify(strictZeroPii, null, 2)}\n`, {
    mode: 0o600,
    backup: false,
    dirMode: 0o700,
  });
  return { path: filePath, receipt: strictZeroPii };
}

/**
 * Safely prunes receipts older than 7 days or exceeding 200 files, refusing symlinks via `lstatSync`.
 */
export function pruneSessionReceipts(homeDir, opts = {}) {
  const absHome = path.resolve(homeDir || os.homedir());
  const nowMs = Number.isFinite(opts.nowMs) ? opts.nowMs : Date.now();
  const maxAgeMs = Number.isFinite(opts.maxAgeMs) ? opts.maxAgeMs : MAX_RECEIPT_AGE_MS;
  const maxFiles = Number.isInteger(opts.maxFiles) ? opts.maxFiles : MAX_RECEIPT_FILES;

  let dir;
  try {
    dir = assertSafeHomeSubpath(absHome, [HOOK_RECEIPTS_DIRNAME], { expectDir: true });
  } catch {
    return { removed: 0 };
  }
  if (!fs.existsSync(dir)) return { removed: 0 };

  let entries;
  try {
    entries = fs.readdirSync(dir);
  } catch {
    return { removed: 0 };
  }

  const regularFiles = [];
  for (const name of entries) {
    if (!name.endsWith(".json")) continue;
    const full = path.join(dir, name);
    try {
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink() || !lst.isFile()) continue;
      regularFiles.push({ full, mtimeMs: lst.mtimeMs });
    } catch {
      // ignore unreadable
    }
  }

  regularFiles.sort((a, b) => b.mtimeMs - a.mtimeMs);
  let removed = 0;
  for (let i = 0; i < regularFiles.length; i += 1) {
    const f = regularFiles[i];
    if (i >= maxFiles || nowMs - f.mtimeMs > maxAgeMs) {
      try {
        const recheck = fs.lstatSync(f.full);
        if (!recheck.isSymbolicLink() && recheck.isFile()) {
          fs.unlinkSync(f.full);
          removed += 1;
        }
      } catch {
        // ignore race
      }
    }
  }
  return { removed };
}

function readStopStdinBounded(stream = process.stdin, maxBytes = MAX_STOP_STDIN_BYTES, timeoutMs = STOP_STDIN_TIMEOUT_MS) {
  return new Promise((resolve) => {
    if (!stream || stream.isTTY) {
      resolve("");
      return;
    }
    const chunks = [];
    let total = 0;
    let settled = false;

    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      stream.off("data", onData);
      stream.off("end", finish);
      stream.off("error", finish);
      try {
        if (typeof stream.pause === "function") stream.pause();
        if (typeof stream.unref === "function") stream.unref();
      } catch {
        // ignore
      }
      resolve(Buffer.concat(chunks).toString("utf8"));
    };

    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
      if (total + buf.byteLength > maxBytes) {
        const remain = maxBytes - total;
        if (remain > 0) chunks.push(buf.subarray(0, remain));
        finish();
        return;
      }
      total += buf.byteLength;
      chunks.push(buf);
    };

    const timer = setTimeout(finish, timeoutMs);
    if (typeof timer.unref === "function") timer.unref();
    stream.on("data", onData);
    stream.on("end", finish);
    stream.on("error", finish);
  });
}

/**
 * Multi-host Stop hook runner (`oav hooks run stop --agent <claude|codex|antigravity> [--detached]`).
 * - Foreground (`!detached`): reads bounded stdin (`<= 64 KiB`, `150ms` cap), skips on `continuationActive === true`
 *   or non-normal `terminationReason`, spawns detached worker (`unref()`), ALWAYS writes strict protojson
 *   `{"decision":"allow"}\n` and exits cleanly (`< 50 ms`, never emits `"continue"`).
 * - Detached (`detached === true`): validates untrusted `transcriptPath` inside `$HOME` transcript roots,
 *   deduplicates via zero-PII `0600` receipt in `0700` `~/.open-agent-vault-hook-receipts/`, redacts via
 *   `parseSessionTranscript`, and uploads context with `status: "pending_verification"`.
 */
export async function runStopHook(ctx, opts = {}) {
  const homeDir = opts.homeDir || ctx?.homeDir || os.homedir();
  const rawAgent = String(opts.agent || "claude").trim().toLowerCase();
  const host = SUPPORTED_STOP_AGENTS.has(rawAgent) ? rawAgent : "claude";

  // Foreground synchronous mode (< 50 ms, strict protojson output)
  if (!opts.detached) {
    const emitDecision = opts.emitDecision !== false;
    const stdoutStream = opts.stdout || process.stdout;
    let spawned = false;
    let skippedReason = null;

    try {
      let payload = opts.payload && typeof opts.payload === "object" ? opts.payload : null;
      if (!payload) {
        const rawStdin = await readStopStdinBounded(
          opts.stdin || process.stdin,
          MAX_STOP_STDIN_BYTES,
          opts.stdinTimeoutMs ?? STOP_STDIN_TIMEOUT_MS,
        );
        if (rawStdin.trim()) {
          try {
            const parsed = JSON.parse(rawStdin);
            if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
              payload = parsed;
            }
          } catch {
            payload = {};
          }
        } else {
          payload = {};
        }
      }

      if (payload.continuationActive === true || payload.stop_hook_active === true) {
        skippedReason = "continuation_active";
      } else {
        const termReason =
          typeof payload.terminationReason === "string" ? payload.terminationReason.trim() : "";
        if (termReason && NON_NORMAL_TERMINATION_REASONS.has(termReason)) {
          skippedReason = `termination_${termReason.toLowerCase()}`;
        }
      }

      if (!skippedReason) {
        const nodeBin = assertCleanPathArg(opts.nodeBin || process.execPath, "nodeBin");
        const cliPath = assertCleanPathArg(opts.cliPath || defaultCliPath(), "cliPath");
        const spawnFn = typeof opts.spawn === "function" ? opts.spawn : spawn;
        const args = [cliPath, "hooks", "run", "stop", "--agent", host, "--detached"];

        const env = opts.env || process.env;
        const sessionId =
          typeof payload.conversationId === "string" && payload.conversationId.trim()
            ? payload.conversationId.trim()
            : typeof payload.sessionId === "string" && payload.sessionId.trim()
              ? payload.sessionId.trim()
              : typeof payload.session_id === "string" && payload.session_id.trim()
                ? payload.session_id.trim()
                : host === "antigravity" &&
                    typeof env.ANTIGRAVITY_CONVERSATION_ID === "string" &&
                    env.ANTIGRAVITY_CONVERSATION_ID.trim()
                  ? env.ANTIGRAVITY_CONVERSATION_ID.trim()
                  : "";
        if (
          sessionId &&
          !sessionId.startsWith("-") &&
          !/[\x00\r\n]/.test(sessionId) &&
          sessionId.length <= 128
        ) {
          args.push("--session", sessionId);
        }

        const rawTranscript =
          typeof payload.transcriptPath === "string" && payload.transcriptPath.trim()
            ? payload.transcriptPath.trim()
            : typeof payload.transcript_path === "string" && payload.transcript_path.trim()
              ? payload.transcript_path.trim()
              : "";
        if (rawTranscript && !rawTranscript.startsWith("-")) {
          const validTranscript = validateUntrustedTranscriptPath(rawTranscript, homeDir);
          if (validTranscript) {
            args.push("--transcript", validTranscript);
          }
        }

        const rawCwd = typeof payload.cwd === "string" ? payload.cwd.trim() : "";
        if (rawCwd && !rawCwd.startsWith("-") && !/[\x00\r\n]/.test(rawCwd) && rawCwd.length <= 1024) {
          args.push("--cwd", rawCwd);
        }

        const child = spawnFn(nodeBin, args, {
          detached: true,
          stdio: "ignore",
          env: opts.env || process.env,
        });
        if (typeof child?.unref === "function") child.unref();
        spawned = true;
      }
    } catch (err) {
      appendHookErrorLog(err, homeDir, `${host}-stop`);
    } finally {
      if (emitDecision && stdoutStream && typeof stdoutStream.write === "function") {
        stdoutStream.write('{"decision":"allow"}\n');
      }
    }

    return { ok: true, decision: "allow", host, spawned, skippedReason };
  }

  // Detached background capture mode: validate transcriptPath, receipt-dedupe, redact, upload pending_verification
  try {
    let transcriptFile = null;
    if (typeof opts.transcriptPath === "string" && opts.transcriptPath.trim()) {
      transcriptFile = validateUntrustedTranscriptPath(opts.transcriptPath, homeDir);
      if (!transcriptFile) {
        return { ok: false, skipped: true, reason: "invalid_transcript_path", host };
      }
    } else {
      const latest = findLatestTranscript(homeDir, { agent: host });
      transcriptFile = latest?.path || null;
    }

    if (!transcriptFile) {
      return { ok: true, skipped: true, reason: "no_transcript", host };
    }

    const readRes = readBoundedTranscript(transcriptFile, { maxBytes: MAX_TRANSCRIPT_READ_BYTES });
    const transcriptSha256 = sha256Hex(readRes.text);
    const sessionKey =
      typeof opts.sessionId === "string" && opts.sessionId.trim()
        ? opts.sessionId.trim()
        : transcriptFile;
    const sessionHash = sha256Hex(`${host}:${sessionKey}`).slice(0, 32);

    const existingReceipt = readSessionReceipt(homeDir, sessionHash);
    if (existingReceipt && existingReceipt.transcriptSha256 === transcriptSha256) {
      return {
        ok: true,
        captured: false,
        deduplicated: true,
        host,
        sessionHash,
        contextSlug: existingReceipt.contextSlug || null,
      };
    }

    const parsed = parseSessionTranscript(readRes.text, { agent: host });
    const contextSlug = `session-${host}-${sha256Hex(transcriptFile).slice(0, 8)}`;
    const cfg = ctx.loadConfig();

    await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(contextSlug)}`, {
      method: "PUT",
      body: JSON.stringify({
        title: parsed.title,
        summary: parsed.summary,
        project: "",
        sourceAgent: `${host}-stop-hook`,
        status: "pending_verification",
        content: parsed.content,
      }),
    });

    const receiptWrite = writeSessionReceipt(homeDir, {
      host,
      agent: host,
      sessionHash,
      transcriptSha256,
      contextSlug,
      status: "pending_verification",
    });
    pruneSessionReceipts(homeDir);

    return {
      ok: true,
      captured: true,
      deduplicated: false,
      host,
      sessionHash,
      contextSlug,
      status: "pending_verification",
      redactedCount: parsed.redactedCount,
      receiptPath: receiptWrite.path,
    };
  } catch (err) {
    appendHookErrorLog(err, homeDir, `${host}-stop`);
    return {
      ok: false,
      host,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * CLI handler for `oav hooks <install|status|uninstall|run> ...`.
 */
export async function cmdHooks(ctx, sub = "status", rest = [], flags = {}) {
  const action = String(sub || "status").trim().toLowerCase();
  const homeDir = ctx?.homeDir || os.homedir();

  if (action === "run") {
    const target = String(rest[0] || "").trim().toLowerCase();
    if (target === "post-commit") {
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
    if (target === "stop") {
      const agent = typeof flags.agent === "string" ? flags.agent.trim().toLowerCase() : "claude";
      if (!SUPPORTED_STOP_AGENTS.has(agent)) {
        throw new Error(
          `Unsupported stop hook agent '${agent}'. Valid: claude, codex, antigravity`,
        );
      }
      const res = await runStopHook(ctx, {
        agent,
        detached: Boolean(flags.detached),
        transcriptPath: typeof flags.transcript === "string" ? flags.transcript : undefined,
        sessionId: typeof flags.session === "string" ? flags.session : undefined,
        cwd: typeof flags.cwd === "string" ? flags.cwd : undefined,
        homeDir,
        emitDecision: !flags.detached && !flags.json,
      });
      if (flags.json) {
        console.log(JSON.stringify(res, null, 2));
      }
      return res;
    }
    throw new Error(
      "Usage: oav hooks run <post-commit|stop> [--repo <repoDir>] [--agent <claude|codex|antigravity>]",
    );
  }

  const wantAll = Boolean(flags.all);
  const wantGit = Boolean(flags.git) || wantAll;
  const rawAgent = typeof flags.agent === "string" ? flags.agent.trim().toLowerCase() : "";
  if (rawAgent && rawAgent !== "all" && !SUPPORTED_STOP_AGENTS.has(rawAgent)) {
    throw new Error(
      `Unsupported hook agent '${rawAgent}'. Valid: claude, codex, antigravity, all`,
    );
  }
  const wantClaude = Boolean(rawAgent === "claude" || rawAgent === "all" || wantAll);
  const wantCodex = Boolean(rawAgent === "codex" || rawAgent === "all" || wantAll);
  const wantAntigravity = Boolean(rawAgent === "antigravity" || rawAgent === "all" || wantAll);
  const repoDir =
    typeof flags.git === "string"
      ? flags.git
      : rest[0] && !rest[0].startsWith("-")
        ? rest[0]
        : process.cwd();

  if (action === "status") {
    const anyFilter = wantGit || wantClaude || wantCodex || wantAntigravity;
    const report = {};
    if (!anyFilter || wantGit) report.git = getGitHookStatus(repoDir);
    if (!anyFilter || wantClaude) report.claude = getClaudeHookStatus({ homeDir });
    if (!anyFilter || wantCodex) report.codex = getCodexHookStatus({ homeDir });
    if (!anyFilter || wantAntigravity) report.antigravity = getAntigravityHookStatus({ homeDir });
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
      if (report.codex) {
        const x = report.codex;
        if (x.symlinkError) {
          console.log(`Codex Stop hook: SYMLINK_ERROR (${x.symlinkError})`);
        } else if (x.parseError) {
          console.log(`Codex Stop hook: INVALID_JSON (${x.parseError})`);
        } else {
          console.log(
            `Codex Stop hook: ${x.installed ? "installed" : "not installed"} (features.hooks=${x.featureEnabled ? "true" : "false"}${x.mode ? `, mode ${x.mode}` : ""}) (${x.hooksPath})`,
          );
        }
      }
      if (report.antigravity) {
        const a = report.antigravity;
        if (a.symlinkError) {
          console.log(`Antigravity Stop plugin: SYMLINK_ERROR (${a.symlinkError})`);
        } else if (a.parseError) {
          console.log(`Antigravity Stop plugin: ERROR (${a.parseError})`);
        } else {
          const dis = a.disabledInConfig ? " [disabled in config.json]" : "";
          console.log(
            `Antigravity Stop plugin: ${a.installed ? "installed" : "not installed"}${dis}${a.mode ? ` (mode ${a.mode})` : ""} (${a.pluginDir})`,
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
    if (!wantGit && !wantClaude && !wantCodex && !wantAntigravity) {
      throw new Error(
        `Usage: oav hooks ${action} [--git [repoDir]] [--agent <claude|codex|antigravity|all>] [--all] [--dry-run] [--json]`,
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

    if (wantCodex) {
      results.codex =
        action === "install"
          ? installCodexHook({ homeDir, dryRun })
          : uninstallCodexHook({ homeDir, dryRun });
    }

    if (wantAntigravity) {
      results.antigravity =
        action === "install"
          ? installAntigravityHook({ homeDir, dryRun })
          : uninstallAntigravityHook({ homeDir, dryRun });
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
      if (results.codex) {
        if (action === "install") {
          console.log(
            `Codex Stop hook [${dryRun ? "dry-run" : "installed"}]: ${results.codex.hooksPath} + ${results.codex.configPath} (mode ${results.codex.mode})`,
          );
        } else {
          console.log(
            `Codex Stop hook [${dryRun ? "dry-run" : results.codex.removed ? "removed" : "not found"}]: ${results.codex.hooksPath}`,
          );
        }
      }
      if (results.antigravity) {
        if (action === "install") {
          console.log(
            `Antigravity Stop plugin [${dryRun ? "dry-run" : "installed"}]: ${results.antigravity.pluginDir} (mode ${results.antigravity.mode}/${results.antigravity.scriptMode})`,
          );
        } else {
          console.log(
            `Antigravity Stop plugin [${dryRun ? "dry-run" : results.antigravity.removed ? "removed" : "not found"}]: ${results.antigravity.pluginDir}`,
          );
        }
      }
    }
    return results;
  }

  throw new Error(
    "Usage: oav hooks <install|status|uninstall|run> [--git [repoDir]] [--agent <claude|codex|antigravity|all>] [--all] [--dry-run] [--json]",
  );
}
