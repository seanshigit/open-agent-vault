import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { syncCompiledRules } from "./adapters.mjs";
import { scanIdleTranscripts } from "./hooks.mjs";
import { appendTelemetryEvent, classifyError, detectSystemProxyUrl } from "./telemetry.mjs";

export const LAUNCH_AGENT_LABEL = "com.open-agent-vault.watch";

const IGNORED_WATCH_SEGMENTS = new Set([".git", "node_modules", ".DS_Store", ".wrangler"]);

function isIgnoredWatchEvent(filename) {
  if (!filename) return false;
  const str = String(filename);
  if (
    str.endsWith(".bak") ||
    str.endsWith(".swp") ||
    str.endsWith(".tmp") ||
    str.endsWith("~") ||
    str.includes(".oav-tmp-")
  ) {
    return true;
  }
  return str.split(/[\\/]/).some((seg) => IGNORED_WATCH_SEGMENTS.has(seg));
}

function expandHome(p, homeDir = os.homedir()) {
  if (p.startsWith("~/")) return path.join(homeDir, p.slice(2));
  return path.resolve(p);
}

function resolveCanonicalWatchPath(targetAbs) {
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

const DEFAULT_WATCH_RULES = [
  { slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md" },
  { slug: "antigravity/AGENTS.md", targetPath: "~/.gemini/config/AGENTS.md" },
  { slug: "claude/CLAUDE.md", targetPath: "~/.claude/CLAUDE.md" },
];
const DEFAULT_WATCH_SKILL_ROOTS = ["~/.agents/skills"];
const VALID_AUTO_MIRROR_DRIVE = /^[a-zA-Z0-9._-]{1,64}$/;

export function validateAutoMirrorTarget(raw) {
  if (raw === undefined || raw === null || raw === false || raw === "") return "";
  if (raw === true) return "all";
  if (typeof raw !== "string") {
    throw new Error("Invalid --auto-mirror value: expected 'all' or drive name");
  }
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (trimmed === "all") return "all";
  if (
    trimmed.startsWith("-") ||
    trimmed === "." ||
    trimmed === ".." ||
    !VALID_AUTO_MIRROR_DRIVE.test(trimmed)
  ) {
    throw new Error(`Invalid --auto-mirror drive name: ${trimmed}`);
  }
  return trimmed;
}

/**
 * Maps raw fs.watch changed file paths directly to the exact subset of affected vault assets.
 * Enforces canonical symlink containment and signals graceful full-push fallback on deletions or dir events.
 */
export function resolveWatchTargets(changedFiles, cfg = {}, homeDir = os.homedir()) {
  if (!Array.isArray(changedFiles) || changedFiles.length === 0) {
    return { fallback: true, reason: "empty", targets: [] };
  }
  if (changedFiles.length > 20) {
    return { fallback: true, reason: "batch_too_large", targets: [] };
  }

  const ruleMap = new Map();
  for (const r of cfg.rules || DEFAULT_WATCH_RULES) {
    if (!r?.targetPath || !r?.slug) continue;
    const canon = resolveCanonicalWatchPath(expandHome(r.targetPath, homeDir));
    if (canon) {
      ruleMap.set(canon, {
        kind: "rule",
        slug: r.slug,
        title: path.basename(r.slug),
        targetPath: r.targetPath,
      });
    }
  }

  const knowledgeMap = new Map();
  for (const k of cfg.knowledge || []) {
    if (!k?.targetPath || !k?.slug) continue;
    const canon = resolveCanonicalWatchPath(expandHome(k.targetPath, homeDir));
    if (canon) {
      knowledgeMap.set(canon, {
        kind: "knowledge",
        slug: k.slug,
        title: k.title || path.basename(k.slug),
        targetPath: k.targetPath,
      });
    }
  }

  const skillRoots = [];
  for (const root of cfg.skillRoots || DEFAULT_WATCH_SKILL_ROOTS) {
    if (!root) continue;
    const canon = resolveCanonicalWatchPath(expandHome(root, homeDir));
    if (canon) skillRoots.push({ root: root.replace(/\/+$/, ""), canon });
  }

  const matched = new Map();

  for (const rawFile of changedFiles) {
    if (!rawFile || isIgnoredWatchEvent(rawFile)) continue;
    const abs = expandHome(String(rawFile), homeDir);
    let lst;
    try {
      lst = fs.lstatSync(abs);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        return { fallback: true, reason: "dir_or_deleted", targets: [] };
      }
      continue;
    }

    let real;
    try {
      real = fs.realpathSync(abs);
    } catch {
      // Dangling symlink: ignore safely (never escape configured roots)
      continue;
    }

    let st;
    try {
      st = fs.statSync(real);
    } catch {
      return { fallback: true, reason: "dir_or_deleted", targets: [] };
    }
    if (st.isDirectory()) {
      return { fallback: true, reason: "dir_or_deleted", targets: [] };
    }
    if (!st.isFile()) continue;

    // 1. Exact rule match
    const ruleHit = ruleMap.get(real);
    if (ruleHit) {
      matched.set(`rule:${ruleHit.slug}`, { ...ruleHit, absPath: real });
      continue;
    }

    // 2. Exact knowledge match
    const knowHit = knowledgeMap.get(real);
    if (knowHit) {
      matched.set(`knowledge:${knowHit.slug}`, { ...knowHit, absPath: real });
      continue;
    }

    // 3. Skill root match (<skillDir>/SKILL.md strictly 2 segments inside canonical root)
    for (const sr of skillRoots) {
      const rel = path.relative(sr.canon, real);
      if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) continue;
      // If event path was a symlink, ensure both link location and canonical target stay inside root
      if (lst.isSymbolicLink()) {
        const relLink = path.relative(sr.canon, abs);
        if (!relLink || relLink.startsWith("..") || path.isAbsolute(relLink)) continue;
      }
      const segs = rel.split(path.sep);
      if (segs.length === 2 && segs[1] === "SKILL.md" && segs[0] && segs[0] !== "." && segs[0] !== "..") {
        const slug = `${segs[0]}/SKILL.md`;
        matched.set(`skill:${slug}`, {
          kind: "skill",
          slug,
          title: segs[0],
          targetPath: `${sr.root}/${slug}`,
          absPath: real,
        });
        break;
      }
    }
  }

  return { fallback: false, targets: Array.from(matched.values()) };
}

/**
 * Coalesces bursts of rapid file edit events into a single debounced flush.
 * Guarantees no overlapping async flushes and schedules one trailing flush if new events arrive mid-flight.
 */
export function createDebouncedSync(onFlush, opts = {}) {
  const debounceMs = Number.isFinite(opts.debounceMs) && opts.debounceMs >= 0 ? opts.debounceMs : 3000;
  const pending = new Set();
  let timer = null;
  let running = false;
  let stopped = false;

  const stats = {
    eventsReceived: 0,
    flushes: 0,
    coalesced: 0,
  };

  async function executeFlush() {
    timer = null;
    if (stopped || pending.size === 0) return;
    if (running) {
      // Re-arm once current flush completes
      timer = setTimeout(executeFlush, debounceMs);
      return;
    }

    const batch = Array.from(pending);
    pending.clear();
    running = true;
    stats.flushes += 1;
    if (batch.length > 1) {
      stats.coalesced += batch.length - 1;
    }

    try {
      await onFlush(batch);
    } finally {
      running = false;
      if (!stopped && pending.size > 0 && !timer) {
        timer = setTimeout(executeFlush, debounceMs);
      }
    }
  }

  function enqueue(filePath) {
    if (stopped) return;
    stats.eventsReceived += 1;
    pending.add(String(filePath));
    if (timer) clearTimeout(timer);
    timer = setTimeout(executeFlush, debounceMs);
  }

  async function flushNow() {
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    await executeFlush();
  }

  function stop() {
    stopped = true;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    pending.clear();
  }

  return {
    enqueue,
    flushNow,
    stop,
    pendingCount: () => pending.size,
    getStats: () => ({ ...stats }),
  };
}

/**
 * Starts native `fs.watch` listeners across configured rules, skillRoots, and optional extra dirs,
 * coalescing rapid edits via `createDebouncedSync`.
 */
export function startVaultWatcher(pathsToWatch, onSync, opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const queue = createDebouncedSync(onSync, { debounceMs: opts.debounceMs ?? 3000 });
  const watchers = [];
  const watchedDirs = new Map(); // dir -> Set<basename> | null (null = watch whole dir)

  for (const raw of pathsToWatch || []) {
    if (!raw) continue;
    const abs = expandHome(raw, homeDir);
    if (!fs.existsSync(abs)) continue;
    const stat = fs.statSync(abs);
    if (stat.isDirectory()) {
      watchedDirs.set(abs, null);
    } else if (stat.isFile()) {
      const dir = path.dirname(abs);
      const base = path.basename(abs);
      if (!watchedDirs.has(dir)) {
        watchedDirs.set(dir, new Set([base]));
      } else {
        const filter = watchedDirs.get(dir);
        if (filter !== null) filter.add(base);
      }
    }
  }

  for (const [dir, fileFilter] of watchedDirs.entries()) {
    const handler = (_eventType, filename) => {
      const name = filename ? String(filename) : "";
      if (isIgnoredWatchEvent(name)) return;
      if (fileFilter && name && !fileFilter.has(path.basename(name))) return;
      queue.enqueue(name ? path.join(dir, name) : dir);
    };

    try {
      const w = fs.watch(dir, { recursive: fileFilter === null }, handler);
      watchers.push(w);
    } catch {
      // Fallback for platforms where recursive fs.watch is unsupported
      try {
        const w = fs.watch(dir, handler);
        watchers.push(w);
      } catch {
        // skip unwatcheable directory
      }
    }
  }

  return {
    queue,
    watchedPaths: Array.from(watchedDirs.keys()),
    close() {
      queue.stop();
      for (const w of watchers) {
        try {
          w.close();
        } catch {
          // ignore close errors
        }
      }
    },
  };
}

function escapeXml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

export function getLaunchAgentPath(homeDir = os.homedir()) {
  return path.join(homeDir, "Library", "LaunchAgents", `${LAUNCH_AGENT_LABEL}.plist`);
}

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text || ""), "utf8").digest("hex");
}

function isContainedInRoot(canonRoot, canonTarget) {
  if (!canonRoot || !canonTarget) return false;
  const rel = path.relative(canonRoot, canonTarget);
  return Boolean(rel && !rel.startsWith("..") && !path.isAbsolute(rel));
}

/**
 * Validates `--master-rules` / `cfg.masterRulesPath` (SEC-V4-RULES-04):
 * rejects control chars, symlink leaf, and any path escaping homeDir and cwd.
 */
export function validateMasterRulesPath(rawPath, homeDir = os.homedir(), cwd = process.cwd()) {
  if (typeof rawPath !== "string" || !rawPath.trim() || /[\x00\r\n]/.test(rawPath)) {
    throw new Error("Security error: invalid --master-rules path (empty or contains control characters)");
  }
  const trimmed = rawPath.trim();
  const absHome = path.resolve(homeDir);
  const absCwd = path.resolve(cwd);
  const absMaster = trimmed.startsWith("~/")
    ? path.join(absHome, trimmed.slice(2))
    : path.resolve(absCwd, trimmed);

  let lst = null;
  try {
    lst = fs.lstatSync(absMaster);
  } catch (err) {
    if (!err || err.code !== "ENOENT") throw err;
  }
  if (lst) {
    if (lst.isSymbolicLink()) {
      throw new Error(`Security error: refusing symlink master rules file (${absMaster})`);
    }
    if (!lst.isFile()) {
      throw new Error(`Security error: refusing non-regular master rules file (${absMaster})`);
    }
  }

  const canonMaster = resolveCanonicalWatchPath(absMaster);
  const canonHome = resolveCanonicalWatchPath(absHome);
  const canonCwd = resolveCanonicalWatchPath(absCwd);
  if (!canonMaster || (!isContainedInRoot(canonHome, canonMaster) && !isContainedInRoot(canonCwd, canonMaster))) {
    throw new Error(`Security error: master rules path escapes homeDir/cwd (${trimmed})`);
  }

  return { rawPath: trimmed, absPath: absMaster, canonPath: canonMaster };
}

/**
 * Anti-loop controller for `oav watch` master-rule auto-recompile (SEC-V4-RULES-04).
 * - Drops fs.watch echoes whose canonical path is in `recentCompiledHashes` (unexpired)
 *   AND whose disk SHA-256 equals the freshly compiled SHA (while still syncing genuine user edits).
 * - When master rules change, recompiles targets once, records target SHAs for TTL, and replaces
 *   master in `changedFiles` with recompiled target paths so cloud sync runs in 1 single cycle.
 */
export function createMasterRulesRecompileController(opts = {}) {
  const homeDir = path.resolve(opts.homeDir || os.homedir());
  const cwd = path.resolve(opts.cwd || process.cwd());
  const readonly = Boolean(opts.readonly);
  const debounceMs = Number.isFinite(opts.debounceMs) && opts.debounceMs >= 0 ? opts.debounceMs : 3000;
  const ttlMs = Math.max(debounceMs * 2 + 1500, 4000);
  const syncFn = typeof opts.syncFn === "function" ? opts.syncFn : syncCompiledRules;
  const nowFn = typeof opts.nowFn === "function" ? opts.nowFn : () => Date.now();
  const validated = opts.masterPath ? validateMasterRulesPath(opts.masterPath, homeDir, cwd) : null;
  const recentCompiledHashes = new Map();

  function resolveFileAbs(raw) {
    const str = String(raw || "");
    if (str.startsWith("~/")) return path.join(homeDir, str.slice(2));
    return path.resolve(cwd, str);
  }

  function processBatch(changedFiles) {
    const now = nowFn();
    for (const [k, entry] of recentCompiledHashes.entries()) {
      if (entry.expiresAt <= now) recentCompiledHashes.delete(k);
    }

    const remaining = [];
    let suppressedCount = 0;
    let masterTouched = false;

    for (const rawFile of changedFiles || []) {
      if (!rawFile) continue;
      const abs = resolveFileAbs(rawFile);
      const canon = resolveCanonicalWatchPath(abs);

      if (canon && recentCompiledHashes.has(canon)) {
        const rec = recentCompiledHashes.get(canon);
        if (rec && rec.expiresAt > now) {
          try {
            const lst = fs.lstatSync(abs);
            if (!lst.isSymbolicLink() && lst.isFile()) {
              const diskSha = sha256Hex(fs.readFileSync(abs, "utf8"));
              if (diskSha === rec.sha) {
                suppressedCount += 1;
                continue;
              }
            }
          } catch {
            // Fall through to let downstream handle deleted/unreadable files
          }
        }
      }

      if (validated && canon && canon === validated.canonPath) {
        masterTouched = true;
        continue;
      }

      remaining.push(rawFile);
    }

    if (!masterTouched || !validated) {
      return {
        recompiled: false,
        recompileResult: null,
        recompileDurationMs: 0,
        filesToSync: remaining,
        suppressedCount,
      };
    }

    const t0 = performance.now();
    const recompileResult = syncFn(validated.rawPath, {
      homeDir,
      cwd,
      readonly,
    });
    const recompileDurationMs = performance.now() - t0;

    const syncedSet = new Set(remaining);
    for (const target of recompileResult?.targets || []) {
      if (!target?.path) continue;
      const canonTarget = resolveCanonicalWatchPath(target.path);
      const targetSha = target.sha256 || sha256Hex(target.content || "");
      if (canonTarget) {
        recentCompiledHashes.set(canonTarget, { sha: targetSha, expiresAt: nowFn() + ttlMs });
      }
      syncedSet.add(target.path);
    }

    return {
      recompiled: true,
      recompileResult,
      recompileDurationMs,
      filesToSync: Array.from(syncedSet),
      suppressedCount,
    };
  }

  return {
    master: validated,
    ttlMs,
    recentCompiledHashes,
    processBatch,
  };
}

/**
 * Passive `--auto-capture` scan runner for `oav watch`.
 * Scans idle transcripts via `scanIdleTranscripts`, pushes new/updated redacted contexts,
 * atomically persists `state.__capturedTranscripts`, and records `watch auto-capture` telemetry.
 */
export async function runAutoCaptureScan(ctx, cfg, opts = {}) {
  const homeDir = opts.homeDir || ctx?.homeDir || os.homedir();
  const state = opts.state || ctx.loadSyncState();
  const telemetryOpts = opts.telemetryOpts || {};
  const scanFn = typeof opts.scanFn === "function" ? opts.scanFn : scanIdleTranscripts;
  const candidates = scanFn(homeDir, state, opts);

  if (!Array.isArray(candidates) || candidates.length === 0) {
    return { captured: 0, failed: 0, slugs: [] };
  }

  state.__capturedTranscripts = state.__capturedTranscripts || {};
  let captured = 0;
  let failed = 0;
  const slugs = [];

  for (const item of candidates) {
    const t0 = performance.now();
    try {
      await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(item.slug)}`, {
        method: "PUT",
        body: JSON.stringify({
          title: item.parsed.title,
          summary: item.parsed.summary,
          project: "",
          sourceAgent: item.agent,
          content: item.parsed.content,
        }),
      });
      const freshState = opts.state || ctx.loadSyncState();
      freshState.__capturedTranscripts = freshState.__capturedTranscripts || {};
      freshState.__capturedTranscripts[item.path] = {
        mtimeMs: item.mtimeMs,
        sha256: item.sha256,
        slug: item.slug,
        capturedAt: new Date().toISOString(),
      };
      ctx.saveSyncState(freshState);
      captured += 1;
      slugs.push(item.slug);
      appendTelemetryEvent(
        {
          cmd: "watch",
          sub: "auto-capture",
          durationMs: performance.now() - t0,
          ok: true,
          proxyActive: process.env.NODE_USE_ENV_PROXY === "1",
        },
        telemetryOpts,
      );
    } catch (err) {
      failed += 1;
      appendTelemetryEvent(
        {
          cmd: "watch",
          sub: "auto-capture",
          durationMs: performance.now() - t0,
          ok: false,
          errorCategory: classifyError(err),
          proxyActive: process.env.NODE_USE_ENV_PROXY === "1",
        },
        telemetryOpts,
      );
      console.warn(
        `[watch] Auto-capture warning (${item.slug}): ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  return { captured, failed, slugs };
}

export function generateLaunchAgentPlist(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const nodeBin = opts.nodeBin || process.execPath;
  const cliPath = opts.cliPath || path.resolve(fileURLToPath(new URL("./index.mjs", import.meta.url)));
  const debounceMs = Number.isFinite(opts.debounceMs) ? opts.debounceMs : 3000;
  const logDir = path.join(homeDir, ".open-agent-vault-logs");
  const logPath = opts.logPath || path.join(logDir, "watch.log");
  const errLogPath = opts.errLogPath || path.join(logDir, "watch.err.log");
  const proxyUrl = opts.proxyUrl !== undefined ? opts.proxyUrl : detectSystemProxyUrl();

  const autoMirror = validateAutoMirrorTarget(opts.autoMirror);
  const args = [nodeBin, cliPath, "watch", "--debounce", String(debounceMs)];
  if (autoMirror) {
    args.push("--auto-mirror", autoMirror);
  }
  // SEC-V4-HOOKS-05: literal boolean flag only — zero user-supplied string interpolation
  if (Boolean(opts.autoCapture)) {
    args.push("--auto-capture");
  }
  const envVars = {
    HOME: homeDir,
    PATH: "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
  };
  if (proxyUrl) {
    envVars.NODE_USE_ENV_PROXY = "1";
    envVars.HTTP_PROXY = proxyUrl;
    envVars.HTTPS_PROXY = proxyUrl;
    envVars.NO_PROXY = "localhost,127.0.0.1,::1";
  }
  const envXml = Object.entries(envVars)
    .map(([k, v]) => `    <key>${escapeXml(k)}</key>\n    <string>${escapeXml(v)}</string>`)
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${escapeXml(LAUNCH_AGENT_LABEL)}</string>
  <key>ProgramArguments</key>
  <array>
${args.map((a) => `    <string>${escapeXml(a)}</string>`).join("\n")}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
${envXml}
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${escapeXml(logPath)}</string>
  <key>StandardErrorPath</key>
  <string>${escapeXml(errLogPath)}</string>
</dict>
</plist>
`;
}

export function installDaemon(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const plistPath = getLaunchAgentPath(homeDir);
  const logDir = path.join(homeDir, ".open-agent-vault-logs");
  fs.mkdirSync(path.dirname(plistPath), { recursive: true });
  fs.mkdirSync(logDir, { recursive: true, mode: 0o700 });
  try { fs.chmodSync(logDir, 0o700); } catch { /* ignore on non-POSIX */ }

  const plist = generateLaunchAgentPlist({ ...opts, homeDir });
  fs.writeFileSync(plistPath, plist, { encoding: "utf8", mode: 0o600 });
  try { fs.chmodSync(plistPath, 0o600); } catch { /* ignore on non-POSIX */ }

  let loaded = false;
  if (process.platform === "darwin" && !opts.skipLaunchctl) {
    try {
      execFileSync("launchctl", ["unload", plistPath], { stdio: "ignore" });
    } catch {
      // ignore if not previously loaded
    }
    try {
      execFileSync("launchctl", ["load", "-w", plistPath], { stdio: "ignore" });
      loaded = true;
    } catch {
      loaded = false;
    }
  }

  return { label: LAUNCH_AGENT_LABEL, plistPath, loaded };
}

export function uninstallDaemon(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const plistPath = getLaunchAgentPath(homeDir);
  if (!fs.existsSync(plistPath)) {
    return { label: LAUNCH_AGENT_LABEL, plistPath, removed: false };
  }

  if (process.platform === "darwin" && !opts.skipLaunchctl) {
    try {
      execFileSync("launchctl", ["unload", "-w", plistPath], { stdio: "ignore" });
    } catch {
      // ignore unload failure
    }
  }
  fs.unlinkSync(plistPath);
  return { label: LAUNCH_AGENT_LABEL, plistPath, removed: true };
}

export function parseLaunchctlListLine(output, label = LAUNCH_AGENT_LABEL) {
  if (typeof output !== "string" || !output.trim()) {
    return { found: false, running: false, pid: null, lastExitStatus: null };
  }
  for (const line of output.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const cols = trimmed.split(/\s+/);
    if (cols.length >= 3 && cols[2] === label) {
      const pidNum = cols[0] !== "-" && /^\d+$/.test(cols[0]) ? Number(cols[0]) : null;
      const exitNum = cols[1] !== "-" && /^-?\d+$/.test(cols[1]) ? Number(cols[1]) : null;
      return {
        found: true,
        running: pidNum !== null && pidNum > 0,
        pid: pidNum,
        lastExitStatus: exitNum,
      };
    }
  }
  return { found: false, running: false, pid: null, lastExitStatus: null };
}

const MAX_ERR_LOG_TAIL_BYTES = 64 * 1024;

function readTailUtf8(filePath, maxBytes = MAX_ERR_LOG_TAIL_BYTES) {
  const stat = fs.statSync(filePath);
  if (stat.size <= maxBytes) return fs.readFileSync(filePath, "utf8");
  const fd = fs.openSync(filePath, "r");
  try {
    const buf = Buffer.alloc(maxBytes);
    const bytesRead = fs.readSync(fd, buf, 0, maxBytes, stat.size - maxBytes);
    return buf.subarray(0, bytesRead).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

export function getDaemonStatus(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const plistPath = getLaunchAgentPath(homeDir);
  const errLogPath = path.join(homeDir, ".open-agent-vault-logs", "watch.err.log");
  const installed = fs.existsSync(plistPath);

  let errLogLines = 0;
  if (fs.existsSync(errLogPath)) {
    try {
      const raw = readTailUtf8(errLogPath);
      errLogLines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0).length;
    } catch {
      errLogLines = 0;
    }
  }

  let proc = { found: false, running: false, pid: null, lastExitStatus: null };
  if (typeof opts.launchctlOutput === "string") {
    proc = parseLaunchctlListLine(opts.launchctlOutput);
  } else if (installed && process.platform === "darwin" && !opts.skipLaunchctl) {
    try {
      const out = execFileSync("launchctl", ["list"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 1500,
      });
      proc = parseLaunchctlListLine(out);
    } catch {
      proc = { found: false, running: false, pid: null, lastExitStatus: null };
    }
  }

  return {
    label: LAUNCH_AGENT_LABEL,
    plistPath,
    installed,
    running: proc.running,
    pid: proc.pid,
    lastExitStatus: proc.lastExitStatus,
    errLogLines,
    errLogPath,
  };
}
