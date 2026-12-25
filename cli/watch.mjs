import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { detectSystemProxyUrl } from "./telemetry.mjs";

export const LAUNCH_AGENT_LABEL = "com.open-agent-vault.watch";

const IGNORED_WATCH_SEGMENTS = new Set([".git", "node_modules", ".DS_Store", ".wrangler"]);

function isIgnoredWatchEvent(filename) {
  if (!filename) return false;
  const str = String(filename);
  if (str.endsWith(".bak") || str.endsWith(".swp") || str.endsWith(".tmp") || str.endsWith("~")) {
    return true;
  }
  return str.split(/[\\/]/).some((seg) => IGNORED_WATCH_SEGMENTS.has(seg));
}

function expandHome(p, homeDir = os.homedir()) {
  if (p.startsWith("~/")) return path.join(homeDir, p.slice(2));
  return path.resolve(p);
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

export function generateLaunchAgentPlist(opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const nodeBin = opts.nodeBin || process.execPath;
  const cliPath = opts.cliPath || path.resolve(new URL("./index.mjs", import.meta.url).pathname);
  const debounceMs = Number.isFinite(opts.debounceMs) ? opts.debounceMs : 3000;
  const logDir = path.join(homeDir, ".open-agent-vault-logs");
  const logPath = opts.logPath || path.join(logDir, "watch.log");
  const errLogPath = opts.errLogPath || path.join(logDir, "watch.err.log");
  const proxyUrl = opts.proxyUrl !== undefined ? opts.proxyUrl : detectSystemProxyUrl();

  const args = [nodeBin, cliPath, "watch", "--debounce", String(debounceMs)];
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
  fs.mkdirSync(logDir, { recursive: true });

  const plist = generateLaunchAgentPlist({ ...opts, homeDir });
  fs.writeFileSync(plistPath, plist, "utf8");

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
