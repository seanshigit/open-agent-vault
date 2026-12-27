import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const TELEMETRY_FILENAME = ".open-agent-vault-telemetry.jsonl";
const MAX_TELEMETRY_LINES = 2000;
const TRIM_THRESHOLD_LINES = 2400;
const MAX_UPLOAD_EVENTS_PER_BATCH = 50;
const MAX_UPLOAD_BYTES_PER_BATCH = 15_000;

/**
 * Static command/subcommand allowlist preventing positional slugs, paths, or
 * arbitrary arguments (e.g. `oav history skill codex/AGENTS.md`) from ever entering telemetry.
 */
export const SAFE_SUBCOMMANDS = {
  init: [],
  status: [],
  push: [],
  pull: [],
  watch: ["sync", "auto-capture", "rules-recompile"],
  daemon: ["install", "uninstall", "status"],
  rules: ["compile", "sync", "drift"],
  capture: [],
  history: [],
  revert: [],
  audit: [],
  token: ["create", "list", "revoke"],
  memory: ["list", "add", "delete"],
  task: ["list", "log", "add", "delete"],
  project: ["list", "push", "pull", "search", "delete", "get"],
  context: ["list", "save", "get", "share", "unshare", "delete", "export"],
  drive: ["detect", "add", "list", "remove", "push", "pull"],
  insights: [],
  mcp: ["install", "status", "uninstall"],
  doctor: [],
  hooks: ["install", "status", "uninstall", "run", "stop"],
  diff: [],
  resolve: [],
  upgrade: [],
  outline: [],
  section: [],
  note: [],
  feedback: [],
};

const VALID_MODES = new Set(["fast", "full", "noop"]);
const VALID_ERROR_CATEGORIES = new Set([
  "timeout",
  "http_401",
  "http_403",
  "http_404",
  "http_409_conflict",
  "http_422_secret",
  "http_429_rate_limit",
  "http_5xx",
  "network",
  "config",
  "usage",
  "other",
]);

export function sanitizeTelemetryCommand(rawCmd, rawSub) {
  const cmdKey = typeof rawCmd === "string" ? rawCmd.trim().toLowerCase() : "";
  if (!(cmdKey in SAFE_SUBCOMMANDS)) {
    return { cmd: "unknown", sub: undefined };
  }
  const allowedSubs = SAFE_SUBCOMMANDS[cmdKey];
  const subKey = typeof rawSub === "string" ? rawSub.trim().toLowerCase() : "";
  return {
    cmd: cmdKey,
    sub: subKey && allowedSubs.includes(subKey) ? subKey : undefined,
  };
}

export function normalizeTelemetryMode(rawMode) {
  if (rawMode === "targeted") return "fast";
  if (typeof rawMode === "string" && VALID_MODES.has(rawMode)) return rawMode;
  return undefined;
}

export function computeClientHash(
  hostname = os.hostname(),
  platform = os.platform(),
  arch = os.arch(),
) {
  return crypto
    .createHash("sha256")
    .update(`oav-client-v1:${hostname}:${platform}:${arch}`)
    .digest("hex")
    .slice(0, 12);
}

export function getTelemetryPath(homeDir = os.homedir()) {
  return path.join(homeDir, TELEMETRY_FILENAME);
}

/**
 * Parses macOS `scutil --proxy` stdout and returns an HTTP proxy URL when enabled.
 */
export function parseScutilProxy(output) {
  if (!output || typeof output !== "string") return null;
  const map = {};
  for (const line of output.split(/\r?\n/)) {
    const m = /^\s*([A-Za-z0-9_]+)\s*:\s*(.+?)\s*$/.exec(line);
    if (m) map[m[1]] = m[2];
  }
  if (map.HTTPSEnable === "1" && map.HTTPSProxy && map.HTTPSPort) {
    return `http://${map.HTTPSProxy}:${map.HTTPSPort}`;
  }
  if (map.HTTPEnable === "1" && map.HTTPProxy && map.HTTPPort) {
    return `http://${map.HTTPProxy}:${map.HTTPPort}`;
  }
  return null;
}

/**
 * Detects an explicit proxy env var or an enabled macOS system HTTP/HTTPS proxy.
 */
export function detectSystemProxyUrl(env = process.env, platform = process.platform) {
  if (env.OAV_NO_PROXY === "1") return null;
  const fromEnv =
    env.HTTPS_PROXY || env.https_proxy || env.HTTP_PROXY || env.http_proxy || "";
  if (fromEnv.trim()) return fromEnv.trim();

  if (platform === "darwin") {
    try {
      const out = execFileSync("scutil", ["--proxy"], {
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        timeout: 1500,
      });
      return parseScutilProxy(out);
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Categorizes CLI errors into privacy-safe buckets without logging paths, URLs, or payloads.
 */
export function classifyError(err) {
  const msg = String(err instanceof Error ? err.message : err || "");
  const name = err instanceof Error ? err.name : "";
  if (name === "TimeoutError" || /timed?\s*out|aborted due to timeout/i.test(msg)) return "timeout";
  if (/^401\b|unauthorized/i.test(msg)) return "http_401";
  if (/^403\b|forbidden/i.test(msg)) return "http_403";
  if (/^404\b|not found/i.test(msg)) return "http_404";
  if (/^409\b|conflict/i.test(msg)) return "http_409_conflict";
  if (/^422\b|secret patterns/i.test(msg)) return "http_422_secret";
  if (/^429\b|rate limit|too many failed/i.test(msg)) return "http_429_rate_limit";
  if (/^5\d\d\b|service unavailable|bad gateway/i.test(msg)) return "http_5xx";
  if (/ECONNREFUSED|ENOTFOUND|ECONNRESET|fetch failed|network/i.test(msg)) return "network";
  if (/Missing config/i.test(msg)) return "config";
  if (/Usage:/i.test(msg)) return "usage";
  return "other";
}

/**
 * Appends a single privacy-safe operational event to ~/.open-agent-vault-telemetry.jsonl.
 * Enforces SAFE_SUBCOMMANDS allowlist and never logs content, slugs, paths, tokens, or error messages.
 */
export function appendTelemetryEvent(event, opts = {}) {
  const env = opts.env || process.env;
  if (env.OAV_TELEMETRY === "0") return false;
  const filePath = getTelemetryPath(opts.homeDir || os.homedir());
  const maxLines = opts.maxLines ?? MAX_TELEMETRY_LINES;
  const trimThreshold = opts.trimThreshold ?? TRIM_THRESHOLD_LINES;

  const { cmd, sub } = sanitizeTelemetryCommand(event.cmd, event.sub);
  const mode = normalizeTelemetryMode(event.mode);
  const ok = Boolean(event.ok);
  const errCat =
    !ok && typeof event.errorCategory === "string" && VALID_ERROR_CATEGORIES.has(event.errorCategory)
      ? event.errorCategory
      : undefined;
  const clientHash =
    typeof event.clientHash === "string" && /^[a-f0-9]{8,16}$/.test(event.clientHash)
      ? event.clientHash
      : computeClientHash();
  const eventId =
    typeof event.eventId === "string" && /^[a-zA-Z0-9_-]{8,64}$/.test(event.eventId)
      ? event.eventId
      : crypto.randomBytes(8).toString("hex");

  const entry = {
    eventId,
    ts: event.ts || new Date().toISOString(),
    cmd,
    ...(sub ? { sub } : {}),
    durationMs: Math.min(3_600_000, Math.max(0, Math.round(Number(event.durationMs) || 0))),
    ok,
    ...(errCat ? { errorCategory: errCat } : {}),
    ...(event.httpRetries ? { httpRetries: Math.min(20, Math.max(0, Math.trunc(Number(event.httpRetries)))) } : {}),
    ...(event.proxyActive ? { proxyActive: true } : {}),
    ...(mode ? { mode } : {}),
    clientHash,
  };

  try {
    fs.appendFileSync(filePath, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    const trimBytes =
      opts.trimBytes ??
      (opts.trimThreshold !== undefined
        ? Math.max(256, trimThreshold * 60)
        : trimThreshold * 130);
    if (fs.statSync(filePath).size > trimBytes) {
      const raw = fs.readFileSync(filePath, "utf8");
      const lines = raw.split("\n").filter(Boolean);
      if (lines.length > trimThreshold) {
        const kept = lines.slice(-maxLines);
        fs.writeFileSync(filePath, `${kept.join("\n")}\n`, { mode: 0o600 });
      }
    }
    return true;
  } catch {
    return false;
  }
}

export function readTelemetryEvents(opts = {}) {
  const filePath = getTelemetryPath(opts.homeDir || os.homedir());
  const days = Number.isFinite(opts.days) && opts.days > 0 ? opts.days : 7;
  const nowMs = opts.nowMs ?? Date.now();
  const cutoffMs = nowMs - days * 86_400_000;

  if (!fs.existsSync(filePath)) return [];
  const raw = fs.readFileSync(filePath, "utf8");
  const events = [];
  for (const line of raw.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed);
      const t = Date.parse(parsed.ts);
      if (Number.isFinite(t) && t >= cutoffMs) {
        events.push(parsed);
      }
    } catch {
      // Skip malformed line
    }
  }
  return events;
}

/**
 * Opt-in incremental upload of local privacy-safe telemetry JSONL lines to POST /api/telemetry.
 * Chunks strictly <= 50 events and <= 15 KB per request and advances state.telemetryCursor.
 */
export async function uploadTelemetryBatch(cfg, apiRequest, state = {}, opts = {}) {
  const env = opts.env || process.env;
  if (env.OAV_TELEMETRY === "0") {
    return { skipped: true, accepted: 0, inserted: 0, deduplicated: 0, droppedExpired: 0 };
  }
  const homeDir = opts.homeDir || os.homedir();
  const nowMs = opts.nowMs ?? Date.now();
  const rawEvents = readTelemetryEvents({ homeDir, days: 90, nowMs });
  const cursorTs = state.telemetryCursor?.lastTs || "";
  const cursorId = state.telemetryCursor?.lastEventId || "";
  const defaultHash = computeClientHash();

  const pending = [];
  for (const raw of rawEvents) {
    const tsMs = Date.parse(raw.ts);
    if (!Number.isFinite(tsMs)) continue;
    const normTs = new Date(tsMs).toISOString();
    const { cmd, sub } = sanitizeTelemetryCommand(raw.cmd, raw.sub);
    const ok = Boolean(raw.ok);
    const durationMs = Math.min(3_600_000, Math.max(0, Math.round(Number(raw.durationMs) || 0)));
    const errorCategory =
      !ok && typeof raw.errorCategory === "string" && VALID_ERROR_CATEGORIES.has(raw.errorCategory)
        ? raw.errorCategory
        : "";
    const httpRetries = Math.min(20, Math.max(0, Math.trunc(Number(raw.httpRetries) || 0)));
    const proxyActive = Boolean(raw.proxyActive);
    const mode = normalizeTelemetryMode(raw.mode) || "";
    const clientHash =
      typeof raw.clientHash === "string" && /^[a-f0-9]{8,16}$/.test(raw.clientHash)
        ? raw.clientHash
        : defaultHash;
    const eventId =
      typeof raw.eventId === "string" && /^[a-zA-Z0-9_-]{8,64}$/.test(raw.eventId)
        ? raw.eventId
        : crypto
            .createHash("sha256")
            .update(`${clientHash}|${normTs}|${cmd}|${sub || ""}|${durationMs}|${ok ? 1 : 0}|${errorCategory}|${httpRetries}|${mode}`)
            .digest("hex")
            .slice(0, 24);

    if (cursorTs && (normTs < cursorTs || (normTs === cursorTs && eventId === cursorId))) {
      continue;
    }

    pending.push({
      eventId,
      ts: normTs,
      cmd,
      ...(sub ? { sub } : {}),
      durationMs,
      ok,
      ...(errorCategory ? { errorCategory } : {}),
      ...(httpRetries ? { httpRetries } : {}),
      ...(proxyActive ? { proxyActive } : {}),
      ...(mode ? { mode } : {}),
      clientHash,
    });
  }

  if (pending.length === 0) {
    return { skipped: false, accepted: 0, inserted: 0, deduplicated: 0, droppedExpired: 0 };
  }

  const batches = [];
  let currentBatch = [];
  let currentBytes = 16; // {"events":[]}
  for (const ev of pending) {
    const evBytes = Buffer.byteLength(JSON.stringify(ev), "utf8") + 1;
    if (
      currentBatch.length >= MAX_UPLOAD_EVENTS_PER_BATCH ||
      (currentBatch.length > 0 && currentBytes + evBytes > MAX_UPLOAD_BYTES_PER_BATCH)
    ) {
      batches.push(currentBatch);
      currentBatch = [];
      currentBytes = 16;
    }
    currentBatch.push(ev);
    currentBytes += evBytes;
  }
  if (currentBatch.length > 0) batches.push(currentBatch);

  let accepted = 0;
  let inserted = 0;
  let deduplicated = 0;
  let droppedExpired = 0;
  let lastUploaded = null;

  for (const batch of batches) {
    const res = await apiRequest(cfg, "/api/telemetry", {
      method: "POST",
      body: JSON.stringify({ events: batch }),
    });
    accepted += Number(res.accepted || 0);
    inserted += Number(res.inserted || 0);
    deduplicated += Number(res.deduplicated || 0);
    droppedExpired += Number(res.droppedExpired || 0);
    lastUploaded = batch[batch.length - 1];
  }

  if (lastUploaded) {
    state.telemetryCursor = { lastTs: lastUploaded.ts, lastEventId: lastUploaded.eventId };
  }
  return { skipped: false, accepted, inserted, deduplicated, droppedExpired };
}

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

function formatTrendBadge(trend) {
  if (!trend) return "—";
  if (trend.direction === "new") return "New";
  if (trend.direction === "flat" && trend.previous === 0) return "—";
  if (trend.direction === "flat") return "0%";
  if (trend.direction === "up") return `+${trend.deltaPct}%`;
  return `${trend.deltaPct}%`;
}

/**
 * Aggregates local CLI telemetry + live cloud Vault insights (v3 GET /api/insights or legacy v2)
 * into ranked friction & iteration signals.
 */
export function buildInsightsData({
  events = [],
  cloudInsights = null,
  remoteStatus = null,
  remoteError = "",
  auditLogs = [],
  localDrift = null,
  drivesCount = 0,
  daemonInstalled = false,
  daemonRunning = undefined,
  daemonErrLogLines = 0,
  days = 7,
  generatedAt = new Date().toISOString(),
} = {}) {
  const useCloudTelemetry = Boolean(cloudInsights?.telemetry?.hasData);
  const telemetrySource = useCloudTelemetry ? "cloud" : "local";

  let totalRuns;
  let okRuns;
  let failedRuns;
  let successRate;
  let totalRetries;
  let watchSyncFastPathRate = null;
  let commands;
  let errorCounts;

  if (useCloudTelemetry) {
    const ct = cloudInsights.telemetry;
    totalRuns = ct.totalRuns;
    okRuns = ct.okRuns;
    failedRuns = ct.failedRuns;
    successRate = ct.successRate;
    totalRetries = ct.totalRetries;
    watchSyncFastPathRate = ct.watchSyncFastPathRate ?? null;
    commands = ct.commands || [];
    errorCounts = ct.errorCounts || {};
  } else {
    totalRuns = events.length;
    okRuns = events.filter((e) => e.ok).length;
    failedRuns = totalRuns - okRuns;
    successRate = totalRuns > 0 ? Number(((okRuns / totalRuns) * 100).toFixed(1)) : 100;
    totalRetries = events.reduce((acc, e) => acc + (Number(e.httpRetries) || 0), 0);

    const byCommandMap = new Map();
    errorCounts = {};
    let wsFastNoop = 0;
    let wsTagged = 0;
    for (const e of events) {
      const key = e.sub ? `${e.cmd} ${e.sub}` : e.cmd;
      if (!byCommandMap.has(key)) {
        byCommandMap.set(key, { command: key, runs: 0, ok: 0, failed: 0, durations: [] });
      }
      const row = byCommandMap.get(key);
      row.runs += 1;
      if (e.ok) row.ok += 1;
      else row.failed += 1;
      row.durations.push(Number(e.durationMs) || 0);
      if (!e.ok && e.errorCategory) {
        errorCounts[e.errorCategory] = (errorCounts[e.errorCategory] || 0) + 1;
      }
      if (key === "watch sync") {
        const m = normalizeTelemetryMode(e.mode);
        if (m) {
          wsTagged += 1;
          if (m === "fast" || m === "noop") wsFastNoop += 1;
        }
      }
    }
    if (wsTagged > 0) {
      watchSyncFastPathRate = Number(((wsFastNoop / wsTagged) * 100).toFixed(1));
    }

    commands = Array.from(byCommandMap.values())
      .map((r) => {
        const sorted = [...r.durations].sort((a, b) => a - b);
        return {
          command: r.command,
          runs: r.runs,
          ok: r.ok,
          failed: r.failed,
          p50Ms: percentile(sorted, 50),
          p95Ms: percentile(sorted, 95),
        };
      })
      .sort((a, b) => b.runs - a.runs || b.p95Ms - a.p95Ms || a.command.localeCompare(b.command));
  }

  const actors = {};
  const actions = {};
  if (cloudInsights) {
    for (const a of cloudInsights.topActors || []) actors[a.actor] = a.count;
    for (const a of cloudInsights.topActions || []) actions[a.action] = a.count;
  } else {
    for (const l of auditLogs || []) {
      const actor = l.actor || "unknown";
      const action = l.action || "unknown";
      actors[actor] = (actors[actor] || 0) + 1;
      actions[action] = (actions[action] || 0) + 1;
    }
  }

  const frictionMap = new Map();
  const sevRank = { high: 0, medium: 1, low: 2 };
  const addFriction = (f) => {
    const prev = frictionMap.get(f.code);
    if (!prev || sevRank[f.severity] < sevRank[prev.severity]) {
      frictionMap.set(f.code, f);
    }
  };

  if (cloudInsights?.frictions) {
    for (const f of cloudInsights.frictions) addFriction(f);
  }

  if (totalRuns >= 3 && (failedRuns >= 3 || failedRuns / totalRuns >= 0.15)) {
    addFriction({
      severity: "high",
      code: "HIGH_FAILURE_RATE",
      evidence: `${failedRuns}/${totalRuns} CLI runs failed (${(100 - successRate).toFixed(1)}% failure rate).`,
      recommendation: "Run `oav doctor` to diagnose connectivity, auth scope, or configuration errors.",
    });
  }

  const netErrs = (errorCounts.timeout || 0) + (errorCounts.network || 0);
  if (netErrs > 0 || totalRetries >= 3) {
    addFriction({
      severity: "high",
      code: "NETWORK_OR_PROXY_FRICTION",
      evidence: `${netErrs} timeout/network error(s) and ${totalRetries} HTTP retry(s) in the last ${days}d.`,
      recommendation: "Verify macOS system proxy auto-detection via `oav doctor` or bind a custom Cloudflare domain.",
    });
  }

  if ((errorCounts.http_429_rate_limit || 0) >= 3) {
    addFriction({
      severity: "high",
      code: "AUTH_RATE_LIMIT_SPIKE",
      evidence: `${errorCounts.http_429_rate_limit} rate-limit lockout/429 event(s) detected in the last ${days}d.`,
      recommendation: "Verify active CLI/daemon tokens (`oav doctor`) and inspect `/api/audit`.",
    });
  }

  if ((errorCounts.http_422_secret || 0) > 0) {
    addFriction({
      severity: "medium",
      code: "SECRET_GUARD_FRICTION",
      evidence: `${errorCounts.http_422_secret} push/save blocked by secret scanner (HTTP 422).`,
      recommendation: "Remove raw tokens/keys or enable E2EE (`oav push --e2ee`).",
    });
  }

  if ((errorCounts.http_409_conflict || 0) > 0) {
    addFriction({
      severity: "medium",
      code: "SYNC_CONFLICT_FRICTION",
      evidence: `${errorCounts.http_409_conflict} optimistic-concurrency conflict(s) (HTTP 409).`,
      recommendation:
        "Inspect with `oav diff` and resolve safely via `oav resolve <kind> <slug> --keep merge`.",
    });
  }

  const slowCmds = commands
    .filter((c) => c.p95Ms >= 2000)
    .sort((a, b) => b.p95Ms - a.p95Ms || a.command.localeCompare(b.command));
  if (slowCmds.length > 0) {
    addFriction({
      severity: "medium",
      code: "SLOW_HOTPATH",
      evidence: slowCmds.map((c) => `${c.command} (p95=${c.p95Ms}ms)`).join(", "),
      recommendation: "Use v3 targeted `oav watch` fast-path and check latency via `oav doctor`.",
    });
  }

  if (daemonInstalled && daemonRunning === false) {
    addFriction({
      severity: "high",
      code: "DAEMON_NOT_RUNNING",
      evidence: `Background LaunchAgent is installed but not running${daemonErrLogLines > 0 ? ` (${daemonErrLogLines} error log line(s) in watch.err.log)` : ""}.`,
      recommendation: "Inspect ~/.open-agent-vault-logs/watch.err.log and restart via `oav daemon install`.",
    });
  }

  if (localDrift && (localDrift.dirty > 0 || localDrift.localOnly > 0) && !daemonInstalled) {
    addFriction({
      severity: "medium",
      code: "LOCAL_DRIFT_WITHOUT_DAEMON",
      evidence: `${localDrift.dirty} modified + ${localDrift.localOnly} local-only assets unsynced while background daemon is not installed.`,
      recommendation: "Run `oav push` and consider `oav daemon install` so local edits sync automatically with 3s debounce.",
    });
  }

  const manualSyncs = commands
    .filter((c) => c.command === "push" || c.command === "drive push")
    .reduce((acc, c) => acc + c.runs, 0);
  if (manualSyncs >= 5 && !daemonInstalled) {
    addFriction({
      severity: "low",
      code: "MANUAL_SYNC_REPETITION",
      evidence: `${manualSyncs} manual push/drive-push runs in ${days}d without background daemon.`,
      recommendation: "Automate routine sync via `oav daemon install` or `--auto-mirror`.",
    });
  }

  const counts = cloudInsights?.inventory || remoteStatus?.counts || null;
  const totalItems = counts
    ? Number(counts.items ?? (Number(counts.skills || 0) + Number(counts.rules || 0) + Number(counts.knowledge || 0)))
    : 0;

  if (!cloudInsights && counts && totalItems > 0) {
    const unused = [];
    if (Number(counts.projects || 0) === 0) unused.push("projects");
    if (Number(counts.contexts || 0) === 0) unused.push("contexts");
    const mcpCalls = Object.entries(actions)
      .filter(([k]) => k.startsWith("mcp."))
      .reduce((a, [, v]) => a + v, 0);
    if (mcpCalls === 0) unused.push("mcp-writes");
    if (unused.length > 0) {
      addFriction({
        severity: "low",
        code: "UNDERUSED_CAPABILITIES",
        evidence: `Cloud vault has ${totalItems} items, but 0 recorded activity in: ${unused.join(", ")}.`,
        recommendation: "Connect `/mcp` via `oav mcp install --client all` or try `oav project push` / `oav context save`.",
      });
    }
  }

  const frictions = Array.from(frictionMap.values()).sort(
    (a, b) => sevRank[a.severity] - sevRank[b.severity] || a.code.localeCompare(b.code),
  );

  return {
    generatedAt: cloudInsights?.generatedAt || generatedAt,
    windowDays: cloudInsights?.windowDays || days,
    telemetrySource,
    cli: {
      totalRuns,
      okRuns,
      failedRuns,
      successRate,
      totalRetries,
      watchSyncFastPathRate,
      commands,
      errorCounts,
    },
    cloud: {
      connected: Boolean(cloudInsights || remoteStatus),
      ...(remoteError ? { error: remoteError } : {}),
      counts: counts ? { ...counts, items: totalItems } : null,
      recentSyncEvents: (cloudInsights?.recentSyncs || remoteStatus?.recentSyncs || []).slice(0, 5),
      auditSampleSize: cloudInsights
        ? Object.values(actions).reduce((a, v) => a + v, 0)
        : (auditLogs || []).length,
      actors,
      actions,
      ...(cloudInsights
        ? {
            principal: cloudInsights.principal,
            trends: cloudInsights.trends,
            adoptionFunnel: cloudInsights.adoptionFunnel,
            mcpBreakdown: cloudInsights.mcpBreakdown,
            ...(cloudInsights.governance ? { governance: cloudInsights.governance } : {}),
          }
        : {}),
    },
    ...(cloudInsights?.governance ? { governance: cloudInsights.governance } : {}),
    local: {
      drift: localDrift,
      drivesCount,
      daemonInstalled,
      daemonRunning: daemonRunning === undefined ? daemonInstalled : Boolean(daemonRunning),
      daemonErrLogLines: Number(daemonErrLogLines) || 0,
    },
    frictions,
    signals: frictions,
  };
}

export function formatInsightsMarkdown(report) {
  const lines = [
    `# Open Agent Vault — Real-Usage Insights (${report.windowDays}d)`,
    `Generated: ${report.generatedAt}`,
    "",
    "## 1. CLI Usage & Latency",
    `- Total runs (${report.telemetrySource || "local"}): **${report.cli.totalRuns}** (success rate **${report.cli.successRate}%**, retries **${report.cli.totalRetries}**${report.cli.watchSyncFastPathRate !== null && report.cli.watchSyncFastPathRate !== undefined ? `, watch fast-path **${report.cli.watchSyncFastPathRate}%**` : ""})`,
  ];

  if (report.cli.commands.length > 0) {
    lines.push("", "| Command | Runs | OK | Failed | p50 (ms) | p95 (ms) |", "|---|---:|---:|---:|---:|---:|");
    for (const c of report.cli.commands.slice(0, 12)) {
      lines.push(`| \`oav ${c.command}\` | ${c.runs} | ${c.ok} | ${c.failed} | ${c.p50Ms} | ${c.p95Ms} |`);
    }
  } else {
    lines.push("- No CLI telemetry events recorded in this window yet.");
  }

  const errEntries = Object.entries(report.cli.errorCounts || {});
  if (errEntries.length > 0) {
    lines.push("", "### Error Categories");
    for (const [k, v] of errEntries.sort((a, b) => b[1] - a[1])) {
      lines.push(`- \`${k}\`: ${v}`);
    }
  }

  lines.push("", "## 2. Cloud Vault & Local State");
  if (report.cloud.connected && report.cloud.counts) {
    const c = report.cloud.counts;
    lines.push(
      `- Cloud inventory: **${c.items ?? 0}** items (${c.skills ?? 0} skills, ${c.rules ?? 0} rules, ${c.knowledge ?? 0} knowledge), **${c.projects ?? 0}** projects, **${c.contexts ?? 0}** contexts, **${c.memories ?? 0}** memories, **${c.tasks ?? 0}** tasks`,
    );
    if (report.cloud.trends) {
      const t = report.cloud.trends;
      lines.push(
        `- Period trends (${report.windowDays}d WoW): syncs **${t.syncEvents.current}** (${formatTrendBadge(t.syncEvents)}), item writes **${t.itemWrites.current}** (${formatTrendBadge(t.itemWrites)}), MCP calls **${t.mcpCalls.current}** (${formatTrendBadge(t.mcpCalls)}), context writes **${t.contextWrites.current}** (${formatTrendBadge(t.contextWrites)})`,
      );
    }
    if (report.cloud.mcpBreakdown) {
      const m = report.cloud.mcpBreakdown.current;
      lines.push(`- MCP activity (${report.windowDays}d): **${m.total}** total (**${m.reads}** read, **${m.writes}** write, **${m.errors}** errors)`);
    }
    if (report.cloud.adoptionFunnel?.length) {
      const adopted = report.cloud.adoptionFunnel.filter((s) => s.adopted).length;
      lines.push("", `### 5-Capability Adoption Funnel (${adopted}/5 Adopted)`, "| Capability | Adopted | Lifetime | Recent | Previous |", "|---|:---:|---:|---:|---:|");
      for (const s of report.cloud.adoptionFunnel) {
        lines.push(`| \`${s.capability}\` | ${s.adopted ? "yes" : "no"} | ${s.totalCount} | ${s.recentActivityCount} | ${s.previousActivityCount} |`);
      }
    }
    const gov = report.cloud.governance || report.governance;
    if (gov) {
      const m = gov.memoriesByStatus || { active: 0, pending_verification: 0, outdated: 0, archived: 0 };
      const c = gov.contextsByStatus || { active: 0, pending_verification: 0, outdated: 0, archived: 0 };
      const fb = gov.feedback || { totalUsed: 0, totalRejected: 0, adoptionRate: null };
      const rateStr =
        fb.adoptionRate !== null && fb.adoptionRate !== undefined && Number.isFinite(Number(fb.adoptionRate))
          ? `${fb.adoptionRate}%`
          : "—";
      lines.push(
        "",
        "### Memory & Context Governance",
        `- Memories: **${m.active ?? 0}** active, **${m.pending_verification ?? 0}** pending_verification, **${m.outdated ?? 0}** outdated, **${m.archived ?? 0}** archived`,
        `- Contexts: **${c.active ?? 0}** active, **${c.pending_verification ?? 0}** pending_verification, **${c.outdated ?? 0}** outdated, **${c.archived ?? 0}** archived`,
        `- Recall feedback: **${fb.totalUsed ?? 0}** used, **${fb.totalRejected ?? 0}** rejected (adoption rate **${rateStr}**)`,
      );
    }
    const actorStr = Object.entries(report.cloud.actors || {})
      .map(([k, v]) => `${k}=${v}`)
      .join(", ");
    if (actorStr) lines.push(`- Audit actors (last ${report.cloud.auditSampleSize}): ${actorStr}`);
    if (report.cloud.recentSyncEvents?.length) {
      const latest = report.cloud.recentSyncEvents[0];
      lines.push(`- Latest sync event: \`${latest.action}\` from \`${latest.device}\` (${latest.summary}, ${latest.createdAt})`);
    }
  } else {
    lines.push(`- Cloud status: unavailable (${report.cloud.error || "offline or unconfigured"}).`);
  }

  if (report.local.drift) {
    const d = report.local.drift;
    lines.push(
      `- Local drift: **${d.synced}** synced, **${d.dirty}** modified, **${d.localOnly}** local-only (drives configured: **${report.local.drivesCount}**, daemon installed: **${report.local.daemonInstalled ? "yes" : "no"}**)`,
    );
  }

  lines.push("", "## 3. Real-World Friction & Optimization Signals");
  if (report.frictions.length === 0) {
    lines.push("- All healthy — no high-priority friction detected in this window.");
  } else {
    for (const f of report.frictions) {
      lines.push(`- **[${f.severity.toUpperCase()}] \`${f.code}\`**: ${f.evidence}`);
      lines.push(`  - Action: ${f.recommendation}`);
    }
  }

  return `${lines.join("\n")}\n`;
}
