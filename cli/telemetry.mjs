import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const TELEMETRY_FILENAME = ".open-agent-vault-telemetry.jsonl";
const MAX_TELEMETRY_LINES = 2000;
const TRIM_THRESHOLD_LINES = 2400;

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
  if (/^429\b|rate limit/i.test(msg)) return "http_429_rate_limit";
  if (/^5\d\d\b|service unavailable|bad gateway/i.test(msg)) return "http_5xx";
  if (/ECONNREFUSED|ENOTFOUND|ECONNRESET|fetch failed|network/i.test(msg)) return "network";
  if (/Missing config/i.test(msg)) return "config";
  if (/Usage:/i.test(msg)) return "usage";
  return "other";
}

/**
 * Appends a single privacy-safe operational event to ~/.open-agent-vault-telemetry.jsonl.
 * Never logs content, slugs, file paths, tokens, or raw error messages.
 */
export function appendTelemetryEvent(event, opts = {}) {
  const env = opts.env || process.env;
  if (env.OAV_TELEMETRY === "0") return false;
  const filePath = getTelemetryPath(opts.homeDir || os.homedir());
  const maxLines = opts.maxLines ?? MAX_TELEMETRY_LINES;
  const trimThreshold = opts.trimThreshold ?? TRIM_THRESHOLD_LINES;

  const entry = {
    ts: event.ts || new Date().toISOString(),
    cmd: String(event.cmd || "unknown"),
    ...(event.sub ? { sub: String(event.sub) } : {}),
    durationMs: Math.max(0, Math.round(Number(event.durationMs) || 0)),
    ok: Boolean(event.ok),
    ...(event.errorCategory ? { errorCategory: String(event.errorCategory) } : {}),
    ...(event.httpRetries ? { httpRetries: Number(event.httpRetries) } : {}),
    ...(event.proxyActive ? { proxyActive: true } : {}),
  };

  try {
    fs.appendFileSync(filePath, `${JSON.stringify(entry)}\n`, { mode: 0o600 });
    const trimBytes =
      opts.trimBytes ??
      (opts.trimThreshold !== undefined
        ? Math.max(256, trimThreshold * 60)
        : trimThreshold * 110);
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

function percentile(sorted, p) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

/**
 * Aggregates local CLI telemetry + live cloud Vault usage into ranked friction & iteration signals.
 */
export function buildInsightsData({
  events = [],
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
  const totalRuns = events.length;
  const okRuns = events.filter((e) => e.ok).length;
  const failedRuns = totalRuns - okRuns;
  const successRate = totalRuns > 0 ? Number(((okRuns / totalRuns) * 100).toFixed(1)) : 100;
  const totalRetries = events.reduce((acc, e) => acc + (Number(e.httpRetries) || 0), 0);

  const byCommandMap = new Map();
  const errorCounts = {};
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
  }

  const commands = Array.from(byCommandMap.values())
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
    .sort((a, b) => b.runs - a.runs);

  const actors = {};
  const actions = {};
  for (const l of auditLogs || []) {
    const actor = l.actor || "unknown";
    const action = l.action || "unknown";
    actors[actor] = (actors[actor] || 0) + 1;
    actions[action] = (actions[action] || 0) + 1;
  }

  const frictions = [];

  if (totalRuns >= 3 && (failedRuns >= 3 || failedRuns / totalRuns >= 0.15)) {
    frictions.push({
      severity: "high",
      code: "HIGH_FAILURE_RATE",
      evidence: `${failedRuns}/${totalRuns} CLI runs failed (${(100 - successRate).toFixed(1)}% failure rate).`,
      recommendation: "Inspect top error categories below and turn the highest-frequency failure into a regression test + fix.",
    });
  }

  const netErrs = (errorCounts.timeout || 0) + (errorCounts.network || 0);
  if (netErrs > 0 || totalRetries >= 3) {
    frictions.push({
      severity: "high",
      code: "NETWORK_OR_PROXY_FRICTION",
      evidence: `${netErrs} timeout/network error(s) and ${totalRetries} HTTP retry(s) in the last ${days}d.`,
      recommendation: "Verify macOS system proxy auto-detection or bind a custom Cloudflare domain to bypass *.workers.dev latency/blocking.",
    });
  }

  if ((errorCounts.http_422_secret || 0) > 0) {
    frictions.push({
      severity: "medium",
      code: "SECRET_GUARD_FRICTION",
      evidence: `${errorCounts.http_422_secret} push/save blocked by secret scanner (HTTP 422).`,
      recommendation: "Audit whether hits are real credentials or false positives (add targeted allowlist/redaction ergonomics if false positive).",
    });
  }

  if ((errorCounts.http_409_conflict || 0) > 0) {
    frictions.push({
      severity: "medium",
      code: "SYNC_CONFLICT_FRICTION",
      evidence: `${errorCounts.http_409_conflict} optimistic-concurrency conflict(s) (HTTP 409).`,
      recommendation: "Enable `oav daemon install` or add auto-pull-merge workflow before editing shared rules/skills across machines.",
    });
  }

  const slowCmds = commands.filter((c) => c.p95Ms >= 2000);
  if (slowCmds.length > 0) {
    frictions.push({
      severity: "medium",
      code: "SLOW_HOTPATH",
      evidence: slowCmds.map((c) => `${c.command} (p95=${c.p95Ms}ms)`).join(", "),
      recommendation: "Profile the slow command path with the frozen benchmark harness and eliminate serial HTTP/D1/R2 round-trips.",
    });
  }

  if (daemonInstalled && daemonRunning === false) {
    frictions.push({
      severity: "high",
      code: "DAEMON_NOT_RUNNING",
      evidence: `Background LaunchAgent is installed but not running${daemonErrLogLines > 0 ? ` (${daemonErrLogLines} error log line(s) in watch.err.log)` : ""}.`,
      recommendation: "Inspect ~/.open-agent-vault-logs/watch.err.log and restart via `oav daemon install`.",
    });
  }

  if (localDrift && (localDrift.dirty > 0 || localDrift.localOnly > 0) && !daemonInstalled) {
    frictions.push({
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
    frictions.push({
      severity: "low",
      code: "MANUAL_SYNC_REPETITION",
      evidence: `${manualSyncs} manual push/drive-push runs in ${days}d without background daemon.`,
      recommendation: "Automate routine sync via `oav daemon install` or a post-push drive mirror hook.",
    });
  }

  const counts = remoteStatus?.counts || null;
  const totalItems = counts
    ? Number(counts.items ?? (Number(counts.skills || 0) + Number(counts.rules || 0) + Number(counts.knowledge || 0)))
    : 0;
  if (counts && totalItems > 0) {
    const unused = [];
    if (Number(counts.projects || 0) === 0) unused.push("projects");
    if (Number(counts.contexts || 0) === 0) unused.push("contexts");
    const mcpCalls = Object.entries(actions)
      .filter(([k]) => k.startsWith("mcp."))
      .reduce((a, [, v]) => a + v, 0);
    if (mcpCalls === 0) unused.push("mcp-writes");
    if (unused.length > 0) {
      frictions.push({
        severity: "low",
        code: "UNDERUSED_CAPABILITIES",
        evidence: `Cloud vault has ${totalItems} items, but 0 recorded activity in: ${unused.join(", ")}.`,
        recommendation: "Connect `/mcp` to Codex/Claude/Antigravity or try `oav project push` / `oav capture` on a real active repo to surface real UX friction.",
      });
    }
  }

  return {
    generatedAt,
    windowDays: days,
    cli: {
      totalRuns,
      okRuns,
      failedRuns,
      successRate,
      totalRetries,
      commands,
      errorCounts,
    },
    cloud: {
      connected: Boolean(remoteStatus),
      ...(remoteError ? { error: remoteError } : {}),
      counts: counts ? { ...counts, items: totalItems } : null,
      recentSyncEvents: (remoteStatus?.recentSyncs || []).slice(0, 5),
      auditSampleSize: (auditLogs || []).length,
      actors,
      actions,
    },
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
    `- Total runs: **${report.cli.totalRuns}** (success rate **${report.cli.successRate}%**, retries **${report.cli.totalRetries}**)`,
  ];

  if (report.cli.commands.length > 0) {
    lines.push("", "| Command | Runs | OK | Failed | p50 (ms) | p95 (ms) |", "|---|---:|---:|---:|---:|---:|");
    for (const c of report.cli.commands.slice(0, 12)) {
      lines.push(`| \`oav ${c.command}\` | ${c.runs} | ${c.ok} | ${c.failed} | ${c.p50Ms} | ${c.p95Ms} |`);
    }
  } else {
    lines.push("- No local CLI telemetry events recorded in this window yet.");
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
