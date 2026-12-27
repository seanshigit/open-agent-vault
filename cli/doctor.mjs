import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { checkCompiledRulesDrift } from "./adapters.mjs";
import { inspectMcpClients } from "./mcp-installer.mjs";
import { classifyError, detectSystemProxyUrl } from "./telemetry.mjs";
import { getDaemonStatus } from "./watch.mjs";

export function redactProxyUrl(rawProxy) {
  if (!rawProxy || typeof rawProxy !== "string") return "";
  try {
    const u = new URL(rawProxy);
    if (u.username || u.password) {
      u.username = "***";
      u.password = "";
    }
    return u.toString().replace(/\/+$/, "");
  } catch {
    return rawProxy.replace(/\/\/[^/@]+@/, "//***@");
  }
}

function expandHome(p, homeDir = os.homedir()) {
  if (p.startsWith("~/")) return path.join(homeDir, p.slice(2));
  return path.resolve(p);
}

function probeBinary(bin, args = ["--version"]) {
  try {
    execFileSync(bin, args, { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 1500 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Runs 8 deterministic end-to-end diagnostic checks (< 3s) without ever emitting tokens or passwords.
 */
export async function runDoctorChecks(deps = {}) {
  const homeDir = deps.homeDir || os.homedir();
  const cwd = deps.cwd || process.cwd();
  const env = deps.env || process.env;
  const platform = deps.platform || process.platform;
  const configPath = deps.configPath || path.join(homeDir, ".open-agent-vault.json");
  const fetchFn = deps.fetch || globalThis.fetch;
  const checks = [];

  // 1. Local config & POSIX 0600 permissions (critical)
  let cfg = null;
  if (!fs.existsSync(configPath)) {
    checks.push({
      id: "config",
      critical: true,
      status: "FAIL",
      summary: `Config file not found at ${configPath}`,
      remediation: "Run `oav init --url https://<worker>.workers.dev --token <token>`",
    });
  } else {
    try {
      const parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
      if (!parsed || typeof parsed !== "object" || !parsed.url || !parsed.token) {
        checks.push({
          id: "config",
          critical: true,
          status: "FAIL",
          summary: "Config missing required 'url' or 'token' field",
          remediation: "Re-run `oav init --url <worker-url> --token <token>`",
        });
      } else {
        cfg = parsed;
        let loosePerms = false;
        if (platform !== "win32") {
          try {
            const mode = fs.statSync(configPath).mode;
            loosePerms = (mode & 0o077) !== 0;
          } catch {
            loosePerms = false;
          }
        }
        checks.push({
          id: "config",
          critical: true,
          status: loosePerms ? "WARN" : "PASS",
          summary: loosePerms
            ? `Valid config found, but permissions are group/world-readable (${configPath})`
            : `Valid config found with strict permissions (${configPath})`,
          ...(loosePerms ? { remediation: `chmod 600 ${configPath}` } : {}),
        });
      }
    } catch {
      checks.push({
        id: "config",
        critical: true,
        status: "FAIL",
        summary: `Invalid JSON in ${configPath}`,
        remediation: "Fix JSON syntax or re-run `oav init`",
      });
    }
  }

  // 2. Proxy detection & live Worker /api/health (critical)
  const rawProxy = deps.proxyUrl !== undefined ? deps.proxyUrl : detectSystemProxyUrl(env, platform);
  const safeProxy = rawProxy ? redactProxyUrl(rawProxy) : "none";
  const nodeEnvProxy = env.NODE_USE_ENV_PROXY === "1";

  if (!cfg) {
    checks.push({
      id: "network_proxy",
      critical: true,
      status: "FAIL",
      summary: `Skipped health probe (config invalid); proxy=${safeProxy}, NODE_USE_ENV_PROXY=${nodeEnvProxy ? "1" : "0"}`,
      remediation: "Configure Vault first with `oav init`",
    });
  } else {
    const baseUrl = String(cfg.url).replace(/\/+$/, "");
    const t0 = performance.now();
    try {
      const res = await fetchFn(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(5000) });
      const rttMs = Math.round(performance.now() - t0);
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        checks.push({
          id: "network_proxy",
          critical: true,
          status: "FAIL",
          summary: `GET /api/health returned HTTP ${res.status} (${rttMs}ms, proxy=${safeProxy})`,
          remediation: "Verify Worker URL, proxy settings, or set OAV_NO_PROXY=1",
        });
      } else if (data.authConfigured !== true) {
        checks.push({
          id: "network_proxy",
          critical: true,
          status: "FAIL",
          summary: `Worker reachable (${rttMs}ms, proxy=${safeProxy}), but VAULT_API_KEY secret is NOT configured`,
          remediation: "Run `npx wrangler secret put VAULT_API_KEY`",
        });
      } else {
        checks.push({
          id: "network_proxy",
          critical: true,
          status: "PASS",
          summary: `Worker healthy (${rttMs}ms, service=${data.service || "open-agent-vault"}, proxy=${safeProxy}, NODE_USE_ENV_PROXY=${nodeEnvProxy ? "1" : "0"})`,
        });
      }
    } catch (err) {
      const cat = classifyError(err);
      checks.push({
        id: "network_proxy",
        critical: true,
        status: "FAIL",
        summary: `Failed to reach /api/health (${cat}, proxy=${safeProxy})`,
        remediation: "Check network/proxy connectivity or try OAV_NO_PROXY=1",
      });
    }
  }

  // 3. Authenticated /api/summary & principal scopes (critical)
  let authOk = false;
  if (!cfg) {
    checks.push({
      id: "auth_scope",
      critical: true,
      status: "FAIL",
      summary: "Skipped auth check (config invalid)",
      remediation: "Run `oav init`",
    });
  } else {
    const baseUrl = String(cfg.url).replace(/\/+$/, "");
    try {
      const res = await fetchFn(`${baseUrl}/api/summary`, {
        headers: { Authorization: `Bearer ${cfg.token}` },
        signal: AbortSignal.timeout(5000),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        authOk = true;
        const p = data.principal;
        const scopeInfo = p
          ? `actor=${p.actor}, scopes=[${(p.scopes || []).join(",")}]`
          : "authenticated (legacy server without principal metadata)";
        checks.push({
          id: "auth_scope",
          critical: true,
          status: "PASS",
          summary: `Authenticated successfully (${scopeInfo})`,
        });
      } else {
        const retryAfter = res.headers?.get?.("retry-after");
        const hint =
          res.status === 429
            ? `Rate limited${retryAfter ? ` (Retry-After=${retryAfter}s)` : ""}; wait before retrying`
            : res.status === 401
              ? "Verify or rotate token via `oav init`"
              : res.status === 403
                ? "Token lacks 'read' scope for /api/summary"
                : `Check Worker logs (HTTP ${res.status})`;
        checks.push({
          id: "auth_scope",
          critical: true,
          status: "FAIL",
          summary: `GET /api/summary failed with HTTP ${res.status}`,
          remediation: hint,
        });
      }
    } catch (err) {
      checks.push({
        id: "auth_scope",
        critical: true,
        status: "FAIL",
        summary: `Auth probe failed (${classifyError(err)})`,
        remediation: "Verify network connectivity and Worker deployment",
      });
    }
  }

  // 4. Local vs Cloud inventory drift + E2EE sanity (non-critical)
  if (!cfg || !authOk) {
    checks.push({
      id: "inventory_drift",
      critical: false,
      status: "SKIP",
      summary: "Skipped drift check (cloud auth unavailable)",
    });
  } else {
    try {
      const local = deps.discoverLocalAssets ? deps.discoverLocalAssets(cfg) : [];
      const baseUrl = String(cfg.url).replace(/\/+$/, "");
      const res = await fetchFn(`${baseUrl}/api/items?limit=500&compact=1`, {
        headers: { Authorization: `Bearer ${cfg.token}` },
        signal: AbortSignal.timeout(5000),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        checks.push({
          id: "inventory_drift",
          critical: false,
          status: "WARN",
          summary: `Could not fetch remote items (HTTP ${res.status})`,
          remediation: "Check token read permissions",
        });
      } else {
        const remoteMap = new Map((data.items || []).map((r) => [`${r.kind}:${r.slug}`, r.sha256]));
        let synced = 0;
        let dirty = 0;
        let localOnly = 0;
        for (const a of local) {
          const rSha = remoteMap.get(`${a.kind}:${a.slug}`);
          if (!rSha) localOnly += 1;
          else if (rSha !== a.sha256) dirty += 1;
          else synced += 1;
        }
        const e2eeNote = cfg.e2ee && !env.OAV_E2EE_PASSPHRASE ? " (e2ee enabled; set OAV_E2EE_PASSPHRASE for headless watch)" : "";
        const hasDrift = dirty > 0 || localOnly > 0;
        checks.push({
          id: "inventory_drift",
          critical: false,
          status: hasDrift ? "WARN" : "PASS",
          summary: `Local=${local.length}, synced=${synced}, dirty=${dirty}, localOnly=${localOnly}${e2eeNote}`,
          ...(hasDrift ? { remediation: "Run `oav push` to sync local changes" } : {}),
        });
      }
    } catch (err) {
      checks.push({
        id: "inventory_drift",
        critical: false,
        status: "WARN",
        summary: `Drift check error (${classifyError(err)})`,
      });
    }
  }

  // 5. Daemon health (non-critical)
  if (platform !== "darwin" && deps.launchctlOutput === undefined) {
    checks.push({
      id: "daemon",
      critical: false,
      status: "SKIP",
      summary: `LaunchAgent daemon check skipped on ${platform}`,
    });
  } else {
    const st = getDaemonStatus({
      homeDir,
      launchctlOutput: deps.launchctlOutput,
      skipLaunchctl: deps.skipLaunchctl,
    });
    if (!st.installed) {
      checks.push({
        id: "daemon",
        critical: false,
        status: "WARN",
        summary: "Background LaunchAgent is not installed",
        remediation: "Run `oav daemon install` for automatic background sync",
      });
    } else if (!st.running) {
      checks.push({
        id: "daemon",
        critical: false,
        status: "WARN",
        summary: `LaunchAgent installed but stopped (errLogLines=${st.errLogLines})`,
        remediation: "Inspect ~/.open-agent-vault-logs/watch.err.log and run `oav daemon install`",
      });
    } else if (st.errLogLines > 0) {
      checks.push({
        id: "daemon",
        critical: false,
        status: "WARN",
        summary: `LaunchAgent running (pid=${st.pid}) with ${st.errLogLines} error log line(s)`,
        remediation: "Inspect ~/.open-agent-vault-logs/watch.err.log",
      });
    } else {
      checks.push({
        id: "daemon",
        critical: false,
        status: "PASS",
        summary: `LaunchAgent running (pid=${st.pid}, 0 error lines)`,
      });
    }
  }

  // 6. Configured drives (non-critical)
  const drives = Array.isArray(cfg?.drives) ? cfg.drives : [];
  if (drives.length === 0) {
    checks.push({
      id: "drives",
      critical: false,
      status: "PASS",
      summary: "No external cloud drives configured (optional)",
      remediation: "Run `oav drive detect` to add iCloud/WebDAV/rclone mirroring",
    });
  } else {
    const issues = [];
    for (const d of drives) {
      if (d.driver === "local") {
        const abs = expandHome(d.path || "", homeDir);
        const checkTarget = fs.existsSync(abs) ? abs : path.dirname(abs);
        try {
          fs.accessSync(checkTarget, fs.constants.W_OK);
        } catch {
          issues.push(`${d.name}: local path not writable (${abs})`);
        }
      } else if (d.driver === "webdav") {
        try {
          const u = new URL(d.url || "");
          if (u.protocol !== "https:" && u.protocol !== "http:") issues.push(`${d.name}: invalid webdav URL`);
        } catch {
          issues.push(`${d.name}: invalid webdav URL`);
        }
      } else {
        const bin = d.bin || (d.driver === "rclone" ? "rclone" : d.driver === "aliyunpan" ? "aliyunpan" : "BaiduPCS-Go");
        const okBin = deps.probeBinary ? deps.probeBinary(bin) : probeBinary(bin);
        if (!okBin) issues.push(`${d.name}: CLI binary '${bin}' not found in PATH`);
      }
    }
    checks.push({
      id: "drives",
      critical: false,
      status: issues.length > 0 ? "WARN" : "PASS",
      summary:
        issues.length > 0
          ? `${drives.length} drive(s) configured; issues: ${issues.join("; ")}`
          : `${drives.length} drive(s) verified healthy`,
      ...(issues.length > 0 ? { remediation: "Check drive mount/CLI PATH or run `oav drive detect`" } : {}),
    });
  }

  // 7. MCP client installation status (non-critical)
  const mcpRows = inspectMcpClients(cfg, { homeDir });
  const configuredMcp = mcpRows.filter((r) => r.configured);
  const erroredMcp = mcpRows.filter((r) => Boolean(r.error));
  const mismatched = configuredMcp.filter((r) => cfg?.url && !r.urlMatches);
  if (erroredMcp.length > 0) {
    checks.push({
      id: "mcp_clients",
      critical: false,
      status: "WARN",
      summary: `${configuredMcp.length}/4 AI clients configured, with config read error(s) on: ${erroredMcp.map((e) => e.client).join(", ")}`,
      remediation: `Inspect malformed/unsafe MCP config for: ${erroredMcp.map((e) => e.client).join(", ")}`,
    });
  } else if (configuredMcp.length === 0) {
    checks.push({
      id: "mcp_clients",
      critical: false,
      status: "WARN",
      summary: "0/4 AI clients configured with open-agent-vault MCP",
      remediation: "Run `oav mcp install --client all`",
    });
  } else if (mismatched.length > 0) {
    checks.push({
      id: "mcp_clients",
      critical: false,
      status: "WARN",
      summary: `${configuredMcp.length}/4 AI clients configured, but URL mismatch on: ${mismatched.map((m) => m.client).join(", ")}`,
      remediation: `Run \`oav mcp install --client ${mismatched[0].client}\` to sync endpoint URL`,
    });
  } else {
    checks.push({
      id: "mcp_clients",
      critical: false,
      status: "PASS",
      summary: `${configuredMcp.length}/4 AI clients configured (${configuredMcp.map((c) => c.client).join(", ")})`,
    });
  }

  // 8. Compiled rules drift check (non-critical)
  const configuredMaster =
    typeof cfg?.masterRulesPath === "string" && cfg.masterRulesPath.trim()
      ? cfg.masterRulesPath.trim()
      : "";
  const defaultMasterPath = path.join(cwd, "master", "AGENTS.md");
  const hasDefaultMaster = !configuredMaster && fs.existsSync(defaultMasterPath);
  const masterSpec = configuredMaster || (hasDefaultMaster ? "master/AGENTS.md" : "");

  if (!masterSpec) {
    checks.push({
      id: "rules_drift",
      critical: false,
      status: "SKIP",
      summary: "No masterRulesPath configured and ./master/AGENTS.md not present (optional)",
    });
  } else if (/[\x00\r\n]/.test(masterSpec)) {
    checks.push({
      id: "rules_drift",
      critical: false,
      status: "WARN",
      summary: "Invalid masterRulesPath in config (contains control characters)",
      remediation: "Run `oav rules sync --readonly` with a valid master/AGENTS.md path",
    });
  } else {
    const absMaster = masterSpec.startsWith("~/")
      ? expandHome(masterSpec, homeDir)
      : path.resolve(cwd, masterSpec);
    if (!fs.existsSync(absMaster)) {
      checks.push({
        id: "rules_drift",
        critical: false,
        status: "WARN",
        summary: `Configured master rules file not found (${masterSpec})`,
        remediation: "Run `oav rules sync --readonly` after creating master/AGENTS.md",
      });
    } else {
      try {
        const drift = checkCompiledRulesDrift(masterSpec, { homeDir, cwd });
        if (drift.inSync) {
          const allRo = drift.targets.every((t) => t.readonly);
          checks.push({
            id: "rules_drift",
            critical: false,
            status: "PASS",
            summary: `All ${drift.targets.length} compiled rule target(s) in sync with ${masterSpec}${allRo ? " (readonly 0444)" : ""}`,
          });
        } else {
          const bad = drift.targets
            .filter((t) => t.status !== "IN_SYNC")
            .map((t) => `${t.target}:${t.status}`);
          checks.push({
            id: "rules_drift",
            critical: false,
            status: "WARN",
            summary: `Compiled rule drift detected (${bad.join(", ")})`,
            remediation: "Run `oav rules sync --readonly`",
          });
        }
      } catch (err) {
        checks.push({
          id: "rules_drift",
          critical: false,
          status: "WARN",
          summary: `Rules drift check failed: ${err instanceof Error ? err.message : String(err)}`,
          remediation: "Run `oav rules sync --readonly`",
        });
      }
    }
  }

  const hasCriticalFailure = checks.some((c) => c.critical && c.status === "FAIL");
  return {
    ok: !hasCriticalFailure,
    hasCriticalFailure,
    generatedAt: new Date().toISOString(),
    checks,
  };
}

export function formatDoctorReport(result) {
  const lines = [`Open Agent Vault Doctor (${result.ok ? "HEALTHY" : "CRITICAL ISSUES DETECTED"})`, ""];
  for (const c of result.checks) {
    const tag = `[${c.status}]`.padEnd(6);
    lines.push(`${tag} ${c.id}: ${c.summary}`);
    if (c.remediation) lines.push(`       -> Fix: ${c.remediation}`);
  }
  return `${lines.join("\n")}\n`;
}

export async function cmdDoctor(ctx, flags = {}) {
  const homeDir = typeof flags.home === "string" && flags.home.trim() ? path.resolve(flags.home.trim()) : os.homedir();
  const cwd = typeof flags.cwd === "string" && flags.cwd.trim() ? path.resolve(flags.cwd.trim()) : process.cwd();
  const result = await runDoctorChecks({
    homeDir,
    cwd,
    discoverLocalAssets: (cfg) => ctx.discoverLocalAssets(cfg),
  });
  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    process.stdout.write(formatDoctorReport(result));
  }
  if (result.hasCriticalFailure) {
    process.exitCode = 1;
  }
  return result;
}
