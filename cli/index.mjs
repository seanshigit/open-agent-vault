#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import {
  HELP_TEXT,
  cmdAudit,
  cmdCapture,
  cmdContext,
  cmdDaemon,
  cmdDiff,
  cmdDoctor,
  cmdDrive,
  cmdFeedback,
  cmdHistory,
  cmdHooks,
  cmdInsights,
  cmdMcp,
  cmdMemory,
  cmdNote,
  cmdOutline,
  cmdProject,
  cmdResolve,
  cmdRevert,
  cmdRules,
  cmdSection,
  cmdStatus,
  cmdTask,
  cmdToken,
  cmdUpgrade,
  cmdWatch,
} from "./commands.mjs";
import {
  appendTelemetryEvent,
  classifyError,
  detectSystemProxyUrl,
  sanitizeTelemetryCommand,
} from "./telemetry.mjs";
import { resolveWatchTargets } from "./watch.mjs";
import {
  decryptContent,
  encryptContent,
  isEncryptedEnvelope,
  resolvePassphrase,
} from "./e2ee.mjs";

const CONFIG_PATH = path.join(os.homedir(), ".open-agent-vault.json");
const STATE_PATH = path.join(os.homedir(), ".open-agent-vault-state.json");

const DEFAULT_RULE_FILES = [
  { slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md" },
  { slug: "antigravity/AGENTS.md", targetPath: "~/.gemini/config/AGENTS.md" },
  { slug: "claude/CLAUDE.md", targetPath: "~/.claude/CLAUDE.md" },
];

const DEFAULT_SKILL_ROOTS = ["~/.agents/skills"];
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

  const exactAllowlist = [...(cfg.rules || DEFAULT_RULE_FILES), ...(cfg.knowledge || [])];
  for (const entry of exactAllowlist) {
    if (!entry?.targetPath) continue;
    const allowedReal = resolveCanonicalPath(expandHome(entry.targetPath, homeDir));
    if (allowedReal && candidateReal === allowedReal) return candidateReal;
  }

  for (const root of cfg.skillRoots || DEFAULT_SKILL_ROOTS) {
    const rootReal = resolveCanonicalPath(expandHome(root, homeDir));
    if (!rootReal) continue;
    const rel = path.relative(rootReal, candidateReal);
    if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) return candidateReal;
  }

  return null;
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
        if (PROJECT_IGNORED_FILES.has(entry.name) || entry.name.startsWith(".env.")) continue;
        const stat = fs.statSync(full);
        if (stat.size > PROJECT_MAX_FILE_BYTES) continue;
        const buf = fs.readFileSync(full);
        if (buf.includes(0)) continue;
        const content = buf.toString("utf8");
        files.push({ relPath: rel, content, sha256: sha256(content) });
      }
    }
  }

  walk(absRoot, "");
  return files;
}

function sha256(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function chunkArray(items, size) {
  const chunks = [];
  for (let i = 0; i < items.length; i += size) chunks.push(items.slice(i, i + size));
  return chunks;
}

function loadSyncState(statePath = STATE_PATH) {
  if (!fs.existsSync(statePath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(statePath, "utf8"));
    return parsed && typeof parsed === "object" ? parsed : {};
  } catch {
    return {};
  }
}

function saveSyncState(state, statePath = STATE_PATH) {
  const tmpPath = `${statePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
    try { fs.chmodSync(tmpPath, 0o600); } catch { /* ignore on non-POSIX */ }
    fs.renameSync(tmpPath, statePath);
  } catch (err) {
    try { if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath); } catch { /* ignore */ }
    throw err;
  }
}

function loadConfig() {
  if (!fs.existsSync(CONFIG_PATH)) {
    throw new Error(
      `Missing config at ${CONFIG_PATH}. Run: oav init --url <worker-url> --token <api-key>`,
    );
  }
  return JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
}

function saveConfig(cfg) {
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
  try {
    fs.chmodSync(CONFIG_PATH, 0o600);
  } catch {
    // ignore on non-POSIX platforms
  }
}

const BOOLEAN_FLAGS = new Set([
  "help",
  "json",
  "force",
  "dry-run",
  "allow-secrets",
  "e2ee",
  "no-backup",
  "no-push",
  "full",
  "raw",
  "append",
  "share",
  "revoke",
  "all",
  "quiet",
  "readonly",
  "auto-capture",
  "check",
  "local-only",
  "upload-telemetry",
  "sync-telemetry",
  "include-projects",
  "stdin",
  "reconcile",
  "verify",
  "detached",
  "context",
  "include-inactive",
  "include-cross-project",
]);

export function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--") {
      positionals.push(...argv.slice(i + 1));
      break;
    }
    if (arg.startsWith("--")) {
      const eqIdx = arg.indexOf("=");
      if (eqIdx > 2) {
        const key = arg.slice(2, eqIdx);
        const rawVal = arg.slice(eqIdx + 1);
        if (BOOLEAN_FLAGS.has(key)) {
          flags[key] = rawVal !== "false" && rawVal !== "0";
        } else {
          flags[key] = rawVal;
        }
        continue;
      }
      const key = arg.slice(2);
      if (BOOLEAN_FLAGS.has(key)) {
        flags[key] = true;
        continue;
      }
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

const RETRYABLE_HTTP_STATUSES = new Set([429, 502, 503, 504]);
let runHttpRetries = 0;

export async function fetchWithRetry(url, options = {}, retryOpts = {}) {
  const maxRetries = retryOpts.maxRetries ?? 2;
  const baseDelayMs = retryOpts.baseDelayMs ?? 120;
  const timeoutMs = Number(process.env.OAV_TIMEOUT_MS) || retryOpts.timeoutMs || 15_000;
  let lastErr;

  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      const res = await fetch(url, {
        ...options,
        signal: options.signal ?? AbortSignal.timeout(timeoutMs),
      });
      if (!RETRYABLE_HTTP_STATUSES.has(res.status) || attempt === maxRetries) {
        return res;
      }
      if (res.status === 429) {
        // BASE-06 / SEC-CLI-09: Never amplify auth-lockout 429 or long Retry-After (> 5s)
        const raRaw = res.headers?.get?.("retry-after");
        const raSec = raRaw !== null && raRaw !== undefined && raRaw !== "" ? Number(raRaw) : NaN;
        if (Number.isFinite(raSec) && raSec > 5) {
          return res;
        }
        const peekText = await res.clone().text().catch(() => "");
        if (/too many failed|invalid share|lockout/i.test(peekText)) {
          return res;
        }
        try {
          const peekJson = JSON.parse(peekText);
          if (Number(peekJson?.retryAfterSeconds) > 5) {
            return res;
          }
        } catch {
          // non-JSON 429 body
        }
      }
      await res.text().catch(() => {});
    } catch (err) {
      lastErr = err;
      if (attempt === maxRetries) throw err;
    }
    runHttpRetries += 1;
    const delay = baseDelayMs * (attempt + 1) + Math.floor(Math.random() * 40);
    await new Promise((r) => setTimeout(r, delay));
  }
  throw lastErr;
}

export async function apiRequest(cfg, endpoint, options = {}) {
  const base = cfg.url.replace(/\/+$/, "");
  const res = await fetchWithRetry(`${base}${endpoint}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${cfg.token}`,
      ...(options.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${res.status} ${data.error || res.statusText}`);
  return data;
}

async function apiTextRequest(cfg, endpoint, options = {}) {
  const base = cfg.url.replace(/\/+$/, "");
  const res = await fetchWithRetry(`${base}${endpoint}`, {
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
  saveConfig(cfg);
  const health = await apiRequest(cfg, "/api/health");
  console.log(`Initialized ${CONFIG_PATH} (connected to ${health.service})`);
}

async function cmdPush(flags) {
  const cfg = loadConfig();
  const state = loadSyncState();
  const local = discoverLocalAssets(cfg);
  if (local.length === 0) {
    console.log("No local skills, rules, or knowledge files found.");
    return;
  }

  const useE2ee = Boolean(flags.e2ee || cfg.e2ee);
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
    state.__remoteSha = state.__remoteSha || {};
    for (const a of local) {
      const key = `${a.kind}:${a.slug}`;
      state[key] = a.sha256;
      if (remoteMap.has(key)) state.__remoteSha[key] = remoteMap.get(key);
    }
    saveSyncState(state);
    console.log(`All ${local.length} assets are already up to date.`);
    return { pushed: [] };
  }

  const batch = flags.force ? local : changed;
  const localAssetMap = new Map(batch.map((a) => [`${a.kind}:${a.slug}`, a]));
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

  state.__remoteSha = state.__remoteSha || {};
  state.__e2ee = state.__e2ee || {};
  const pushed = [];
  for (const r of allResults) {
    const key = `${r.kind}:${r.slug}`;
    const asset = localAssetMap.get(key);
    if (asset) {
      state[key] = asset.sha256;
      state.__remoteSha[key] = r.sha256 || asset.sha256;
      if (useE2ee) state.__e2ee[key] = true;
      else delete state.__e2ee[key];
      pushed.push({
        kind: r.kind,
        slug: r.slug,
        content: asset.content,
        version: r.version,
        sha256: r.sha256 || asset.sha256,
        unchanged: Boolean(r.unchanged),
      });
    }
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
    throw new Error(`409 Conflicts detected on ${allConflicts.length} file(s)`);
  }
  return { pushed };
}

/**
 * Targeted fast-path push for `oav watch`:
 * - Maps changedFiles directly to affected assets (0 full-directory 61-file scan)
 * - Short-circuits unchanged SHA-256 edits in < 50ms (0 network calls)
 * - Sends 1 single POST /api/sync/push with force: false (0 GET /api/items RTT!)
 * - Guards against silent plaintext downgrade over E2EE items
 */
export async function cmdPushTargeted(changedFiles, flags = {}, deps = {}) {
  const cfg = deps.cfg || loadConfig();
  const statePath = deps.statePath || STATE_PATH;
  const state = deps.state || loadSyncState(statePath);
  const homeDir = deps.homeDir || os.homedir();
  const reqFn = deps.apiRequest || apiRequest;
  const fullPushFn = deps.cmdPush || cmdPush;
  const saveStateFn = deps.saveSyncState || ((s) => saveSyncState(s, statePath));

  const fallbackFull = async (reason) => {
    const res = await fullPushFn(flags);
    return { mode: "full", reason, pushed: res?.pushed || [] };
  };

  if (flags.full || flags.force) {
    return fallbackFull("forced_full");
  }

  const hasBaseline = Object.keys(state).some(
    (k) => !k.startsWith("__") && k !== "telemetryCursor",
  );
  if (!hasBaseline) {
    return fallbackFull("empty_state");
  }

  const resolved = resolveWatchTargets(changedFiles, cfg, homeDir);
  if (resolved.fallback) {
    return fallbackFull(resolved.reason);
  }
  if (resolved.targets.length === 0) {
    return { mode: "noop", pushed: [], updated: 0 };
  }

  const dirty = [];
  for (const t of resolved.targets) {
    const content = fs.readFileSync(t.absPath, "utf8");
    const plainSha = sha256(content);
    const key = `${t.kind}:${t.slug}`;
    if (state[key] === plainSha) continue;
    dirty.push({ ...t, key, content, plainSha });
  }

  if (dirty.length === 0) {
    return { mode: "noop", pushed: [], updated: 0 };
  }

  const useE2ee = Boolean(flags.e2ee || cfg.e2ee);
  for (const d of dirty) {
    if (!useE2ee && state.__e2ee?.[d.key] === true) {
      throw new Error(
        `Refusing to overwrite E2EE item ${d.kind}/${d.slug} with plaintext. Re-run with --e2ee or configure e2ee: true.`,
      );
    }
    if (useE2ee && !state.__remoteSha?.[d.key]) {
      return fallbackFull("missing_e2ee_remote_sha");
    }
  }

  const passphrase = useE2ee ? resolvePassphrase(flags) : "";
  const res = await reqFn(cfg, "/api/sync/push", {
    method: "POST",
    body: JSON.stringify({
      device: cfg.device || os.hostname(),
      allowSecrets: Boolean(flags["allow-secrets"]),
      force: false,
      items: dirty.map((d) => ({
        kind: d.kind,
        slug: d.slug,
        title: d.title,
        content: useE2ee ? encryptContent(d.content, passphrase) : d.content,
        targetPath: d.targetPath,
        expectedSha256: useE2ee ? (state.__remoteSha?.[d.key] ?? "") : (state[d.key] ?? ""),
      })),
    }),
  });

  const dirtyByKey = new Map(dirty.map((d) => [d.key, d]));
  state.__remoteSha = state.__remoteSha || {};
  state.__e2ee = state.__e2ee || {};
  const pushed = [];

  for (const r of res.results || []) {
    const key = `${r.kind}:${r.slug}`;
    const d = dirtyByKey.get(key);
    if (!d) continue;
    state[key] = d.plainSha;
    state.__remoteSha[key] = r.sha256 || d.plainSha;
    if (useE2ee) state.__e2ee[key] = true;
    else delete state.__e2ee[key];
    pushed.push({
      kind: r.kind,
      slug: r.slug,
      content: d.content,
      version: r.version,
      sha256: r.sha256 || d.plainSha,
      unchanged: Boolean(r.unchanged),
    });
  }
  if (pushed.length > 0) {
    saveStateFn(state);
  }

  if (res.blocked?.length) {
    const summary = res.blocked
      .map((b) => `${b.slug}: ${(b.secrets || []).map((s) => `${s.rule}@L${s.line}`).join(", ")}`)
      .join("; ");
    throw new Error(`422 Secret patterns detected in ${res.blocked.length} file(s): ${summary}`);
  }
  if (res.conflicts?.length) {
    throw new Error(`409 Conflicts detected on ${res.conflicts.length} file(s)`);
  }

  const updated = pushed.filter((p) => !p.unchanged).length;
  console.log(`[watch:fast] Pushed ${updated} updated, ${pushed.length - updated} unchanged.`);
  return { mode: "fast", pushed, updated };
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
      console.warn(`  [blocked] Refusing unsafe or unconfigured targetPath for ${meta.kind}/${meta.slug}: ${meta.targetPath}`);
      continue;
    }
    const key = `${meta.kind}:${meta.slug}`;
    const exists = fs.existsSync(abs);
    if (exists) {
      const localSha = sha256(fs.readFileSync(abs, "utf8"));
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
        body: JSON.stringify({ items: chunk.map(({ meta }) => ({ kind: meta.kind, slug: meta.slug })) }),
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
      if (!flags["no-backup"]) fs.copyFileSync(entry.abs, `${entry.abs}.bak`);
    } else {
      fs.mkdirSync(path.dirname(entry.abs), { recursive: true });
    }
    fs.writeFileSync(entry.abs, outputContent, "utf8");
    const wasEncrypted = isEncryptedEnvelope(item.content);
    state[entry.key] = wasEncrypted ? sha256(outputContent) : entry.meta.sha256;
    state.__remoteSha = state.__remoteSha || {};
    state.__remoteSha[entry.key] = entry.meta.sha256;
    state.__e2ee = state.__e2ee || {};
    if (wasEncrypted) state.__e2ee[entry.key] = true;
    else delete state.__e2ee[entry.key];
    written += 1;
    console.log(`  [pulled] ${entry.meta.kind}/${entry.meta.slug} -> ${entry.meta.targetPath}`);
  }

  saveSyncState(state);
  console.log(
    `\nPull complete: ${written} written, ${skipped} skipped${conflicts ? `, ${conflicts} conflict(s)` : ""}${blocked ? `, ${blocked} blocked` : ""}.`,
  );
  if (conflicts > 0) process.exit(1);
}

const cliCtx = {
  apiRequest,
  apiTextRequest,
  fetchWithRetry,
  loadConfig,
  saveConfig,
  loadSyncState,
  saveSyncState,
  expandHome,
  sha256,
  chunkArray,
  resolveAllowedPullTarget,
  resolveAllowedProjectTarget,
  scanLocalProject,
  discoverLocalAssets,
  cmdPush,
  cmdPushTargeted,
  cmdProject,
  DEFAULT_RULE_FILES,
  DEFAULT_SKILL_ROOTS,
  PUSH_CHUNK_SIZE,
  PULL_CHUNK_SIZE,
};

export function isLocalOnlyCommand(argv) {
  const { positionals, flags } = parseFlags(argv || []);
  const [cmd, sub, sub2] = positionals;
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h" || flags.help) return true;
  if (cmd === "daemon") return true;
  if (cmd === "rules" && (!sub || sub === "compile" || sub === "sync" || sub === "drift")) {
    return true;
  }
  if (
    cmd === "hooks" &&
    (!sub ||
      sub === "install" ||
      sub === "status" ||
      sub === "uninstall" ||
      (sub === "run" && sub2 === "stop" && !flags.detached))
  ) {
    return true;
  }
  if (cmd === "drive" && (!sub || sub === "list" || sub === "detect" || sub === "add" || sub === "remove")) {
    return true;
  }
  if (cmd === "mcp" && (!sub || sub === "status" || sub === "uninstall" || (sub === "install" && Boolean(flags["dry-run"])))) {
    return true;
  }
  if (cmd === "insights" && Boolean(flags["local-only"])) return true;
  if (cmd === "capture" && Boolean(flags["dry-run"])) return true;
  return false;
}

function ensureProxyBootstrap() {
  if (
    process.env.OAV_PROXY_REEXEC === "1" ||
    process.env.NODE_USE_ENV_PROXY === "1" ||
    process.env.OAV_NO_PROXY === "1"
  ) {
    return;
  }
  if (isLocalOnlyCommand(process.argv.slice(2))) return;

  const proxyUrl = detectSystemProxyUrl();
  if (!proxyUrl) return;

  const existingNoProxy = process.env.NO_PROXY || process.env.no_proxy || "";
  const noProxy = existingNoProxy
    ? `${existingNoProxy},localhost,127.0.0.1,::1`
    : "localhost,127.0.0.1,::1";

  const res = spawnSync(process.execPath, process.argv.slice(1), {
    stdio: "inherit",
    env: {
      ...process.env,
      NODE_USE_ENV_PROXY: "1",
      HTTP_PROXY: process.env.HTTP_PROXY || proxyUrl,
      HTTPS_PROXY: process.env.HTTPS_PROXY || proxyUrl,
      NO_PROXY: noProxy,
      OAV_PROXY_REEXEC: "1",
    },
  });
  process.exit(res.status ?? 1);
}

async function dispatchCommand(cmd, sub, rest, flags) {
  switch (cmd) {
    case "init": return cmdInit(flags);
    case "status": return cmdStatus(cliCtx);
    case "push": return cmdPush(flags);
    case "pull": return cmdPull(flags);
    case "watch": return cmdWatch(cliCtx, flags);
    case "daemon": return cmdDaemon(sub || "status", flags);
    case "rules": return cmdRules(cliCtx, sub || "compile", rest, flags);
    case "capture": return cmdCapture(cliCtx, flags);
    case "history": return cmdHistory(cliCtx, [sub, ...rest].filter(Boolean));
    case "revert": return cmdRevert(cliCtx, [sub, ...rest].filter(Boolean));
    case "audit": return cmdAudit(cliCtx, flags);
    case "token": return cmdToken(cliCtx, sub || "list", rest, flags);
    case "memory": return cmdMemory(cliCtx, sub || "list", rest, flags);
    case "task": return cmdTask(cliCtx, sub || "list", rest, flags);
    case "project": return cmdProject(cliCtx, sub || "list", rest, flags);
    case "context": return cmdContext(cliCtx, sub || "list", rest, flags);
    case "drive": return cmdDrive(cliCtx, sub || "list", rest, flags);
    case "insights": return cmdInsights(cliCtx, flags);
    case "mcp": return cmdMcp(cliCtx, sub || "status", rest, flags);
    case "doctor": return cmdDoctor(cliCtx, flags);
    case "hooks": return cmdHooks(cliCtx, sub || "status", rest, flags);
    case "diff": return cmdDiff(cliCtx, [sub, ...rest].filter(Boolean), flags);
    case "resolve": return cmdResolve(cliCtx, [sub, ...rest].filter(Boolean), flags);
    case "upgrade": return cmdUpgrade(cliCtx, flags);
    case "outline": return cmdOutline(cliCtx, [sub, ...rest].filter(Boolean), flags);
    case "section": return cmdSection(cliCtx, [sub, ...rest].filter(Boolean), flags);
    case "note": return cmdNote(cliCtx, [sub, ...rest].filter(Boolean), flags);
    case "feedback": return cmdFeedback(cliCtx, [sub, ...rest].filter(Boolean), flags);
    default:
      console.log(HELP_TEXT);
      return null;
  }
}

async function main() {
  ensureProxyBootstrap();
  const { positionals, flags } = parseFlags(process.argv.slice(2));
  const [cmd, sub, ...rest] = positionals;
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h" || flags.help) {
    console.log(HELP_TEXT);
    return;
  }

  runHttpRetries = 0;
  const startedAt = performance.now();
  const proxyActive = process.env.NODE_USE_ENV_PROXY === "1";
  const rawTelemetrySub =
    cmd === "hooks" && sub === "run" && rest[0] === "stop"
      ? "stop"
      : sub && !sub.startsWith("-")
        ? sub
        : undefined;
  const safeTelemetry = sanitizeTelemetryCommand(cmd, rawTelemetrySub);
  try {
    await dispatchCommand(cmd, sub, rest, flags);
    if (cmd !== "watch") {
      appendTelemetryEvent({
        cmd: safeTelemetry.cmd,
        sub: safeTelemetry.sub,
        durationMs: performance.now() - startedAt,
        ok: true,
        httpRetries: runHttpRetries,
        proxyActive,
      });
    }
  } catch (err) {
    appendTelemetryEvent({
      cmd: safeTelemetry.cmd,
      sub: safeTelemetry.sub,
      durationMs: performance.now() - startedAt,
      ok: false,
      errorCategory: classifyError(err),
      httpRetries: runHttpRetries,
      proxyActive,
    });
    throw err;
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
