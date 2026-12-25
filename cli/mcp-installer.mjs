import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const SUPPORTED_MCP_CLIENTS = ["antigravity", "claude", "cursor", "codex"];
const SERVER_NAME = "open-agent-vault";
const CONTROL_OR_WS_RE = /[\x00-\x1f\x7f\s]/;
const VALID_PROJECT_SLUG_RE = /^[a-zA-Z0-9._-]{1,64}$/;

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

export function maskToken(token) {
  if (typeof token !== "string" || token.length < 10) return "****";
  return `${token.slice(0, 4)}****...${token.slice(-4)}`;
}

export function sanitizeUrlForDisplay(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return "";
  try {
    const u = new URL(rawUrl.trim());
    u.username = "";
    u.password = "";
    u.search = "";
    u.hash = "";
    return u.toString().replace(/\/+$/, "");
  } catch {
    return "(invalid-url)";
  }
}

export function validateMcpEndpointUrl(rawUrl) {
  if (typeof rawUrl !== "string" || !rawUrl.trim() || CONTROL_OR_WS_RE.test(rawUrl.trim())) {
    throw new Error("Invalid Vault endpoint URL: must not contain whitespace or control characters");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid Vault endpoint URL: ${sanitizeUrlForDisplay(rawUrl)}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Invalid Vault endpoint URL: embedded credentials are not allowed");
  }
  const isLocalHost =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "[::1]" ||
    parsed.hostname === "::1";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLocalHost)) {
    throw new Error("Invalid Vault endpoint URL: https:// is required (http:// allowed only for localhost/127.0.0.1)");
  }
  const cleanBase = parsed.toString().replace(/\/+$/, "");
  return cleanBase.endsWith("/mcp") ? cleanBase : `${cleanBase}/mcp`;
}

export function validateMcpToken(rawToken) {
  if (typeof rawToken !== "string" || !rawToken || CONTROL_OR_WS_RE.test(rawToken)) {
    throw new Error("Invalid MCP token: must be a non-empty string without whitespace or control characters");
  }
  return rawToken;
}

function assertNotSymlinkOrSpecial(filePath, label) {
  let lst;
  try {
    lst = fs.lstatSync(filePath);
  } catch (err) {
    if (err && err.code === "ENOENT") return;
    throw err;
  }
  if (lst.isSymbolicLink()) {
    throw new Error(`Security error: refusing to access symlink ${label} (${filePath})`);
  }
  if (!lst.isFile()) {
    throw new Error(`Security error: refusing to write non-regular file ${label} (${filePath})`);
  }
}

export function getMcpClientConfigPath(client, homeDir = os.homedir(), customConfigPath = null) {
  if (!SUPPORTED_MCP_CLIENTS.includes(client)) {
    throw new Error(`Unsupported MCP client '${client}'. Expected one of: ${SUPPORTED_MCP_CLIENTS.join(", ")}`);
  }

  if (customConfigPath !== null && customConfigPath !== undefined && customConfigPath !== "") {
    if (
      typeof customConfigPath !== "string" ||
      !customConfigPath.trim() ||
      /[\x00\r\n]/.test(customConfigPath)
    ) {
      throw new Error("Invalid --config path: must be a clean file path without null bytes or newlines");
    }
    const resolved = expandHome(customConfigPath.trim(), homeDir);
    assertNotSymlinkOrSpecial(resolved, "config target");
    return resolved;
  }

  const relByClient = {
    antigravity: path.join(".gemini", "antigravity", "mcp_config.json"),
    claude: ".claude.json",
    cursor: path.join(".cursor", "mcp.json"),
    codex: path.join(".codex", "config.toml"),
  };
  const target = path.join(path.resolve(homeDir), relByClient[client]);
  const canonHome = resolveCanonicalPath(path.resolve(homeDir));
  const canonTarget = resolveCanonicalPath(target);
  if (!canonHome || !canonTarget) {
    throw new Error(`Security error: failed to resolve canonical config path for ${client}`);
  }
  const rel = path.relative(canonHome, canonTarget);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Security error: config path for ${client} escapes home directory`);
  }
  return target;
}

export function buildMcpEntry(client, mcpUrl, token) {
  const validUrl = validateMcpEndpointUrl(mcpUrl);
  const validToken = validateMcpToken(token);
  const authHeader = `Bearer ${validToken}`;

  if (client === "antigravity") {
    return { serverUrl: validUrl, url: validUrl, headers: { Authorization: authHeader } };
  }
  if (client === "claude") {
    return { type: "http", url: validUrl, headers: { Authorization: authHeader } };
  }
  if (client === "cursor") {
    return { url: validUrl, headers: { Authorization: authHeader } };
  }
  if (client === "codex") {
    return [
      `[mcp_servers.${SERVER_NAME}]`,
      `url = ${JSON.stringify(validUrl)}`,
      `http_headers = { Authorization = ${JSON.stringify(authHeader)} }`,
    ].join("\n");
  }
  throw new Error(`Unsupported MCP client: ${client}`);
}

function isOavTomlHeader(line) {
  const m = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
  if (!m) return false;
  const header = m[1].trim();
  const normalized = header.replace(/["']/g, "");
  return (
    normalized === `mcp_servers.${SERVER_NAME}` ||
    normalized.startsWith(`mcp_servers.${SERVER_NAME}.`)
  );
}

function isAnyTomlHeader(line) {
  return /^\s*(?:\[\[[^\]]+\]\]|\[[^\]]+\])\s*(?:#.*)?$/.test(line);
}

/**
 * Removes ONLY [mcp_servers.open-agent-vault] (and any child sub-tables) from Codex TOML,
 * preserving all comments, top-level keys, and unrelated tables byte-for-byte.
 */
export function removeTomlMcpServer(existingContent = "") {
  if (!existingContent) return { content: "", removed: false };
  const lines = existingContent.split(/\r?\n/);
  const out = [];
  let skipping = false;
  let removed = false;

  for (const line of lines) {
    if (isAnyTomlHeader(line)) {
      if (isOavTomlHeader(line)) {
        skipping = true;
        removed = true;
        continue;
      }
      skipping = false;
    }
    if (!skipping) out.push(line);
  }

  // Collapse excess trailing blank lines introduced by removal
  while (out.length > 0 && out[out.length - 1] === "") out.pop();
  const content = out.length > 0 ? `${out.join("\n")}\n` : "";
  return { content, removed };
}

/**
 * Idempotently merges [mcp_servers.open-agent-vault] into Codex TOML without clobbering
 * comments or unrelated sections, escaping all values via JSON.stringify.
 */
export function mergeTomlMcpServer(existingContent, mcpUrl, token) {
  const block = buildMcpEntry("codex", mcpUrl, token);
  const { content: stripped } = removeTomlMcpServer(existingContent || "");
  if (!stripped.trim()) return `${block}\n`;
  return `${stripped.trimEnd()}\n\n${block}\n`;
}

function writeConfigAtomically(targetPath, content) {
  assertNotSymlinkOrSpecial(targetPath, "config target");
  const backupPath = `${targetPath}.bak`;
  assertNotSymlinkOrSpecial(backupPath, "backup file");

  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

  let backedUp = false;
  if (fs.existsSync(targetPath)) {
    const orig = fs.readFileSync(targetPath);
    fs.writeFileSync(backupPath, orig, { mode: 0o600 });
    try { fs.chmodSync(backupPath, 0o600); } catch { /* ignore on non-POSIX */ }
    backedUp = true;
  }

  const tmpPath = `${targetPath}.oav-tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600, flag: "wx" });
    try { fs.chmodSync(tmpPath, 0o600); } catch { /* ignore on non-POSIX */ }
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

function parseExistingJsonConfig(targetPath) {
  if (!fs.existsSync(targetPath)) return {};
  const raw = fs.readFileSync(targetPath, "utf8");
  if (!raw.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Invalid JSON in ${targetPath}: ${err.message}. Aborting with 0 writes.`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Invalid JSON root in ${targetPath}: expected a plain object. Aborting with 0 writes.`);
  }
  if (
    parsed.mcpServers !== undefined &&
    (!parsed.mcpServers || typeof parsed.mcpServers !== "object" || Array.isArray(parsed.mcpServers))
  ) {
    throw new Error(`Invalid mcpServers field in ${targetPath}: expected a plain object. Aborting with 0 writes.`);
  }
  return parsed;
}

export function resolveInstallScopes(flags = {}) {
  let projectScope = "";
  if (flags.project !== undefined && flags.project !== false) {
    if (typeof flags.project !== "string" || !flags.project.trim()) {
      throw new Error("Invalid --project slug: expected a non-empty project slug");
    }
    const slug = flags.project.trim();
    if (!VALID_PROJECT_SLUG_RE.test(slug) || slug === "." || slug === "..") {
      throw new Error(`Invalid --project slug: ${slug}`);
    }
    projectScope = `project:${slug}`;
  }

  let scopes;
  if (flags["read-only"]) {
    scopes = ["read"];
  } else if (typeof flags.scope === "string" && flags.scope.trim()) {
    const s = flags.scope.trim().toLowerCase();
    if (s === "read") scopes = ["read"];
    else if (s === "write") scopes = ["read", "write"];
    else throw new Error(`Invalid --scope '${flags.scope}': expected 'read' or 'write'`);
  } else if (typeof flags.scopes === "string" && flags.scopes.trim()) {
    scopes = flags.scopes.split(",").map((s) => s.trim()).filter(Boolean);
  } else if (projectScope) {
    scopes = [projectScope];
  } else {
    scopes = ["read", "write"];
  }

  if (projectScope) {
    scopes.push(projectScope);
  }

  if (scopes.length === 0) {
    throw new Error("At least one scope is required");
  }
  for (const s of scopes) {
    if (s === "admin" || s === "webhook") {
      throw new Error(
        `Security policy forbids minting '${s}'-scoped MCP tokens (MCP exposes no admin/webhook tools). Use read, write, or project:<slug>.`,
      );
    }
    if (s !== "read" && s !== "write" && !/^project:[a-zA-Z0-9._-]{1,64}$/.test(s)) {
      throw new Error(`Invalid MCP scope '${s}': expected read, write, or project:<slug>`);
    }
  }
  return Array.from(new Set(scopes));
}

export function installMcpClient(client, { mcpUrl, token, homeDir = os.homedir(), configPath = null, dryRun = false }) {
  const validUrl = validateMcpEndpointUrl(mcpUrl);
  const targetPath = getMcpClientConfigPath(client, homeDir, configPath);

  if (dryRun) {
    const previewToken = !token
      ? "<SCOPED_TOKEN_WILL_BE_GENERATED>"
      : token === "<SCOPED_TOKEN_WILL_BE_GENERATED>" || token === "<PROVIDED_TOKEN_REDACTED>"
        ? token
        : "<PROVIDED_TOKEN_REDACTED>";
    const preview =
      client === "codex"
        ? buildMcpEntry("codex", validUrl, previewToken)
        : JSON.stringify({ mcpServers: { [SERVER_NAME]: buildMcpEntry(client, validUrl, previewToken) } }, null, 2);
    return { client, targetPath, dryRun: true, backupPath: null, preview };
  }

  const validToken = validateMcpToken(token);
  assertNotSymlinkOrSpecial(targetPath, "config target");

  let nextContent;
  if (client === "codex") {
    const existing = fs.existsSync(targetPath) ? fs.readFileSync(targetPath, "utf8") : "";
    nextContent = mergeTomlMcpServer(existing, validUrl, validToken);
  } else {
    const doc = parseExistingJsonConfig(targetPath);
    const updated = {
      ...doc,
      mcpServers: {
        ...(doc.mcpServers || {}),
        [SERVER_NAME]: buildMcpEntry(client, validUrl, validToken),
      },
    };
    nextContent = `${JSON.stringify(updated, null, 2)}\n`;
  }

  const { backupPath } = writeConfigAtomically(targetPath, nextContent);
  return { client, targetPath, dryRun: false, backupPath, mcpUrl: validUrl };
}

export function uninstallMcpClient(client, { homeDir = os.homedir(), configPath = null } = {}) {
  const targetPath = getMcpClientConfigPath(client, homeDir, configPath);
  if (!fs.existsSync(targetPath)) {
    return { client, targetPath, removed: false, backupPath: null };
  }
  assertNotSymlinkOrSpecial(targetPath, "config target");

  if (client === "codex") {
    const existing = fs.readFileSync(targetPath, "utf8");
    const { content, removed } = removeTomlMcpServer(existing);
    if (!removed) return { client, targetPath, removed: false, backupPath: null };
    const { backupPath } = writeConfigAtomically(targetPath, content);
    return { client, targetPath, removed: true, backupPath };
  }

  const doc = parseExistingJsonConfig(targetPath);
  if (!doc.mcpServers || !(SERVER_NAME in doc.mcpServers)) {
    return { client, targetPath, removed: false, backupPath: null };
  }
  const nextServers = { ...doc.mcpServers };
  delete nextServers[SERVER_NAME];
  const updated = { ...doc, mcpServers: nextServers };
  const { backupPath } = writeConfigAtomically(targetPath, `${JSON.stringify(updated, null, 2)}\n`);
  return { client, targetPath, removed: true, backupPath };
}

function extractTomlOavUrl(rawToml) {
  const lines = rawToml.split(/\r?\n/);
  let inSection = false;
  for (const line of lines) {
    if (isAnyTomlHeader(line)) {
      inSection = isOavTomlHeader(line);
      continue;
    }
    if (!inSection) continue;
    const m = /^\s*url\s*=\s*(?:"([^"]+)"|'([^']+)')/.exec(line);
    if (m) return m[1] || m[2] || "";
  }
  return "";
}

/**
 * Inspects MCP client configs across Antigravity, Claude Code, Cursor, and Codex.
 * Strictly NEVER returns or prints Authorization headers or raw tokens.
 */
export function inspectMcpClients(cfg = null, opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const clients = opts.client && opts.client !== "all" ? [opts.client] : SUPPORTED_MCP_CLIENTS;
  const expectedUrl = cfg?.url ? sanitizeUrlForDisplay(cfg.url.replace(/\/+$/, "") + "/mcp") : "";

  return clients.map((client) => {
    let targetPath;
    try {
      targetPath = getMcpClientConfigPath(client, homeDir, opts.configPath || null);
    } catch (err) {
      return { client, path: "", exists: false, configured: false, url: "", urlMatches: false, error: err.message };
    }
    if (!fs.existsSync(targetPath)) {
      return { client, path: targetPath, exists: false, configured: false, url: "", urlMatches: false };
    }
    try {
      if (client === "codex") {
        const raw = fs.readFileSync(targetPath, "utf8");
        const configured = raw.split(/\r?\n/).some((l) => isOavTomlHeader(l));
        const rawUrl = configured ? extractTomlOavUrl(raw) : "";
        const cleanUrl = rawUrl ? sanitizeUrlForDisplay(rawUrl) : "";
        return {
          client,
          path: targetPath,
          exists: true,
          configured,
          url: cleanUrl,
          urlMatches: Boolean(configured && expectedUrl && cleanUrl === expectedUrl),
        };
      }
      const doc = parseExistingJsonConfig(targetPath);
      const entry = doc.mcpServers?.[SERVER_NAME];
      const configured = Boolean(entry && typeof entry === "object");
      const rawUrl = configured ? (entry.url || entry.serverUrl || "") : "";
      const cleanUrl = rawUrl ? sanitizeUrlForDisplay(rawUrl) : "";
      return {
        client,
        path: targetPath,
        exists: true,
        configured,
        url: cleanUrl,
        urlMatches: Boolean(configured && expectedUrl && cleanUrl === expectedUrl),
      };
    } catch (err) {
      return { client, path: targetPath, exists: true, configured: false, url: "", urlMatches: false, error: err.message };
    }
  });
}

function resolveClientsList(rawClient) {
  if (!rawClient || typeof rawClient !== "string") {
    throw new Error(`--client is required (${SUPPORTED_MCP_CLIENTS.join("|")}|all)`);
  }
  const c = rawClient.trim().toLowerCase();
  if (c === "all") return [...SUPPORTED_MCP_CLIENTS];
  if (!SUPPORTED_MCP_CLIENTS.includes(c)) {
    throw new Error(`Unsupported --client '${rawClient}'. Expected: ${SUPPORTED_MCP_CLIENTS.join("|")}|all`);
  }
  return [c];
}

export async function cmdMcp(ctx, sub, _rest, flags = {}) {
  const homeDir = typeof flags.home === "string" && flags.home.trim() ? path.resolve(flags.home.trim()) : os.homedir();
  const customConfig = typeof flags.config === "string" ? flags.config : null;

  if (sub === "status") {
    let cfg = null;
    try { cfg = ctx.loadConfig(); } catch { cfg = null; }
    const filterClient = typeof flags.client === "string" ? flags.client.trim().toLowerCase() : "all";
    if (filterClient !== "all" && !SUPPORTED_MCP_CLIENTS.includes(filterClient)) {
      throw new Error(`Unsupported --client '${flags.client}'`);
    }
    const rows = inspectMcpClients(cfg, { homeDir, client: filterClient, configPath: customConfig });
    if (flags.json) {
      console.log(JSON.stringify({ clients: rows }, null, 2));
      return rows;
    }
    for (const r of rows) {
      const state = r.error
        ? `ERROR (${r.error})`
        : r.configured
          ? `configured${r.url ? ` (${r.url})` : ""}${r.urlMatches ? " [url-match]" : ""}`
          : r.exists
            ? "not configured"
            : "config file absent";
      console.log(`- ${r.client}: ${state} [${r.path}]`);
    }
    return rows;
  }

  if (sub === "uninstall") {
    const clients = resolveClientsList(flags.client);
    if (customConfig && clients.length > 1) {
      throw new Error("--config can only be used with a single --client, not --client all");
    }
    const results = [];
    for (const client of clients) {
      const res = uninstallMcpClient(client, { homeDir, configPath: customConfig });
      results.push(res);
      console.log(
        res.removed
          ? `[mcp uninstall] Removed ${SERVER_NAME} from ${client} (${res.targetPath}${res.backupPath ? `, backup: ${res.backupPath}` : ""})`
          : `[mcp uninstall] ${client}: ${SERVER_NAME} not present (${res.targetPath})`,
      );
    }
    if (results.some((r) => r.removed)) {
      console.log(
        "Tip: run 'oav token list' and 'oav token revoke <id>' to revoke the old scoped MCP token if no longer needed.",
      );
    }
    return results;
  }

  if (sub === "install") {
    const clients = resolveClientsList(flags.client);
    if (customConfig && clients.length > 1) {
      throw new Error("--config can only be used with a single --client, not --client all");
    }
    const dryRun = Boolean(flags["dry-run"]);
    const scopes = resolveInstallScopes(flags);
    const cfg = ctx.loadConfig();
    const mcpUrl = validateMcpEndpointUrl(cfg.url);
    const providedToken =
      (typeof flags.token === "string" && flags.token.trim()) ||
      (process.env.OAV_MCP_TOKEN && process.env.OAV_MCP_TOKEN.trim()) ||
      "";

    let tokenToWrite = "";
    let tokenMeta = null;

    if (dryRun) {
      tokenToWrite = providedToken ? "<PROVIDED_TOKEN_REDACTED>" : "<SCOPED_TOKEN_WILL_BE_GENERATED>";
    } else if (providedToken) {
      tokenToWrite = validateMcpToken(providedToken);
    } else if (flags["use-master-key"]) {
      console.error("WARNING: writing master admin key to agent config (--use-master-key). Prefer default scoped tokens!");
      tokenToWrite = validateMcpToken(cfg.token);
    } else {
      const label = clients.length === 1 ? clients[0] : "all";
      const tokenName = `mcp-${label}-${(cfg.device || os.hostname()).replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 28)}`.slice(0, 64);
      try {
        const minted = await ctx.apiRequest(cfg, "/api/tokens", {
          method: "POST",
          body: JSON.stringify({ name: tokenName, scopes }),
        });
        tokenToWrite = validateMcpToken(minted.rawToken);
        tokenMeta = minted.token;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/^403\b|forbidden/i.test(msg)) {
          throw new Error(
            "Cannot mint a new scoped token because your local config uses a non-admin token (403). Pass --token <oav_...> or set OAV_MCP_TOKEN instead.",
          );
        }
        throw err;
      }
    }

    const results = [];
    for (const client of clients) {
      const res = installMcpClient(client, {
        mcpUrl,
        token: tokenToWrite,
        homeDir,
        configPath: customConfig,
        dryRun,
      });
      results.push(res);
      if (dryRun) {
        console.log(`[dry-run] ${client} -> ${res.targetPath} (scopes=[${scopes.join(",")}])\n${res.preview}\n`);
      } else {
        const tokInfo = flags["show-token"] ? tokenToWrite : maskToken(tokenToWrite);
        const metaInfo = tokenMeta ? ` tokenId=${tokenMeta.id} scopes=[${tokenMeta.scopes.join(",")}]` : "";
        console.log(
          `[mcp install] ${client} -> ${res.targetPath} (token=${tokInfo}${metaInfo}${res.backupPath ? `, backup=${res.backupPath}` : ""})`,
        );
      }
    }
    return results;
  }

  throw new Error("Usage: oav mcp <install|status|uninstall> --client <codex|claude|antigravity|cursor|all> [--scope read|write] [--dry-run]");
}
