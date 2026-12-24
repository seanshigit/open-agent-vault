import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const SUPPORTED_TARGETS = ["codex", "antigravity", "claude", "cursor"];

export const DEFAULT_TARGET_PATHS = {
  codex: "~/.codex/AGENTS.md",
  antigravity: "~/.gemini/config/AGENTS.md",
  claude: "~/.claude/CLAUDE.md",
  cursor: ".cursor/rules/open-agent-vault.mdc",
};

const TARGET_BLOCK_RE = /<!--\s*target:\s*([a-zA-Z0-9_,|\s-]+?)\s*-->([\s\S]*?)<!--\s*\/target\s*-->/gi;

const SECRET_RULES = [
  { name: "Private Key Block", pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: "OpenAI / Stripe Key", pattern: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: "Anthropic API Key", pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { name: "GitHub Token", pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
  { name: "GitHub Fine-Grained PAT", pattern: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/g },
  { name: "AWS Access Key", pattern: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: "Google API Key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: "Slack Token", pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  {
    name: "Hardcoded Secret Assignment",
    pattern: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["'][A-Za-z0-9_\-.+/]{16,}["']/gi,
  },
];

function expandHome(p, homeDir = os.homedir(), cwd = process.cwd()) {
  if (p.startsWith("~/")) return path.join(homeDir, p.slice(2));
  return path.resolve(cwd, p);
}

/**
 * Compiles a single master AGENTS.md containing optional
 * `<!-- target: codex|antigravity|claude|cursor -->...<!-- /target -->` blocks
 * into a target-specific rule file. Adds Cursor `.mdc` YAML frontmatter for `cursor`.
 */
export function compileRulesForTarget(masterMarkdown, target, opts = {}) {
  const normalizedTarget = String(target || "").trim().toLowerCase();
  if (!SUPPORTED_TARGETS.includes(normalizedTarget)) {
    throw new Error(`Unsupported rules target '${target}'. Valid: ${SUPPORTED_TARGETS.join(", ")}`);
  }

  const compiled = String(masterMarkdown || "").replace(
    TARGET_BLOCK_RE,
    (_full, rawTargets, inner) => {
      const targets = rawTargets
        .split(/[,|\s]+/)
        .map((t) => t.trim().toLowerCase())
        .filter(Boolean);
      return targets.includes(normalizedTarget) ? inner.trim() : "";
    },
  );

  const cleaned = compiled
    .replace(/\r\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  if (normalizedTarget === "cursor" && !cleaned.startsWith("---\n")) {
    const desc = opts.description || "Open Agent Vault compiled rules";
    const globs = opts.globs ?? "";
    const alwaysApply = opts.alwaysApply ?? true;
    const frontmatter = [
      "---",
      `description: ${desc}`,
      `globs: ${globs}`,
      `alwaysApply: ${alwaysApply ? "true" : "false"}`,
      "---",
      "",
    ].join("\n");
    return `${frontmatter}${cleaned}\n`;
  }

  return `${cleaned}\n`;
}

export function compileAllTargets(masterMarkdown, targets = SUPPORTED_TARGETS, opts = {}) {
  const out = {};
  for (const t of targets) {
    out[t] = compileRulesForTarget(masterMarkdown, t, opts);
  }
  return out;
}

export function syncCompiledRules(masterPath, opts = {}) {
  const homeDir = opts.homeDir || os.homedir();
  const cwd = opts.cwd || process.cwd();
  const absMaster = expandHome(masterPath, homeDir, cwd);
  if (!fs.existsSync(absMaster)) {
    throw new Error(`Master rules file not found: ${absMaster}`);
  }

  const masterMarkdown = fs.readFileSync(absMaster, "utf8");
  const targets = opts.targets || SUPPORTED_TARGETS;
  const targetPaths = { ...DEFAULT_TARGET_PATHS, ...(opts.targetPaths || {}) };
  const compiled = compileAllTargets(masterMarkdown, targets, opts);

  const results = [];
  for (const target of targets) {
    const destSpec = targetPaths[target];
    if (!destSpec) continue;
    const absDest = expandHome(destSpec, homeDir, cwd);
    const content = compiled[target];
    if (!opts.dryRun) {
      fs.mkdirSync(path.dirname(absDest), { recursive: true });
      fs.writeFileSync(absDest, content, "utf8");
    }
    results.push({
      target,
      path: absDest,
      bytes: Buffer.byteLength(content, "utf8"),
      content,
    });
  }

  return { masterPath: absMaster, targets: results };
}

/**
 * Scans text for credential patterns (mirrors src/redaction.ts without cross-boundary imports).
 */
export function scanLocalSecrets(content) {
  const findings = [];
  const lines = String(content || "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] || "";
    for (const rule of SECRET_RULES) {
      rule.pattern.lastIndex = 0;
      const match = rule.pattern.exec(line);
      if (match) {
        const raw = match[0];
        const masked = raw.length > 10 ? `${raw.slice(0, 4)}...${raw.slice(-4)}` : "***";
        findings.push({ rule: rule.name, line: i + 1, snippet: masked });
      }
    }
  }
  return findings;
}

/**
 * Redacts detected secrets in-place so captured transcripts are safe to persist to cloud contexts.
 */
export function redactSecrets(content) {
  const findings = scanLocalSecrets(content);
  let redacted = String(content || "");
  let count = 0;
  for (const rule of SECRET_RULES) {
    rule.pattern.lastIndex = 0;
    redacted = redacted.replace(rule.pattern, () => {
      count += 1;
      return `[REDACTED:${rule.name}]`;
    });
  }
  return { redacted, count, findings };
}

function extractTextFromContent(content) {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === "string") return part;
        if (part && typeof part.text === "string") return part.text;
        if (part && typeof part.content === "string") return part.content;
        return "";
      })
      .filter(Boolean)
      .join("\n");
  }
  if (content && typeof content.text === "string") return content.text;
  return "";
}

function normalizeTranscriptMessages(rawText) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) return [];

  // 1. Try single JSON document ({ messages: [...] } or [...])
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      const list = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed.messages)
          ? parsed.messages
          : [parsed];
      return list
        .map((item) => {
          const msg = item?.message && typeof item.message === "object" ? item.message : item;
          const role = String(msg?.role || item?.role || item?.type || "note").toLowerCase();
          const text = extractTextFromContent(msg?.content ?? item?.content ?? item?.text ?? "");
          return text.trim() ? { role, text: text.trim() } : null;
        })
        .filter(Boolean);
    } catch {
      // Fall through to JSONL parsing
    }
  }

  // 2. Try JSONL (one JSON record per line)
  const lines = trimmed.split(/\r?\n/);
  const jsonlMessages = [];
  let jsonlHits = 0;
  for (const line of lines) {
    const s = line.trim();
    if (!s.startsWith("{")) continue;
    try {
      const item = JSON.parse(s);
      jsonlHits += 1;
      const msg = item?.message && typeof item.message === "object" ? item.message : item;
      const role = String(msg?.role || item?.role || item?.type || "note").toLowerCase();
      const text = extractTextFromContent(msg?.content ?? item?.content ?? item?.text ?? "");
      if (text.trim()) jsonlMessages.push({ role, text: text.trim() });
    } catch {
      // ignore non-JSON lines
    }
  }
  if (jsonlHits > 0 && jsonlMessages.length > 0) {
    return jsonlMessages;
  }

  // 3. Fallback: plain text / Markdown transcript
  return [{ role: "transcript", text: trimmed }];
}

const FILE_PATH_RE = /\b(?:src|cli|test|migrations|scripts|app|lib|packages)\/[a-zA-Z0-9._/-]+\.[a-zA-Z0-9]{1,8}\b/g;

/**
 * Parses a local agent session transcript (read-only) into a structured, secret-redacted Markdown context.
 */
export function parseSessionTranscript(rawText, opts = {}) {
  const { redacted, count: redactedCount, findings } = redactSecrets(rawText);
  const messages = normalizeTranscriptMessages(redacted);
  const agent = opts.agent || "local-session";

  const userMsgs = messages.filter((m) => m.role === "user" || m.role === "human");
  const assistantMsgs = messages.filter((m) => m.role === "assistant" || m.role === "model");

  const firstGoal = (userMsgs[0]?.text || messages[0]?.text || "Captured session").split(/\r?\n/)[0].slice(0, 140);
  const title = opts.title || firstGoal;

  const fileMatches = new Set();
  for (const m of messages) {
    const matches = m.text.match(FILE_PATH_RE) || [];
    for (const f of matches) fileMatches.add(f);
  }
  const files = Array.from(fileMatches).slice(0, 30);

  const highlights = assistantMsgs
    .slice(-5)
    .map((m) => m.text.split(/\r?\n/).find((l) => l.trim().length > 0) || "")
    .filter(Boolean)
    .map((l) => `- ${l.slice(0, 220)}`);

  const openItems = messages
    .flatMap((m) => m.text.split(/\r?\n/))
    .filter((l) => /\b(?:TODO|FIXME|NEXT|PENDING|REMAINING)\b/i.test(l))
    .slice(0, 8)
    .map((l) => `- ${l.trim().slice(0, 200)}`);

  const lines = [
    `# ${title}`,
    "",
    `- **Source Agent**: \`${agent}\``,
    `- **Messages Parsed**: ${messages.length}${redactedCount > 0 ? ` (${redactedCount} secret(s) redacted)` : ""}`,
    "",
    "## Goal",
    "",
    firstGoal,
  ];

  if (highlights.length > 0) {
    lines.push("", "## Key Decisions & Highlights", "", ...highlights);
  }
  if (files.length > 0) {
    lines.push("", "## Touched Files", "", ...files.map((f) => `- \`${f}\``));
  }
  if (openItems.length > 0) {
    lines.push("", "## Open Items", "", ...openItems);
  }

  const tail = messages.slice(-4);
  if (tail.length > 0) {
    lines.push("", "## Recent Exchange", "");
    for (const m of tail) {
      lines.push(`### ${m.role}`, "", m.text.slice(0, 1200), "");
    }
  }

  const content = lines.join("\n").trim() + "\n";
  const summary = `${agent} session (${messages.length} msgs, ${files.length} files${redactedCount ? `, ${redactedCount} redacted` : ""})`;

  return {
    title,
    summary,
    content,
    redactedCount,
    findings,
    messageCount: messages.length,
    files,
  };
}

/**
 * Read-only scan for the most recent local transcript file across Claude Code, Codex, and Antigravity.
 */
export function findLatestTranscript(homeDir = os.homedir()) {
  const candidates = [
    { agent: "claude", root: path.join(homeDir, ".claude", "projects") },
    { agent: "codex", root: path.join(homeDir, ".codex", "sessions") },
    { agent: "antigravity", root: path.join(homeDir, ".gemini", "antigravity", "brain") },
  ];

  let best = null;

  function walk(dir, agent, depth) {
    if (depth > 4 || !fs.existsSync(dir)) return;
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full, agent, depth + 1);
      } else if (entry.isFile() && (entry.name.endsWith(".jsonl") || entry.name === "transcript.jsonl")) {
        try {
          const stat = fs.statSync(full);
          if (stat.size > 0 && (!best || stat.mtimeMs > best.mtimeMs)) {
            best = { agent, path: full, mtimeMs: stat.mtimeMs };
          }
        } catch {
          // ignore unreadable files
        }
      }
    }
  }

  for (const c of candidates) walk(c.root, c.agent, 0);
  return best;
}
