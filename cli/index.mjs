#!/usr/bin/env node
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const CONFIG_PATH = path.join(os.homedir(), ".open-agent-vault.json");

const DEFAULT_RULE_FILES = [
  { slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md" },
  { slug: "antigravity/AGENTS.md", targetPath: "~/.gemini/config/AGENTS.md" },
  { slug: "claude/CLAUDE.md", targetPath: "~/.claude/CLAUDE.md" },
];

const DEFAULT_SKILL_ROOTS = ["~/.agents/skills"];

function expandHome(p) {
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return path.resolve(p);
}

function sha256(text) {
  return crypto.createHash("sha256").update(text, "utf8").digest("hex");
}

function parseFlags(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const key = arg.slice(2);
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

function loadConfig() {
  if (!fs.existsSync(CONFIG_PATH)) {
    throw new Error(
      `Missing config at ${CONFIG_PATH}. Run: oav init --url <worker-url> --token <api-key>`,
    );
  }
  return JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
}

async function apiRequest(cfg, endpoint, options = {}) {
  const base = cfg.url.replace(/\/+$/, "");
  const res = await fetch(`${base}${endpoint}`, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${cfg.token}`,
      ...(options.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(`${res.status} ${data.error || res.statusText}`);
  }
  return data;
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
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(cfg, null, 2) + "\n", { mode: 0o600 });
  const health = await apiRequest(cfg, "/api/health");
  console.log(`Initialized ${CONFIG_PATH} (connected to ${health.service})`);
}

async function cmdStatus() {
  const cfg = loadConfig();
  const local = discoverLocalAssets(cfg);
  const { items: remote } = await apiRequest(cfg, "/api/items?limit=500");
  const remoteMap = new Map(remote.map((r) => [`${r.kind}:${r.slug}`, r]));

  let synced = 0;
  let dirty = 0;
  let localOnly = 0;

  for (const asset of local) {
    const match = remoteMap.get(`${asset.kind}:${asset.slug}`);
    if (!match) {
      localOnly += 1;
      console.log(`  [local-only] ${asset.kind}/${asset.slug}`);
    } else if (match.sha256 !== asset.sha256) {
      dirty += 1;
      console.log(`  [modified]   ${asset.kind}/${asset.slug}`);
    } else {
      synced += 1;
    }
  }

  console.log(
    `\nDiscovered ${local.length} local assets: ${synced} synced, ${dirty} modified, ${localOnly} local-only (remote total: ${remote.length})`,
  );
}

async function cmdPush(flags) {
  const cfg = loadConfig();
  const local = discoverLocalAssets(cfg);
  if (local.length === 0) {
    console.log("No local skills, rules, or knowledge files found.");
    return;
  }

  const { items: remote } = await apiRequest(cfg, "/api/items?limit=500");
  const remoteMap = new Map(remote.map((r) => [`${r.kind}:${r.slug}`, r.sha256]));
  const changed = local.filter((a) => remoteMap.get(`${a.kind}:${a.slug}`) !== a.sha256);

  if (changed.length === 0 && !flags.force) {
    console.log(`All ${local.length} assets are already up to date.`);
    return;
  }

  const batch = flags.force ? local : changed;
  const res = await apiRequest(cfg, "/api/sync/push", {
    method: "POST",
    body: JSON.stringify({
      device: cfg.device || os.hostname(),
      allowSecrets: Boolean(flags["allow-secrets"]),
      items: batch.map(({ kind, slug, title, content, targetPath }) => ({
        kind,
        slug,
        title,
        content,
        targetPath,
      })),
    }),
  });

  const updated = res.results.filter((r) => !r.unchanged).length;
  console.log(`Pushed ${updated} updated, ${res.results.length - updated} unchanged.`);
  if (res.blocked?.length) {
    console.warn(`Blocked ${res.blocked.length} file(s) containing secret patterns:`);
    for (const b of res.blocked) {
      console.warn(`  - ${b.slug}: ${b.secrets.map((s) => `${s.rule}@L${s.line}`).join(", ")}`);
    }
  }
}

async function cmdPull(flags) {
  const cfg = loadConfig();
  const { items } = await apiRequest(cfg, "/api/items?limit=500");
  let written = 0;
  let skipped = 0;

  for (const meta of items) {
    if (!meta.targetPath) {
      skipped += 1;
      continue;
    }
    const abs = expandHome(meta.targetPath);
    if (fs.existsSync(abs)) {
      const current = fs.readFileSync(abs, "utf8");
      if (sha256(current) === meta.sha256) {
        skipped += 1;
        continue;
      }
      if (!flags["no-backup"]) {
        fs.copyFileSync(abs, `${abs}.bak`);
      }
    } else {
      fs.mkdirSync(path.dirname(abs), { recursive: true });
    }

    const { item } = await apiRequest(
      cfg,
      `/api/items/${meta.kind}/${encodeURIComponent(meta.slug)}`,
    );
    fs.writeFileSync(abs, item.content, "utf8");
    written += 1;
    console.log(`  [pulled] ${meta.kind}/${meta.slug} -> ${meta.targetPath}`);
  }

  console.log(`\nPull complete: ${written} written, ${skipped} skipped.`);
}

async function cmdMemory(sub, rest, flags) {
  const cfg = loadConfig();
  if (sub === "add") {
    const content = rest.join(" ").trim();
    if (!content) throw new Error("Usage: oav memory add \"<text>\" [--category habit]");
    const { memory } = await apiRequest(cfg, "/api/memories", {
      method: "POST",
      body: JSON.stringify({
        content,
        category: flags.category || "habit",
        sourceAgent: "cli",
      }),
    });
    console.log(`Saved memory ${memory.id}`);
    return;
  }
  const q = rest.join(" ").trim();
  const params = q ? `?q=${encodeURIComponent(q)}` : "";
  const { memories } = await apiRequest(cfg, `/api/memories${params}`);
  for (const m of memories) {
    console.log(`[${m.category}] ${m.content} (${m.updatedAt.slice(0, 10)})`);
  }
}

async function cmdTask(sub, rest, flags) {
  const cfg = loadConfig();
  if (sub === "add") {
    const title = rest.join(" ").trim();
    if (!title) throw new Error("Usage: oav task add \"<title>\" [--status open] [--notes \"...\"]");
    const { task } = await apiRequest(cfg, "/api/tasks", {
      method: "POST",
      body: JSON.stringify({
        title,
        status: flags.status || "open",
        project: flags.project || "",
        notes: flags.notes || "",
        sourceAgent: "cli",
      }),
    });
    console.log(`Logged task ${task.id} [${task.status}]`);
    return;
  }
  const { tasks } = await apiRequest(cfg, "/api/tasks");
  for (const t of tasks) {
    console.log(`[${t.status}] ${t.title}${t.project ? ` (${t.project})` : ""}`);
  }
}

async function main() {
  const { positionals, flags } = parseFlags(process.argv.slice(2));
  const [cmd, sub, ...rest] = positionals;

  switch (cmd) {
    case "init":
      await cmdInit(flags);
      break;
    case "status":
      await cmdStatus();
      break;
    case "push":
      await cmdPush(flags);
      break;
    case "pull":
      await cmdPull(flags);
      break;
    case "memory":
      await cmdMemory(sub || "list", rest, flags);
      break;
    case "task":
      await cmdTask(sub || "list", rest, flags);
      break;
    default:
      console.log(`Open Agent Vault CLI (oav)

Commands:
  oav init --url <worker-url> --token <api-key>   Configure vault connection
  oav status                                       Compare local skills/rules with cloud
  oav push [--force] [--allow-secrets]             Upload changed local skills & rules
  oav pull [--no-backup]                           Restore cloud skills & rules locally
  oav memory add "<text>" [--category habit]       Save a habit or preference
  oav memory list [query]                          Search cloud memories
  oav task add "<title>" [--status done] [--notes] Log a task record
  oav task list                                    List cloud tasks`);
  }
}

main().catch((err) => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
