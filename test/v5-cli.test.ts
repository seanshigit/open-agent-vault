import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- CLI modules are plain ESM JS
import { HELP_TEXT, cmdCapture, cmdContext, cmdMemory } from "../cli/commands.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { encryptContent } from "../cli/e2ee.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { assertSafeHomeSubpath, cmdHooks, getAntigravityHookStatus, getClaudeHookStatus, getCodexHookStatus, installAntigravityHook, installClaudeHook, installCodexHook, patchCodexFeaturesToml, readSessionReceipt, runStopHook, uninstallAntigravityHook, uninstallClaudeHook, uninstallCodexHook, validateUntrustedTranscriptPath } from "../cli/hooks.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { isLocalOnlyCommand, parseFlags } from "../cli/index.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { MAX_RECONCILE_BYTES, cmdFeedback, cmdNote, cmdOutline, cmdSection, insertBulletIntoMarkdownSection, readBoundedStdin } from "../cli/note.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { SAFE_SUBCOMMANDS, buildInsightsData, formatInsightsMarkdown, readTelemetryEvents, sanitizeTelemetryCommand } from "../cli/telemetry.mjs";
import { createApp } from "../src/index";
import { parseMarkdownOutline, readMarkdownSection } from "../src/markdown";

const CLI_INDEX_PATH = path.resolve(process.cwd(), "cli/index.mjs");

function sha256(s: string): string {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function runNodeAsync(
  args: string[],
  opts: { input?: string; env?: NodeJS.ProcessEnv; cwd?: string } = {},
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, args, {
      env: opts.env || process.env,
      cwd: opts.cwd,
      stdio: ["pipe", "pipe", "pipe"],
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    child.stdout.on("data", (c) => outChunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    child.stderr.on("data", (c) => errChunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
    child.on("error", reject);
    child.on("close", (code) => {
      resolve({
        status: code,
        stdout: Buffer.concat(outChunks).toString("utf8"),
        stderr: Buffer.concat(errChunks).toString("utf8"),
      });
    });
    if (opts.input !== undefined) {
      child.stdin.end(opts.input);
    } else {
      child.stdin.end();
    }
  });
}

function startLocalServer(
  handler: (req: { method: string; url: string; headers: http.IncomingHttpHeaders; body: string }) => {
    status?: number;
    contentType?: string;
    body: unknown;
  },
): Promise<{ url: string; close: () => Promise<void> }> {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c) => chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c)));
      req.on("end", () => {
        try {
          const out = handler({
            method: req.method || "GET",
            url: req.url || "/",
            headers: req.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          });
          const status = out.status ?? 200;
          const isStr = typeof out.body === "string";
          const ct = out.contentType || (isStr ? "text/plain; charset=utf-8" : "application/json");
          res.writeHead(status, { "Content-Type": ct });
          res.end(isStr ? out.body : JSON.stringify(out.body));
        } catch (err) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
        }
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Failed to bind local test server"));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise<void>((done) => server.close(() => done())),
      });
    });
  });
}

describe("v5 CLI: Telemetry Allowlist Parity, Flag Parsing & Insights Governance", () => {
  it("matches src/insights.ts CMDS/SUBS 100% verbatim and rejects positional leaks on POST /api/telemetry", async () => {
    const insightsSrc = fs.readFileSync(path.resolve(process.cwd(), "src/insights.ts"), "utf8");
    const cmdsMatch = /const CMDS = setOf\("([^"]+)"\)/.exec(insightsSrc);
    const subsMatch = /const SUBS = setOf\("([^"]+)", true\)/.exec(insightsSrc);
    expect(cmdsMatch).not.toBeNull();
    expect(subsMatch).not.toBeNull();

    const workerCmds = new Set((cmdsMatch?.[1] ?? "").split(" "));
    const workerSubs = new Set(["", ...(subsMatch?.[1] ?? "").split(" ")]);

    const cliCmds = new Set([...Object.keys(SAFE_SUBCOMMANDS), "unknown"]);
    const cliSubs = new Set([
      "",
      "upload",
      ...Object.values(SAFE_SUBCOMMANDS as Record<string, string[]>).flat(),
    ]);

    expect([...cliCmds].sort()).toEqual([...workerCmds].sort());
    expect([...cliSubs].sort()).toEqual([...workerSubs].sort());

    // Verify all v5 commands/subcommands are explicitly present
    expect(SAFE_SUBCOMMANDS.outline).toEqual([]);
    expect(SAFE_SUBCOMMANDS.section).toEqual([]);
    expect(SAFE_SUBCOMMANDS.note).toEqual([]);
    expect(SAFE_SUBCOMMANDS.feedback).toEqual([]);
    expect(SAFE_SUBCOMMANDS.hooks).toContain("stop");

    // Verify every (cmd, sub) in SAFE_SUBCOMMANDS is accepted 200 by Worker POST /api/telemetry
    const pairs: Array<{ cmd: string; sub?: string }> = [];
    for (const [cmd, subs] of Object.entries(SAFE_SUBCOMMANDS as Record<string, string[]>)) {
      pairs.push({ cmd });
      for (const sub of subs) pairs.push({ cmd, sub });
    }

    const app = createApp();
    const minEnv = {
      VAULT_API_KEY: "tok",
      VAULT_NAME: "OAV",
      VAULT_DB: {
        batch: async (stmts: unknown[]) => stmts.map(() => ({ success: true, meta: { changes: 1 } })),
        prepare: () => ({
          bind() {
            return this;
          },
          first: async () => null,
          all: async () => ({ results: [] }),
          run: async () => ({ meta: { changes: 1 } }),
        }),
      },
      VAULT_BUCKET: {},
    };

    const nowIso = new Date().toISOString();
    for (let i = 0; i < pairs.length; i += 40) {
      const chunk = pairs.slice(i, i + 40).map((p, idx) => ({
        eventId: `v5par_${i}_${idx}_${"0".repeat(8)}`,
        ts: nowIso,
        cmd: p.cmd,
        ...(p.sub ? { sub: p.sub } : {}),
        durationMs: 10,
        ok: true,
        httpRetries: 0,
        proxyActive: false,
      }));
      const res = await app.request(
        "/api/telemetry",
        {
          method: "POST",
          headers: { Authorization: "Bearer tok", "Content-Type": "application/json" },
          body: JSON.stringify({ events: chunk }),
        },
        minEnv as never,
      );
      expect(res.status, `batch ${i}: ${await res.clone().text()}`).toBe(200);
    }

    // Zero-PII positional stripping locally + 400 rejection on Worker
    expect(sanitizeTelemetryCommand("outline", "secret-slug")).toEqual({ cmd: "outline", sub: undefined });
    expect(sanitizeTelemetryCommand("section", "s0002")).toEqual({ cmd: "section", sub: undefined });
    expect(sanitizeTelemetryCommand("note", "private-heading")).toEqual({ cmd: "note", sub: undefined });
    expect(sanitizeTelemetryCommand("feedback", "550e8400-e29b")).toEqual({ cmd: "feedback", sub: undefined });
    expect(sanitizeTelemetryCommand("hooks", "stop")).toEqual({ cmd: "hooks", sub: "stop" });

    for (const bad of [
      { cmd: "outline", sub: "secret-slug" },
      { cmd: "section", sub: "s0002" },
      { cmd: "note", sub: "/Users/me/secret" },
      { cmd: "feedback", sub: "used" },
    ]) {
      const res = await app.request(
        "/api/telemetry",
        {
          method: "POST",
          headers: { Authorization: "Bearer tok", "Content-Type": "application/json" },
          body: JSON.stringify({ events: [{ ts: nowIso, cmd: bad.cmd, sub: bad.sub, durationMs: 4, ok: true }] }),
        },
        minEnv as never,
      );
      expect(res.status, `expected 400 for ${bad.cmd}/${bad.sub}`).toBe(400);
    }
  });

  it("parses v5 boolean/value flags without eating positionals, classifies foreground stop hook as local-only, and renders governance insights", () => {
    // Boolean flags MUST NOT swallow following positional args
    expect(parseFlags(["note", "--stdin", "--reconcile", "handoff", "--section", "Decisions"])).toEqual({
      positionals: ["note", "handoff"],
      flags: { stdin: true, reconcile: true, section: "Decisions" },
    });
    expect(parseFlags(["feedback", "--verify", "used", "mem-1", "--kind=context", "--json"])).toEqual({
      positionals: ["feedback", "used", "mem-1"],
      flags: { verify: true, kind: "context", json: true },
    });
    expect(parseFlags(["outline", "--context", "arch-doc", "--json"])).toEqual({
      positionals: ["outline", "arch-doc"],
      flags: { context: true, json: true },
    });
    expect(parseFlags(["hooks", "run", "--detached", "stop", "--agent", "codex"])).toEqual({
      positionals: ["hooks", "run", "stop"],
      flags: { detached: true, agent: "codex" },
    });
    // Optional-value --git still captures repoDir when provided
    expect(parseFlags(["hooks", "install", "--git", "/tmp/repo", "--agent", "all", "--dry-run"])).toEqual({
      positionals: ["hooks", "install"],
      flags: { git: "/tmp/repo", agent: "all", "dry-run": true },
    });

    // Proxy bootstrap classification: foreground hooks run stop MUST stay local-only (<50ms)
    expect(isLocalOnlyCommand(["hooks", "run", "stop", "--agent", "claude"])).toBe(true);
    expect(isLocalOnlyCommand(["hooks", "run", "stop", "--agent", "codex"])).toBe(true);
    expect(isLocalOnlyCommand(["hooks", "run", "stop", "--agent", "antigravity"])).toBe(true);
    expect(isLocalOnlyCommand(["hooks", "run", "stop", "--agent", "claude", "--detached"])).toBe(false);
    expect(isLocalOnlyCommand(["hooks", "run", "post-commit"])).toBe(false);
    expect(isLocalOnlyCommand(["outline", "skill", "demo"])).toBe(false);
    expect(isLocalOnlyCommand(["section", "context", "demo", "s0001"])).toBe(false);
    expect(isLocalOnlyCommand(["note", "demo", "--stdin"])).toBe(false);
    expect(isLocalOnlyCommand(["feedback", "used", "mem-1"])).toBe(false);

    // HELP_TEXT exposes all v5 commands
    expect(HELP_TEXT).toContain("oav outline");
    expect(HELP_TEXT).toContain("oav section");
    expect(HELP_TEXT).toContain("oav note");
    expect(HELP_TEXT).toContain("oav feedback");
    expect(HELP_TEXT).toContain("claude|codex|antigravity|all");

    // Governance summary + STALE_MEMORIES / LOW_ADOPTION_MEMORY in buildInsightsData + formatInsightsMarkdown
    const report = buildInsightsData({
      events: [],
      cloudInsights: {
        windowDays: 7,
        generatedAt: "2026-12-27T08:00:00.000Z",
        principal: { actor: "master", scopes: ["admin"], isAdmin: true },
        inventory: { skills: 4, rules: 2, knowledge: 1, items: 7, projects: 1, contexts: 4, memories: 6, tasks: 0 },
        governance: {
          memoriesByStatus: { active: 2, pending_verification: 3, outdated: 1, archived: 0 },
          contextsByStatus: { active: 2, pending_verification: 2, outdated: 0, archived: 0 },
          feedback: { totalUsed: 2, totalRejected: 6, adoptionRate: 25 },
        },
        telemetry: { hasData: false, totalRuns: 0, okRuns: 0, failedRuns: 0, successRate: 100, totalRetries: 0, watchSyncFastPathRate: null, commands: [], errorCounts: {} },
        topActions: [],
        topActors: [],
        recentSyncs: [],
        frictions: [
          {
            severity: "medium",
            code: "STALE_MEMORIES",
            evidence: "6/10 memories/contexts are pending (5) or outdated (1) (60%).",
            recommendation: "Verify pending records via `oav feedback used <id> --verify` or archive outdated entries.",
          },
          {
            severity: "medium",
            code: "LOW_ADOPTION_MEMORY",
            evidence: "Recall adoption rate is 25% (2 used vs 6 rejected).",
            recommendation: "Prune noisy memories via `oav feedback outdated <id>` and tighten project scoping.",
          },
        ],
      },
      days: 7,
    });
    expect(report.governance.feedback.adoptionRate).toBe(25);
    expect(report.cloud.governance.memoriesByStatus.pending_verification).toBe(3);
    expect(report.frictions.map((f: { code: string }) => f.code)).toContain("STALE_MEMORIES");
    expect(report.frictions.map((f: { code: string }) => f.code)).toContain("LOW_ADOPTION_MEMORY");

    const md = formatInsightsMarkdown(report);
    expect(md).toContain("### Memory & Context Governance");
    expect(md).toContain("**3** pending_verification");
    expect(md).toContain("adoption rate **25%**");
    expect(md).toContain("STALE_MEMORIES");
    expect(md).toContain("LOW_ADOPTION_MEMORY");

    // Zero-division adoptionRate === null renders em-dash (never NaN)
    const zeroFb = buildInsightsData({
      cloudInsights: {
        windowDays: 7,
        generatedAt: "2026-12-27T08:00:00.000Z",
        inventory: { items: 1, memories: 1, contexts: 0 },
        governance: {
          memoriesByStatus: { active: 1, pending_verification: 0, outdated: 0, archived: 0 },
          contextsByStatus: { active: 0, pending_verification: 0, outdated: 0, archived: 0 },
          feedback: { totalUsed: 0, totalRejected: 0, adoptionRate: null },
        },
        frictions: [],
      },
    });
    const zeroMd = formatInsightsMarkdown(zeroFb);
    expect(zeroMd).toContain("adoption rate **—**");
    expect(zeroMd).not.toContain("NaN");
  });
});

describe("v5 CLI: oav outline, oav section & Governance Flag Forwarding (E2E)", () => {
  it("fetches outline, reassembles UTF-8 CJK/emoji section chunks with 0 U+FFFD, enforces CAS 409 and E2EE fail-closed", async () => {
    const sampleDoc = [
      "Preamble text.",
      "",
      "# Architecture Overview",
      "```md",
      "# Fake Heading Inside Backtick Fence",
      "```",
      "~~~md",
      "## Fake Heading Inside Tilde Fence",
      "~~~",
      "",
      "## 架构设计 🚀",
      ...Array.from({ length: 18 }, (_, i) => `- 第${i + 1}条：中文与表情符号边界切片测试 🚀✨ 数据一致性校验`),
      "",
      "## Rollout Checklist",
      "- Verify D1 migration 0006",
    ].join("\n");
    const docSha = sha256(sampleDoc);
    const e2eeDoc = encryptContent("Top secret content", "test-passphrase-123");
    const e2eeSha = sha256(e2eeDoc);

    const server = await startLocalServer(({ url }) => {
      const u = new URL(url, "http://127.0.0.1");
      const view = u.searchParams.get("view") || "full";
      const isEncrypted = u.pathname.endsWith("/e2ee-doc");
      const content = isEncrypted ? e2eeDoc : sampleDoc;
      const curSha = isEncrypted ? e2eeSha : docSha;

      if (view === "outline") {
        if (content.startsWith("oav-e2ee-v1:")) {
          return {
            body: {
              outline: {
                kind: "context",
                slug: "e2ee-doc",
                sha256: curSha,
                version: 1,
                encrypted: true,
                totalBytes: Buffer.byteLength(content, "utf8"),
                totalLines: 0,
                sections: [],
              },
            },
          };
        }
        const parsed = parseMarkdownOutline(content, curSha);
        return {
          body: {
            outline: {
              kind: "context",
              slug: "arch-doc",
              version: 3,
              ...parsed,
            },
          },
        };
      }

      if (view === "section") {
        if (content.startsWith("oav-e2ee-v1:")) {
          return {
            status: 400,
            body: { error: "Encrypted document cannot be sliced server-side; decrypt locally." },
          };
        }
        const expected = u.searchParams.get("expectedSha256");
        if (expected && expected.toLowerCase() !== curSha.toLowerCase()) {
          return {
            status: 409,
            body: { error: "Document changed since outline was fetched", currentSha256: curSha, currentVersion: 3 },
          };
        }
        const secId = u.searchParams.get("sectionId") || "";
        const offset = Number(u.searchParams.get("offset") || "0");
        const maxBytes = Number(u.searchParams.get("maxBytes") || "8192");
        const sliced = readMarkdownSection(content, { sectionId: secId, offset, maxBytes });
        if (!sliced) return { status: 404, body: { error: "Section not found" } };
        return {
          body: {
            section: { kind: "context", slug: "arch-doc", sha256: curSha, version: 3, ...sliced },
          },
        };
      }

      return { status: 404, body: { error: "Not found" } };
    });

    const tmpHome = makeTempDir("oav-v5-outline-");
    try {
      fs.writeFileSync(
        path.join(tmpHome, ".open-agent-vault.json"),
        JSON.stringify({ url: server.url, token: "test-tok", device: "test-box" }),
        { mode: 0o600 },
      );

      const env = { ...process.env, HOME: tmpHome, OAV_NO_PROXY: "1" };

      // 1. Real CLI subprocess: oav outline context arch-doc --json
      const outProc = await runNodeAsync([CLI_INDEX_PATH, "outline", "context", "arch-doc", "--json"], { env });
      expect(outProc.status, outProc.stderr).toBe(0);
      const outJson = JSON.parse(outProc.stdout);
      expect(outJson.outline.encrypted).toBe(false);
      const headings = outJson.outline.sections.map((s: { heading: string }) => s.heading);
      expect(headings).toContain("架构设计 🚀");
      expect(headings).not.toContain("Fake Heading Inside Backtick Fence");
      expect(headings).not.toContain("Fake Heading Inside Tilde Fence");

      const cjkSec = outJson.outline.sections.find((s: { heading: string }) => s.heading === "架构设计 🚀");
      expect(cjkSec).toBeDefined();

      // 2. Full multi-chunk retrieval via cmdSection against live HTTP server (7+ chunks, 0 U+FFFD)
      const directCtx = {
        loadConfig: () => ({ url: server.url, token: "test-tok" }),
        apiRequest: async (cfg: { url: string; token: string }, ep: string) => {
          const r = await fetch(`${cfg.url}${ep}`, { headers: { Authorization: `Bearer ${cfg.token}` } });
          const j = (await r.json()) as Record<string, unknown>;
          if (!r.ok) throw new Error(`${r.status} ${j.error || r.statusText}`);
          return j;
        },
      };
      const origLog = console.log;
      const logs: string[] = [];
      console.log = (...args: unknown[]) => logs.push(args.map(String).join(" "));
      let offset = 0;
      let assembled = "";
      let chunks = 0;
      try {
        await cmdOutline(directCtx, ["context", "arch-doc"], {});
        expect(logs.join("\n")).toContain("ID      | Lvl | Lines");
        expect(logs.join("\n")).toContain("架构设计 🚀");
        logs.length = 0;
        while (true) {
          const secJson = await cmdSection(directCtx, ["context", "arch-doc", cjkSec.sectionId], {
            offset: String(offset),
            "max-bytes": "256",
            "expected-sha256": docSha,
            json: true,
          });
          expect(secJson.section.content).not.toContain("\uFFFD");
          assembled += secJson.section.content;
          chunks += 1;
          if (!secJson.section.truncated) break;
          expect(secJson.section.nextOffset).toBeGreaterThan(offset);
          offset = secJson.section.nextOffset;
        }
      } finally {
        console.log = origLog;
      }
      expect(chunks).toBeGreaterThanOrEqual(4);
      expect(assembled).toContain("## 架构设计 🚀");
      expect(assembled).toContain("第18条");
      expect(assembled).not.toContain("\uFFFD");

      // Also verify real CLI subprocess for `oav section ... --max-bytes 256 --expected-sha256`
      const firstSecProc = await runNodeAsync(
        [
          CLI_INDEX_PATH,
          "section",
          "context",
          "arch-doc",
          cjkSec.sectionId,
          "--offset",
          "0",
          "--max-bytes",
          "256",
          "--expected-sha256",
          docSha,
          "--json",
        ],
        { env },
      );
      expect(firstSecProc.status, firstSecProc.stderr).toBe(0);
      const firstSecJson = JSON.parse(firstSecProc.stdout);
      expect(firstSecJson.section.truncated).toBe(true);
      expect(firstSecJson.section.content).not.toContain("\uFFFD");

      // 3. Stale expectedSha256 triggers HTTP 409 non-zero exit
      const staleRes = await runNodeAsync(
        [CLI_INDEX_PATH, "section", "context", "arch-doc", cjkSec.sectionId, "--expected-sha256", "0".repeat(64)],
        { env },
      );
      expect(staleRes.status).not.toBe(0);
      expect(staleRes.stderr).toContain("409");

      // 4. E2EE fail-closed on outline + section
      const e2eeOutProc = await runNodeAsync(
        [CLI_INDEX_PATH, "outline", "context", "e2ee-doc", "--json"],
        { env },
      );
      expect(e2eeOutProc.status, e2eeOutProc.stderr).toBe(0);
      expect(JSON.parse(e2eeOutProc.stdout).outline).toMatchObject({ encrypted: true, sections: [] });

      const e2eeSec = await runNodeAsync(
        [CLI_INDEX_PATH, "section", "context", "e2ee-doc", "s0001"],
        { env },
      );
      expect(e2eeSec.status).not.toBe(0);
      expect(e2eeSec.stderr).toContain("400");

      // 5. Telemetry logged strictly { cmd: "outline" } / { cmd: "section" } with ZERO slugs or sectionIds
      const telEvents = readTelemetryEvents({ homeDir: tmpHome, days: 7 });
      const outlineEv = telEvents.find((e: { cmd: string }) => e.cmd === "outline");
      const sectionEv = telEvents.find((e: { cmd: string }) => e.cmd === "section");
      expect(outlineEv).toBeDefined();
      expect(outlineEv.sub).toBeUndefined();
      expect(sectionEv).toBeDefined();
      expect(sectionEv.sub).toBeUndefined();
      const telRaw = fs.readFileSync(path.join(tmpHome, ".open-agent-vault-telemetry.jsonl"), "utf8");
      expect(telRaw).not.toContain("arch-doc");
      expect(telRaw).not.toContain(cjkSec.sectionId);
    } finally {
      await server.close();
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it("forwards v5 governance flags in cmdMemory, cmdContext, and cmdCapture cleanly", async () => {
    const calls: Array<{ endpoint: string; method: string; body?: Record<string, unknown> }> = [];
    const ctx = {
      loadConfig: () => ({ url: "https://vault.example", token: "tok" }),
      expandHome: (p: string) => p,
      sha256,
      apiRequest: async (_cfg: unknown, endpoint: string, opts?: { method?: string; body?: string }) => {
        const parsed = opts?.body ? JSON.parse(opts.body) : undefined;
        calls.push({ endpoint, method: opts?.method || "GET", body: parsed });
        if (endpoint === "/api/memories" && opts?.method === "POST") {
          return { memory: { id: "mem-1", status: parsed.status || "active" } };
        }
        if (endpoint.startsWith("/api/memories")) {
          return { memories: [] };
        }
        if (endpoint.startsWith("/api/contexts") && opts?.method === "PUT") {
          return { context: { slug: "ctx-1", version: 1, sizeBytes: 12 } };
        }
        if (endpoint.startsWith("/api/contexts")) {
          return { contexts: [] };
        }
        return {};
      },
    };

    await cmdMemory(ctx, "add", ["Always", "verify", "CAS"], {
      project: "oav",
      status: "pending_verification",
      json: true,
    });
    expect(calls[0]).toMatchObject({
      endpoint: "/api/memories",
      method: "POST",
      body: { content: "Always verify CAS", projectSlug: "oav", status: "pending_verification" },
    });

    await cmdMemory(ctx, "list", ["CAS"], {
      project: "oav",
      status: "pending_verification",
      "include-inactive": true,
      "include-cross-project": true,
      json: true,
    });
    expect(calls[1]?.endpoint).toContain("project=oav");
    expect(calls[1]?.endpoint).toContain("status=pending_verification");
    expect(calls[1]?.endpoint).toContain("includeInactive=1");
    expect(calls[1]?.endpoint).toContain("includeCrossProject=1");

    await cmdContext(ctx, "save", ["ctx-1"], {
      text: "hello",
      project: "oav",
      status: "pending_verification",
      "superseded-by": "ctx-2",
    });
    expect(calls[2]?.body).toMatchObject({
      project: "oav",
      status: "pending_verification",
      supersededBy: "ctx-2",
    });

    const tmpDir = makeTempDir("oav-v5-cap-");
    try {
      const trPath = path.join(tmpDir, "session.jsonl");
      fs.writeFileSync(trPath, `${JSON.stringify({ role: "user", content: "Deploy checklist" })}\n`, "utf8");
      await cmdCapture(ctx, {
        file: trPath,
        slug: "cap-test",
        project: "oav",
        status: "pending_verification",
        quiet: true,
      });
      const capCall = calls.find((c) => c.endpoint === "/api/contexts/cap-test");
      expect(capCall?.body).toMatchObject({ project: "oav", status: "pending_verification" });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("v5 CLI: oav note (Fence-Aware Append, Non-Suppressible PEM, Opt-In Reconcile, CAS & E2EE)", () => {
  it("appends bullets into fence-aware headings, caps stdin streaming, and refuses symlink --file inputs", async () => {
    const md = [
      "# Handoff",
      "",
      "```md",
      "## Decisions",
      "- fake fenced heading",
      "```",
      "",
      "## Decisions",
      "- 2026-12-26: Existing decision",
      "",
      "## Open Questions",
      "- Pending review",
    ].join("\n");

    const updated = insertBulletIntoMarkdownSection(md, "Decisions", "Use expectedSha256 CAS", {
      date: "2026-12-27",
    });
    expect(updated).toContain("- 2026-12-26: Existing decision\n- 2026-12-27: Use expectedSha256 CAS\n\n## Open Questions");
    expect(updated).toContain("```md\n## Decisions\n- fake fenced heading\n```");

    const createdSection = insertBulletIntoMarkdownSection(md, "New Section", "Created cleanly", {
      date: "2026-12-27",
    });
    expect(createdSection).toContain("## New Section\n\n- 2026-12-27: Created cleanly\n");

    expect(() =>
      insertBulletIntoMarkdownSection("oav-e2ee-v1:abc", "Decisions", "plaintext"),
    ).toThrow(/oav-e2ee-v1/i);

    // Bounded stdin cap
    const okText = await readBoundedStdin(Readable.from(["hello ", "world"]), 64);
    expect(okText).toBe("hello world");
    await expect(readBoundedStdin(Readable.from(["x".repeat(40), "y".repeat(40)]), 64)).rejects.toThrow(
      /exceeds maximum allowed size/i,
    );

    // Symlink --file refused before any API call
    const tmpDir = makeTempDir("oav-v5-notefile-");
    try {
      const secretTarget = path.join(tmpDir, "victim.txt");
      const linkPath = path.join(tmpDir, "note-link.md");
      fs.writeFileSync(secretTarget, "hello note", "utf8");
      fs.symlinkSync(secretTarget, linkPath);
      let apiCalls = 0;
      const ctx = {
        homeDir: tmpDir,
        loadConfig: () => ({ url: "https://vault.example", token: "tok" }),
        apiRequest: async () => {
          apiCalls += 1;
          return {};
        },
      };
      await expect(cmdNote(ctx, ["ctx-1"], { file: linkPath })).rejects.toThrow(/symlink/i);
      expect(apiCalls).toBe(0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("enforces CR-V5-BE03-02 (PEM non-bypass), CR-V5-BE03-03 (opt-in reconcile <=64KiB UTF-8 safe), review_conflict exit 2, CAS 409 & E2EE fail-closed", async () => {
    const calls: Array<{ endpoint: string; method: string; body?: Record<string, unknown> }> = [];
    const existingMd = "# Notes\n\n## Decisions\n\n- 2026-12-26: First\n";
    const existingSha = sha256(existingMd);
    let mode: "clean" | "conflict" | "e2ee" | "cas409" = "clean";

    const ctx = {
      skipExitCode: true,
      date: "2026-12-27",
      loadConfig: () => ({ url: "https://vault.example", token: "tok" }),
      apiRequest: async (_cfg: unknown, endpoint: string, opts?: { method?: string; body?: string }) => {
        const body = opts?.body ? JSON.parse(opts.body) : undefined;
        calls.push({ endpoint, method: opts?.method || "GET", body });
        if (endpoint === "/api/contexts/reconcile") {
          return mode === "conflict"
            ? {
                recommendation: "review_conflict",
                reason: "conflicting_directive",
                candidates: [{ kind: "context", slug: "handoff", status: "active", score: 88, snippet: "Never enable feature X" }],
              }
            : { recommendation: "create_new", reason: "no_overlap", candidates: [] };
        }
        if (endpoint === "/api/contexts/handoff" && (!opts?.method || opts.method === "GET")) {
          return {
            context: {
              slug: "handoff",
              title: "Handoff",
              summary: "Summary",
              project: "oav",
              content: mode === "e2ee" ? "oav-e2ee-v1:ciphertext" : existingMd,
              sha256: existingSha,
              version: 2,
            },
          };
        }
        if (endpoint === "/api/contexts/handoff" && opts?.method === "PUT") {
          if (mode === "cas409") {
            throw new Error("409 Context modified concurrently");
          }
          return { context: { slug: "handoff", version: 3, status: body.status || "active" } };
        }
        throw new Error(`404 Not found: ${endpoint}`);
      },
    };

    // CR-V5-BE03-02: PEM private key ALWAYS blocked locally even with --allow-secrets AND oav:allow-secret
    const pemNote =
      "-----BEGIN RSA PRIVATE KEY----- # oav:allow-secret\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----";
    await expect(
      cmdNote(ctx, ["handoff"], { text: pemNote, "allow-secrets": true }),
    ).rejects.toThrow(/Private Key Block/i);
    expect(calls).toHaveLength(0);

    // Non-PEM secret blocked by default, allowed with --allow-secrets
    const apiKeyNote = "Temporary token sk-proj-AbCdEfGhIjKlMnOpQrStUvWx1234";
    await expect(cmdNote(ctx, ["handoff"], { text: apiKeyNote })).rejects.toThrow(/422 Blocked locally/i);
    expect(calls).toHaveLength(0);
    const allowedRes = await cmdNote(ctx, ["handoff"], {
      text: apiKeyNote,
      "allow-secrets": true,
      json: true,
    });
    expect(allowedRes.written).toBe(true);

    // CR-V5-BE03-03: Reconcile is strictly opt-in (NOT called above)
    expect(calls.some((c) => c.endpoint === "/api/contexts/reconcile")).toBe(false);

    // When --reconcile IS passed with > 80 KiB CJK+emoji note, probe is UTF-8 safely truncated <= 65,536 B (0 U+FFFD)
    calls.length = 0;
    const hugeCjkNote = "重要架构笔记🚀".repeat(5000); // > 95 KiB UTF-8
    expect(Buffer.byteLength(hugeCjkNote, "utf8")).toBeGreaterThan(80_000);
    await cmdNote(ctx, ["handoff"], {
      section: "Decisions",
      text: hugeCjkNote,
      reconcile: true,
      json: true,
    });
    const recCall = calls.find((c) => c.endpoint === "/api/contexts/reconcile");
    expect(recCall).toBeDefined();
    const probeContent = String(recCall!.body!.content || "");
    expect(Buffer.byteLength(probeContent, "utf8")).toBeLessThanOrEqual(MAX_RECONCILE_BYTES);
    expect(probeContent).not.toContain("\uFFFD");
    const putCall = calls.find((c) => c.method === "PUT");
    expect(putCall?.body?.expectedSha256).toBe(existingSha);

    // review_conflict without --force aborts with exitCode 2 and 0 PUTs
    calls.length = 0;
    mode = "conflict";
    const blocked = await cmdNote(ctx, ["handoff"], {
      section: "Decisions",
      text: "Always enable feature X",
      reconcile: true,
      json: true,
    });
    expect(blocked.written).toBe(false);
    expect(blocked.exitCode).toBe(2);
    expect(calls.some((c) => c.method === "PUT")).toBe(false);

    // review_conflict WITH --force overrides and writes
    calls.length = 0;
    const forced = await cmdNote(ctx, ["handoff"], {
      section: "Decisions",
      text: "Always enable feature X",
      reconcile: true,
      force: true,
      json: true,
    });
    expect(forced.written).toBe(true);
    const forcedPut = calls.find((c) => c.method === "PUT");
    expect(forcedPut?.body?.expectedSha256).toBeUndefined();

    // E2EE fail-closed (0 PUT calls)
    calls.length = 0;
    mode = "e2ee";
    await expect(
      cmdNote(ctx, ["handoff"], { section: "Decisions", text: "Plaintext append" }),
    ).rejects.toThrow(/oav-e2ee-v1/i);
    expect(calls.some((c) => c.method === "PUT")).toBe(false);

    // CAS 409 propagated cleanly
    calls.length = 0;
    mode = "cas409";
    await expect(
      cmdNote(ctx, ["handoff"], { section: "Decisions", text: "Concurrent edit" }),
    ).rejects.toThrow(/409/);
  });

  it("executes real CLI subprocess `oav note --stdin --reconcile` with exit code 2 on conflict and zero-PII telemetry", async () => {
    let conflict = true;
    const server = await startLocalServer(({ method, url }) => {
      if (method === "POST" && url === "/api/contexts/reconcile") {
        return {
          body: conflict
            ? { recommendation: "review_conflict", reason: "conflicting_directive", candidates: [] }
            : { recommendation: "create_new", reason: "no_overlap", candidates: [] },
        };
      }
      if (method === "GET" && url === "/api/contexts/private-slug") {
        return { status: 404, body: { error: "Not found" } };
      }
      if (method === "PUT" && url === "/api/contexts/private-slug") {
        return { body: { context: { slug: "private-slug", version: 1, status: "active" } } };
      }
      return { status: 404, body: { error: "Not found" } };
    });

    const tmpHome = makeTempDir("oav-v5-notecli-");
    try {
      fs.writeFileSync(
        path.join(tmpHome, ".open-agent-vault.json"),
        JSON.stringify({ url: server.url, token: "tok", device: "dev" }),
        { mode: 0o600 },
      );
      const env = { ...process.env, HOME: tmpHome, OAV_NO_PROXY: "1" };

      const conflictProc = await runNodeAsync(
        [CLI_INDEX_PATH, "note", "private-slug", "--section", "My Secret Heading", "--stdin", "--reconcile", "--json"],
        { input: "Conflicting note via stdin\n", env },
      );
      expect(conflictProc.status).toBe(2);
      expect(JSON.parse(conflictProc.stdout)).toMatchObject({ written: false, blocked: true, exitCode: 2 });

      conflict = false;
      const okProc = await runNodeAsync(
        [CLI_INDEX_PATH, "note", "private-slug", "--section", "My Secret Heading", "--stdin", "--reconcile", "--json"],
        { input: "Clean note via stdin\n", env },
      );
      expect(okProc.status, okProc.stderr).toBe(0);
      expect(JSON.parse(okProc.stdout)).toMatchObject({ ok: true, written: true, slug: "private-slug" });

      const telRaw = fs.readFileSync(path.join(tmpHome, ".open-agent-vault-telemetry.jsonl"), "utf8");
      expect(telRaw).toContain('"cmd":"note"');
      expect(telRaw).not.toContain("private-slug");
      expect(telRaw).not.toContain("My Secret Heading");
    } finally {
      await server.close();
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});

describe("v5 CLI: oav feedback (used, --verify, rejected, outdated & CR-V5-BE03-N2)", () => {
  it("submits allowlisted feedback payloads, rejects --verify on non-'used' locally, and emits zero-PII telemetry", async () => {
    const received: Array<Record<string, unknown>> = [];
    const server = await startLocalServer(({ method, url, body }) => {
      if (method === "POST" && url === "/api/feedback") {
        const parsed = JSON.parse(body);
        received.push(parsed);
        return {
          body: {
            kind: parsed.kind,
            id: parsed.id,
            status: parsed.verify ? "active" : parsed.outcome === "outdated" ? "outdated" : "pending_verification",
            useCount: parsed.outcome === "used" ? 1 : 0,
            rejectCount: parsed.outcome === "used" ? 0 : 1,
          },
        };
      }
      return { status: 404, body: { error: "Not found" } };
    });

    const tmpHome = makeTempDir("oav-v5-fb-");
    try {
      fs.writeFileSync(
        path.join(tmpHome, ".open-agent-vault.json"),
        JSON.stringify({ url: server.url, token: "tok", device: "dev" }),
        { mode: 0o600 },
      );
      const env = { ...process.env, HOME: tmpHome, OAV_NO_PROXY: "1" };

      // CLI subprocess: used --verify
      const usedProc = await runNodeAsync(
        [CLI_INDEX_PATH, "feedback", "used", "mem-101", "--verify", "--json"],
        { env },
      );
      expect(usedProc.status, usedProc.stderr).toBe(0);
      expect(JSON.parse(usedProc.stdout)).toMatchObject({ kind: "memory", id: "mem-101", status: "active", useCount: 1 });

      // CLI subprocess: outdated --kind context --superseded-by ctx-v2
      const outProc = await runNodeAsync(
        [CLI_INDEX_PATH, "feedback", "outdated", "ctx-v1", "--kind", "context", "--superseded-by", "ctx-v2", "--json"],
        { env },
      );
      expect(outProc.status, outProc.stderr).toBe(0);
      expect(JSON.parse(outProc.stdout)).toMatchObject({ kind: "context", id: "ctx-v1", status: "outdated" });

      // CR-V5-BE03-N2: fail fast locally with 0 API calls when --verify paired with rejected/outdated
      const countBefore = received.length;
      const ctx = {
        loadConfig: () => ({ url: server.url, token: "tok" }),
        apiRequest: async () => {
          throw new Error("Should not call API");
        },
      };
      await expect(cmdFeedback(ctx, ["rejected", "mem-101"], { verify: true })).rejects.toThrow(
        /--verify is only valid when outcome is 'used'/i,
      );
      await expect(cmdFeedback(ctx, ["outdated", "mem-101"], { verify: true })).rejects.toThrow(
        /--verify is only valid when outcome is 'used'/i,
      );
      expect(received.length).toBe(countBefore);

      // Verify telemetry contains ONLY cmd: "feedback" (no record id or outcome)
      const telRaw = fs.readFileSync(path.join(tmpHome, ".open-agent-vault-telemetry.jsonl"), "utf8");
      expect(telRaw).toContain('"cmd":"feedback"');
      expect(telRaw).not.toContain("mem-101");
      expect(telRaw).not.toContain("ctx-v1");
    } finally {
      await server.close();
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});

describe("v5 CLI: Multi-Host Stop Hooks, Symlink Refusal, Transcript Roots & Zero-PII Receipts", () => {
  it("installs non-detached Claude & Codex Stop hooks, preserves Codex [[array]] & [mcp_servers.*], and cleanly uninstalls (CR-V5-BE03-01)", () => {
    const tmpHome = makeTempDir("oav-v5-claudecodex-");
    try {
      // Pre-populate unrelated Claude settings & Codex config.toml with [[array]] + [mcp_servers.*] + [features]
      fs.mkdirSync(path.join(tmpHome, ".claude"), { recursive: true });
      fs.writeFileSync(
        path.join(tmpHome, ".claude", "settings.json"),
        JSON.stringify({ theme: "dark", hooks: { Stop: [{ matcher: "", hooks: [{ type: "command", command: "echo user-hook" }] }] } }, null, 2),
      );
      fs.mkdirSync(path.join(tmpHome, ".codex"), { recursive: true });
      const origToml = [
        "# Top user comment",
        'model = "o3"',
        "",
        "[[mcp_servers.extra]]",
        'name = "keep-me"',
        "",
        "[features]",
        "shell_snapshot = true",
        "hooks = false # keep this comment",
        "",
        "[mcp_servers.open-agent-vault]",
        'url = "https://vault.example/mcp"',
        "",
      ].join("\n");
      fs.writeFileSync(path.join(tmpHome, ".codex", "config.toml"), origToml);

      const claudeRes = installClaudeHook({ homeDir: tmpHome });
      expect(claudeRes.installed).toBe(true);
      // CR-V5-BE03-01: Installed command MUST NOT include --detached
      expect(claudeRes.command).toContain("hooks run stop --agent claude");
      expect(claudeRes.command).not.toContain("--detached");
      expect(fs.statSync(claudeRes.settingsPath).mode & 0o777).toBe(0o600);
      expect(fs.statSync(`${claudeRes.settingsPath}.bak`).mode & 0o777).toBe(0o600);
      const claudeSettings = JSON.parse(fs.readFileSync(claudeRes.settingsPath, "utf8"));
      expect(claudeSettings.theme).toBe("dark");
      expect(JSON.stringify(claudeSettings)).toContain("echo user-hook");
      expect(getClaudeHookStatus({ homeDir: tmpHome }).installed).toBe(true);

      const codexRes = installCodexHook({ homeDir: tmpHome });
      expect(codexRes.installed).toBe(true);
      expect(codexRes.command).toContain("hooks run stop --agent codex");
      expect(codexRes.command).not.toContain("--detached");
      expect(fs.statSync(codexRes.hooksPath).mode & 0o777).toBe(0o600);
      expect(fs.statSync(codexRes.configPath).mode & 0o777).toBe(0o600);
      expect(fs.statSync(`${codexRes.configPath}.bak`).mode & 0o777).toBe(0o600);

      const patchedToml = fs.readFileSync(codexRes.configPath, "utf8");
      expect(patchedToml).toContain("# Top user comment");
      expect(patchedToml).toContain("[[mcp_servers.extra]]");
      expect(patchedToml).toContain("shell_snapshot = true");
      expect(patchedToml).toContain("hooks = true # keep this comment");
      expect(patchedToml).toContain("[mcp_servers.open-agent-vault]");
      expect(patchedToml.match(/^\[features\]$/gm)).toHaveLength(1);

      // Idempotent reinstall produces byte-identical TOML
      installCodexHook({ homeDir: tmpHome });
      expect(fs.readFileSync(codexRes.configPath, "utf8")).toBe(patchedToml);
      expect(patchCodexFeaturesToml("model = 'gpt-5'\n")).toContain("[features]\nhooks = true\n");

      const codexStat = getCodexHookStatus({ homeDir: tmpHome });
      expect(codexStat.installed).toBe(true);
      expect(codexStat.featureEnabled).toBe(true);

      // Clean uninstall preserves unrelated Claude hooks & Codex [features]
      expect(uninstallClaudeHook({ homeDir: tmpHome }).removed).toBe(true);
      expect(getClaudeHookStatus({ homeDir: tmpHome }).installed).toBe(false);
      expect(fs.readFileSync(claudeRes.settingsPath, "utf8")).toContain("echo user-hook");

      expect(uninstallCodexHook({ homeDir: tmpHome }).removed).toBe(true);
      expect(getCodexHookStatus({ homeDir: tmpHome }).installed).toBe(false);
      expect(fs.readFileSync(codexRes.configPath, "utf8")).toContain("hooks = true");
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it("installs Antigravity managed plugin with hooks.md flat Stop array, refuses foreign plugins, and runs stop-hook.mjs non-blocking (<350ms) with CR-V5-BE03-N1", async () => {
    const tmpHome = makeTempDir("oav-v5-agy-");
    const mockCliDir = makeTempDir("oav-v5-mockcli-");
    try {
      // 1. Foreign plugin refusal on BOTH install and uninstall
      const foreignDir = path.join(tmpHome, ".gemini", "config", "plugins", "open-agent-vault-hook");
      fs.mkdirSync(foreignDir, { recursive: true });
      fs.writeFileSync(
        path.join(foreignDir, "plugin.json"),
        JSON.stringify({ name: "open-agent-vault-hook", managedBy: "third-party" }),
      );
      expect(() => installAntigravityHook({ homeDir: tmpHome })).toThrow(/managedBy/i);
      expect(() => uninstallAntigravityHook({ homeDir: tmpHome })).toThrow(/managedBy/i);
      expect(fs.existsSync(path.join(foreignDir, "plugin.json"))).toBe(true);
      fs.rmSync(foreignDir, { recursive: true, force: true });

      // 2. Install managed plugin pointing at a slow 700ms mock background CLI that records argv
      const argvLogPath = path.join(mockCliDir, "argv.json");
      const slowMockCli = path.join(mockCliDir, "slow-cli.mjs");
      fs.writeFileSync(
        slowMockCli,
        [
          'import fs from "node:fs";',
          `fs.writeFileSync(${JSON.stringify(argvLogPath)}, JSON.stringify(process.argv.slice(2)));`,
          "setTimeout(() => process.exit(0), 700);",
        ].join("\n"),
        { mode: 0o700 },
      );

      const agyRes = installAntigravityHook({ homeDir: tmpHome, cliPath: slowMockCli });
      expect(agyRes.installed).toBe(true);
      expect(fs.statSync(agyRes.pluginDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(agyRes.pluginJsonPath).mode & 0o777).toBe(0o600);
      expect(fs.statSync(agyRes.hooksJsonPath).mode & 0o777).toBe(0o600);
      expect(fs.statSync(agyRes.stopScriptPath).mode & 0o777).toBe(0o700);

      const pluginJson = JSON.parse(fs.readFileSync(agyRes.pluginJsonPath, "utf8"));
      expect(pluginJson.managedBy).toBe("open-agent-vault");

      // Official hooks.md flat Stop handler array
      const hooksJson = JSON.parse(fs.readFileSync(agyRes.hooksJsonPath, "utf8"));
      const topKeys = Object.keys(hooksJson);
      expect(topKeys).toHaveLength(1);
      const hookEntry = hooksJson[topKeys[0]!];
      expect(Array.isArray(hookEntry.Stop)).toBe(true);
      expect(hookEntry.Stop[0]).toMatchObject({ type: "command" });
      expect(String(hookEntry.Stop[0].command)).toContain("./stop-hook.mjs");
      expect(hookEntry.Stop[0]).not.toHaveProperty("matcher");
      expect(getAntigravityHookStatus({ homeDir: tmpHome }).installed).toBe(true);

      // 3. Run generated stop-hook.mjs with ANTIGRAVITY_CONVERSATION_ID fallback + hostile '-' flag injection (CR-V5-BE03-N1)
      const t0 = performance.now();
      const proc = await runNodeAsync([agyRes.stopScriptPath], {
        input: JSON.stringify({ cwd: "--evil-flag", transcriptPath: "-bad", lastUserInput: "TOP SECRET PROMPT" }),
        env: { ...process.env, HOME: tmpHome, ANTIGRAVITY_CONVERSATION_ID: "conv-env-fallback-99" },
      });
      const elapsedMs = performance.now() - t0;
      expect(proc.status).toBe(0);
      // Strictly protojson {"decision":"allow"}\n — NEVER "continue"
      expect(proc.stdout).toBe('{"decision":"allow"}\n');
      expect(proc.stdout).not.toContain("continue");
      // Strictly non-blocking (< 350ms vs 700ms child sleep — deterministic even on 2-vCPU CI)
      expect(elapsedMs).toBeLessThan(350);

      // Wait briefly for detached mock CLI to write argv log, then verify flag-injection filtering
      const deadline = Date.now() + 1500;
      while (!fs.existsSync(argvLogPath) && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      expect(fs.existsSync(argvLogPath)).toBe(true);
      const forwarded = JSON.parse(fs.readFileSync(argvLogPath, "utf8")) as string[];
      expect(forwarded).toContain("--session");
      expect(forwarded).toContain("conv-env-fallback-99");
      expect(forwarded).not.toContain("--evil-flag");
      expect(forwarded).not.toContain("-bad");

      // 4. Malformed stdin still returns {"decision":"allow"}\n and exit 0
      const badJsonProc = await runNodeAsync([agyRes.stopScriptPath], {
        input: "{not valid json",
        env: { ...process.env, HOME: tmpHome },
      });
      expect(badJsonProc.status).toBe(0);
      expect(badJsonProc.stdout).toBe('{"decision":"allow"}\n');

      // 5. Real CLI subprocess `oav hooks run stop --agent antigravity` with unconfigured HOME (no ~/.open-agent-vault.json!)
      const fgCliProc = await runNodeAsync(
        [CLI_INDEX_PATH, "hooks", "run", "stop", "--agent", "antigravity"],
        {
          input: JSON.stringify({ continuationActive: true }),
          env: { ...process.env, HOME: tmpHome, OAV_NO_PROXY: "1" },
        },
      );
      expect(fgCliProc.status).toBe(0);
      expect(fgCliProc.stdout).toBe('{"decision":"allow"}\n');
      const telEvents = readTelemetryEvents({ homeDir: tmpHome, days: 7 });
      expect(telEvents.some((e: { cmd: string; sub?: string }) => e.cmd === "hooks" && e.sub === "stop")).toBe(true);

      // 6. Clean uninstall removes managed plugin directory
      expect(uninstallAntigravityHook({ homeDir: tmpHome }).removed).toBe(true);
      expect(fs.existsSync(agyRes.pluginDir)).toBe(false);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
      fs.rmSync(mockCliDir, { recursive: true, force: true });
    }
  });

  it("enforces segment-by-segment symlink refusal, strict 3-root transcript containment (CR-V5-BE03-04), and zero-PII 0700/0600 receipts", async () => {
    const tmpHome = makeTempDir("oav-v5-sec-");
    const outsideDir = makeTempDir("oav-v5-outside-");
    try {
      // 1. Intermediate symlink (~/.gemini/config -> outsideDir) refused before any write
      fs.mkdirSync(path.join(tmpHome, ".gemini"), { recursive: true });
      fs.symlinkSync(outsideDir, path.join(tmpHome, ".gemini", "config"));
      expect(() =>
        assertSafeHomeSubpath(tmpHome, [".gemini", "config", "plugins", "open-agent-vault-hook"]),
      ).toThrow(/symlink/i);
      expect(() => installAntigravityHook({ homeDir: tmpHome })).toThrow(/symlink/i);
      expect(fs.readdirSync(outsideDir)).toHaveLength(0);

      // 2. Leaf symlink (~/.codex/config.toml -> outside victim) refused with 0 touches
      const victimFile = path.join(outsideDir, "victim.toml");
      fs.writeFileSync(victimFile, "ORIGINAL_UNTOUCHED\n");
      fs.mkdirSync(path.join(tmpHome, ".codex"), { recursive: true });
      fs.symlinkSync(victimFile, path.join(tmpHome, ".codex", "config.toml"));
      expect(() => installCodexHook({ homeDir: tmpHome })).toThrow(/symlink/i);
      expect(fs.readFileSync(victimFile, "utf8")).toBe("ORIGINAL_UNTOUCHED\n");

      // 3. CR-V5-BE03-04: Strict 3-root transcript containment (reject history.jsonl & outside files)
      const claudeHistory = path.join(tmpHome, ".claude", "history.jsonl");
      const codexHistory = path.join(tmpHome, ".codex", "history.jsonl");
      const claudeValid = path.join(tmpHome, ".claude", "projects", "demo", "session.jsonl");
      const codexValid = path.join(tmpHome, ".codex", "sessions", "2026", "rollout.jsonl");
      const agyValid = path.join(tmpHome, ".gemini", "antigravity", "brain", "conv1", "transcript.jsonl");
      const claudeSymlink = path.join(tmpHome, ".claude", "projects", "demo", "evil-link.jsonl");
      const outsideSecret = path.join(outsideDir, "secret.jsonl");

      fs.mkdirSync(path.dirname(claudeValid), { recursive: true });
      fs.mkdirSync(path.dirname(codexValid), { recursive: true });
      fs.mkdirSync(path.dirname(agyValid), { recursive: true });
      const transcriptPayload = `${JSON.stringify({
        role: "user",
        content: "Please check sk-proj-AbCdEfGhIjKlMnOpQrStUvWx1234 and do not leak this prompt",
      })}\n`;
      for (const f of [claudeHistory, codexHistory, claudeValid, codexValid, agyValid, outsideSecret]) {
        fs.writeFileSync(f, transcriptPayload, "utf8");
      }
      fs.symlinkSync(outsideSecret, claudeSymlink);

      expect(validateUntrustedTranscriptPath(claudeHistory, tmpHome)).toBeNull();
      expect(validateUntrustedTranscriptPath(codexHistory, tmpHome)).toBeNull();
      expect(validateUntrustedTranscriptPath(outsideSecret, tmpHome)).toBeNull();
      expect(validateUntrustedTranscriptPath(claudeSymlink, tmpHome)).toBeNull();
      expect(validateUntrustedTranscriptPath(claudeValid, tmpHome)).toBeTruthy();
      expect(validateUntrustedTranscriptPath(codexValid, tmpHome)).toBeTruthy();
      expect(validateUntrustedTranscriptPath(agyValid, tmpHome)).toBeTruthy();

      // 4. Detached runStopHook uploads redacted context as pending_verification, writes zero-PII 0600 receipt in 0700 dir, and dedupes repeat run
      const uploads: Array<Record<string, unknown>> = [];
      const mockCtx = {
        homeDir: tmpHome,
        loadConfig: () => ({ url: "https://vault.example", token: "oav_secret_token_never_in_receipt_123456" }),
        apiRequest: async (_cfg: unknown, _ep: string, opts?: { body?: string }) => {
          const parsed = JSON.parse(opts?.body || "{}");
          uploads.push(parsed);
          return { context: { slug: "session-claude-abc", version: 1, status: parsed.status } };
        },
      };

      const first = await runStopHook(mockCtx, {
        agent: "claude",
        detached: true,
        sessionId: "sess-zero-pii-1",
        transcriptPath: claudeValid,
        homeDir: tmpHome,
      });
      expect(first.ok).toBe(true);
      expect(first.captured).toBe(true);
      expect(uploads).toHaveLength(1);
      expect(uploads[0]?.status).toBe("pending_verification");
      expect(String(uploads[0]?.content)).not.toContain("sk-proj-AbCdEfGhIjKlMnOpQrStUvWx1234");
      expect(String(uploads[0]?.content)).toContain("[REDACTED:");

      // Verify 0700 receipts dir, 0600 receipt file, and ZERO PII/prompts/tokens inside
      const receiptsDir = path.join(tmpHome, ".open-agent-vault-hook-receipts");
      expect(fs.statSync(receiptsDir).mode & 0o777).toBe(0o700);
      expect(fs.statSync(first.receiptPath).mode & 0o777).toBe(0o600);
      const rawReceipt = fs.readFileSync(first.receiptPath, "utf8");
      expect(rawReceipt).not.toContain("do not leak this prompt");
      expect(rawReceipt).not.toContain("sk-proj-");
      expect(rawReceipt).not.toContain("oav_secret_token");
      expect(rawReceipt).not.toContain("lastUserInput");
      const parsedReceipt = readSessionReceipt(tmpHome, first.sessionHash);
      expect(parsedReceipt?.status).toBe("pending_verification");

      // Second run with identical transcript SHA deduplicates cleanly (0 additional uploads)
      const second = await runStopHook(mockCtx, {
        agent: "claude",
        detached: true,
        sessionId: "sess-zero-pii-1",
        transcriptPath: claudeValid,
        homeDir: tmpHome,
      });
      expect(second.deduplicated).toBe(true);
      expect(uploads).toHaveLength(1);

      // cmdHooks status reports all 4 hosts + daemon without error
      const statusRep = await cmdHooks({ homeDir: tmpHome }, "status", [], { json: true });
      expect(statusRep).toHaveProperty("git");
      expect(statusRep).toHaveProperty("claude");
      expect(statusRep).toHaveProperty("codex");
      expect(statusRep).toHaveProperty("antigravity");
      expect(statusRep).toHaveProperty("daemon");
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });
});

describe("v5 CLI: Static Security Hygiene", () => {
  it("contains zero execSync and zero shell: true across all cli/*.mjs modules", () => {
    const cliDir = path.resolve(process.cwd(), "cli");
    const files = fs.readdirSync(cliDir).filter((f) => f.endsWith(".mjs"));
    expect(files).toContain("note.mjs");
    expect(files).toContain("hooks.mjs");
    expect(files).toContain("telemetry.mjs");
    expect(files).toContain("commands.mjs");
    expect(files).toContain("index.mjs");
    for (const f of files) {
      const src = fs.readFileSync(path.join(cliDir, f), "utf8");
      expect(src, `${f} must not contain execSync or shell: true`).not.toMatch(/execSync|shell:\s*true/);
    }
  });
});
