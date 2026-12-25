import { execFileSync } from "node:child_process";
import { webcrypto } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- CLI modules are plain ESM JS
import { fetchExportBundle } from "../cli/commands.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { E2EE_PREFIX, decryptContent, encryptContent, isEncryptedEnvelope, resolvePassphrase } from "../cli/e2ee.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { apiRequest, isLocalOnlyCommand } from "../cli/index.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { SUPPORTED_TARGETS, compileAllTargets, compileRulesForTarget, parseSessionTranscript, redactSecrets, syncCompiledRules } from "../cli/adapters.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { LAUNCH_AGENT_LABEL, createDebouncedSync, generateLaunchAgentPlist, getDaemonStatus, installDaemon, startVaultWatcher, uninstallDaemon } from "../cli/watch.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { appendTelemetryEvent, buildInsightsData, classifyError, formatInsightsMarkdown, getTelemetryPath, parseScutilProxy, readTelemetryEvents } from "../cli/telemetry.mjs";

describe("Client E2EE (cli/e2ee.mjs)", () => {
  it("encrypts and decrypts UTF-8/4KB payloads with AES-256-GCM + PBKDF2 and interoperates with Web Crypto API", async () => {
    const plaintext = `# Private Vault Note\n你好世界 🔐\n${"x".repeat(4096)}`;
    const passphrase = "correct-horse-battery-staple";

    const envelope = encryptContent(plaintext, passphrase);
    expect(isEncryptedEnvelope(envelope)).toBe(true);
    expect(envelope.startsWith(E2EE_PREFIX)).toBe(true);
    // Ciphertext opacity check: plaintext must never leak
    expect(envelope).not.toContain("Private Vault Note");
    expect(envelope).not.toContain("xxxx");

    // Node decrypt round-trip
    expect(decryptContent(envelope, passphrase)).toBe(plaintext);

    // Wrong passphrase & tampered ciphertext must throw
    expect(() => decryptContent(envelope, "wrong-passphrase")).toThrow(/decryption failed/i);
    const parsed = JSON.parse(Buffer.from(envelope.slice(E2EE_PREFIX.length), "base64").toString("utf8"));
    const badCt = Buffer.from(parsed.ct, "base64");
    badCt[0] = (badCt[0] ?? 0) ^ 0xff;
    parsed.ct = badCt.toString("base64");
    const tampered = `${E2EE_PREFIX}${Buffer.from(JSON.stringify(parsed), "utf8").toString("base64")}`;
    expect(() => decryptContent(tampered, passphrase)).toThrow(/decryption failed/i);

    // Cross-verify 100% Web Crypto API interoperability (as used by browser Web UI)
    const origPayload = JSON.parse(Buffer.from(envelope.slice(E2EE_PREFIX.length), "base64").toString("utf8"));
    const keyMat = await webcrypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    const aesKey = await webcrypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: Buffer.from(origPayload.salt, "base64"),
        iterations: origPayload.iter,
        hash: "SHA-256",
      },
      keyMat,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    const webPlainBuf = await webcrypto.subtle.decrypt(
      { name: "AES-GCM", iv: Buffer.from(origPayload.iv, "base64") },
      aesKey,
      Buffer.from(origPayload.ct, "base64"),
    );
    expect(new TextDecoder().decode(webPlainBuf)).toBe(plaintext);

    // Passphrase resolution
    expect(resolvePassphrase({ passphrase: "cli-pw" }, {})).toBe("cli-pw");
    expect(resolvePassphrase({}, { OAV_E2EE_PASSPHRASE: "env-pw" })).toBe("env-pw");
    expect(() => resolvePassphrase({}, {})).toThrow(/passphrase/i);
  });
});

describe("Cross-Agent Rules Compiler & Session Capture (cli/adapters.mjs)", () => {
  it("compiles master/AGENTS.md into codex, antigravity, claude, and cursor (.mdc frontmatter) and syncs files", () => {
    const master = [
      "# Shared Engineering Rules",
      "Always write regression tests.",
      "",
      "<!-- target: codex -->",
      "Use apply_patch for surgical edits.",
      "<!-- /target -->",
      "",
      "<!-- target: antigravity, claude -->",
      "Batch independent read calls in parallel.",
      "<!-- /target -->",
      "",
      "<!-- target: cursor -->",
      "Respect .cursorrules formatting.",
      "<!-- /target -->",
    ].join("\n");

    const all = compileAllTargets(master, SUPPORTED_TARGETS) as Record<string, string>;
    expect(all.codex).toContain("Always write regression tests.");
    expect(all.codex).toContain("Use apply_patch");
    expect(all.codex).not.toContain("Batch independent read calls");
    expect(all.codex).not.toContain(".cursorrules");

    expect(all.antigravity).toContain("Batch independent read calls");
    expect(all.claude).toContain("Batch independent read calls");
    expect(all.claude).not.toContain("Use apply_patch");

    expect(all.cursor?.startsWith("---\n")).toBe(true);
    expect(all.cursor).toContain("alwaysApply: true");
    expect(all.cursor).toContain("Respect .cursorrules formatting.");
    expect(() => compileRulesForTarget(master, "unknown-tool")).toThrow(/Unsupported/);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oav-rules-"));
    try {
      const masterPath = path.join(tmpDir, "master", "AGENTS.md");
      fs.mkdirSync(path.dirname(masterPath), { recursive: true });
      fs.writeFileSync(masterPath, master, "utf8");
      const res = syncCompiledRules(masterPath, { homeDir: tmpDir, cwd: tmpDir });
      expect(res.targets).toHaveLength(4);
      expect(fs.readFileSync(path.join(tmpDir, ".codex/AGENTS.md"), "utf8")).toContain("Use apply_patch");
      expect(fs.readFileSync(path.join(tmpDir, ".cursor/rules/open-agent-vault.mdc"), "utf8")).toContain(
        "alwaysApply: true",
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("parses JSONL session transcripts read-only and redacts embedded secrets", () => {
    const fakeKey = "sk-proj-1234567890abcdefghijklmnop";
    const fakeGh = "ghp_1234567890abcdefghijklmno12345";
    const jsonl = [
      JSON.stringify({ role: "user", content: "Refactor cli/watch.mjs and add FTS5 search in src/db.ts" }),
      JSON.stringify({
        role: "assistant",
        content: `Updated cli/watch.mjs. Never commit ${fakeKey} or ${fakeGh}. TODO: add daemon tests.`,
      }),
    ].join("\n");

    const parsed = parseSessionTranscript(jsonl, { agent: "claude" });
    expect(parsed.messageCount).toBe(2);
    expect(parsed.redactedCount).toBe(2);
    expect(parsed.files).toContain("cli/watch.mjs");
    expect(parsed.files).toContain("src/db.ts");
    expect(parsed.content).not.toContain(fakeKey);
    expect(parsed.content).not.toContain(fakeGh);
    expect(parsed.content).toContain("[REDACTED:OpenAI / Stripe Key]");
    expect(parsed.content).toContain("[REDACTED:GitHub Token]");
    expect(parsed.content).toContain("TODO: add daemon tests.");

    const directRedact = redactSecrets(`token=${fakeGh}`);
    expect(directRedact.count).toBe(1);
    expect(directRedact.redacted).not.toContain(fakeGh);
  });
});

describe("Debounced Watch & LaunchAgent Daemon (cli/watch.mjs) + Packaging", () => {
  it("coalesces 15 rapid file edits into 1 sync flush (15->1) and watches real temp file changes", async () => {
    const batches: string[][] = [];
    const queue = createDebouncedSync(
      async (files: string[]) => {
        batches.push(files);
      },
      { debounceMs: 40 },
    );

    for (let i = 0; i < 15; i += 1) {
      queue.enqueue(`/tmp/rule-${i % 3}.md`);
    }
    await new Promise((r) => setTimeout(r, 90));

    expect(batches).toHaveLength(1);
    expect(batches[0]).toHaveLength(3);
    const stats = queue.getStats();
    expect(stats.eventsReceived).toBe(15);
    expect(stats.flushes).toBe(1);
    queue.stop();

    // Real fs.watch smoke test on temp dir
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oav-watch-"));
    try {
      const seen: string[][] = [];
      const watcher = startVaultWatcher(
        [tmpDir],
        async (changed: string[]) => {
          seen.push(changed);
        },
        { debounceMs: 40 },
      );
      await new Promise((r) => setTimeout(r, 60));
      fs.writeFileSync(path.join(tmpDir, "AGENTS.md"), "# hello\n", "utf8");
      const deadline = Date.now() + 800;
      while (seen.length === 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      watcher.close();
      expect(seen.length).toBeGreaterThanOrEqual(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("generates valid macOS LaunchAgent plist, manages install/status/uninstall, and verifies npm packaging", () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-daemon-"));
    try {
      expect(getDaemonStatus({ homeDir: tmpHome }).installed).toBe(false);
      const plist = generateLaunchAgentPlist({ homeDir: tmpHome, debounceMs: 2500 });
      expect(plist).toContain(LAUNCH_AGENT_LABEL);
      expect(plist).toContain("<string>2500</string>");
      expect(plist).toContain("<key>RunAtLoad</key>");

      const inst = installDaemon({ homeDir: tmpHome, debounceMs: 2500, skipLaunchctl: true });
      expect(fs.existsSync(inst.plistPath)).toBe(true);
      expect(getDaemonStatus({ homeDir: tmpHome }).installed).toBe(true);

      const uninst = uninstallDaemon({ homeDir: tmpHome, skipLaunchctl: true });
      expect(uninst.removed).toBe(true);
      expect(getDaemonStatus({ homeDir: tmpHome }).installed).toBe(false);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }

    // Verify package.json npm readiness & CLI help output
    const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
    expect(pkg.bin.oav).toBe("./cli/index.mjs");
    expect(pkg.bin["open-agent-vault"]).toBe("./cli/index.mjs");
    expect(pkg.files).toEqual(expect.arrayContaining(["cli/", "README.md", "LICENSE"]));
    expect(pkg.engines?.node).toBe(">=18");
    expect(Object.keys(pkg.dependencies || {})).toEqual(["hono"]);

    const help = execFileSync(process.execPath, [path.resolve("cli/index.mjs")], { encoding: "utf8" });
    for (const cmd of ["watch", "daemon", "rules", "capture", "history", "revert", "audit", "token", "--e2ee"]) {
      expect(help).toContain(cmd);
    }
  });
});

describe("CLI Hardening: Chunked Export & HTTP Retry/Timeout", () => {
  it("fetches manifestOnly export and hydrates >25 blobs in chunks of <=25", async () => {
    const blobCalls: string[][] = [];
    const items = Array.from({ length: 30 }, (_, i) => ({
      kind: "skill",
      slug: `s${i}/SKILL.md`,
      r2Key: `skill/s${i}/SKILL.md`,
    }));
    const ctx = {
      chunkArray: <T>(arr: T[], size: number) => {
        const out: T[][] = [];
        for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
        return out;
      },
      apiRequest: async (_cfg: unknown, ep: string, opts?: { body?: string }) => {
        if (ep.startsWith("/api/export/bundle")) {
          expect(ep).toContain("manifestOnly=1");
          expect(ep).toContain("includeProjects=1");
          return { items, contexts: [], projects: [], memories: [], tasks: [] };
        }
        if (ep === "/api/export/blobs") {
          const { keys } = JSON.parse(opts?.body || "{}") as { keys: string[] };
          blobCalls.push(keys);
          const blobs: Record<string, string> = {};
          for (const k of keys) blobs[k] = `content-for-${k}`;
          return { blobs };
        }
        throw new Error(`Unexpected endpoint: ${ep}`);
      },
    };

    const bundle = await fetchExportBundle(ctx, { url: "http://mock", token: "tok" }, true);
    expect(blobCalls).toHaveLength(2);
    expect(blobCalls[0]).toHaveLength(25);
    expect(blobCalls[1]).toHaveLength(5);
    expect(bundle.items[0].content).toBe("content-for-skill/s0/SKILL.md");
    expect(bundle.items[29].content).toBe("content-for-skill/s29/SKILL.md");
  });

  it("retries transient 503/429 responses and never retries 400/403", async () => {
    const attempts = { s503: 0, s429: 0, s400: 0 };
    const server = http.createServer((req, res) => {
      if (req.url === "/api/flaky503") {
        attempts.s503 += 1;
        if (attempts.s503 === 1) {
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unavailable" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      if (req.url === "/api/flaky429") {
        attempts.s429 += 1;
        if (attempts.s429 === 1) {
          res.writeHead(429, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "rate limited" }));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
        return;
      }
      attempts.s400 += 1;
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "bad input" }));
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    const cfg = { url: `http://127.0.0.1:${port}`, token: "test-tok" };

    try {
      expect(await apiRequest(cfg, "/api/flaky503")).toEqual({ ok: true });
      expect(attempts.s503).toBe(2);

      expect(await apiRequest(cfg, "/api/flaky429")).toEqual({ ok: true });
      expect(attempts.s429).toBe(2);

      await expect(apiRequest(cfg, "/api/bad400")).rejects.toThrow("400 bad input");
      expect(attempts.s400).toBe(1);
    } finally {
      server.close();
    }
  });
});

describe("Real-Usage Telemetry, Insights & macOS Proxy Auto-Detection (cli/telemetry.mjs)", () => {
  it("parses macOS scutil proxy output and classifies CLI errors without leaking secrets", () => {
    const scutilOut = [
      "<dictionary> {",
      "  HTTPEnable : 1",
      "  HTTPPort : 17890",
      "  HTTPProxy : 127.0.0.1",
      "  HTTPSEnable : 1",
      "  HTTPSPort : 17890",
      "  HTTPSProxy : 127.0.0.1",
      "}",
    ].join("\n");
    expect(parseScutilProxy(scutilOut)).toBe("http://127.0.0.1:17890");
    expect(parseScutilProxy("HTTPSEnable : 0\nHTTPEnable : 0\n")).toBeNull();

    expect(classifyError(new Error("The operation was aborted due to timeout"))).toBe("timeout");
    expect(classifyError(new Error("409 Remote changed since last sync"))).toBe("http_409_conflict");
    expect(classifyError(new Error("422 Upload blocked: secret patterns detected"))).toBe("http_422_secret");
    expect(classifyError(new Error("503 Service Unavailable"))).toBe("http_5xx");
    expect(classifyError(new Error("fetch failed: ECONNREFUSED"))).toBe("network");
  });

  it("records privacy-safe JSONL telemetry, respects OAV_TELEMETRY=0, rotates cleanly, and generates friction insights", () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-telemetry-"));
    try {
      // Opt-out check
      expect(appendTelemetryEvent({ cmd: "push", durationMs: 100, ok: true }, { homeDir: tmpHome, env: { OAV_TELEMETRY: "0" } })).toBe(false);
      expect(fs.existsSync(getTelemetryPath(tmpHome))).toBe(false);

      // Write 12 events with low rotation thresholds to test trimming
      for (let i = 0; i < 12; i += 1) {
        appendTelemetryEvent(
          {
            cmd: i % 2 === 0 ? "push" : "drive",
            sub: i % 2 === 0 ? undefined : "push",
            durationMs: i === 11 ? 2450 : 180 + i * 10,
            ok: i < 10,
            errorCategory: i === 10 ? "http_422_secret" : i === 11 ? "timeout" : undefined,
            httpRetries: i === 11 ? 2 : 0,
          },
          { homeDir: tmpHome, env: {}, maxLines: 8, trimThreshold: 10 },
        );
      }

      const events = readTelemetryEvents({ homeDir: tmpHome, days: 7 });
      expect(events.length).toBeLessThanOrEqual(10);
      expect(events.length).toBeGreaterThanOrEqual(8);

      // Verify zero secret/content fields in raw log
      const rawLog = fs.readFileSync(getTelemetryPath(tmpHome), "utf8");
      expect(rawLog).not.toContain("token");
      expect(rawLog).not.toContain("content");

      const report = buildInsightsData({
        events,
        remoteStatus: { counts: { items: 60, projects: 0, contexts: 0, memories: 1, tasks: 0 }, recentSyncs: [] },
        auditLogs: [{ actor: "master", action: "item.put" }],
        localDrift: { total: 60, synced: 58, dirty: 2, localOnly: 0 },
        drivesCount: 2,
        daemonInstalled: false,
        days: 7,
      });

      const codes = report.frictions.map((f: { code: string }) => f.code);
      expect(codes).toContain("NETWORK_OR_PROXY_FRICTION");
      expect(codes).toContain("SECRET_GUARD_FRICTION");
      expect(codes).toContain("SLOW_HOTPATH");
      expect(codes).toContain("LOCAL_DRIFT_WITHOUT_DAEMON");
      expect(codes).toContain("UNDERUSED_CAPABILITIES");

      const md = formatInsightsMarkdown(report);
      expect(md).toContain("# Open Agent Vault — Real-Usage Insights (7d)");
      expect(md).toContain("NETWORK_OR_PROXY_FRICTION");
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it("skips proxy re-exec on local-only commands, uses O(1) statSync telemetry rotation, and surfaces dead daemon alerts", () => {
    // 1. Local-only vs network command classification
    expect(isLocalOnlyCommand([])).toBe(true);
    expect(isLocalOnlyCommand(["--help"])).toBe(true);
    expect(isLocalOnlyCommand(["daemon", "status"])).toBe(true);
    expect(isLocalOnlyCommand(["drive", "list"])).toBe(true);
    expect(isLocalOnlyCommand(["drive", "detect"])).toBe(true);
    expect(isLocalOnlyCommand(["rules", "compile"])).toBe(true);
    expect(isLocalOnlyCommand(["insights", "--local-only"])).toBe(true);
    expect(isLocalOnlyCommand(["status"])).toBe(false);
    expect(isLocalOnlyCommand(["push"])).toBe(false);
    expect(isLocalOnlyCommand(["drive", "push"])).toBe(false);
    expect(isLocalOnlyCommand(["insights"])).toBe(false);

    // 2. O(1) telemetry append below threshold (0 full-file reads)
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-liveops-"));
    try {
      const telFile = getTelemetryPath(tmpHome);
      const line = `${JSON.stringify({ ts: "2026-12-26T00:00:00.000Z", cmd: "push", durationMs: 25, ok: true, extra: "x".repeat(40) })}\n`;
      fs.writeFileSync(telFile, line.repeat(1500), "utf8");

      let reads = 0;
      const origRead = fs.readFileSync;
      (fs as unknown as { readFileSync: typeof fs.readFileSync }).readFileSync = function patched(
        p: fs.PathOrFileDescriptor,
        ...rest: unknown[]
      ) {
        if (String(p) === telFile) reads += 1;
        return (origRead as (...args: unknown[]) => unknown).call(fs, p, ...rest);
      } as typeof fs.readFileSync;
      try {
        for (let i = 0; i < 20; i += 1) {
          appendTelemetryEvent({ cmd: "status", durationMs: 10, ok: true }, { homeDir: tmpHome, env: {} });
        }
      } finally {
        (fs as unknown as { readFileSync: typeof fs.readFileSync }).readFileSync = origRead;
      }
      expect(reads).toBe(0);

      // 3. Live daemon health detection + DAEMON_NOT_RUNNING insight alert
      installDaemon({ homeDir: tmpHome, skipLaunchctl: true });
      const errLog = path.join(tmpHome, ".open-agent-vault-logs", "watch.err.log");
      fs.writeFileSync(errLog, "Error: 503\nError: ETIMEDOUT\n", "utf8");

      const dead = getDaemonStatus({
        homeDir: tmpHome,
        launchctlOutput: `-\t78\t${LAUNCH_AGENT_LABEL}\n`,
      });
      expect(dead.installed).toBe(true);
      expect(dead.running).toBe(false);
      expect(dead.pid).toBeNull();
      expect(dead.lastExitStatus).toBe(78);
      expect(dead.errLogLines).toBe(2);

      const alive = getDaemonStatus({
        homeDir: tmpHome,
        launchctlOutput: `4242\t0\t${LAUNCH_AGENT_LABEL}\n`,
      });
      expect(alive.running).toBe(true);
      expect(alive.pid).toBe(4242);

      const insightReport = buildInsightsData({
        events: [],
        daemonInstalled: dead.installed,
        daemonRunning: dead.running,
        daemonErrLogLines: dead.errLogLines,
      });
      expect(insightReport.frictions.some((f: { code: string }) => f.code === "DAEMON_NOT_RUNNING")).toBe(true);
      expect(insightReport.signals.some((s: { code: string }) => s.code === "DAEMON_NOT_RUNNING")).toBe(true);

      // 4. Bounded 64 KB tail read on huge crash-loop watch.err.log (>64 KB)
      fs.writeFileSync(errLog, "Error: crash-loop line padding 0123456789\n".repeat(3000), "utf8");
      const huge = getDaemonStatus({
        homeDir: tmpHome,
        launchctlOutput: `-\t1\t${LAUNCH_AGENT_LABEL}\n`,
      });
      expect(huge.errLogLines).toBeGreaterThan(1000);
      expect(huge.errLogLines).toBeLessThan(2000); // Proves bounded 64KB tail, not all 3000 lines
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});
