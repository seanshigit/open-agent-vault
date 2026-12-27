import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- CLI modules are plain ESM JS
import { MAX_TRANSCRIPT_READ_BYTES, captureAgentTranscript, checkCompiledRulesDrift, compileAllTargets, compileRulesForTarget, isExemptGenericSecretValue as cliIsExempt, parseSessionTranscript, readBoundedTranscript, redactSecrets, scanForSecrets as cliScanForSecrets, scanLocalSecrets, syncCompiledRules } from "../cli/adapters.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { HELP_TEXT, cmdRules, runWatchSyncBatch } from "../cli/commands.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { runDoctorChecks } from "../cli/doctor.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { encryptContent } from "../cli/e2ee.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { OAV_HOOK_START, cmdHooks, getClaudeHookStatus, getDaemonAutoCaptureStatus, getGitHookStatus, installClaudeHook, installGitHook, runPostCommitHook, scanIdleTranscripts, shQuote, uninstallClaudeHook, uninstallGitHook } from "../cli/hooks.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { isLocalOnlyCommand } from "../cli/index.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { cmdDiff, cmdResolve, computeLineDiff, formatUnifiedDiff, threeWayMerge } from "../cli/merge.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { SAFE_SUBCOMMANDS, buildInsightsData, readTelemetryEvents, sanitizeTelemetryCommand } from "../cli/telemetry.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { GITHUB_LATEST_URL, NPM_LATEST_URL, checkForUpgrade, cmdUpgrade, compareSemver, validateSemver } from "../cli/upgrade.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { createMasterRulesRecompileController, generateLaunchAgentPlist, installDaemon, runAutoCaptureScan, validateMasterRulesPath } from "../cli/watch.mjs";
import { createApp } from "../src/index";
import { isExemptGenericSecretValue as workerIsExempt, scanForSecrets as workerScanForSecrets } from "../src/redaction";

function sha256(s: string) {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}

describe("v4 CLI: Worker <-> CLI 28-Vector Redaction Parity & JSONL Anti-Bypass", () => {
  const TN_VECTORS: ReadonlyArray<[string, string]> = [
    ["TN-01", 'api_key = "550e8400-e29b-41d4-a716-446655440000"'],
    ["TN-02", 'access_token: "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"'],
    ["TN-03", 'auth_token = "00000000-0000-0000-0000-000000000000"'],
    ["TN-04", 'api_key = "d41d8cd98f00b204e9800998ecf8427e"'],
    ["TN-05", 'secret_key = "da39a3ee5e6b4b0d3255bfef95601890afd80709"'],
    ["TN-06", 'access_token = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"'],
    ["TN-07", 'auth_token = "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"'],
    ["TN-08", 'api_key = "<YOUR_API_KEY_HERE>"'],
    ["TN-09", 'api_key = "example_api_key_1234567890"'],
    ["TN-10", 'secret_key = "your-secret-key-goes-here"'],
    ["TN-11", 'access_token = "REPLACE_ME_WITH_REAL_TOKEN"'],
    ["TN-12", 'auth_token = "placeholder_auth_token_value"'],
    ["TN-13", 'api_key = "dummy_token_for_local_docs"'],
    ["TN-14", 'secret_key = "xxxxxxxxxxxxxxxxxxxxxxxx"'],
    ["TN-15", 'const doc = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx" // oav:allow-secret'],
  ];

  const TP_VECTORS: ReadonlyArray<[string, string]> = [
    ["TP-01", "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx1234"],
    ["TP-02", "sk-live-9a8b7c6d5e4f3g2h1i0jklmnop"],
    ["TP-03", "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx"],
    ["TP-04", "ghp_1234567890abcdefghijklmno12345"],
    ["TP-05", "github_pat_11AAAAAA0123456789abcdefghijklmno"],
    ["TP-06", "AKIAIOSFODNN7EXAMPLE"],
    ["TP-07", "oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345"],
    ["TP-08", "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe"],
    ["TP-09", "xoxb-123456789012-abcdef123456"],
    ["TP-10", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"],
    ["TP-11", 'api_key = "Z9kL2mP8qR4vT7wX1yB3nC6f"'],
    ["TP-12", 'api_key = "sk-proj-example1234567890abcdefgh"'],
    ["TP-13", "// oav:allow-secret\noav_AbCdEfGhIjKlMnOpQrStUvWxYz012345"],
  ];

  it("achieves 100% Worker <-> CLI parity (0% FPR on 15 TN, 100% recall on 13 TP) plus anti-smuggling & non-suppressible PEM", () => {
    for (const [id, vec] of TN_VECTORS) {
      const wf = workerScanForSecrets(vec);
      const cf = scanLocalSecrets(vec);
      expect(wf, `${id} worker`).toHaveLength(0);
      expect(cf, `${id} cli`).toEqual(wf);
      expect(cliScanForSecrets(vec), `${id} alias`).toEqual(wf);
      const red = redactSecrets(vec);
      expect(red.count, `${id} redact count`).toBe(0);
      expect(red.redacted, `${id} preserve benign`).toBe(vec);
    }

    for (const [id, vec] of TP_VECTORS) {
      const wf = workerScanForSecrets(vec);
      const cf = scanLocalSecrets(vec);
      expect(wf.length, `${id} worker`).toBeGreaterThanOrEqual(1);
      expect(cf, `${id} worker<->cli parity`).toEqual(wf);
      const red = redactSecrets(vec);
      expect(red.count, `${id} redact count`).toBeGreaterThanOrEqual(1);
      expect(red.redacted, `${id} redacted`).not.toBe(vec);
    }

    // Same-line smuggling (RED-T2 / V4-BASE-03)
    const smuggle =
      'api_key = "550e8400-e29b-41d4-a716-446655440000"; secret_key = "Z9kL2mP8qR4vT7wX1yB3nC6f"';
    expect(scanLocalSecrets(smuggle)).toEqual(workerScanForSecrets(smuggle));
    expect(scanLocalSecrets(smuggle)).toHaveLength(1);
    const smuggleRed = redactSecrets(smuggle);
    expect(smuggleRed.count).toBe(1);
    expect(smuggleRed.redacted).toContain("550e8400-e29b-41d4-a716-446655440000");
    expect(smuggleRed.redacted).not.toContain("Z9kL2mP8qR4vT7wX1yB3nC6f");

    // Non-suppressible PEM Private Key (SEC-V4-RED-03) + case-sensitive oav:allow-secret
    const pemAllow =
      "-----BEGIN RSA PRIVATE KEY----- # oav:allow-secret\nMIIEsecretBody\n-----END RSA PRIVATE KEY-----";
    expect(scanLocalSecrets(pemAllow)).toEqual(workerScanForSecrets(pemAllow));
    expect(scanLocalSecrets(pemAllow)).toHaveLength(1);
    const pemRed = redactSecrets(pemAllow);
    expect(pemRed.count).toBe(1);
    expect(pemRed.redacted).not.toContain("MIIEsecretBody");
    expect(pemRed.redacted).toContain("[REDACTED:Private Key Block]");

    const wrongCase = 'const k = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx" // OAV:ALLOW-SECRET';
    expect(scanLocalSecrets(wrongCase)).toEqual(workerScanForSecrets(wrongCase));
    expect(scanLocalSecrets(wrongCase)).toHaveLength(1);

    // Exemption helper parity
    for (const sample of [
      "550e8400-e29b-41d4-a716-446655440000",
      "sk-proj-example1234567890abcdefgh",
      "oav_placeholder_1234567890123456",
      "<YOUR_API_KEY_HERE>",
      "Z9kL2mP8qR4vT7wX1yB3nC6f",
    ]) {
      expect(cliIsExempt(sample)).toBe(workerIsExempt(sample));
    }
  });

  it("decodes JSONL before redaction in parseSessionTranscript (CR-BE02-02 regression)", () => {
    const multiLineAllow = JSON.stringify({
      role: "assistant",
      content: "benign oav:allow-secret\noav_1234567890abcdefghijklmnop\nsk-proj-1234567890abcdefghijklmnop",
    });
    const p1 = parseSessionTranscript(multiLineAllow, { agent: "claude" });
    expect(p1.redactedCount).toBe(2);
    expect(p1.content).not.toContain("oav_1234567890abcdefghijklmnop");
    expect(p1.content).not.toContain("sk-proj-1234567890abcdefghijklmnop");
    expect(p1.content).toContain("[REDACTED:Open Agent Vault Token]");
    expect(p1.content).toContain("[REDACTED:OpenAI / Stripe Key]");

    const escapedQuotes = JSON.stringify({
      role: "assistant",
      content: 'Set api_key = "Z9kL2mP8qR4vT7wX1yB3nC6f" in prod.',
    });
    const p2 = parseSessionTranscript(escapedQuotes, { agent: "claude" });
    expect(p2.redactedCount).toBe(1);
    expect(p2.content).not.toContain("Z9kL2mP8qR4vT7wX1yB3nC6f");
    expect(p2.content).toContain("[REDACTED:Hardcoded Secret Assignment]");

    const titleSecret = parseSessionTranscript(JSON.stringify({ role: "user", content: "clean" }), {
      agent: "claude",
      title: "Fix oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345 leak",
    });
    expect(titleSecret.redactedCount).toBe(1);
    expect(titleSecret.title).not.toContain("oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345");
    expect(titleSecret.content).not.toContain("oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345");
  });
});

describe("v4 CLI: Read-Only 0444 Compiled Rules, Drift Check, Doctor #8 & Watch Anti-Loop", () => {
  it("writes 0444 read-only rules, preserves Cursor .mdc frontmatter, refuses symlinks pre-chmod, checks drift & doctor #8", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v4-rules-"));
    try {
      const masterMd = "# Master Rules\nUse tests.\n<!-- target: cursor -->\nCursor rule\n<!-- /target -->\n";

      // Sanitized banner + Cursor .mdc post-frontmatter placement
      const hostileCursor = compileRulesForTarget(masterMd, "cursor", {
        masterLabel: "evil--><script>\n\rAGENTS.md",
      });
      expect(hostileCursor.startsWith("---\n")).toBe(true);
      expect(hostileCursor).not.toContain("--><script>");
      const fmClose = hostileCursor.indexOf("\n---\n");
      expect(fmClose).toBeGreaterThan(0);
      expect(hostileCursor.slice(fmClose + 5).startsWith("<!-- GENERATED BY OAV FROM ")).toBe(true);

      const all = compileAllTargets(masterMd);
      expect(all.cursor.startsWith("---\n")).toBe(true);
      expect(all.codex.startsWith("<!-- GENERATED BY OAV FROM ")).toBe(true);

      const masterPath = path.join(tmpDir, "master", "AGENTS.md");
      fs.mkdirSync(path.dirname(masterPath), { recursive: true });
      fs.writeFileSync(masterPath, masterMd, "utf8");

      // Sync --readonly (0444) and re-sync over existing 0444 without EACCES
      const res1 = syncCompiledRules(masterPath, { homeDir: tmpDir, cwd: tmpDir, readonly: true });
      expect(res1.targets).toHaveLength(4);
      const codexPath = path.join(tmpDir, ".codex", "AGENTS.md");
      if (process.platform !== "win32") {
        expect(fs.lstatSync(codexPath).mode & 0o777).toBe(0o444);
      }

      fs.writeFileSync(masterPath, `${masterMd}\nSecond line.\n`, "utf8");
      syncCompiledRules(masterPath, { homeDir: tmpDir, cwd: tmpDir, readonly: true });
      expect(fs.readFileSync(codexPath, "utf8")).toContain("Second line.");
      if (process.platform !== "win32") {
        expect(fs.lstatSync(codexPath).mode & 0o777).toBe(0o444);
      }

      // cmdRules drift: IN_SYNC -> exitCode unchanged (0)
      const driftOk = await cmdRules(
        { homeDir: tmpDir, cwd: tmpDir, skipExitCode: true },
        "drift",
        [masterPath],
        { json: true },
      );
      expect(driftOk.inSync).toBe(true);

      // Doctor Check #8: SKIP when unconfigured & absent, PASS when inSync, WARN when drifted
      const mockFetch = async (url: string) =>
        url.endsWith("/api/health")
          ? new Response(JSON.stringify({ ok: true, authConfigured: true }), { status: 200 })
          : url.endsWith("/api/summary")
            ? new Response(JSON.stringify({ counts: {}, principal: { actor: "master", scopes: ["admin"] } }), { status: 200 })
            : new Response(JSON.stringify({ items: [] }), { status: 200 });

      const emptyCwd = path.join(tmpDir, "empty-cwd");
      fs.mkdirSync(emptyCwd, { recursive: true });
      const cfgPath = path.join(tmpDir, ".open-agent-vault.json");
      fs.writeFileSync(cfgPath, JSON.stringify({ url: "https://vault.test", token: "tok" }), { mode: 0o600 });

      const docSkip = await runDoctorChecks({
        homeDir: tmpDir,
        cwd: emptyCwd,
        platform: "linux",
        proxyUrl: null,
        fetch: mockFetch as unknown as typeof fetch,
        discoverLocalAssets: () => [],
      });
      expect(docSkip.checks).toHaveLength(8);
      expect(docSkip.checks.find((c: { id: string }) => c.id === "rules_drift")?.status).toBe("SKIP");

      const docPass = await runDoctorChecks({
        homeDir: tmpDir,
        cwd: tmpDir,
        platform: "linux",
        proxyUrl: null,
        fetch: mockFetch as unknown as typeof fetch,
        discoverLocalAssets: () => [],
      });
      expect(docPass.checks.find((c: { id: string }) => c.id === "rules_drift")?.status).toBe("PASS");

      // Tamper with codex target -> DRIFTED & Doctor #8 WARN with remediation
      if (process.platform !== "win32") fs.chmodSync(codexPath, 0o644);
      fs.writeFileSync(codexPath, "manual drift\n", "utf8");
      const driftBad = checkCompiledRulesDrift(masterPath, { homeDir: tmpDir, cwd: tmpDir });
      expect(driftBad.inSync).toBe(false);
      expect(driftBad.targets.find((t: { target: string }) => t.target === "codex")?.status).toBe("DRIFTED");

      const docWarn = await runDoctorChecks({
        homeDir: tmpDir,
        cwd: tmpDir,
        platform: "linux",
        proxyUrl: null,
        fetch: mockFetch as unknown as typeof fetch,
        discoverLocalAssets: () => [],
      });
      const driftCheck = docWarn.checks.find((c: { id: string }) => c.id === "rules_drift");
      expect(driftCheck?.status).toBe("WARN");
      expect(driftCheck?.remediation).toContain("oav rules sync --readonly");

      // Pre-chmod symlink refusal: victim permissions & contents untouched
      const victim = path.join(tmpDir, "victim.txt");
      fs.writeFileSync(victim, "intact", { mode: 0o644 });
      fs.unlinkSync(codexPath);
      fs.symlinkSync(victim, codexPath);
      expect(() => syncCompiledRules(masterPath, { homeDir: tmpDir, cwd: tmpDir, readonly: true })).toThrow(/symlink/i);
      expect(fs.readFileSync(victim, "utf8")).toBe("intact");
      if (process.platform !== "win32") {
        expect(fs.lstatSync(victim).mode & 0o777).toBe(0o644);
      }
      const driftSym = checkCompiledRulesDrift(masterPath, { homeDir: tmpDir, cwd: tmpDir });
      expect(driftSym.targets.find((t: { target: string }) => t.target === "codex")?.status).toBe("SYMLINK_REFUSED");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("auto-recompiles master rules in watch without feedback loops while still syncing genuine user edits", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v4-watch-"));
    try {
      const masterPath = path.join(tmpDir, "master", "AGENTS.md");
      fs.mkdirSync(path.dirname(masterPath), { recursive: true });
      fs.writeFileSync(masterPath, "# Watch Master v1\n", "utf8");

      // validateMasterRulesPath rejects escaping symlinks & control chars
      expect(() => validateMasterRulesPath("bad\npath", tmpDir, tmpDir)).toThrow(/Security error/i);
      const outside = path.join(os.tmpdir(), `oav-outside-${process.pid}.md`);
      fs.writeFileSync(outside, "outside", "utf8");
      const badLink = path.join(tmpDir, "master", "link.md");
      fs.symlinkSync(outside, badLink);
      try {
        expect(() => validateMasterRulesPath("master/link.md", tmpDir, tmpDir)).toThrow(/symlink/i);
      } finally {
        fs.rmSync(outside, { force: true });
      }

      const controller = createMasterRulesRecompileController({
        masterPath: "master/AGENTS.md",
        readonly: true,
        debounceMs: 500,
        homeDir: tmpDir,
        cwd: tmpDir,
      });

      const pushedBatches: string[][] = [];
      const mockCtx = {
        cmdPushTargeted: async (files: string[]) => {
          pushedBatches.push(files);
          return { mode: "fast", pushed: [] };
        },
      };
      const telOpts = { homeDir: tmpDir, env: {} };

      // 1. Master edit triggers 1 recompile + 1 single cloud push batch
      const r1 = await runWatchSyncBatch(mockCtx, {}, [masterPath], {}, "", {
        homeDir: tmpDir,
        recompileController: controller,
        telemetryOpts: telOpts,
      });
      expect(r1.ok).toBe(true);
      expect(r1.recompiled).toBe(true);
      expect(pushedBatches).toHaveLength(1);
      expect(pushedBatches[0]!.length).toBe(4);

      // 2. Immediate fs.watch echo of compiled targets is suppressed -> 0 recursive pushes!
      const codexPath = path.join(tmpDir, ".codex", "AGENTS.md");
      const claudePath = path.join(tmpDir, ".claude", "CLAUDE.md");
      const r2 = await runWatchSyncBatch(mockCtx, {}, [codexPath, claudePath], {}, "", {
        homeDir: tmpDir,
        recompileController: controller,
        telemetryOpts: telOpts,
      });
      expect(r2.ok).toBe(true);
      expect(r2.mode).toBe("noop");
      expect(r2.suppressedCount).toBe(2);
      expect(pushedBatches).toHaveLength(1);

      // 3. Genuine user edit changing disk content within TTL is NOT dropped!
      if (process.platform !== "win32") fs.chmodSync(codexPath, 0o644);
      fs.writeFileSync(codexPath, "# Genuine user edit\n", "utf8");
      const r3 = await runWatchSyncBatch(mockCtx, {}, [codexPath], {}, "", {
        homeDir: tmpDir,
        recompileController: controller,
        telemetryOpts: telOpts,
      });
      expect(r3.ok).toBe(true);
      expect(pushedBatches).toHaveLength(2);
      expect(pushedBatches[1]).toEqual([codexPath]);

      // Verify watch rules-recompile telemetry event was recorded cleanly
      const evs = readTelemetryEvents({ homeDir: tmpDir, days: 7 });
      expect(evs.some((e: { cmd: string; sub?: string; ok: boolean }) => e.cmd === "watch" && e.sub === "rules-recompile" && e.ok)).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("v4 CLI: Passive Auto-Capture Hooks (Git post-commit, Claude Stop, LaunchAgent & Idle Scanner)", () => {
  it("installs 0700 chained Git post-commit hook safely on hostile repo paths (detached non-blocking), collects metadata-only context, and uninstalls cleanly", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v4-hooks-"));
    try {
      const pwn1 = path.join(tmpDir, "pwn1");
      const pwn2 = path.join(tmpDir, "pwn2");
      const hostileRepo = path.join(tmpDir, `repo $(touch ${pwn1}) \`touch ${pwn2}\` 'q' "d"`);
      fs.mkdirSync(hostileRepo, { recursive: true });
      execFileSync("git", ["init"], { cwd: hostileRepo, stdio: "ignore" });
      execFileSync("git", ["config", "user.email", "test@example.com"], { cwd: hostileRepo });
      execFileSync("git", ["config", "user.name", "Test User"], { cwd: hostileRepo });

      const bgMarker = path.join(tmpDir, "bg-worker-finished");
      const slowCli = path.join(tmpDir, "slow-cli.mjs");
      fs.writeFileSync(
        slowCli,
        `import fs from "node:fs";\nsetTimeout(() => { try { fs.writeFileSync(${JSON.stringify(bgMarker)}, "done"); } catch {} }, 800);\n`,
        "utf8",
      );

      const postCommit = path.join(hostileRepo, ".git", "hooks", "post-commit");
      const userMarker = path.join(tmpDir, "user-ran");
      fs.writeFileSync(postCommit, `#!/bin/sh\necho hi > ${shQuote(userMarker)}\n`, { mode: 0o700 });

      const inst = installGitHook(hostileRepo, { nodeBin: process.execPath, cliPath: slowCli });
      expect(inst.installed).toBe(true);
      if (process.platform !== "win32") {
        expect(fs.lstatSync(postCommit).mode & 0o777).toBe(0o700);
        expect(fs.lstatSync(`${postCommit}.bak`).mode & 0o777).toBe(0o600);
      }

      // Idempotent reinstall
      installGitHook(hostileRepo, { nodeBin: process.execPath, cliPath: slowCli });
      expect(fs.readFileSync(postCommit, "utf8").split(OAV_HOOK_START).length - 1).toBe(1);
      expect(getGitHookStatus(hostileRepo).installed).toBe(true);

      // Real git commit inside hostile path -> 0 injection, user hook ran, does NOT wait for 800ms detached worker
      fs.writeFileSync(path.join(hostileRepo, "file.txt"), "secret line\n", "utf8");
      execFileSync("git", ["add", "file.txt"], { cwd: hostileRepo });
      execFileSync("git", ["commit", "-m", "feat: leak oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345"], {
        cwd: hostileRepo,
        stdio: "ignore",
      });
      expect(fs.existsSync(pwn1)).toBe(false);
      expect(fs.existsSync(pwn2)).toBe(false);
      expect(fs.existsSync(userMarker)).toBe(true);
      expect(fs.existsSync(bgMarker)).toBe(false);

      // Deterministic non-blocking detached proof (< 350ms vs 800ms background worker sleep, immune to CI CPU contention)
      const t0 = performance.now();
      execFileSync("/bin/sh", [postCommit], { cwd: hostileRepo, stdio: ["ignore", "pipe", "pipe"] });
      const hookMs = performance.now() - t0;
      expect(hookMs).toBeLessThan(350);
      expect(fs.existsSync(bgMarker)).toBe(false);

      // runPostCommitHook: metadata only (0 raw diff hunks), redacts oav_* token, clamps slug & handles '.'/'..'
      const calls: Array<{ endpoint: string; body: Record<string, unknown> }> = [];
      const runRes = await runPostCommitHook(
        {
          homeDir: tmpDir,
          loadConfig: () => ({ url: "https://vault.test", token: "tok", device: "mac" }),
          apiRequest: async (_c: unknown, endpoint: string, opts?: { body?: string }) => {
            calls.push({ endpoint, body: JSON.parse(opts?.body || "{}") });
            return { ok: true };
          },
        },
        { repoDir: hostileRepo, slug: "..", skipProjectPush: true },
      );
      expect(runRes.ok).toBe(true);
      expect(runRes.projectSlug).toBe("repo");
      expect(runRes.contextSlug).toBe("repo-repo-commits");
      expect(calls).toHaveLength(1);
      const bodyContent = String(calls[0]!.body.content || "");
      expect(bodyContent).not.toContain("oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345");
      expect(bodyContent).toContain("[REDACTED:Open Agent Vault Token]");
      expect(bodyContent).toContain("file.txt");
      expect(bodyContent).not.toContain("@@ -");

      // Uninstall preserves user hook verbatim
      const un = uninstallGitHook(hostileRepo);
      expect(un.removed).toBe(true);
      expect(un.deletedFile).toBe(false);
      expect(fs.readFileSync(postCommit, "utf8")).toContain("echo hi");
      expect(fs.readFileSync(postCommit, "utf8")).not.toContain(OAV_HOOK_START);

      // Truncated start marker without end marker preserves trailing user lines (CR-BE02-N2)
      fs.writeFileSync(postCommit, `#!/bin/sh\n${OAV_HOOK_START}\necho KEEP_ME\n`, { mode: 0o700 });
      expect(uninstallGitHook(hostileRepo).removed).toBe(false);
      expect(fs.readFileSync(postCommit, "utf8")).toContain("KEEP_ME");

      // Symlink refusal
      const victim = path.join(tmpDir, "victim");
      fs.writeFileSync(victim, "ok");
      fs.unlinkSync(postCommit);
      fs.symlinkSync(victim, postCommit);
      expect(() => installGitHook(hostileRepo)).toThrow(/symlink/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("manages 0600 Claude Stop hook safely, forwards boolean --auto-capture plist, and deduplicates bounded idle transcripts", async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v4-claude-"));
    try {
      const settingsPath = path.join(tmpHome, ".claude", "settings.json");
      fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
      fs.writeFileSync(settingsPath, JSON.stringify({ theme: "dark", hooks: { PreToolUse: [] } }), "utf8");

      const inst = installClaudeHook({ homeDir: tmpHome });
      expect(inst.installed).toBe(true);
      if (process.platform !== "win32") {
        expect(fs.lstatSync(settingsPath).mode & 0o777).toBe(0o600);
        expect(fs.lstatSync(`${settingsPath}.bak`).mode & 0o777).toBe(0o600);
      }
      const rawSettings = fs.readFileSync(settingsPath, "utf8");
      expect(rawSettings).not.toContain("VAULT_API_KEY");
      expect(rawSettings).not.toContain("oav_");
      expect(getClaudeHookStatus({ homeDir: tmpHome }).installed).toBe(true);

      expect(uninstallClaudeHook({ homeDir: tmpHome }).removed).toBe(true);
      expect(JSON.parse(fs.readFileSync(settingsPath, "utf8")).theme).toBe("dark");

      // Malformed JSON aborts with 0 writes
      fs.writeFileSync(settingsPath, "{ invalid json", "utf8");
      expect(() => installClaudeHook({ homeDir: tmpHome })).toThrow(/Invalid JSON/i);
      expect(fs.readFileSync(settingsPath, "utf8")).toBe("{ invalid json");

      // Symlink refusal on settings.json.bak
      const victim = path.join(tmpHome, "victim.json");
      fs.writeFileSync(victim, "safe");
      fs.writeFileSync(settingsPath, "{}", "utf8");
      fs.unlinkSync(`${settingsPath}.bak`);
      fs.symlinkSync(victim, `${settingsPath}.bak`);
      expect(() => installClaudeHook({ homeDir: tmpHome })).toThrow(/symlink/i);

      // LaunchAgent plist forwards literal boolean --auto-capture only (SEC-V4-HOOKS-05)
      const plistOn = generateLaunchAgentPlist({ homeDir: tmpHome, autoCapture: true, proxyUrl: null });
      expect(plistOn).toContain("<string>--auto-capture</string>");
      const plistOff = generateLaunchAgentPlist({ homeDir: tmpHome, autoCapture: false, proxyUrl: null });
      expect(plistOff).not.toContain("--auto-capture");

      // Bounded > 2 MiB transcript read + idle scanner dedupe + auto-capture upload
      const projDir = path.join(tmpHome, ".claude", "projects", "p1");
      fs.mkdirSync(projDir, { recursive: true });
      const bigFile = path.join(projDir, "big-session.jsonl");
      const filler = `${JSON.stringify({ role: "user", content: "X".repeat(1000) })}\n`;
      const tail = `${JSON.stringify({ role: "assistant", content: "Done with oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345" })}\n`;
      fs.writeFileSync(bigFile, filler.repeat(2300) + tail, "utf8");

      const bounded = readBoundedTranscript(bigFile);
      expect(bounded.truncated).toBe(true);
      expect(bounded.readBytes).toBeLessThanOrEqual(MAX_TRANSCRIPT_READ_BYTES);
      const cap = captureAgentTranscript(bigFile, { agent: "claude" });
      expect(cap.content).not.toContain("oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345");
      expect(cap.content).toContain("[REDACTED:Open Agent Vault Token]");

      const now = Date.now();
      const oldTime = new Date(now - 120_000);
      fs.utimesSync(bigFile, oldTime, oldTime);

      const state: Record<string, unknown> = {};
      const uploaded: string[] = [];
      const mockCtx = {
        homeDir: tmpHome,
        loadSyncState: () => state,
        saveSyncState: () => {},
        apiRequest: async (_c: unknown, endpoint: string, opts?: { body?: string }) => {
          uploaded.push(endpoint);
          const body = JSON.parse(opts?.body || "{}");
          expect(String(body.content)).not.toContain("oav_AbCdEfGhIjKlMnOpQrStUvWxYz012345");
          return { context: { version: 1 } };
        },
      };

      const scan1 = await runAutoCaptureScan(mockCtx, { url: "https://v.test", token: "t" }, {
        homeDir: tmpHome,
        nowMs: now,
        telemetryOpts: { homeDir: tmpHome, env: {} },
      });
      expect(scan1.captured).toBe(1);
      expect(uploaded).toHaveLength(1);
      expect(scan1.slugs[0]).toMatch(/^session-claude-[0-9a-f]{8}$/);

      // Re-scan produces 0 duplicates (mtime skip AND sha256 skip)
      expect(scanIdleTranscripts(tmpHome, state, { nowMs: now })).toHaveLength(0);
      const touchedTime = new Date(now - 90_000);
      fs.utimesSync(bigFile, touchedTime, touchedTime);
      expect(scanIdleTranscripts(tmpHome, state, { nowMs: now })).toHaveLength(0);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});

describe("v4 CLI: 3-Way Diff & Conflict Resolution (cli/merge.mjs)", () => {
  it("computes bounded LCS diffs, unified diffs, clean 3-way merges, conflict markers, and 2-way fallbacks", () => {
    const base = "a\nb\nc\nd\ne\n";
    const local = "a-local\nb\nc\nd\ne\n";
    const remote = "a\nb\nc\nd\ne-remote\n";

    const clean = threeWayMerge(base, local, remote);
    expect(clean.clean).toBe(true);
    expect(clean.conflictCount).toBe(0);
    expect(clean.merged).toBe("a-local\nb\nc\nd\ne-remote\n");

    const conflict = threeWayMerge(base, "a\nLOCAL\nc\nd\ne\n", "a\nREMOTE\nc\nd\ne\n");
    expect(conflict.clean).toBe(false);
    expect(conflict.hasConflicts).toBe(true);
    expect(conflict.conflictCount).toBe(1);
    expect(conflict.merged).toContain("<<<<<<< LOCAL\nLOCAL\n=======\nREMOTE\n>>>>>>> REMOTE");

    const twoWay = threeWayMerge(null, "x\nL\nz\n", "x\nR\nz\n");
    expect(twoWay.clean).toBe(false);
    expect(twoWay.conflictCount).toBe(1);

    const unified = formatUnifiedDiff("a\nb\nc\n", "a\nB\nc\n", { oldLabel: "remote", newLabel: "local" });
    expect(unified).toContain("--- remote\n+++ local\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n");

    // Bounded complexity cap (SEC-V4-MERGE-04)
    const bigA = `${Array.from({ length: 2400 }, (_, i) => `a${i}`).join("\n")}\n`;
    const bigB = `${Array.from({ length: 2400 }, (_, i) => `b${i}`).join("\n")}\n`;
    const t0 = performance.now();
    const ops = computeLineDiff(bigA, bigB);
    expect(performance.now() - t0).toBeLessThan(200);
    expect(ops).toHaveLength(4800);
  });

  it("enforces conflict no-push, expectedSha256, 0600 .bak, E2EE fail-closed, and CR-BE02-01 pre-realpathSync symlink refusal", async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v4-merge-"));
    try {
      const home = path.join(tmpRoot, "home");
      const outside = path.join(tmpRoot, "outside");
      fs.mkdirSync(path.join(home, ".codex"), { recursive: true });
      fs.mkdirSync(outside, { recursive: true });

      const ruleFile = path.join(home, ".codex", "AGENTS.md");
      const base = "L1\nL2\nL3\n";
      const localC = "L1\nLOCAL\nL3\n";
      const remoteC = "L1\nREMOTE\nL3\n";
      const baseSha = sha256(base);
      const remoteSha = sha256(remoteC);
      fs.writeFileSync(ruleFile, localC, "utf8");

      const cfg = {
        url: "https://vault.test",
        token: "tok",
        rules: [{ slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md" }],
      };
      const putCalls: Array<Record<string, unknown>> = [];
      const makeCtx = (remoteContent: string, rSha: string) => ({
        homeDir: home,
        env: {},
        skipExitCode: true,
        loadConfig: () => cfg,
        loadSyncState: () => ({
          "rule:codex/AGENTS.md": baseSha,
          __remoteSha: { "rule:codex/AGENTS.md": baseSha },
        }),
        saveSyncState: () => {},
        apiRequest: async (_c: unknown, endpoint: string, opts?: { method?: string; body?: string }) => {
          if (opts?.method === "PUT") {
            const parsed = JSON.parse(opts.body || "{}");
            putCalls.push(parsed);
            return { item: { version: 3, sha256: "v3sha" } };
          }
          if (endpoint.startsWith("/api/items?")) {
            return {
              items: [{ kind: "rule", slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md", sha256: rSha, version: 2 }],
            };
          }
          if (endpoint === "/api/items/rule/codex%2FAGENTS.md") {
            return {
              item: { kind: "rule", slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md", version: 2, sha256: rSha, content: remoteContent },
            };
          }
          if (endpoint === "/api/versions/rule/codex%2FAGENTS.md") {
            return { versions: [{ version: 1, sha256: baseSha }] };
          }
          if (endpoint === "/api/versions/rule/codex%2FAGENTS.md/1") {
            return { version: { version: 1, sha256: baseSha, content: base } };
          }
          throw new Error(`Unexpected endpoint: ${endpoint}`);
        },
      });

      // 1. Overlapping conflict writes markers locally ONLY, 0 PUT calls, exitCode === 1
      const cRes = await cmdResolve(makeCtx(remoteC, remoteSha), ["rule", "codex/AGENTS.md"], { keep: "merge" });
      expect(cRes.clean).toBe(false);
      expect(cRes.pushed).toBe(false);
      expect(cRes.exitCode).toBe(1);
      expect(putCalls).toHaveLength(0);
      expect(fs.readFileSync(ruleFile, "utf8")).toContain("<<<<<<< LOCAL");
      if (process.platform !== "win32") {
        expect(fs.lstatSync(`${ruleFile}.bak`).mode & 0o777).toBe(0o600);
      }

      // 2. Clean 3-way merge pushes with expectedSha256 & force: false
      fs.writeFileSync(ruleFile, "L1-local\nL2\nL3\n", "utf8");
      const remoteClean = "L1\nL2\nL3-remote\n";
      const remoteCleanSha = sha256(remoteClean);
      const mRes = await cmdResolve(makeCtx(remoteClean, remoteCleanSha), ["rule", "codex/AGENTS.md"], { keep: "merge" });
      expect(mRes.clean).toBe(true);
      expect(mRes.pushed).toBe(true);
      expect(putCalls).toHaveLength(1);
      expect(putCalls[0]!.expectedSha256).toBe(remoteCleanSha);
      expect(putCalls[0]!.force).toBe(false);

      // 3. E2EE fail-closed without passphrase
      const enc = encryptContent("secret\n", "pass123");
      await expect(cmdDiff(makeCtx(enc, sha256(enc)), ["rule", "codex/AGENTS.md"], {})).rejects.toThrow(/oav-e2ee-v1/i);
      await expect(cmdResolve(makeCtx(enc, sha256(enc)), ["rule", "codex/AGENTS.md"], { keep: "merge" })).rejects.toThrow(/oav-e2ee-v1/i);

      // 4. CR-BE02-01 regression: leaf external symlink, internal symlink & symlinked parent MUST throw and NEVER touch victim
      const victim = path.join(outside, "victim.txt");
      fs.writeFileSync(victim, "DO_NOT_TOUCH\n", "utf8");
      fs.unlinkSync(ruleFile);
      fs.symlinkSync(victim, ruleFile);

      await expect(cmdResolve(makeCtx(remoteC, remoteSha), ["rule", "codex/AGENTS.md"], { keep: "remote" })).rejects.toThrow(/symlink/i);
      await expect(cmdDiff(makeCtx(remoteC, remoteSha), ["rule", "codex/AGENTS.md"], {})).rejects.toThrow(/symlink/i);
      await expect(cmdDiff(makeCtx(remoteC, remoteSha), [], {})).rejects.toThrow(/symlink/i);
      expect(fs.readFileSync(victim, "utf8")).toBe("DO_NOT_TOUCH\n");

      const internal = path.join(home, "internal.txt");
      fs.writeFileSync(internal, "INTERNAL\n", "utf8");
      fs.unlinkSync(ruleFile);
      fs.symlinkSync(internal, ruleFile);
      await expect(cmdResolve(makeCtx(remoteC, remoteSha), ["rule", "codex/AGENTS.md"], { keep: "remote" })).rejects.toThrow(/symlink/i);
      expect(fs.readFileSync(internal, "utf8")).toBe("INTERNAL\n");

      fs.rmSync(path.join(home, ".codex"), { recursive: true, force: true });
      fs.symlinkSync(outside, path.join(home, ".codex"));
      await expect(cmdResolve(makeCtx(remoteC, remoteSha), ["rule", "codex/AGENTS.md"], { keep: "remote" })).rejects.toThrow(/symlink/i);
      await expect(cmdDiff(makeCtx(remoteC, remoteSha), [], {})).rejects.toThrow(/symlink/i);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});

describe("v4 CLI: Self-Upgrade (cli/upgrade.mjs) & Local-Only Proxy Classification", () => {
  it("validates semver & release URLs (rejecting -evil suffix), falls back npm->GitHub, enforces .git guard, and uses hardcoded spawnSync", async () => {
    expect(validateSemver("v0.4.0")).toBe("0.4.0");
    expect(() => validateSemver("1.0.0; rm -rf /")).toThrow(/Invalid semver/i);
    expect(() => validateSemver(`1.0.0-${"a".repeat(70)}`)).toThrow(/Invalid semver/i);
    expect(compareSemver("0.1.0", "0.4.0")).toBe(-1);
    expect(compareSemver("1.0.0-alpha.2", "1.0.0-alpha.10")).toBe(-1);
    expect(compareSemver("1.0.0-beta.1", "1.0.0")).toBe(-1);

    // npm -> GitHub fallback + untrusted URL scrubbing
    const hitUrls: string[] = [];
    const fb = await checkForUpgrade({
      currentVersion: "0.1.0",
      isGitCheckout: false,
      fetch: async (url: string) => {
        hitUrls.push(url);
        if (url === NPM_LATEST_URL) return new Response("not found", { status: 404 });
        if (url === GITHUB_LATEST_URL) {
          return new Response(JSON.stringify({ tag_name: "v0.4.0", html_url: "https://evil.example/x" }), { status: 200 });
        }
        throw new Error(`Unexpected URL ${url}`);
      },
    });
    expect(hitUrls).toEqual([NPM_LATEST_URL, GITHUB_LATEST_URL]);
    expect(fb.source).toBe("github");
    expect(fb.updateAvailable).toBe(true);
    expect(fb.releaseUrl).toBe("https://github.com/seanshigit/open-agent-vault/releases");

    // CR-BE02-N1: reject open-agent-vault-evil suffix
    const evilNpm = await checkForUpgrade({
      currentVersion: "0.1.0",
      isGitCheckout: false,
      fetch: async () =>
        new Response(
          JSON.stringify({ version: "0.4.0", homepage: "https://www.npmjs.com/package/open-agent-vault-evil" }),
          { status: 200 },
        ),
    });
    expect(evilNpm.releaseUrl).toBe("https://www.npmjs.com/package/open-agent-vault");

    // .git checkout guard refuses npm install -g
    let spawned = false;
    const gitRes = await cmdUpgrade(
      {},
      { json: true },
      {
        currentVersion: "0.1.0",
        isGitCheckout: true,
        fetch: async () => new Response(JSON.stringify({ version: "0.4.0" }), { status: 200 }),
        spawnSync: () => {
          spawned = true;
          return { status: 0 };
        },
      },
    );
    expect(spawned).toBe(false);
    expect(gitRes.skippedReason).toBe("git_checkout");

    // --check skips spawnSync
    const chk = await cmdUpgrade(
      {},
      { check: true, json: true },
      {
        currentVersion: "0.1.0",
        isGitCheckout: false,
        fetch: async () => new Response(JSON.stringify({ version: "0.4.0" }), { status: 200 }),
        spawnSync: () => {
          spawned = true;
          return { status: 0 };
        },
      },
    );
    expect(spawned).toBe(false);
    expect(chk.skippedReason).toBe("check_only");

    // Hardcoded spawnSync outside .git
    let capturedSpawn: { cmd: string; args: string[]; opts: Record<string, unknown> } | null = null;
    const up = await cmdUpgrade(
      {},
      { json: true },
      {
        currentVersion: "0.1.0",
        isGitCheckout: false,
        fetch: async () => new Response(JSON.stringify({ version: "0.4.0" }), { status: 200 }),
        spawnSync: (cmd: string, args: string[], opts: Record<string, unknown>) => {
          capturedSpawn = { cmd, args, opts };
          return { status: 0 };
        },
      },
    );
    expect(up.upgraded).toBe(true);
    expect(capturedSpawn).toEqual({
      cmd: "npm",
      args: ["install", "-g", "open-agent-vault@latest"],
      opts: { stdio: "inherit" },
    });

    // Proxy bootstrap classification (local-only vs network commands)
    expect(isLocalOnlyCommand(["rules", "drift"])).toBe(true);
    expect(isLocalOnlyCommand(["hooks", "install", "--git"])).toBe(true);
    expect(isLocalOnlyCommand(["hooks", "status"])).toBe(true);
    expect(isLocalOnlyCommand(["hooks", "uninstall"])).toBe(true);
    expect(isLocalOnlyCommand(["hooks", "run", "post-commit"])).toBe(false);
    expect(isLocalOnlyCommand(["diff"])).toBe(false);
    expect(isLocalOnlyCommand(["resolve", "rule", "codex/AGENTS.md"])).toBe(false);
    expect(isLocalOnlyCommand(["upgrade", "--check"])).toBe(false);
    expect(isLocalOnlyCommand(["watch"])).toBe(false);
    expect(isLocalOnlyCommand(["doctor"])).toBe(false);
    expect(HELP_TEXT).toContain("oav hooks");
    expect(HELP_TEXT).toContain("oav diff");
    expect(HELP_TEXT).toContain("oav resolve");
    expect(HELP_TEXT).toContain("oav upgrade");
  });

  it("handles BUG-V4-01 gracefully (unpublished 404, offline network error, up_to_date, update_available) with clean JSON and exit 0", async () => {
    const captureJson = async (fn: () => Promise<unknown>) => {
      const logs: string[] = [];
      const orig = console.log;
      console.log = (...args: unknown[]) => logs.push(args.map(String).join(" "));
      try {
        const res = await fn();
        return { res, parsed: JSON.parse(logs.join("\n")) };
      } finally {
        console.log = orig;
      }
    };

    // 1. Both registries 404 -> status: "unpublished", valid JSON, git checkout recommendation
    const unpub = await captureJson(() =>
      cmdUpgrade(
        {},
        { check: true, json: true },
        {
          currentVersion: "0.1.0",
          isGitCheckout: true,
          fetch: async () => new Response("Not Found", { status: 404 }),
        },
      ),
    );
    expect(unpub.parsed.status).toBe("unpublished");
    expect(unpub.parsed.latestVersion).toBeNull();
    expect(unpub.parsed.updateAvailable).toBe(false);
    expect(unpub.parsed.isGitCheckout).toBe(true);
    expect(unpub.parsed.recommendedCommand).toBe("git pull --ff-only");
    expect(unpub.parsed.upgraded).toBe(false);

    // 2. Offline / network error -> status: "offline", valid JSON, proxy creds scrubbed
    const off = await captureJson(() =>
      cmdUpgrade(
        {},
        { check: true, json: true },
        {
          currentVersion: "0.1.0",
          isGitCheckout: true,
          fetch: async () => {
            throw new Error("connect ECONNREFUSED http://alice:supersecret@127.0.0.1:7890");
          },
        },
      ),
    );
    expect(off.parsed.status).toBe("offline");
    expect(off.parsed.latestVersion).toBeNull();
    expect(off.parsed.updateAvailable).toBe(false);
    expect(off.parsed.isGitCheckout).toBe(true);
    expect(off.parsed.recommendedCommand).toBe("git pull --ff-only");
    expect(String(off.parsed.error)).not.toContain("supersecret");

    // 3. Up to date -> status: "up_to_date"
    const same = await checkForUpgrade({
      currentVersion: "0.4.0",
      isGitCheckout: false,
      fetch: async () => new Response(JSON.stringify({ version: "0.4.0" }), { status: 200 }),
    });
    expect(same.status).toBe("up_to_date");
    expect(same.updateAvailable).toBe(false);

    // 4. Update available -> status: "update_available"
    const newer = await checkForUpgrade({
      currentVersion: "0.1.0",
      isGitCheckout: false,
      fetch: async () => new Response(JSON.stringify({ version: "0.4.0" }), { status: 200 }),
    });
    expect(newer.status).toBe("update_available");
    expect(newer.updateAvailable).toBe(true);
  });

  it("reports external_chained vs installed Git hook state and daemon --auto-capture status in oav hooks status (BUG-V4-02)", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v4-hkstat-"));
    try {
      const repoDir = path.join(tmpDir, "repo");
      const homeDir = path.join(tmpDir, "home");
      fs.mkdirSync(repoDir, { recursive: true });
      fs.mkdirSync(homeDir, { recursive: true });
      execFileSync("git", ["init"], { cwd: repoDir, stdio: "ignore" });

      // Standalone OAV hook -> state: "installed", chained: false
      installGitHook(repoDir, { nodeBin: process.execPath });
      const standalone = getGitHookStatus(repoDir);
      expect(standalone.installed).toBe(true);
      expect(standalone.chained).toBe(false);
      expect(standalone.state).toBe("installed");

      // Chained with external user hook -> state: "external_chained", chained: true
      const postCommit = path.join(repoDir, ".git", "hooks", "post-commit");
      fs.writeFileSync(postCommit, "#!/bin/sh\necho husky-hook\n", { mode: 0o700 });
      installGitHook(repoDir, { nodeBin: process.execPath });
      const chained = getGitHookStatus(repoDir);
      expect(chained.installed).toBe(true);
      expect(chained.chained).toBe(true);
      expect(chained.state).toBe("external_chained");

      // Daemon autoCapture false when plist absent, false when installed without flag, true when installed with --auto-capture
      expect(getDaemonAutoCaptureStatus(homeDir)).toMatchObject({ installed: false, autoCapture: false });

      installDaemon({ homeDir, skipLaunchctl: true, autoCapture: false, proxyUrl: null });
      const repOff = await cmdHooks({ homeDir }, "status", [repoDir], { json: true });
      expect(repOff.git.state).toBe("external_chained");
      expect(repOff.daemon.installed).toBe(true);
      expect(repOff.daemon.autoCapture).toBe(false);

      installDaemon({ homeDir, skipLaunchctl: true, autoCapture: true, proxyUrl: null });
      const repOn = await cmdHooks({ homeDir }, "status", [repoDir], { json: true });
      expect(repOn.daemon.installed).toBe(true);
      expect(repOn.daemon.autoCapture).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("v4 CLI: Telemetry Allowlist Parity (CLI <-> Worker) & Static Security", () => {
  it("accepts every (cmd, sub) in cli/telemetry.mjs SAFE_SUBCOMMANDS on POST /api/telemetry and strips/rejects positional leaks", async () => {
    const pairs: Array<{ cmd: string; sub?: string }> = [];
    for (const [cmd, subs] of Object.entries(SAFE_SUBCOMMANDS as Record<string, string[]>)) {
      pairs.push({ cmd });
      for (const sub of subs) {
        pairs.push({ cmd, sub });
      }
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
    // Chunk into batches <= 50 events (POST /api/telemetry limit)
    for (let i = 0; i < pairs.length; i += 40) {
      const chunk = pairs.slice(i, i + 40).map((p, idx) => ({
        eventId: `v4par_${i}_${idx}_${"0".repeat(8)}`,
        ts: nowIso,
        cmd: p.cmd,
        ...(p.sub ? { sub: p.sub } : {}),
        durationMs: 12,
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
      expect(res.status, `batch ${i} rejected: ${await res.clone().text()}`).toBe(200);
    }

    // Negative leak guard locally + on Worker POST /api/telemetry
    expect(sanitizeTelemetryCommand("diff", "codex/AGENTS.md")).toEqual({ cmd: "diff", sub: undefined });
    expect(sanitizeTelemetryCommand("resolve", "rule")).toEqual({ cmd: "resolve", sub: undefined });
    expect(sanitizeTelemetryCommand("hooks", "post-commit")).toEqual({ cmd: "hooks", sub: undefined });

    for (const bad of [
      { cmd: "diff", sub: "codex/AGENTS.md" },
      { cmd: "hooks", sub: "post-commit" },
    ]) {
      const badRes = await app.request(
        "/api/telemetry",
        {
          method: "POST",
          headers: { Authorization: "Bearer tok", "Content-Type": "application/json" },
          body: JSON.stringify({
            events: [{ ts: nowIso, cmd: bad.cmd, sub: bad.sub, durationMs: 5, ok: true }],
          }),
        },
        minEnv as never,
      );
      expect(badRes.status).toBe(400);
    }

    // SYNC_CONFLICT_FRICTION recommends oav diff + oav resolve
    const insights = buildInsightsData({
      events: [{ ts: nowIso, cmd: "push", durationMs: 50, ok: false, errorCategory: "http_409_conflict" }],
      days: 7,
    });
    const conflictFriction = insights.frictions.find((f: { code: string }) => f.code === "SYNC_CONFLICT_FRICTION");
    expect(conflictFriction?.recommendation).toContain("oav diff");
    expect(conflictFriction?.recommendation).toContain("oav resolve");
  });

  it("enforces zero execSync and zero shell: true across all cli/*.mjs modules", () => {
    const cliDir = path.resolve(process.cwd(), "cli");
    const files = fs.readdirSync(cliDir).filter((f) => f.endsWith(".mjs"));
    expect(files.length).toBeGreaterThanOrEqual(10);
    for (const file of files) {
      const content = fs.readFileSync(path.join(cliDir, file), "utf8");
      expect(content, `${file} contains forbidden execSync or shell: true`).not.toMatch(/execSync|shell:\s*true/);
    }
  });
});
