import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- CLI modules are plain ESM JS
import { apiRequest, cmdPushTargeted, isLocalOnlyCommand } from "../cli/index.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { runWatchSyncBatch } from "../cli/commands.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { mirrorAssetsToLocalDrive } from "../cli/drives.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { SUPPORTED_MCP_CLIENTS, cmdMcp, getMcpClientConfigPath, installMcpClient, mergeTomlMcpServer, removeTomlMcpServer, resolveInstallScopes, uninstallMcpClient, validateMcpEndpointUrl, validateMcpToken } from "../cli/mcp-installer.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { formatDoctorReport, redactProxyUrl, runDoctorChecks } from "../cli/doctor.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { SAFE_SUBCOMMANDS, appendTelemetryEvent, buildInsightsData, computeClientHash, formatInsightsMarkdown, getTelemetryPath, readTelemetryEvents, sanitizeTelemetryCommand, uploadTelemetryBatch } from "../cli/telemetry.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { generateLaunchAgentPlist, installDaemon, resolveWatchTargets } from "../cli/watch.mjs";
// @ts-expect-error -- CLI modules are plain ESM JS
import { isEncryptedEnvelope } from "../cli/e2ee.mjs";
import { createApp } from "../src/index";

function sha256(s: string) {
  return crypto.createHash("sha256").update(s, "utf8").digest("hex");
}

describe("v3 CLI: Watch Fast-Path & Incremental Local --auto-mirror", () => {
  it("pushes only changed asset in 1 POST (0 GET /api/items), short-circuits no-op < 50ms, enforces E2EE guard, and rejects symlink escapes", async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v3-watch-"));
    try {
      const codexDir = path.join(tmpHome, ".codex");
      const skillDir = path.join(tmpHome, ".agents", "skills", "my-skill");
      const outsideFile = path.join(tmpHome, "secret-outside.md");
      fs.mkdirSync(codexDir, { recursive: true });
      fs.mkdirSync(skillDir, { recursive: true });

      const ruleFile = path.join(codexDir, "AGENTS.md");
      const skillFile = path.join(skillDir, "SKILL.md");
      const helperFile = path.join(skillDir, "helper.py");
      fs.writeFileSync(ruleFile, "# Rule v1\n", "utf8");
      fs.writeFileSync(skillFile, "# Skill v1\n", "utf8");
      fs.writeFileSync(helperFile, "print('helper')\n", "utf8");
      fs.writeFileSync(outsideFile, "SECRET\n", "utf8");

      // Symlink inside skillRoot escaping outside skillRoot
      const evilSkillDir = path.join(tmpHome, ".agents", "skills", "evil-skill");
      fs.mkdirSync(evilSkillDir, { recursive: true });
      const evilLink = path.join(evilSkillDir, "SKILL.md");
      fs.symlinkSync(outsideFile, evilLink);

      const cfg = {
        url: "https://vault.example.workers.dev",
        token: "tok",
        device: "test-mac",
        rules: [{ slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md" }],
        skillRoots: ["~/.agents/skills"],
        knowledge: [],
      };

      // Symlink escape ignored by resolveWatchTargets
      const symRes = resolveWatchTargets([evilLink], cfg, tmpHome);
      expect(symRes.fallback).toBe(false);
      expect(symRes.targets).toHaveLength(0);

      // Baseline state already synced for v1
      const statePath = path.join(tmpHome, ".open-agent-vault-state.json");
      const state: Record<string, unknown> = {
        "rule:codex/AGENTS.md": sha256("# Rule v1\n"),
        "skill:my-skill/SKILL.md": sha256("# Skill v1\n"),
        __remoteSha: {
          "rule:codex/AGENTS.md": sha256("# Rule v1\n"),
          "skill:my-skill/SKILL.md": sha256("# Skill v1\n"),
        },
        __e2ee: {},
      };

      const apiCalls: Array<{ ep: string; body?: unknown }> = [];
      let fullFallbacks = 0;
      const mockApi = async (_c: unknown, ep: string, opts?: { body?: string }) => {
        const parsed = opts?.body ? JSON.parse(opts.body) : undefined;
        apiCalls.push({ ep, body: parsed });
        if (ep === "/api/sync/push") {
          return {
            results: (parsed.items as Array<{ kind: string; slug: string; content: string }>).map((it) => ({
              kind: it.kind,
              slug: it.slug,
              version: 2,
              sha256: sha256(it.content),
              unchanged: false,
            })),
            blocked: [],
            conflicts: [],
          };
        }
        throw new Error(`Unexpected API call in fast-path: ${ep}`);
      };

      // 1. No-op save (unchanged content) -> < 50ms, 0 network calls
      const t0 = performance.now();
      const noopRes = await cmdPushTargeted([ruleFile], {}, {
        cfg, state, statePath, homeDir: tmpHome, apiRequest: mockApi,
        cmdPush: async () => { fullFallbacks += 1; return { pushed: [] }; },
      });
      const noopMs = performance.now() - t0;
      expect(noopRes.mode).toBe("noop");
      expect(noopMs).toBeLessThan(50);
      expect(apiCalls).toHaveLength(0);

      // 2. Non-SKILL.md helper file -> noop, 0 network calls
      const helperRes = await cmdPushTargeted([helperFile], {}, {
        cfg, state, statePath, homeDir: tmpHome, apiRequest: mockApi,
        cmdPush: async () => { fullFallbacks += 1; return { pushed: [] }; },
      });
      expect(helperRes.mode).toBe("noop");
      expect(apiCalls).toHaveLength(0);

      // 3. Edit single skill file -> 1 single POST /api/sync/push, 0 GET /api/items, force=false
      fs.writeFileSync(skillFile, "# Skill v2 updated\n", "utf8");
      const fastRes = await cmdPushTargeted([skillFile], {}, {
        cfg, state, statePath, homeDir: tmpHome, apiRequest: mockApi,
        cmdPush: async () => { fullFallbacks += 1; return { pushed: [] }; },
      });
      expect(fastRes.mode).toBe("fast");
      expect(fastRes.pushed).toHaveLength(1);
      expect(fastRes.pushed[0].slug).toBe("my-skill/SKILL.md");
      expect(apiCalls).toHaveLength(1);
      expect(apiCalls[0]!.ep).toBe("/api/sync/push");
      expect((apiCalls[0]!.body as { force: boolean; items: unknown[] }).force).toBe(false);
      expect((apiCalls[0]!.body as { items: unknown[] }).items).toHaveLength(1);
      expect(fullFallbacks).toBe(0);

      // 4. E2EE downgrade guard: refuses plaintext overwrite over E2EE-flagged item
      (state.__e2ee as Record<string, boolean>)["rule:codex/AGENTS.md"] = true;
      (state.__remoteSha as Record<string, string>)["rule:codex/AGENTS.md"] = "remote-cipher-sha";
      fs.writeFileSync(ruleFile, "# Rule v2 plaintext attempt\n", "utf8");
      await expect(
        cmdPushTargeted([ruleFile], {}, { cfg, state, statePath, homeDir: tmpHome, apiRequest: mockApi }),
      ).rejects.toThrow(/Refusing to overwrite E2EE item/);

      // Pushing WITH --e2ee succeeds and sends ciphertext + remote ciphertext expectedSha256
      const e2eeRes = await cmdPushTargeted(
        [ruleFile],
        { e2ee: true, passphrase: "strong-test-passphrase" },
        { cfg, state, statePath, homeDir: tmpHome, apiRequest: mockApi },
      );
      expect(e2eeRes.mode).toBe("fast");
      const lastBody = apiCalls[apiCalls.length - 1]!.body as { items: Array<{ content: string; expectedSha256: string }> };
      expect(isEncryptedEnvelope(lastBody.items[0]!.content)).toBe(true);
      expect(lastBody.items[0]!.expectedSha256).toBe("remote-cipher-sha");

      // 5. Partial-batch success persists succeeded item state BEFORE throwing on conflict/blocked
      delete (state.__e2ee as Record<string, boolean>)["rule:codex/AGENTS.md"];
      fs.writeFileSync(ruleFile, "# Rule v3 ok\n", "utf8");
      fs.writeFileSync(skillFile, "# Skill v3 conflict\n", "utf8");
      const partialApi = async () => ({
        results: [{ kind: "rule", slug: "codex/AGENTS.md", version: 3, sha256: sha256("# Rule v3 ok\n"), unchanged: false }],
        blocked: [],
        conflicts: [{ kind: "skill", slug: "my-skill/SKILL.md", currentSha256: "remote-other", currentVersion: 5 }],
      });
      await expect(
        cmdPushTargeted([ruleFile, skillFile], {}, { cfg, state, statePath, homeDir: tmpHome, apiRequest: partialApi }),
      ).rejects.toThrow(/409 Conflicts/);
      expect(state["rule:codex/AGENTS.md"]).toBe(sha256("# Rule v3 ok\n"));
      expect((state.__remoteSha as Record<string, string>)["rule:codex/AGENTS.md"]).toBe(sha256("# Rule v3 ok\n"));
      expect(JSON.parse(fs.readFileSync(statePath, "utf8"))["rule:codex/AGENTS.md"]).toBe(sha256("# Rule v3 ok\n"));

      // 6. Deleted file or directory event triggers graceful full fallback
      const delRes = await cmdPushTargeted(
        [path.join(tmpHome, ".codex", "DELETED.md")],
        {},
        {
          cfg, state, statePath, homeDir: tmpHome, apiRequest: mockApi,
          cmdPush: async () => { fullFallbacks += 1; return { pushed: [] }; },
        },
      );
      expect(delRes.mode).toBe("full");
      expect(fullFallbacks).toBe(1);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it("mirrors pushed assets incrementally to local drive with 0 R2 downloads, path containment, and LaunchAgent --auto-mirror plist", async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v3-mirror-"));
    try {
      const driveRoot = path.join(tmpHome, "iCloudMirror");
      fs.mkdirSync(driveRoot, { recursive: true });
      fs.writeFileSync(path.join(driveRoot, "_INDEX.md"), "# Index\n\n## Skills, Rules & Knowledge\n\n", "utf8");

      const drive = { name: "icloud", driver: "local", path: driveRoot };
      const res = mirrorAssetsToLocalDrive(
        drive,
        [
          { kind: "skill", slug: "s1/SKILL.md", content: "# S1", version: 2 },
          { kind: "rule", slug: "../escape.md", content: "EVIL", version: 1 },
        ],
        tmpHome,
      );
      expect(res.skipped).toBe(false);
      expect(res.written).toBe(1);
      expect(res.blocked).toBe(1);
      expect(fs.readFileSync(path.join(driveRoot, "skills", "s1", "SKILL.md"), "utf8")).toBe("# S1");
      expect(fs.existsSync(path.join(tmpHome, "escape.md"))).toBe(false);
      expect(fs.readFileSync(path.join(driveRoot, "_INDEX.md"), "utf8")).toContain("./skills/s1/SKILL.md");

      // Non-local driver skipped cleanly
      expect(mirrorAssetsToLocalDrive({ name: "dav", driver: "webdav", url: "https://dav.example" }, []).skipped).toBe(true);

      // LaunchAgent plist forwards --auto-mirror and enforces 0600 perms
      const plist = generateLaunchAgentPlist({ homeDir: tmpHome, autoMirror: "icloud", proxyUrl: null });
      expect(plist).toContain("<string>--auto-mirror</string>");
      expect(plist).toContain("<string>icloud</string>");
      expect(() => generateLaunchAgentPlist({ homeDir: tmpHome, autoMirror: "--evil" })).toThrow();
      expect(() => generateLaunchAgentPlist({ homeDir: tmpHome, autoMirror: "../bad" })).toThrow();

      const inst = installDaemon({ homeDir: tmpHome, autoMirror: "all", skipLaunchctl: true });
      expect(fs.readFileSync(inst.plistPath, "utf8")).toContain("<string>all</string>");
      if (process.platform !== "win32") {
        expect(fs.statSync(inst.plistPath).mode & 0o777).toBe(0o600);
      }

      // BUG-03 regression: auto-mirror I/O failure on drive #1 logs warning, still mirrors drive #2, and records only 1 ok:true telemetry event
      const drive2Root = path.join(tmpHome, "DriveTwo");
      fs.mkdirSync(drive2Root, { recursive: true });
      const warns: string[] = [];
      const origWarn = console.warn;
      console.warn = (...a: unknown[]) => warns.push(a.join(" "));
      try {
        const batchRes = await runWatchSyncBatch(
          {
            cmdPushTargeted: async () => ({
              mode: "fast",
              pushed: [{ kind: "skill", slug: "s1/SKILL.md", content: "# S1", version: 2 }],
            }),
          },
          {
            drives: [
              { name: "broken-drive", driver: "local", path: path.join(tmpHome, "Broken") },
              { name: "good-drive", driver: "local", path: drive2Root },
            ],
          },
          [path.join(tmpHome, "SKILL.md")],
          { "auto-mirror": "all" },
          "all",
          {
            homeDir: tmpHome,
            telemetryOpts: { homeDir: tmpHome, env: {} },
            mirrorFn: (d: { name: string }, assets: unknown[], h: string) => {
              if (d.name === "broken-drive") throw new Error("EACCES: permission denied");
              return mirrorAssetsToLocalDrive(d, assets, h);
            },
          },
        );
        expect(batchRes.ok).toBe(true);
      } finally {
        console.warn = origWarn;
      }
      expect(warns.some((w) => w.includes("broken-drive") && w.includes("EACCES"))).toBe(true);
      expect(fs.readFileSync(path.join(drive2Root, "skills", "s1", "SKILL.md"), "utf8")).toBe("# S1");
      const watchTel = readTelemetryEvents({ homeDir: tmpHome, days: 7 });
      expect(watchTel).toHaveLength(1);
      expect(watchTel[0].ok).toBe(true);
      expect(watchTel[0].mode).toBe("fast");
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});

describe("v3 CLI: One-Click MCP Installer (VETO-12, VETO-13, VETO-14)", () => {
  it("installs/status/uninstalls across all 4 clients, preserves unrelated JSON/TOML comments, creates 0600 .bak, and blocks symlinks & TOML injection", async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v3-mcp-"));
    try {
      // Seed existing ~/.claude.json with unrelated keys & existing MCP server
      const claudePath = getMcpClientConfigPath("claude", tmpHome);
      fs.writeFileSync(
        claudePath,
        JSON.stringify({ projects: { "/tmp/demo": { trust: true } }, mcpServers: { existing: { command: "npx" } } }, null, 2),
        "utf8",
      );

      // Seed existing ~/.codex/config.toml with comments & another server
      const codexPath = getMcpClientConfigPath("codex", tmpHome);
      fs.mkdirSync(path.dirname(codexPath), { recursive: true });
      const origToml = [
        "# Top-level Codex comment",
        'model = "gpt-5"',
        "",
        "[mcp_servers.other_tool]",
        'command = "node"',
        "",
      ].join("\n");
      fs.writeFileSync(codexPath, origToml, "utf8");

      const fakeScoped = "oav_scopedtoken1234567890abcdefghij";
      const mintCalls: Array<{ name: string; scopes: string[] }> = [];
      const logs: string[] = [];
      const origLog = console.log;
      console.log = (...a: unknown[]) => logs.push(a.join(" "));

      const cfg = { url: "https://vault.example.workers.dev", token: "MASTER_SECRET_MUST_NEVER_APPEAR", device: "mac" };
      const ctx = {
        loadConfig: () => cfg,
        apiRequest: async (_c: unknown, ep: string, opts?: { body?: string }) => {
          if (ep === "/api/tokens") {
            const b = JSON.parse(opts?.body || "{}");
            mintCalls.push(b);
            return { token: { id: "tok-1", name: b.name, scopes: b.scopes }, rawToken: fakeScoped };
          }
          throw new Error(`Unexpected endpoint: ${ep}`);
        },
      };

      try {
        // 1. Dry-run makes 0 API calls, 0 writes, and prints 0 raw tokens
        await cmdMcp(ctx, "install", [], { client: "all", "dry-run": true, home: tmpHome });
        expect(mintCalls).toHaveLength(0);
        expect(logs.join("\n")).not.toContain("MASTER_SECRET_MUST_NEVER_APPEAR");
        expect(logs.join("\n")).toContain("<SCOPED_TOKEN_WILL_BE_GENERATED>");

        // 2. Real install --client all mints least-privilege ["read", "write"] and hides raw token in stdout
        logs.length = 0;
        await cmdMcp(ctx, "install", [], { client: "all", home: tmpHome });
        expect(mintCalls).toHaveLength(1);
        expect(mintCalls[0]!.scopes).toEqual(["read", "write"]);
        expect(logs.join("\n")).not.toContain(fakeScoped);
        expect(logs.join("\n")).not.toContain("MASTER_SECRET_MUST_NEVER_APPEAR");

        // Verify all 4 files exist with 0600 permissions and .bak created with 0600
        for (const c of SUPPORTED_MCP_CLIENTS) {
          const p = getMcpClientConfigPath(c, tmpHome);
          expect(fs.existsSync(p)).toBe(true);
          if (process.platform !== "win32") {
            expect(fs.statSync(p).mode & 0o777).toBe(0o600);
          }
        }
        expect(fs.existsSync(`${claudePath}.bak`)).toBe(true);
        if (process.platform !== "win32") {
          expect(fs.statSync(`${claudePath}.bak`).mode & 0o777).toBe(0o600);
        }

        // Verify Claude JSON preserved unrelated keys & servers
        const claudeDoc = JSON.parse(fs.readFileSync(claudePath, "utf8"));
        expect(claudeDoc.projects["/tmp/demo"].trust).toBe(true);
        expect(claudeDoc.mcpServers.existing.command).toBe("npx");
        expect(claudeDoc.mcpServers["open-agent-vault"].url).toBe("https://vault.example.workers.dev/mcp");

        // Verify Codex TOML preserved comments & unrelated server; re-install is idempotent (0 duplicates)
        const codexAfter1 = fs.readFileSync(codexPath, "utf8");
        expect(codexAfter1).toContain("# Top-level Codex comment");
        expect(codexAfter1).toContain("[mcp_servers.other_tool]");
        expect(codexAfter1).toContain("[mcp_servers.open-agent-vault]");
        const mergedAgain = mergeTomlMcpServer(codexAfter1, "https://vault.example.workers.dev/mcp", fakeScoped);
        expect((mergedAgain.match(/\[mcp_servers\.open-agent-vault\]/g) || []).length).toBe(1);

        // 3. Status inspects all 4 clients without leaking any token
        logs.length = 0;
        const statusRows = await cmdMcp(ctx, "status", [], { home: tmpHome });
        expect(statusRows).toHaveLength(4);
        expect(statusRows.every((r: { configured: boolean; urlMatches: boolean }) => r.configured && r.urlMatches)).toBe(true);
        expect(logs.join("\n")).not.toContain(fakeScoped);
        expect(JSON.stringify(statusRows)).not.toContain(fakeScoped);

        // 4. Uninstall removes ONLY open-agent-vault, preserves everything else, and prints token revoke guidance (BUG-02)
        logs.length = 0;
        await cmdMcp(ctx, "uninstall", [], { client: "cursor", home: tmpHome });
        const uninstallOut = logs.join("\n");
        expect(uninstallOut).toContain("oav token list");
        expect(uninstallOut).toContain("oav token revoke <id>");

        // BUG-01 regression: dry-run with --read-only --project my-app preserves project:my-app scope
        logs.length = 0;
        await cmdMcp(ctx, "install", [], { client: "claude", "read-only": true, project: "my-app", "dry-run": true, home: tmpHome });
        expect(logs.join("\n")).toContain("scopes=[read,project:my-app]");

        const rmCodex = uninstallMcpClient("codex", { homeDir: tmpHome });
        expect(rmCodex.removed).toBe(true);
        const codexFinal = fs.readFileSync(codexPath, "utf8");
        expect(codexFinal).toContain("# Top-level Codex comment");
        expect(codexFinal).toContain("[mcp_servers.other_tool]");
        expect(codexFinal).not.toContain("[mcp_servers.open-agent-vault]");

        const rmClaude = uninstallMcpClient("claude", { homeDir: tmpHome });
        expect(rmClaude.removed).toBe(true);
        const claudeFinal = JSON.parse(fs.readFileSync(claudePath, "utf8"));
        expect(claudeFinal.mcpServers.existing.command).toBe("npx");
        expect(claudeFinal.mcpServers["open-agent-vault"]).toBeUndefined();
      } finally {
        console.log = origLog;
      }

      // 5. Security redlines & BUG-01 scope composition matrix
      expect(resolveInstallScopes({ scope: "read" })).toEqual(["read"]);
      expect(resolveInstallScopes({ scope: "write" })).toEqual(["read", "write"]);
      expect(resolveInstallScopes({ project: "my-app" })).toEqual(["project:my-app"]);
      expect(resolveInstallScopes({ "read-only": true, project: "my-app" })).toEqual(["read", "project:my-app"]);
      expect(resolveInstallScopes({ scope: "read", project: "my-app" })).toEqual(["read", "project:my-app"]);
      expect(resolveInstallScopes({ scope: "write", project: "my-app" })).toEqual(["read", "write", "project:my-app"]);
      expect(resolveInstallScopes({ scopes: "read,project:my-app", project: "my-app" })).toEqual(["read", "project:my-app"]);
      expect(() => resolveInstallScopes({ "read-only": true, project: "../evil" })).toThrow(/Invalid --project slug/i);
      expect(() => resolveInstallScopes({ scope: "read", project: "../evil" })).toThrow(/Invalid --project slug/i);
      expect(() => resolveInstallScopes({ project: true })).toThrow(/Invalid --project slug/i);
      expect(() => resolveInstallScopes({ scopes: "admin" })).toThrow(/forbids/i);
      expect(() => resolveInstallScopes({ scopes: "admin", project: "my-app" })).toThrow(/forbids/i);
      expect(() => validateMcpToken('bad"\n[mcp_servers.evil]\ncommand="sh"')).toThrow();
      expect(() => validateMcpEndpointUrl("https://evil.test\n[mcp_servers.x]")).toThrow();
      expect(() => validateMcpEndpointUrl("http://remote-insecure.example/mcp")).toThrow();

      // Symlink refusal on target & .bak (VETO-12a)
      const realTarget = path.join(tmpHome, "real.json");
      const symTarget = path.join(tmpHome, "sym.json");
      fs.writeFileSync(realTarget, "{}", "utf8");
      fs.symlinkSync(realTarget, symTarget);
      expect(() =>
        installMcpClient("cursor", { mcpUrl: "https://vault.example.workers.dev/mcp", token: fakeScoped, homeDir: tmpHome, configPath: symTarget }),
      ).toThrow(/symlink/i);

      const bakTarget = path.join(tmpHome, "with-sym-bak.json");
      const decoyBak = path.join(tmpHome, "decoy-bak.json");
      fs.writeFileSync(bakTarget, "{}", "utf8");
      fs.writeFileSync(decoyBak, "decoy", "utf8");
      fs.symlinkSync(decoyBak, `${bakTarget}.bak`);
      expect(() =>
        installMcpClient("cursor", { mcpUrl: "https://vault.example.workers.dev/mcp", token: fakeScoped, homeDir: tmpHome, configPath: bakTarget }),
      ).toThrow(/symlink/i);

      // Direct dryRun call masks non-placeholder raw token in returned preview
      const dryPreview = installMcpClient("codex", {
        mcpUrl: "https://vault.example.workers.dev/mcp",
        token: fakeScoped,
        homeDir: tmpHome,
        dryRun: true,
      });
      expect(dryPreview.preview).not.toContain(fakeScoped);
      expect(dryPreview.preview).toContain("<PROVIDED_TOKEN_REDACTED>");

      // TOML array-of-tables ([[projects]], [[skills.config]]) after OAV section preserved on merge & remove
      const tomlWithArrayTables = [
        "[mcp_servers.open-agent-vault]",
        'url = "https://old.example/mcp"',
        'http_headers = { Authorization = "Bearer old" }',
        "",
        "[[projects]]",
        'path = "/tmp/my-app"',
        "",
        "[[skills.config]]",
        'name = "demo"',
        "",
      ].join("\n");
      const mergedArr = mergeTomlMcpServer(tomlWithArrayTables, "https://vault.example.workers.dev/mcp", fakeScoped);
      expect(mergedArr).toContain("[[projects]]");
      expect(mergedArr).toContain('path = "/tmp/my-app"');
      expect(mergedArr).toContain("[[skills.config]]");
      expect(mergedArr).toContain('name = "demo"');
      const removedArr = removeTomlMcpServer(mergedArr);
      expect(removedArr.removed).toBe(true);
      expect(removedArr.content).toContain("[[projects]]");
      expect(removedArr.content).toContain("[[skills.config]]");
      expect(removedArr.content).not.toContain("[mcp_servers.open-agent-vault]");

      const badJsonPath = path.join(tmpHome, "broken.json");
      fs.writeFileSync(badJsonPath, "{ broken json", "utf8");
      expect(() =>
        installMcpClient("cursor", { mcpUrl: "https://vault.example.workers.dev/mcp", token: fakeScoped, homeDir: tmpHome, configPath: badJsonPath }),
      ).toThrow(/Invalid JSON/i);
      expect(fs.readFileSync(badJsonPath, "utf8")).toBe("{ broken json");

      // removeTomlMcpServer handles quoted headers too
      const quoted = '[mcp_servers."open-agent-vault"]\nurl = "https://x/mcp"\n\n[other]\na = 1\n';
      expect(removeTomlMcpServer(quoted).content).toBe("[other]\na = 1\n");

      // Local-only proxy-skip classification
      expect(isLocalOnlyCommand(["mcp", "status"])).toBe(true);
      expect(isLocalOnlyCommand(["mcp", "uninstall", "--client", "codex"])).toBe(true);
      expect(isLocalOnlyCommand(["mcp", "install", "--client", "codex", "--dry-run"])).toBe(true);
      expect(isLocalOnlyCommand(["mcp", "install", "--client", "codex"])).toBe(false);
      expect(isLocalOnlyCommand(["doctor"])).toBe(false);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });
});

describe("v3 CLI: Doctor, Safe Telemetry, Insights Merge & BASE-06 429 Fix", () => {
  it("runs 7-point oav doctor without leaking tokens/proxy credentials and warns on loose 0644 config perms", async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v3-doc-"));
    try {
      const cfgPath = path.join(tmpHome, ".open-agent-vault.json");
      const secretTok = "oav_supersecretdoctortoken1234567890";
      const mirrorDir = path.join(tmpHome, "mirror");
      fs.mkdirSync(mirrorDir, { recursive: true });
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          url: "https://vault.example.workers.dev",
          token: secretTok,
          drives: [{ name: "icloud", driver: "local", path: mirrorDir }],
        }),
        { mode: 0o644 },
      );
      try { fs.chmodSync(cfgPath, 0o644); } catch { /* ignore */ }

      installMcpClient("codex", { mcpUrl: "https://vault.example.workers.dev/mcp", token: secretTok, homeDir: tmpHome });

      const mockFetch = async (url: string) => {
        if (url.endsWith("/api/health")) {
          return new Response(JSON.stringify({ ok: true, service: "open-agent-vault", authConfigured: true }), { status: 200 });
        }
        if (url.endsWith("/api/summary")) {
          return new Response(JSON.stringify({ counts: { skills: 1 }, principal: { actor: "master", scopes: ["admin"], isAdmin: true } }), { status: 200 });
        }
        if (url.includes("/api/items")) {
          return new Response(JSON.stringify({ items: [] }), { status: 200 });
        }
        return new Response("{}", { status: 404 });
      };

      expect(redactProxyUrl("http://alice:superpass@127.0.0.1:7890")).toBe("http://***@127.0.0.1:7890");

      const result = await runDoctorChecks({
        homeDir: tmpHome,
        platform: "darwin",
        proxyUrl: "http://alice:superpass@127.0.0.1:7890",
        fetch: mockFetch as unknown as typeof fetch,
        discoverLocalAssets: () => [],
        launchctlOutput: "",
      });

      expect(result.ok).toBe(true);
      expect(result.hasCriticalFailure).toBe(false);
      expect(result.checks).toHaveLength(8);
      expect(result.checks.find((c: { id: string }) => c.id === "rules_drift")?.status).toBe("SKIP");
      expect(result.checks.find((c: { id: string }) => c.id === "config")?.status).toBe("WARN");
      expect(result.checks.find((c: { id: string }) => c.id === "mcp_clients")?.status).toBe("PASS");

      const serialized = JSON.stringify(result) + formatDoctorReport(result);
      expect(serialized).not.toContain(secretTok);
      expect(serialized).not.toContain("superpass");

      // Broken JSON on one MCP client downgrades mcp_clients check to WARN naming that client
      const brokenCursor = getMcpClientConfigPath("cursor", tmpHome);
      fs.mkdirSync(path.dirname(brokenCursor), { recursive: true });
      fs.writeFileSync(brokenCursor, "{ invalid json", "utf8");
      const brokenMcpDoc = await runDoctorChecks({
        homeDir: tmpHome,
        platform: "darwin",
        proxyUrl: null,
        fetch: mockFetch as unknown as typeof fetch,
        discoverLocalAssets: () => [],
        launchctlOutput: "",
      });
      const mcpCheck = brokenMcpDoc.checks.find((c: { id: string }) => c.id === "mcp_clients");
      expect(mcpCheck?.status).toBe("WARN");
      expect(mcpCheck?.summary).toContain("cursor");

      // Critical failure on 401 -> hasCriticalFailure: true
      const failRes = await runDoctorChecks({
        homeDir: tmpHome,
        platform: "linux",
        proxyUrl: null,
        fetch: (async (url: string) =>
          url.endsWith("/api/health")
            ? new Response(JSON.stringify({ ok: true, authConfigured: true }), { status: 200 })
            : new Response(JSON.stringify({ error: "Unauthorized" }), { status: 401 })) as unknown as typeof fetch,
      });
      expect(failRes.ok).toBe(false);
      expect(failRes.hasCriticalFailure).toBe(true);
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it("enforces SAFE_SUBCOMMANDS privacy guard, opt-in cloud telemetry upload, and cloud insights WoW/funnel merge", async () => {
    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-v3-tel-"));
    try {
      expect(SAFE_SUBCOMMANDS.history).toEqual([]);
      expect(sanitizeTelemetryCommand("history", "skill")).toEqual({ cmd: "history", sub: undefined });
      expect(sanitizeTelemetryCommand("context", "secret-slug-name")).toEqual({ cmd: "context", sub: undefined });
      expect(sanitizeTelemetryCommand("mcp", "install")).toEqual({ cmd: "mcp", sub: "install" });
      expect(sanitizeTelemetryCommand("evil-cmd", "foo")).toEqual({ cmd: "unknown", sub: undefined });
      expect(computeClientHash("host", "darwin", "arm64")).toMatch(/^[a-f0-9]{12}$/);

      appendTelemetryEvent(
        { cmd: "history", sub: "codex/AGENTS.md", durationMs: 55, ok: true },
        { homeDir: tmpHome, env: {} },
      );
      appendTelemetryEvent(
        { cmd: "watch", sub: "sync", durationMs: 320, ok: true, mode: "targeted" },
        { homeDir: tmpHome, env: {} },
      );
      const raw = fs.readFileSync(getTelemetryPath(tmpHome), "utf8");
      expect(raw).not.toContain("AGENTS.md");
      const evs = readTelemetryEvents({ homeDir: tmpHome, days: 7 });
      expect(evs).toHaveLength(2);
      expect(evs[0].sub).toBeUndefined();
      expect(evs[1].mode).toBe("fast");
      expect(evs[1].clientHash).toMatch(/^[a-f0-9]{12}$/);

      // Opt-in upload respects OAV_TELEMETRY=0 and advances telemetryCursor
      const state: Record<string, unknown> = {};
      const posted: unknown[] = [];
      const skipped = await uploadTelemetryBatch(
        { url: "https://x", token: "t" },
        async () => ({ accepted: 0 }),
        state,
        { homeDir: tmpHome, env: { OAV_TELEMETRY: "0" } },
      );
      expect(skipped.skipped).toBe(true);

      const up = await uploadTelemetryBatch(
        { url: "https://x", token: "t" },
        async (_c: unknown, ep: string, opts?: { body?: string }) => {
          expect(ep).toBe("/api/telemetry");
          const b = JSON.parse(opts?.body || "{}");
          posted.push(...b.events);
          return { accepted: b.events.length, inserted: b.events.length, deduplicated: 0, droppedExpired: 0 };
        },
        state,
        { homeDir: tmpHome, env: {} },
      );
      expect(up.inserted).toBe(2);
      expect(posted).toHaveLength(2);
      expect(state.telemetryCursor).toBeDefined();

      // Upgraded buildInsightsData + formatInsightsMarkdown renders WoW trends & 5-stage funnel
      const report = buildInsightsData({
        events: evs,
        cloudInsights: {
          windowDays: 7,
          generatedAt: "2026-12-25T20:00:00.000Z",
          principal: { actor: "master", scopes: ["admin"], isAdmin: true },
          inventory: { skills: 10, rules: 2, knowledge: 1, items: 13, projects: 2, contexts: 3, memories: 4, tasks: 1 },
          trends: {
            syncEvents: { current: 6, previous: 4, delta: 2, deltaPct: 50, direction: "up" },
            itemWrites: { current: 5, previous: 0, delta: 5, deltaPct: null, direction: "new" },
            mcpCalls: { current: 12, previous: 12, delta: 0, deltaPct: 0, direction: "flat" },
            contextWrites: { current: 3, previous: 6, delta: -3, deltaPct: -50, direction: "down" },
          },
          adoptionFunnel: [
            { capability: "items", adopted: true, totalCount: 13, recentActivityCount: 5, previousActivityCount: 0 },
            { capability: "projects", adopted: true, totalCount: 2, recentActivityCount: 1, previousActivityCount: 0 },
            { capability: "contexts", adopted: true, totalCount: 3, recentActivityCount: 3, previousActivityCount: 6 },
            { capability: "mcp", adopted: true, totalCount: 12, recentActivityCount: 12, previousActivityCount: 12 },
            { capability: "webhooks", adopted: false, totalCount: 0, recentActivityCount: 0, previousActivityCount: 0 },
          ],
          mcpBreakdown: { current: { total: 12, reads: 9, writes: 3, errors: 0 }, previous: { total: 12, reads: 9, writes: 3, errors: 0 }, byTool: [] },
          telemetry: { hasData: false, totalRuns: 0, okRuns: 0, failedRuns: 0, successRate: 100, totalRetries: 0, watchSyncFastPathRate: null, commands: [], errorCounts: {} },
          topActions: [],
          topActors: [],
          recentSyncs: [],
          frictions: [],
        },
        days: 7,
      });
      expect(report.telemetrySource).toBe("local");
      expect(report.cli.watchSyncFastPathRate).toBe(100);
      const md = formatInsightsMarkdown(report);
      expect(md).toContain("5-Capability Adoption Funnel (4/5 Adopted)");
      expect(md).toContain("+50%");
      expect(md).toContain("New");
      expect(md).toContain("9** read, **3** write");
    } finally {
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it("stops retrying auth-lockout 429 responses (BASE-06) and verifies T-BE-02 CR nits (HEAD / nonce CSP & float version 400)", async () => {
    const attempts = { lockoutHeader: 0, lockoutBody: 0 };
    const server = http.createServer((req, res) => {
      if (req.url === "/api/lockout-header") {
        attempts.lockoutHeader += 1;
        res.writeHead(429, { "Content-Type": "application/json", "Retry-After": "300" });
        res.end(JSON.stringify({ error: "Too many failed authentication attempts", retryAfterSeconds: 300 }));
        return;
      }
      if (req.url === "/api/lockout-body") {
        attempts.lockoutBody += 1;
        res.writeHead(429, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Too many failed authentication attempts" }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    const cfg = { url: `http://127.0.0.1:${port}`, token: "tok" };

    try {
      await expect(apiRequest(cfg, "/api/lockout-header")).rejects.toThrow(/429/);
      expect(attempts.lockoutHeader).toBe(1);

      await expect(apiRequest(cfg, "/api/lockout-body")).rejects.toThrow(/429/);
      expect(attempts.lockoutBody).toBe(1);
    } finally {
      server.close();
    }

    // Verify T-BE-02 CR nits: HEAD / carries dashboard CSP nonce, float version returns 400
    const app = createApp();
    const minEnv = { VAULT_API_KEY: "tok", VAULT_NAME: "OAV", VAULT_DB: { batch: async () => [], prepare: () => ({ bind() { return this; }, first: async () => null, all: async () => ({ results: [] }), run: async () => ({ meta: { changes: 0 } }) }) }, VAULT_BUCKET: {} };
    const headRes = await app.request("/", { method: "HEAD" }, minEnv as never);
    expect(headRes.status).toBe(200);
    expect(headRes.headers.get("content-security-policy")).toMatch(/script-src 'nonce-[A-Za-z0-9_-]{20,}'/);

    const floatRes = await app.request("/api/versions/rule/foo/1.5", { headers: { Authorization: "Bearer tok" } }, minEnv as never);
    expect(floatRes.status).toBe(400);
  });
});
