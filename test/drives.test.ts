import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- CLI module is plain ESM JS
import { fetchExportBundle } from "../cli/commands.mjs";
// @ts-expect-error -- CLI drive module is plain ESM JS
import { buildCliDriveCommand, collectChangedBlobKeys, detectAvailableDrives, formatDriveList, parseContextMarkdown, pullWebDavContexts, pushToDrive, pushWebDav, readContextsFromLocalDir, resolveContainedPath, validateDriveName, writeBundleToLocalDir } from "../cli/drives.mjs";

const SAMPLE_BUNDLE = {
  exportedAt: "2026-12-25T05:00:00.000Z",
  vaultName: "Open Agent Vault",
  items: [
    { kind: "skill", slug: "deploy/SKILL.md", version: 2, content: "# Deploy Skill\nSteps..." },
    { kind: "rule", slug: "codex/AGENTS.md", version: 1, content: "# Rules\nKeep diffs surgical." },
  ],
  contexts: [
    {
      slug: "oav-handoff",
      title: "OAV Architecture Handoff",
      summary: "Cloudflare Workers + D1 + R2",
      project: "oav",
      sourceAgent: "codex",
      tags: ["arch", "sync"],
      version: 3,
      updatedAt: "2026-12-25T05:00:00.000Z",
      content: "Use 1 D1 batch + parallel R2 reads.",
    },
  ],
  memories: [
    {
      category: "habit",
      content: "Always write regression tests",
      sourceAgent: "manual",
      importance: 5,
      updatedAt: "2026-12-25T05:00:00.000Z",
    },
  ],
  tasks: [
    {
      title: "Ship multi-cloud drive bridges",
      status: "done",
      project: "oav",
      notes: "local + webdav + rclone + aliyunpan + baidupcs",
    },
  ],
  projects: [
    {
      slug: "demo-app",
      files: [{ relPath: "src/app.ts", content: "export const ready = true;\n" }],
    },
  ],
};

describe("Multi-Cloud Drive Bridges (cli/drives.mjs)", () => {
  it("writes portable AI bundle to local drive, round-trips contexts on pull, and blocks symlink escapes", () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "oav-drive-local-"));
    const driveRoot = path.join(tmpRoot, "icloud-vault");
    const outsideDir = path.join(tmpRoot, "outside");
    fs.mkdirSync(driveRoot, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });

    try {
      const res = writeBundleToLocalDir(driveRoot, SAMPLE_BUNDLE);
      expect(res.blocked).toBe(0);
      expect(res.written).toBe(7); // _INDEX, memories, tasks, 2 items, 1 context, 1 project file
      expect(res.skipped).toBe(0);

      // Repeat push with newer exportedAt timestamp still skips all unchanged files (deterministic _INDEX.md)
      const noopRes = writeBundleToLocalDir(driveRoot, {
        ...SAMPLE_BUNDLE,
        exportedAt: "2026-12-26T00:00:00.000Z",
      });
      expect(noopRes).toEqual({ written: 0, skipped: 7, blocked: 0 });
      const mutated = {
        ...SAMPLE_BUNDLE,
        items: [
          { ...SAMPLE_BUNDLE.items[0]!, content: "# Deploy Skill\nUpdated steps!" },
          SAMPLE_BUNDLE.items[1]!,
        ],
      };
      const incRes = writeBundleToLocalDir(driveRoot, mutated);
      expect(incRes).toEqual({ written: 1, skipped: 6, blocked: 0 });

      expect(fs.readFileSync(path.join(driveRoot, "_INDEX.md"), "utf8")).toContain("oav-handoff");
      expect(fs.readFileSync(path.join(driveRoot, "memories.md"), "utf8")).toContain("Always write regression tests");
      expect(fs.readFileSync(path.join(driveRoot, "tasks.md"), "utf8")).toContain("Ship multi-cloud drive bridges");
      expect(fs.readFileSync(path.join(driveRoot, "skills/deploy/SKILL.md"), "utf8")).toContain("# Deploy Skill");
      expect(fs.readFileSync(path.join(driveRoot, "projects/demo-app/src/app.ts"), "utf8")).toContain("ready = true");

      // Round-trip pull parses YAML frontmatter + body cleanly
      const pulled = readContextsFromLocalDir(driveRoot) as Array<{
        slug: string;
        title: string;
        summary: string;
        project: string;
        content: string;
      }>;
      expect(pulled).toHaveLength(1);
      expect(pulled[0]).toMatchObject({
        slug: "oav-handoff",
        title: "OAV Architecture Handoff",
        summary: "Cloudflare Workers + D1 + R2",
        project: "oav",
        content: "Use 1 D1 batch + parallel R2 reads.",
      });

      // Symlink & traversal escape protection
      fs.symlinkSync(outsideDir, path.join(driveRoot, "escape-link"));
      fs.symlinkSync(path.join(tmpRoot, "nonexistent"), path.join(driveRoot, "dangling-link"));
      expect(resolveContainedPath(driveRoot, "../outside/pwn.md")).toBeNull();
      expect(resolveContainedPath(driveRoot, "escape-link/pwn.md")).toBeNull();
      expect(resolveContainedPath(driveRoot, "dangling-link/pwn.md")).toBeNull();
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  it("syncs bidirectionally over WebDAV (Basic Auth, MKCOL, PUT, PROPFIND, GET)", async () => {
    const store = new Map<string, string>();
    const dirs = new Set<string>(["/dav"]);
    const expectedAuth = "Basic " + Buffer.from("alice:s3cr3t").toString("base64");
    const methodsSeen = new Set<string>();

    const server = http.createServer(async (req, res) => {
      if (req.headers.authorization !== expectedAuth) {
        res.writeHead(401);
        res.end("Unauthorized");
        return;
      }
      const method = req.method || "GET";
      methodsSeen.add(method);
      const urlPath = decodeURIComponent((req.url || "/").split("?")[0]!).replace(/\/+$/, "");

      if (method === "MKCOL") {
        if (dirs.has(urlPath)) {
          res.writeHead(405);
          res.end();
        } else {
          dirs.add(urlPath);
          res.writeHead(201);
          res.end();
        }
        return;
      }

      if (method === "PUT") {
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(Buffer.from(c));
        store.set(urlPath, Buffer.concat(chunks).toString("utf8"));
        res.writeHead(201);
        res.end();
        return;
      }

      if (method === "PROPFIND") {
        const entries = Array.from(store.keys()).filter((k) => k.startsWith(`${urlPath}/`));
        const xml = `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:">${entries
          .map((e) => `<D:response><D:href>${encodeURI(e)}</D:href></D:response>`)
          .join("")}</D:multistatus>`;
        res.writeHead(207, { "Content-Type": "application/xml" });
        res.end(xml);
        return;
      }

      if (method === "GET") {
        const body = store.get(urlPath);
        if (body === undefined) {
          res.writeHead(404);
          res.end();
        } else {
          res.writeHead(200, { "Content-Type": "text/markdown; charset=utf-8" });
          res.end(body);
        }
        return;
      }

      res.writeHead(405);
      res.end();
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    const drive = {
      name: "alist",
      driver: "webdav",
      url: `http://127.0.0.1:${port}/dav`,
      user: "alice",
      pass: "s3cr3t",
    };

    const tmpHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-webdav-home-"));
    try {
      const pushRes = await pushWebDav(drive, SAMPLE_BUNDLE, tmpHome);
      expect(pushRes.written).toBe(7);
      expect(pushRes.skipped).toBe(0);
      expect(methodsSeen.has("MKCOL")).toBe(true);
      expect(methodsSeen.has("PUT")).toBe(true);
      expect(store.get("/dav/_INDEX.md")).toContain("Open Agent Vault");
      expect(store.get("/dav/contexts/oav-handoff.md")).toContain("OAV Architecture Handoff");

      // Repeat WebDAV push with newer exportedAt skips all unchanged files via manifest
      const noopWebDav = await pushWebDav(
        drive,
        { ...SAMPLE_BUNDLE, exportedAt: "2026-12-26T00:00:00.000Z" },
        tmpHome,
      );
      expect(noopWebDav).toEqual({ written: 0, skipped: 7, blocked: 0 });

      // Modifying 1 item uploads only that 1 file
      const mutated = {
        ...SAMPLE_BUNDLE,
        items: [
          { ...SAMPLE_BUNDLE.items[0]!, content: "# Deploy Skill\nDelta!" },
          SAMPLE_BUNDLE.items[1]!,
        ],
      };
      const incWebDav = await pushWebDav(drive, mutated, tmpHome);
      expect(incWebDav).toEqual({ written: 1, skipped: 6, blocked: 0 });
      expect(store.get("/dav/skills/deploy/SKILL.md")).toContain("Delta!");

      // Removing an item prunes its stale key from the persisted WebDAV manifest
      const shrunk = { ...mutated, items: [mutated.items[0]!] };
      const prunedWebDav = await pushWebDav(drive, shrunk, tmpHome);
      expect(prunedWebDav.written).toBe(1); // _INDEX.md updated
      const mirrorDir = path.join(tmpHome, ".open-agent-vault-mirrors");
      const manifestFile = fs.readdirSync(mirrorDir).find((f) => f.startsWith("webdav-"))!;
      const manifestData = JSON.parse(fs.readFileSync(path.join(mirrorDir, manifestFile), "utf8"));
      expect(manifestData.files["rules/codex/AGENTS.md"]).toBeUndefined();
      expect(manifestData.files["skills/deploy/SKILL.md"]).toBeTruthy();

      const pulled = (await pullWebDavContexts(drive)) as Array<{ slug: string; content: string }>;
      expect(methodsSeen.has("PROPFIND")).toBe(true);
      expect(methodsSeen.has("GET")).toBe(true);
      expect(pulled).toHaveLength(1);
      expect(pulled[0]).toMatchObject({
        slug: "oav-handoff",
        content: "Use 1 D1 batch + parallel R2 reads.",
      });
    } finally {
      server.close();
      fs.rmSync(tmpHome, { recursive: true, force: true });
    }
  });

  it("constructs safe argv arrays for rclone/aliyunpan/baidupcs, masks secrets, and validates names", () => {
    expect(validateDriveName("my-drive_1.0")).toBe("my-drive_1.0");
    expect(() => validateDriveName("../evil")).toThrow();
    expect(() => validateDriveName("bad;rm -rf")).toThrow();

    expect(
      buildCliDriveCommand({ driver: "rclone", remote: "gdrive:OpenAgentVault" }, "push", "/tmp/m"),
    ).toEqual({ bin: "rclone", args: ["copy", "/tmp/m", "gdrive:OpenAgentVault"] });

    expect(
      buildCliDriveCommand({ driver: "aliyunpan", remote: "/OpenAgentVault" }, "push", "/tmp/m"),
    ).toEqual({ bin: "aliyunpan", args: ["upload", "/tmp/m", "/OpenAgentVault"] });

    expect(
      buildCliDriveCommand({ driver: "baidupcs", remote: "/OpenAgentVault", bin: "/usr/local/bin/BaiduPCS-Go" }, "pull", "/tmp/m"),
    ).toEqual({
      bin: "/usr/local/bin/BaiduPCS-Go",
      args: ["download", "/OpenAgentVault/contexts", "--saveto", "/tmp/m"],
    });

    // Rejects flag injection via remote starting with '-'
    expect(() =>
      buildCliDriveCommand({ driver: "rclone", remote: "--config=/etc/passwd" }, "push", "/tmp/m"),
    ).toThrow();

    // Secret redaction in drive list
    const listed = formatDriveList([
      { name: "alist", driver: "webdav", url: "https://alist.test/dav", user: "admin", pass: "top-secret-pw" },
      { name: "nextcloud", driver: "webdav", url: "https://nc.test/dav", token: "bearer-secret-tok" },
    ]);
    expect(listed).not.toContain("top-secret-pw");
    expect(listed).not.toContain("bearer-secret-tok");
    expect(listed).toContain("pass=***");
    expect(listed).toContain("token=***");

    // Plain markdown context without frontmatter parses cleanly
    expect(parseContextMarkdown("plain", "Just raw notes")).toMatchObject({
      slug: "plain",
      content: "Just raw notes",
    });

    // Smoke test drive detection on empty fake home
    const emptyHome = fs.mkdtempSync(path.join(os.tmpdir(), "oav-detect-"));
    try {
      expect(Array.isArray(detectAvailableDrives(emptyHome))).toBe(true);
    } finally {
      fs.rmSync(emptyHome, { recursive: true, force: true });
    }
  });

  it("performs manifest-first selective R2 hydration (0/60 -> 0 blobs, 2/60 -> 2 blobs, metadata edits & manifest pruning)", async () => {
    const sha = (t: string) => crypto.createHash("sha256").update(t, "utf8").digest("hex");
    const r2 = new Map<string, string>();
    const makeManifest = (overrides?: {
      item0Content?: string;
      ctx0Content?: string;
      ctx0Title?: string;
      dropLastItem?: boolean;
    }) => {
      const items = [];
      const itemCount = overrides?.dropLastItem ? 19 : 20;
      for (let i = 0; i < itemCount; i += 1) {
        const slug = `s-${String(i).padStart(2, "0")}/SKILL.md`;
        const content = i === 0 && overrides?.item0Content ? overrides.item0Content : `# Skill ${i}\nbody-${i}\n`;
        const r2Key = `skill/${slug}`;
        r2.set(r2Key, content);
        items.push({ kind: "skill", slug, version: 1, sha256: sha(content), r2Key });
      }
      const contexts = [];
      for (let i = 0; i < 10; i += 1) {
        const slug = `ctx-${String(i).padStart(2, "0")}`;
        const content = i === 0 && overrides?.ctx0Content ? overrides.ctx0Content : `Context body ${i}\n`;
        const r2Key = `contexts/${slug}.md`;
        r2.set(r2Key, content);
        contexts.push({
          slug,
          title: i === 0 && overrides?.ctx0Title ? overrides.ctx0Title : `Context ${i}`,
          summary: `Summary ${i}`,
          project: "proj-a",
          sourceAgent: "cli",
          tags: ["t1"],
          version: 1,
          updatedAt: "2026-12-25T12:00:00.000Z",
          sha256: sha(content),
          r2Key,
        });
      }
      const projectFiles = [];
      for (let i = 0; i < 30; i += 1) {
        const relPath = `src/f-${String(i).padStart(2, "0")}.ts`;
        const content = `export const v${i} = ${i};\n`;
        const r2Key = `projects/proj-a/${relPath}`;
        r2.set(r2Key, content);
        projectFiles.push({ relPath, sha256: sha(content), r2Key });
      }
      return {
        vaultName: "Open Agent Vault",
        items,
        contexts,
        memories: [],
        tasks: [],
        projects: [{ slug: "proj-a", files: projectFiles }],
      };
    };

    let activeManifest = makeManifest();
    let blobCalls: string[][] = [];
    const ctx = {
      chunkArray: <T>(arr: T[], size: number) => {
        const out: T[][] = [];
        for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
        return out;
      },
      apiRequest: async (_cfg: unknown, ep: string, opts?: { body?: string }) => {
        if (ep.startsWith("/api/export/bundle")) {
          return structuredClone(activeManifest);
        }
        if (ep === "/api/export/blobs") {
          const { keys } = JSON.parse(opts?.body || "{}") as { keys: string[] };
          blobCalls.push(keys);
          const blobs: Record<string, string> = {};
          for (const k of keys) blobs[k] = r2.get(k) ?? "";
          return { blobs };
        }
        throw new Error(`Unexpected endpoint: ${ep}`);
      },
    };

    // Mock WebDAV server
    const davStore = new Map<string, string>();
    const server = http.createServer(async (req, res) => {
      const urlPath = decodeURIComponent((req.url || "/").split("?")[0]!).replace(/\/+$/, "");
      if (req.method === "MKCOL") {
        res.writeHead(201);
        res.end();
        return;
      }
      if (req.method === "PUT") {
        const chunks: Buffer[] = [];
        for await (const c of req) chunks.push(Buffer.from(c));
        davStore.set(urlPath, Buffer.concat(chunks).toString("utf8"));
        res.writeHead(201);
        res.end();
        return;
      }
      res.writeHead(405);
      res.end();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "oav-selective-"));
    const localPath = path.join(tmpRoot, "local-drive");
    const localDrive = { name: "local-d", driver: "local", path: localPath };
    const webdavDrive = { name: "wd", driver: "webdav", url: `http://127.0.0.1:${port}/dav` };

    try {
      for (const drive of [localDrive, webdavDrive]) {
        activeManifest = makeManifest();
        // 1. Initial sync hydrates all 60 blobs (3 chunks: 25 + 25 + 10)
        blobCalls = [];
        const b1 = await fetchExportBundle(ctx, { url: "http://mock", token: "t" }, true, {
          drives: [drive],
          homeDir: tmpRoot,
        });
        expect(blobCalls).toHaveLength(3);
        const r1 = await pushToDrive(drive, b1, tmpRoot);
        expect(r1.written).toBe(63);

        // 2. 0/60 changed -> 0 /api/export/blobs calls and 0 writes
        blobCalls = [];
        const b2 = await fetchExportBundle(ctx, { url: "http://mock", token: "t" }, true, {
          drives: [drive],
          homeDir: tmpRoot,
        });
        expect(blobCalls).toHaveLength(0);
        const r2res = await pushToDrive(drive, b2, tmpRoot);
        expect(r2res.written).toBe(0);
        expect(r2res.skipped).toBe(63);

        // 3. 2/60 changed -> 1 /api/export/blobs call with ONLY 2 keys, written === 2, skipped === 61
        activeManifest = makeManifest({
          item0Content: "# Skill 0\nUPDATED!\n",
          ctx0Content: "Context body 0 UPDATED!\n",
        });
        blobCalls = [];
        const b3 = await fetchExportBundle(ctx, { url: "http://mock", token: "t" }, true, {
          drives: [drive],
          homeDir: tmpRoot,
        });
        expect(blobCalls).toHaveLength(1);
        expect(blobCalls[0]).toHaveLength(2);
        const r3 = await pushToDrive(drive, b3, tmpRoot);
        expect(r3.written).toBe(2);
        expect(r3.skipped).toBe(61);

        // 4. Metadata-only edit on context (title changed, content sha256 unchanged) -> triggers hydration & rewrite
        activeManifest = makeManifest({
          item0Content: "# Skill 0\nUPDATED!\n",
          ctx0Content: "Context body 0 UPDATED!\n",
          ctx0Title: "Renamed Context 0",
        });
        blobCalls = [];
        expect(collectChangedBlobKeys(drive, structuredClone(activeManifest), tmpRoot)).toEqual([
          "contexts/ctx-00.md",
        ]);
        const b4 = await fetchExportBundle(ctx, { url: "http://mock", token: "t" }, true, {
          drives: [drive],
          homeDir: tmpRoot,
        });
        expect(blobCalls).toHaveLength(1);
        expect(blobCalls[0]).toEqual(["contexts/ctx-00.md"]);
        const r4 = await pushToDrive(drive, b4, tmpRoot);
        expect(r4.written).toBe(2); // contexts/ctx-00.md + _INDEX.md
      }

      // 5. Deleted item is pruned from WebDAV manifest (both files & sourceHashes) even with 0 blob calls
      activeManifest = makeManifest({
        item0Content: "# Skill 0\nUPDATED!\n",
        ctx0Content: "Context body 0 UPDATED!\n",
        ctx0Title: "Renamed Context 0",
        dropLastItem: true,
      });
      blobCalls = [];
      const b5 = await fetchExportBundle(ctx, { url: "http://mock", token: "t" }, true, {
        drives: [webdavDrive],
        homeDir: tmpRoot,
      });
      expect(blobCalls).toHaveLength(0);
      await pushToDrive(webdavDrive, b5, tmpRoot);

      const mirrorDir = path.join(tmpRoot, ".open-agent-vault-mirrors");
      const manifestFile = fs.readdirSync(mirrorDir).find((f) => f.startsWith("webdav-"))!;
      const manifestData = JSON.parse(fs.readFileSync(path.join(mirrorDir, manifestFile), "utf8"));
      expect(manifestData.files["skills/s-19/SKILL.md"]).toBeUndefined();
      expect(manifestData.sourceHashes["skills/s-19/SKILL.md"]).toBeUndefined();
      expect(manifestData.files["skills/s-00/SKILL.md"]).toBeTruthy();
      expect(manifestData.sourceHashes["skills/s-00/SKILL.md"]).toBeTruthy();

      // Local drive folder stays spotless (no hidden dotfiles written inside localPath)
      expect(fs.readdirSync(localPath).some((name) => name.startsWith("."))).toBe(false);
    } finally {
      server.close();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
