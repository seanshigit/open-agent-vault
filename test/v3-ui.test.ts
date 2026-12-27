import { webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/index";
import type { VaultEnv } from "../src/db";
import { renderDashboardHtml } from "../src/ui";
import { DASHBOARD_CLIENT_SCRIPT } from "../src/ui/client";
import { DASHBOARD_DEMO_SCRIPT } from "../src/ui/demo";
import { renderDashboardMarkup } from "../src/ui/markup";
import { DASHBOARD_STYLES } from "../src/ui/styles";
// @ts-expect-error -- CLI module is plain ESM JS
import { decryptContent, encryptContent } from "../cli/e2ee.mjs";

const REPO_ROOT = path.resolve(__dirname, "..");

function createMinimalWorkerEnv(): VaultEnv {
  return {
    VAULT_API_KEY: "test-master-key",
    VAULT_NAME: "Open Agent Vault",
    VAULT_DB: {} as D1Database,
    VAULT_BUCKET: {} as R2Bucket,
  };
}

// ---------------------------------------------------------------------------
// Minimal zero-dep DOM & Browser Sandbox for executing DASHBOARD_CLIENT_SCRIPT
// verbatim in node:vm (supports real Web Crypto PBKDF2/AES-GCM).
// ---------------------------------------------------------------------------

const VOID_TAGS = new Set(["input", "hr", "br", "meta", "link", "img", "path"]);

function decodeAttr(raw: string): string {
  return raw
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function toCamel(k: string): string {
  return k.replace(/-([a-z])/g, (_, ch: string) => ch.toUpperCase());
}

class MiniClassList {
  private set = new Set<string>();
  constructor(private el: MiniEl) {}
  syncFrom(cls: string) {
    this.set = new Set(cls.split(/\s+/).filter(Boolean));
  }
  toString() {
    return Array.from(this.set).join(" ");
  }
  add(...names: string[]) {
    for (const n of names) if (n) this.set.add(n);
    this.el._syncClass();
  }
  remove(...names: string[]) {
    for (const n of names) this.set.delete(n);
    this.el._syncClass();
  }
  contains(name: string) {
    return this.set.has(name);
  }
  toggle(name: string, force?: boolean) {
    const next = force === undefined ? !this.set.has(name) : Boolean(force);
    if (next) this.set.add(name);
    else this.set.delete(name);
    this.el._syncClass();
    return next;
  }
}

class MiniEl {
  tagName: string;
  id = "";
  attrs = new Map<string, string>();
  dataset: Record<string, string> = {};
  classList: MiniClassList;
  parentNode: MiniEl | null = null;
  children: MiniEl[] = [];
  value = "";
  checked = false;
  disabled = false;
  type = "";
  isContentEditable = false;
  private _html = "";
  private _text = "";

  constructor(tag: string, private doc: MiniDocument) {
    this.tagName = tag.toUpperCase();
    this.classList = new MiniClassList(this);
  }

  _syncClass() {
    this.attrs.set("class", this.classList.toString());
  }

  get className(): string {
    return this.classList.toString();
  }
  set className(v: string) {
    this.classList.syncFrom(String(v || ""));
    this._syncClass();
  }

  get textContent(): string {
    return this._text;
  }
  set textContent(v: string) {
    this._text = String(v ?? "");
    this._html = this._text;
    this.children = [];
  }

  _setRawSlice(slice: string) {
    this._html = slice;
    this._text = slice.replace(/<[^>]+>/g, "");
  }

  get innerHTML(): string {
    return this._html;
  }
  set innerHTML(v: string) {
    this._html = String(v ?? "");
    this._text = this._html.replace(/<[^>]+>/g, "");
    this.children = [];
    parseHtmlInto(this._html, this, this.doc);
  }

  setAttribute(name: string, val: string) {
    const k = name.toLowerCase();
    const s = String(val);
    this.attrs.set(k, s);
    if (k === "id") {
      this.id = s;
      this.doc._registerId(s, this);
    } else if (k === "class") {
      this.classList.syncFrom(s);
    } else if (k === "value") {
      this.value = s;
    } else if (k === "type") {
      this.type = s;
    } else if (k === "checked") {
      this.checked = true;
    } else if (k === "disabled") {
      this.disabled = true;
    } else if (k.startsWith("data-")) {
      this.dataset[toCamel(k.slice(5))] = s;
    }
  }

  getAttribute(name: string): string | null {
    return this.attrs.get(name.toLowerCase()) ?? null;
  }

  appendChild(child: MiniEl) {
    child.parentNode = this;
    this.children.push(child);
    return child;
  }

  matches(sel: string): boolean {
    const s = sel.trim();
    if (s === "[data-action]") return this.attrs.has("data-action");
    if (s.startsWith(".")) {
      const m = /^\.([a-zA-Z0-9_-]+)(?:\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\])?$/.exec(s);
      if (m) {
        if (!this.classList.contains(m[1]!)) return false;
        if (m[2]) {
          const av = this.attrs.get(m[2].toLowerCase());
          if (av === undefined) return false;
          if (m[3] !== undefined && av !== m[3]) return false;
        }
        return true;
      }
    }
    if (s.startsWith("[")) {
      const m = /^\[([a-zA-Z0-9_-]+)(?:="([^"]*)")?\]$/.exec(s);
      if (m) {
        const av = this.attrs.get(m[1]!.toLowerCase());
        if (av === undefined) return false;
        return m[2] === undefined || av === m[2];
      }
    }
    const tm = /^([a-zA-Z0-9]+)\.([a-zA-Z0-9_-]+)$/.exec(s);
    if (tm) return this.tagName === tm[1]!.toUpperCase() && this.classList.contains(tm[2]!);
    return this.tagName === s.toUpperCase();
  }

  closest(sel: string): MiniEl | null {
    let cur: MiniEl | null = this;
    while (cur) {
      if (cur.matches(sel)) return cur;
      cur = cur.parentNode;
    }
    return null;
  }

  querySelectorAll(sel: string): MiniEl[] {
    const out: MiniEl[] = [];
    const walk = (node: MiniEl) => {
      for (const ch of node.children) {
        if (ch.matches(sel)) out.push(ch);
        walk(ch);
      }
    };
    walk(this);
    return out;
  }

  querySelector(sel: string): MiniEl | null {
    return this.querySelectorAll(sel)[0] ?? null;
  }

  focus() {
    this.doc.activeElement = this;
  }
  blur() {
    if (this.doc.activeElement === this) this.doc.activeElement = null;
  }
  select() {}
  click() {}
  scrollIntoView() {}
}

function parseHtmlInto(html: string, root: MiniEl, doc: MiniDocument) {
  const stack: Array<{ el: MiniEl; innerStart: number }> = [{ el: root, innerStart: 0 }];
  const tagRe = /<\/?([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^<>]*?)?)\s*(\/?)>/g;
  let m: RegExpExecArray | null;
  while ((m = tagRe.exec(html)) !== null) {
    const raw = m[0];
    const tag = m[1]!.toLowerCase();
    const attrStr = m[2] || "";
    const selfClose = m[3] === "/" || VOID_TAGS.has(tag);
    if (raw.startsWith("</")) {
      for (let i = stack.length - 1; i >= 1; i--) {
        if (stack[i]!.el.tagName.toLowerCase() === tag) {
          for (let j = stack.length - 1; j >= i; j--) {
            const frame = stack[j]!;
            const slice = html.slice(frame.innerStart, m.index);
            frame.el._setRawSlice(slice);
          }
          stack.length = i;
          break;
        }
      }
      continue;
    }
    const el = new MiniEl(tag, doc);
    const attrRe = /([a-zA-Z0-9_-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
    let am: RegExpExecArray | null;
    while ((am = attrRe.exec(attrStr)) !== null) {
      const k = am[1]!;
      const v = am[2] ?? am[3] ?? am[4] ?? "";
      el.setAttribute(k, decodeAttr(v));
    }
    stack[stack.length - 1]!.el.appendChild(el);
    if (!selfClose) stack.push({ el, innerStart: m.index + raw.length });
  }
}

function assertNoHostileDomNodes(root: MiniEl, rawHtml: string) {
  expect(rawHtml).not.toMatch(/<(?:img|script|svg|iframe|object|embed|style|link)\b/i);
  const forbidden = new Set(["IMG", "SCRIPT", "SVG", "IFRAME", "OBJECT", "EMBED", "STYLE", "LINK"]);
  const walk = (node: MiniEl) => {
    for (const ch of node.children) {
      expect(forbidden.has(ch.tagName)).toBe(false);
      for (const [k, v] of ch.attrs.entries()) {
        expect(k.startsWith("on")).toBe(false);
        expect(k).not.toBe("style");
        if (k === "href" || k === "src") {
          expect(v).toMatch(/^https?:\/\//i);
        }
      }
      walk(ch);
    }
  };
  walk(root);
}

class MiniDocument {
  root: MiniEl;
  byId = new Map<string, MiniEl>();
  listeners = new Map<string, Array<(ev: unknown) => void>>();
  activeElement: MiniEl | null = null;

  constructor(markup: string) {
    this.root = new MiniEl("body", this);
    this.root.innerHTML = markup;
  }

  _registerId(id: string, el: MiniEl) {
    this.byId.set(id, el);
  }

  getElementById(id: string): MiniEl | null {
    return this.byId.get(id) ?? null;
  }

  querySelectorAll(sel: string): MiniEl[] {
    return this.root.querySelectorAll(sel);
  }

  querySelector(sel: string): MiniEl | null {
    return this.root.querySelector(sel);
  }

  createElement(tag: string): MiniEl {
    return new MiniEl(tag, this);
  }

  addEventListener(type: string, fn: (ev: unknown) => void) {
    const list = this.listeners.get(type) ?? [];
    list.push(fn);
    this.listeners.set(type, list);
  }

  dispatch(type: string, event: Record<string, unknown>) {
    const ev = { preventDefault() {}, ...event };
    for (const fn of this.listeners.get(type) ?? []) fn(ev);
  }
}

interface MockFetchResponse {
  status?: number;
  body?: unknown;
  headers?: Record<string, string>;
}

interface SandboxFetchRecord {
  url: string;
  method: string;
  body?: string;
  headers: Record<string, string>;
}

function bootConsoleSandbox(
  fetchHandler: (url: string, init: { method: string; headers: Record<string, string>; body?: string }) => Promise<MockFetchResponse> | MockFetchResponse,
) {
  const doc = new MiniDocument(renderDashboardMarkup("Open Agent Vault"));
  const fetches: SandboxFetchRecord[] = [];
  const lsWrites: Array<[string, string]> = [];
  const ssWrites: Array<[string, string]> = [];
  const lsMap = new Map<string, string>();
  const ssMap = new Map<string, string>();
  let clipboardText = "";

  const makeStorage = (map: Map<string, string>, writes: Array<[string, string]>) => ({
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => {
      writes.push([k, String(v)]);
      map.set(k, String(v));
    },
    removeItem: (k: string) => {
      map.delete(k);
    },
  });

  const mockFetch = async (url: string, init: RequestInit = {}) => {
    const method = (init.method || "GET").toUpperCase();
    const headers: Record<string, string> = {};
    if (init.headers && typeof init.headers === "object") {
      for (const [k, v] of Object.entries(init.headers as Record<string, string>)) headers[k] = v;
    }
    const bodyStr = typeof init.body === "string" ? init.body : undefined;
    fetches.push({ url, method, body: bodyStr, headers });
    const res = await fetchHandler(url, { method, headers, body: bodyStr });
    const status = res.status ?? 200;
    const hdrMap = new Map<string, string>(
      Object.entries(res.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]),
    );
    const textPayload = typeof res.body === "string" ? res.body : JSON.stringify(res.body ?? {});
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (k: string) => hdrMap.get(k.toLowerCase()) ?? null },
      text: async () => textPayload,
    };
  };

  const timers: Array<ReturnType<typeof setTimeout>> = [];
  const sandbox: Record<string, unknown> = {
    document: doc,
    localStorage: makeStorage(lsMap, lsWrites),
    sessionStorage: makeStorage(ssMap, ssWrites),
    crypto: webcrypto,
    ArrayBuffer,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    URLSearchParams,
    Uint8Array,
    Int32Array,
    Blob,
    URL: { createObjectURL: () => "blob:mock", revokeObjectURL: () => {} },
    location: { origin: "https://vault.test" },
    innerWidth: 1280,
    scrollTo: () => {},
    navigator: {
      clipboard: {
        writeText: async (s: string) => {
          clipboardText = s;
        },
      },
    },
    fetch: mockFetch,
    setTimeout: (fn: (...a: unknown[]) => void, ms?: number) => {
      const id = setTimeout(fn, ms);
      timers.push(id);
      return id;
    },
    clearTimeout,
    encodeURIComponent,
    JSON,
    Math,
    Number,
    String,
    Array,
    Object,
    Boolean,
    Promise,
    Error,
    RegExp,
  };

  vm.runInNewContext(DASHBOARD_CLIENT_SCRIPT, sandbox);

  const flush = async (ticks = 12) => {
    for (let i = 0; i < ticks; i++) await new Promise((r) => setTimeout(r, 0));
  };

  const waitFor = async (
    predicate: () => boolean,
    opts: { timeoutMs?: number; intervalMs?: number; label?: string } = {},
  ) => {
    const timeoutMs = opts.timeoutMs ?? 5000;
    const intervalMs = opts.intervalMs ?? 10;
    const deadline = Date.now() + timeoutMs;
    while (!predicate()) {
      if (Date.now() >= deadline) {
        throw new Error(`waitFor timed out after ${timeoutMs}ms waiting for: ${opts.label ?? "condition"}`);
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  };

  const cleanup = () => {
    for (const t of timers) clearTimeout(t);
  };

  return {
    doc,
    fetches,
    lsWrites,
    ssWrites,
    getClipboard: () => clipboardText,
    flush,
    waitFor,
    cleanup,
    $: (id: string) => {
      const el = doc.getElementById(id);
      if (!el) throw new Error(`Element #${id} not found`);
      return el;
    },
    click(el: MiniEl) {
      doc.dispatch("click", { target: el });
    },
    submit(formId: string) {
      const el = doc.getElementById(formId);
      if (!el) throw new Error(`Form #${formId} not found`);
      doc.dispatch("submit", { target: el });
    },
    input(el: MiniEl, val: string) {
      el.value = val;
      doc.dispatch("input", { target: el });
    },
    change(el: MiniEl, checked: boolean) {
      el.checked = checked;
      doc.dispatch("change", { target: el });
    },
    async connectWith(token: string) {
      const inp = doc.getElementById("tkI")!;
      inp.value = token;
      doc.dispatch("submit", { target: doc.getElementById("af")! });
      await flush(16);
    },
  };
}

// ---------------------------------------------------------------------------
// Test Suite
// ---------------------------------------------------------------------------

describe("v3 Web Console UI, CSP3 Nonce & Sandboxed Security (src/ui/*)", () => {
  it("emits unique per-request 128-bit CSP nonces and full security headers on live Worker GET / and HEAD /", async () => {
    const app = createApp();
    const env = createMinimalWorkerEnv();

    const r1 = await app.request("https://vault.test/", {}, env);
    const r2 = await app.request("https://vault.test/", {}, env);
    const rh = await app.request("https://vault.test/", { method: "HEAD" }, env);

    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(rh.status).toBe(200);
    expect(r1.headers.get("content-type")).toContain("text/html");

    const csp1 = r1.headers.get("content-security-policy") ?? "";
    const csp2 = r2.headers.get("content-security-policy") ?? "";
    const csph = rh.headers.get("content-security-policy") ?? "";

    const nonceRe = /script-src 'nonce-([A-Za-z0-9_-]{22,})'; style-src 'nonce-([A-Za-z0-9_-]{22,})'/;
    const m1 = nonceRe.exec(csp1);
    const m2 = nonceRe.exec(csp2);
    const mh = nonceRe.exec(csph);

    expect(m1).not.toBeNull();
    expect(m2).not.toBeNull();
    expect(mh).not.toBeNull();
    // Script and style nonces match within the same response, and are strictly unique across requests
    expect(m1![1]).toBe(m1![2]);
    expect(m2![1]).toBe(m2![2]);
    expect(mh![1]).toBe(mh![2]);
    expect(new Set([m1![1], m2![1], mh![1]]).size).toBe(3);

    for (const csp of [csp1, csp2, csph]) {
      expect(csp).toContain("default-src 'self'");
      expect(csp).toContain("object-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(csp).not.toContain("'unsafe-inline'");
      expect(csp).not.toContain("'unsafe-eval'");
    }

    const html1 = await r1.text();
    const html2 = await r2.text();
    expect(html1).toContain(`<style nonce="${m1![1]}">`);
    expect(html1).toContain(`<script nonce="${m1![1]}">`);
    expect(html2).toContain(`<style nonce="${m2![1]}">`);
    expect(html2).toContain(`<script nonce="${m2![1]}">`);
    expect(await rh.text()).toBe("");

    for (const res of [r1, r2, rh]) {
      expect(res.headers.get("x-frame-options")).toBe("DENY");
      expect(res.headers.get("x-content-type-options")).toBe("nosniff");
      expect(res.headers.get("referrer-policy")).toBe("no-referrer");
      expect(res.headers.get("strict-transport-security")).toContain("max-age=31536000");
      expect(res.headers.get("cache-control")).toBe("no-store");
    }

    // Direct renderDashboardHtml escaping + 1-arg backward compatibility
    const escaped = renderDashboardHtml(`Vault "<script>'x'`, { nonce: `n"1` });
    expect(escaped).toContain("&lt;script&gt;&#39;x&#39;");
    expect(escaped).toContain("&quot;");
    expect(escaped).toContain(`nonce="n&quot;1"`);
    expect(renderDashboardHtml("Plain Vault")).toContain("<style>");
  });

  it("enforces zero inline handlers/styles/CDNs, all 7 tabs, clean JS parse, and v5 UI byte budgets", () => {
    const coreUiFiles = ["src/ui.ts", "src/ui/styles.ts", "src/ui/markup.ts", "src/ui/client.ts"];
    const allUiFiles = [...coreUiFiles, "src/ui/demo.ts"];
    let coreBytes = 0;
    let totalBytes = 0;
    for (const rel of allUiFiles) {
      const content = fs.readFileSync(path.join(REPO_ROOT, rel), "utf8");
      const bytes = Buffer.byteLength(content, "utf8");
      totalBytes += bytes;
      if (coreUiFiles.includes(rel)) coreBytes += bytes;
      expect(content).not.toMatch(/\b(onclick|onchange|onsubmit|oninput|onerror|onload)\s*=/i);
      expect(content).not.toMatch(/\bjavascript:/i);
      expect(content).not.toMatch(/\bwindow\.confirm\b|\beval\s*\(|\bnew\s+Function\s*\(/);
      if (rel !== "src/ui/styles.ts") {
        expect(content).not.toMatch(/\bstyle\s*=\s*["']/i);
      }
    }
    expect(coreBytes).toBeLessThanOrEqual(72 * 1024);
    expect(totalBytes).toBeLessThanOrEqual(90 * 1024);

    // Client + demo scripts parse cleanly as ES2022 JS
    expect(() => new Function(DASHBOARD_DEMO_SCRIPT)).not.toThrow();
    expect(() => new Function(DASHBOARD_CLIENT_SCRIPT)).not.toThrow();

    const html = renderDashboardHtml("Open Agent Vault", { nonce: "test_nonce_123456789012" });
    expect(html).not.toMatch(/\b(onclick|onchange|onsubmit|oninput|onerror|onload)\s*=/i);
    expect(html).not.toMatch(/\bstyle\s*=\s*["']/i);
    expect(html).not.toMatch(/https?:\/\/(fonts\.googleapis|cdn\.|unpkg\.|jsdelivr|cdnjs)/i);
    expect(html).not.toMatch(/<link\s+[^>]*rel="stylesheet"|<script\s+[^>]*src=/i);
    expect(html).not.toMatch(/\bjavascript:/i);
    // Zero raw slug DOM id interpolation (BASE-08)
    expect(DASHBOARD_CLIENT_SCRIPT).not.toMatch(/id="proj-|id="item-|id="ctx-/);
    expect(DASHBOARD_CLIENT_SCRIPT).toContain("data-proj-idx");

    // All 7 tabs + panels present
    for (const tab of ["vault", "projects", "contexts", "work", "insights", "history", "mcp"]) {
      expect(html).toContain(`data-tab="${tab}"`);
      expect(html).toContain(`id="tab-${tab}"`);
    }

    // Preserved baseline compatibility & export hooks
    for (const hook of [
      'id="exportBundleBtn"',
      'id="e2eeDecryptBtn"',
      'data-action="del-task"',
      "/api/export/bundle?manifestOnly=1",
      "/api/export/blobs",
      "Promise.all(",
      "&quot;",
      "&#39;",
    ]) {
      expect(html).toContain(hook);
    }
    expect(DASHBOARD_STYLES).toContain("prefers-reduced-motion");
  });

  it("neutralizes XSS across esc(), timestamps, Code Reader syntax highlighter, and Safe Markdown preview", async () => {
    const hostileSlug = `<img src=x onerror=alert(1)>`;
    const hostileTime = `2026-01-01T<svg/onload=alert(1)>`;
    const hostileCode = [
      `const secret = "<img src=x onerror=alert(1)>";`,
      `// </pre><script>alert("xss")</script>`,
      `return 42;`,
    ].join("\n");

    const sb = bootConsoleSandbox((url) => {
      if (url === "/api/summary") {
        return {
          body: {
            counts: { skills: 0, rules: 1, knowledge: 0, projects: 1, contexts: 1, memories: 0, tasks: 0 },
            recentSyncs: [],
            principal: { actor: "master", scopes: ["admin"], isAdmin: true },
          },
        };
      }
      if (url.startsWith("/api/items?")) {
        return {
          body: {
            items: [
              {
                kind: "rule",
                slug: hostileSlug,
                version: 1,
                sourceDevice: `dev"><script>x()</script>`,
                updatedAt: hostileTime,
                targetPath: `~/.codex/"'><script>`,
                preview: `"><script>evil()</script> & 'quote'`,
              },
            ],
          },
        };
      }
      if (url === "/api/projects") {
        return { body: { projects: [{ slug: "sec-demo", fileCount: 1, totalBytes: hostileCode.length }] } };
      }
      if (url === "/api/projects/sec-demo?compact=1") {
        return {
          body: {
            project: { slug: "sec-demo", fileCount: 1, totalBytes: hostileCode.length },
            files: [{ relPath: "src/xss.ts", sizeBytes: hostileCode.length, symbols: "secret" }],
          },
        };
      }
      if (url.startsWith("/api/projects/sec-demo/file")) {
        return {
          body: {
            file: {
              relPath: "src/xss.ts",
              language: "typescript",
              sizeBytes: hostileCode.length,
              symbols: "secret",
              content: hostileCode,
            },
          },
        };
      }
      if (url.startsWith("/api/contexts")) {
        return { body: { contexts: [] } };
      }
      return { body: {} };
    });

    try {
      await sb.connectWith("master-key");

      // 1. Vault item list: esc() + escaped tt() timestamp neutralize all tags/attributes
      const itemsHtml = sb.$("iL").innerHTML;
      assertNoHostileDomNodes(sb.$("iL"), itemsHtml);
      expect(itemsHtml).toContain("&lt;img src=x onerror=alert(1)&gt;");
      expect(itemsHtml).toContain("&quot;&gt;&lt;script&gt;evil()&lt;/script&gt;");
      expect(itemsHtml).toContain("&#39;quote&#39;");
      expect(itemsHtml).toContain("2026-01-01 &lt;svg/");

      // 2. Project Code Reader: single-pass escaped syntax highlighter + in-file find highlight
      const projTab = sb.doc.querySelector('[data-tab="projects"]')!;
      sb.click(projTab);
      await sb.flush();
      const projToggle = sb.$("pL").querySelector('[data-action="pt"]')!;
      sb.click(projToggle);
      await sb.flush();
      const fileBtn = sb.$("pL").querySelector('[data-action="opf"]')!;
      sb.click(fileBtn);
      await sb.flush();

      sb.input(sb.$("rFi"), "onerror");
      await sb.flush(4);
      const codeHtml = sb.$("rVp").innerHTML;
      assertNoHostileDomNodes(sb.$("rVp"), codeHtml);
      expect(codeHtml).not.toMatch(/<\/pre>/i);
      expect(codeHtml).toContain('class="tok-kw"');
      expect(codeHtml).toContain('class="tok-str"');
      expect(codeHtml).toContain('class="tok-cmt"');
      expect(codeHtml).toContain('<mark class="cm on">onerror</mark>');

      // 3. Safe Markdown Previewer: blocks javascript:, data:, raw HTML, and <img>; permits https://
      sb.click(sb.doc.querySelector('[data-tab="contexts"]')!);
      await sb.flush();
      sb.click(sb.$("ncB"));
      sb.$("cc2").value = [
        "# Safe Heading",
        "[evil](javascript:alert(1))",
        "[evil-data](data:text/html,<script>alert(1)</script>)",
        "![blocked-img](https://evil.test/track.png)",
        `<img src=x onerror=alert(1)><script>pwn()</script>`,
        "[safe](https://example.com/docs?a=1&b=2)",
        "```js",
        "<script>codeFence()</script>",
        "```",
      ].join("\n");
      const previewBtn = sb.doc
        .querySelectorAll('[data-sk="cm"]')
        .find((b) => b.dataset.sv === "preview")!;
      sb.click(previewBtn);
      await sb.flush(4);

      const mdHtml = sb.$("cPv").innerHTML;
      assertNoHostileDomNodes(sb.$("cPv"), mdHtml);
      expect(mdHtml).not.toMatch(/javascript:|data:text\/html/i);
      expect(sb.$("cPv").querySelectorAll("img")).toHaveLength(0);
      const mdLinks = sb.$("cPv").querySelectorAll("a");
      for (const a of mdLinks) {
        expect(a.getAttribute("href")).toMatch(/^https?:\/\//i);
        expect(a.getAttribute("rel")).toBe("noopener noreferrer");
        expect(a.getAttribute("target")).toBe("_blank");
        expect(a.textContent).not.toBe("evil");
        expect(a.textContent).not.toBe("evil-data");
      }
      expect(mdHtml).toContain("&lt;img src=x onerror=alert(1)&gt;&lt;script&gt;pwn()&lt;/script&gt;");
      expect(mdHtml).toContain("<h1>Safe Heading</h1>");
      expect(mdHtml).toContain(
        '<a href="https://example.com/docs?a=1&amp;b=2" target="_blank" rel="noopener noreferrer">safe</a>',
      );
      expect(mdHtml).toContain("<pre><code>&lt;script&gt;codeFence()&lt;/script&gt;</code></pre>");
    } finally {
      sb.cleanup();
    }
  });

  it("interoperates with cli/e2ee.mjs via Web Crypto and rejects PBKDF2 DoS & malformed E2EE envelopes", async () => {
    const passphrase = "vault-e2ee-test-passphrase";
    const originalPlaintext = "# Secret Rule\n你好世界\nLine 2: zero-trust";
    const updatedPlaintext = "# Secret Rule\nUpdated in Browser Web Crypto!";
    const cliCiphertext: string = await encryptContent(originalPlaintext, passphrase);

    const makeEnvelope = (override: Record<string, unknown>) =>
      "oav-e2ee-v1:" +
      Buffer.from(
        JSON.stringify({
          v: 1,
          alg: "AES-256-GCM",
          kdf: "PBKDF2-SHA256",
          iter: 100000,
          salt: Buffer.alloc(16, 1).toString("base64"),
          iv: Buffer.alloc(12, 2).toString("base64"),
          ct: Buffer.alloc(32, 3).toString("base64"),
          ...override,
        }),
      ).toString("base64");

    const hostileEnvelopes: Array<[number, string]> = [
      [1, makeEnvelope({ iter: 999_999_999 })], // PBKDF2 DoS > 1_000_000
      [2, makeEnvelope({ iter: 500 })], // Weak iter < 10_000
      [3, makeEnvelope({ iv: Buffer.alloc(4, 2).toString("base64") })], // Bad IV != 12B
      [4, makeEnvelope({ alg: "AES-128-CBC" })], // Bad alg
      [5, makeEnvelope({ kdf: "MD5" })], // Bad KDF
      [6, makeEnvelope({ salt: Buffer.alloc(2, 1).toString("base64") })], // Salt < 8B
    ];

    let capturedPutContent = "";

    const sb = bootConsoleSandbox((url, init) => {
      if (url === "/api/summary") {
        return {
          body: {
            counts: { skills: 0, rules: 1, knowledge: 0, projects: 0, contexts: 0, memories: 0, tasks: 0 },
            recentSyncs: [],
            principal: { actor: "master", scopes: ["admin"], isAdmin: true },
          },
        };
      }
      if (url.startsWith("/api/items?")) {
        return {
          body: {
            items: [
              {
                kind: "rule",
                slug: "secret/AGENTS.md",
                version: 7,
                preview: cliCiphertext.slice(0, 60),
                updatedAt: "2026-04-01T10:00:00Z",
              },
            ],
          },
        };
      }
      if (url === "/api/items/rule/secret%2FAGENTS.md" && init.method === "GET") {
        return {
          body: {
            item: {
              kind: "rule",
              slug: "secret/AGENTS.md",
              version: 7,
              sha256: "abc1234567890",
              targetPath: "~/.codex/AGENTS.md",
              content: cliCiphertext,
            },
          },
        };
      }
      if (url === "/api/items/rule/secret%2FAGENTS.md" && init.method === "PUT") {
        capturedPutContent = JSON.parse(init.body || "{}").content;
        return { body: { ok: true, item: { version: 8 } } };
      }
      if (url === "/api/versions/rule/secret%2FAGENTS.md") {
        return {
          body: {
            versions: hostileEnvelopes.map(([ver]) => ({
              version: ver,
              sizeBytes: 120,
              createdAt: "2026-04-01T10:00:00Z",
              sha256: `sha${ver}`,
            })),
          },
        };
      }
      const vmMatch = /^\/api\/versions\/rule\/secret%2FAGENTS\.md\/(\d+)$/.exec(url);
      if (vmMatch) {
        const ver = Number(vmMatch[1]);
        const found = hostileEnvelopes.find(([v]) => v === ver);
        return {
          body: {
            version: { version: ver, encrypted: true, content: found ? found[1] : "" },
          },
        };
      }
      return { body: {} };
    });

    try {
      await sb.connectWith("master-key");

      // 1. Unlock E2EE passphrase in volatile memory
      sb.click(sb.$("e2B"));
      sb.$("e2eePass").value = passphrase;
      sb.submit("ef");
      await sb.flush();

      // 2. Open CLI-encrypted item and click Decrypt Preview -> byte-exact match
      const editBtn = sb.$("iL").querySelector('[data-action="vi"]')!;
      sb.click(editBtn);
      await sb.waitFor(() => sb.$("is").value === "secret/AGENTS.md", { label: "E2EE item load" });
      const decBtn = sb.$("iE2b").querySelector('[data-action="e2p"]')!;
      sb.click(decBtn);
      await sb.waitFor(() => sb.$("iE2v").textContent === originalPlaintext, { label: "E2EE preview decrypt" });
      expect(sb.$("iE2v").textContent).toBe(originalPlaintext);

      // 3. Click Edit & Re-encrypt, update plaintext, save -> decrypt via cli/e2ee.mjs
      const editEncBtn = sb.$("iE2b").querySelector('[data-action="e2e"]')!;
      sb.click(editEncBtn);
      await sb.waitFor(() => sb.$("ic").value === originalPlaintext, { label: "E2EE edit decrypt" });
      expect(sb.$("ic").value).toBe(originalPlaintext);
      sb.$("ic").value = updatedPlaintext;
      sb.submit("ifm");
      await sb.waitFor(() => capturedPutContent.startsWith("oav-e2ee-v1:"), { label: "E2EE re-encrypt PUT" });
      expect(capturedPutContent.startsWith("oav-e2ee-v1:")).toBe(true);
      expect(await decryptContent(capturedPutContent, passphrase)).toBe(updatedPlaintext);

      // 4. Hostile E2EE envelopes (PBKDF2 iter DoS 999_999_999, iter 500, bad IV, bad alg/kdf/salt)
      //    must fail fast (< 1500ms total) with "Decrypt error" / "Bad E2EE"
      const histBtn = sb.$("iL").querySelector('[data-action="hi"]')!;
      const t0 = Date.now();
      sb.click(histBtn);
      await sb.waitFor(
        () => sb.$("dVs").querySelectorAll('[data-action="dv"]').length === hostileEnvelopes.length,
        { label: "hostile versions list" },
      );
      for (const [ver] of hostileEnvelopes) {
        const vBtn = sb.$("dVs")
          .querySelectorAll('[data-action="dv"]')
          .find((b) => b.dataset.version === String(ver))!;
        sb.click(vBtn);
        await sb.waitFor(
          () =>
            sb
              .$("dVs")
              .querySelectorAll('[data-action="dv"]')
              .find((b) => b.classList.contains("on"))?.dataset.version === String(ver) &&
            sb.$("dBy").innerHTML.includes("Decrypt error: Bad E2EE"),
          { label: `hostile v${ver} reject` },
        );
        expect(sb.$("dBy").innerHTML).toContain("Decrypt error: Bad E2EE");
      }
      expect(Date.now() - t0).toBeLessThan(1500);
    } finally {
      sb.cleanup();
    }
  });

  it("uses O(N) linear diff fallback on >2,000 lines, re-enables Revert on error, and isolates .pff project file filter", async () => {
    const bigV1 = Array.from({ length: 2400 }, (_, i) => `line-${i}-old`).join("\n");
    const bigV2 = Array.from({ length: 2400 }, (_, i) => (i % 5 === 0 ? `line-${i}-new` : `line-${i}-old`)).join("\n");

    const sb = bootConsoleSandbox((url, init) => {
      if (url === "/api/summary") {
        return {
          body: {
            counts: { skills: 0, rules: 1, knowledge: 0, projects: 1, contexts: 0, memories: 0, tasks: 0 },
            recentSyncs: [],
            principal: { actor: "master", scopes: ["admin"], isAdmin: true },
          },
        };
      }
      if (url.startsWith("/api/items?")) {
        return {
          body: {
            items: [{ kind: "rule", slug: "big.md", version: 2, preview: "line-0", updatedAt: "2026-04-01T10:00:00Z" }],
          },
        };
      }
      if (url === "/api/items/rule/big.md") {
        return { body: { item: { kind: "rule", slug: "big.md", version: 2, content: bigV2 } } };
      }
      if (url === "/api/versions/rule/big.md") {
        return {
          body: {
            versions: [
              { version: 2, sizeBytes: bigV2.length, createdAt: "2026-04-01T10:05:00Z", sha256: "v2sha" },
              { version: 1, sizeBytes: bigV1.length, createdAt: "2026-04-01T10:00:00Z", sha256: "v1sha" },
            ],
          },
        };
      }
      if (url === "/api/versions/rule/big.md/1") {
        return { body: { version: { version: 1, encrypted: false, content: bigV1 } } };
      }
      if (url === "/api/versions/rule/big.md/1/revert" && init.method === "POST") {
        return { status: 500, body: { error: "Simulated revert failure" } };
      }
      if (url === "/api/projects") {
        return { body: { projects: [{ slug: "demo-app", fileCount: 3, totalBytes: 300 }] } };
      }
      if (url === "/api/projects/demo-app?compact=1") {
        return {
          body: {
            project: { slug: "demo-app", fileCount: 3, totalBytes: 300 },
            files: [
              { relPath: "src/auth.ts", sizeBytes: 120, symbols: "verifyAuth" },
              { relPath: "src/ui.ts", sizeBytes: 100, symbols: "renderDashboardHtml" },
              { relPath: "README.md", sizeBytes: 80, symbols: "" },
            ],
          },
        };
      }
      return { body: {} };
    });

    try {
      await sb.connectWith("master-key");

      // 1. Diff engine linear fallback (>2,000 lines completes quickly with "Linear" pill)
      const histBtn = sb.$("iL").querySelector('[data-action="hi"]')!;
      const t0 = Date.now();
      sb.click(histBtn);
      await sb.flush(12);
      expect(Date.now() - t0).toBeLessThan(1000);
      expect(sb.$("dSm").innerHTML).toContain("Linear");
      expect(sb.$("dBy").innerHTML).toContain('class="dft"');

      // 2. Revert confirm button re-enables on error so user can retry without closing modal
      sb.click(sb.$("dRb"));
      expect(sb.$("cMd").classList.contains("hidden")).toBe(false);
      sb.click(sb.$("cOb"));
      await sb.flush(12);
      expect(sb.$("cOb").disabled).toBe(false);
      expect(sb.$("toast").textContent).toContain("Simulated revert failure");
      sb.click(sb.doc.querySelector('[data-action="cMd"]')!);
      sb.click(sb.doc.querySelector('[data-action="cDr"]')!);

      // 3. Isolated .pff container preserves <input data-pf> identity & focus across keystrokes
      sb.click(sb.doc.querySelector('[data-tab="projects"]')!);
      await sb.flush();
      sb.click(sb.$("pL").querySelector('[data-action="pt"]')!);
      await sb.flush();

      const pfw = sb.$("pL").querySelector(".pfw")!;
      const filterInput = pfw.querySelector("[data-pf]")!;
      const pff = pfw.querySelector(".pff")!;
      expect(filterInput).toBeTruthy();
      expect(pff).toBeTruthy();
      expect(pff.innerHTML).toContain("src/auth.ts");
      expect(pff.innerHTML).toContain("README.md");

      filterInput.focus();
      sb.input(filterInput, "auth");
      // Same DOM input instance (never remounted!), focus preserved, only .pff updated
      expect(sb.$("pL").querySelector("[data-pf]")).toBe(filterInput);
      expect(sb.doc.activeElement).toBe(filterInput);
      expect(pff.innerHTML).toContain("src/auth.ts");
      expect(pff.innerHTML).not.toContain("README.md");
    } finally {
      sb.cleanup();
    }
  });

  it("enforces Scoped-ReadOnly RBAC (0 admin 403 storms) and volatile memory-only minted scoped tokens", async () => {
    // Part A: Read-only token never calls /api/audit or /api/tokens and disables write CTAs
    const ro = bootConsoleSandbox((url) => {
      if (url === "/api/summary") {
        return {
          body: {
            counts: { skills: 1, rules: 0, knowledge: 0, projects: 0, contexts: 0, memories: 0, tasks: 0 },
            recentSyncs: [],
            principal: { actor: "ro-viewer", scopes: ["read"], isAdmin: false },
          },
        };
      }
      if (url.startsWith("/api/insights")) {
        return { body: { windowDays: 7, generatedAt: "2026-04-01T10:00:00Z", trends: {}, adoptionFunnel: [], frictions: [], telemetry: { hasData: false, totalRuns: 0, commands: [] } } };
      }
      return { body: { items: [], projects: [], contexts: [], memories: [], tasks: [] } };
    });

    try {
      await ro.connectWith("oav_readonly_token");
      for (const tab of ["projects", "contexts", "work", "insights", "history", "mcp"]) {
        ro.click(ro.doc.querySelector(`[data-tab="${tab}"]`)!);
        await ro.flush(8);
      }
      expect(ro.fetches.some((f) => f.url.startsWith("/api/audit") || f.url.startsWith("/api/tokens"))).toBe(false);
      expect(ro.$("niB").disabled).toBe(true);
      expect(ro.$("ncB").disabled).toBe(true);
      expect(ro.$("mB").disabled).toBe(true);
      expect(ro.$("tB").disabled).toBe(true);
      expect(ro.$("aNo").classList.contains("hidden")).toBe(false);
      expect(ro.$("tNo").classList.contains("hidden")).toBe(false);
    } finally {
      ro.cleanup();
    }

    // Part B: Admin minted rawToken stays strictly in volatile JS memory (never localStorage/sessionStorage),
    //         session key is never inserted into MCP snippet, and switching tabs wipes rawToken immediately.
    const mintedRawToken = "oav_minted_volatile_secret_987654";
    const masterSessionKey = "master-super-secret-session-key";
    const adm = bootConsoleSandbox((url, init) => {
      if (url === "/api/summary") {
        return {
          body: {
            counts: { skills: 0, rules: 0, knowledge: 0, projects: 0, contexts: 0, memories: 0, tasks: 0 },
            recentSyncs: [],
            principal: { actor: "master", scopes: ["admin"], isAdmin: true },
          },
        };
      }
      if (url === "/api/tokens" && init.method === "GET") {
        return { body: { tokens: [] } };
      }
      if (url === "/api/tokens" && init.method === "POST") {
        return { body: { token: { id: "tok-1", name: "mcp-claude" }, rawToken: mintedRawToken } };
      }
      return { body: { items: [] } };
    });

    try {
      await adm.connectWith(masterSessionKey);
      adm.click(adm.doc.querySelector('[data-tab="mcp"]')!);
      await adm.flush(8);

      // Active master session key is NEVER inserted into MCP config snippet
      expect(adm.$("mOut").innerHTML).not.toContain(masterSessionKey);
      expect(adm.$("mOut").innerHTML).toContain("YOUR_SCOPED_OAV_TOKEN");

      // Mint scoped token
      adm.$("kNm").value = "mcp-claude";
      adm.submit("kfm");
      await adm.flush(10);

      expect(adm.$("rTv").textContent).toBe(mintedRawToken);
      expect(adm.$("rTb").classList.contains("hidden")).toBe(false);

      // Minted rawToken is NEVER written to localStorage or sessionStorage
      expect(adm.lsWrites.some(([, v]) => v.includes(mintedRawToken))).toBe(false);
      expect(adm.ssWrites.some(([, v]) => v.includes(mintedRawToken))).toBe(false);

      // Switching away from MCP tab wipes rawToken from DOM and memory
      adm.click(adm.doc.querySelector('[data-tab="vault"]')!);
      await adm.flush(6);
      expect(adm.$("rTv").textContent).toBe("");
      expect(adm.$("rTb").classList.contains("hidden")).toBe(true);
    } finally {
      adm.cleanup();
    }
  });
});
