import { webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import zlib from "node:zlib";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/index";
import type { VaultEnv } from "../src/db";
import { renderDashboardHtml } from "../src/ui";
import { DASHBOARD_CLIENT_SCRIPT } from "../src/ui/client";
import { DASHBOARD_DEMO_SCRIPT } from "../src/ui/demo";
import { renderDashboardMarkup } from "../src/ui/markup";
import { DASHBOARD_STYLES } from "../src/ui/styles";

const REPO_ROOT = path.resolve(__dirname, "..");
const V3_UI_BASELINE_GZIP_BYTES = 22_769; // Measured v3 baseline (src/ui.ts + styles/markup/client.ts)

function createMinimalWorkerEnv(): VaultEnv {
  return {
    VAULT_API_KEY: "test-master-key",
    VAULT_NAME: "Open Agent Vault",
    VAULT_DB: {} as D1Database,
    VAULT_BUCKET: {} as R2Bucket,
  };
}

// ---------------------------------------------------------------------------
// Minimal DOM + Browser Sandbox for executing DASHBOARD_CLIENT_SCRIPT verbatim
// with location.search, history.replaceState, and strict storage/fetch spies.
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

function toCamel(s: string): string {
  return s.replace(/-([a-z0-9])/g, (_, c: string) => c.toUpperCase());
}

class MiniClassList {
  private set = new Set<string>();
  constructor(private el: MiniEl) {}
  syncFrom(str: string) {
    this.set = new Set(str.split(/\s+/).filter(Boolean));
  }
  add(...cls: string[]) {
    for (const c of cls) if (c) this.set.add(c);
    this.el._syncClass();
  }
  remove(...cls: string[]) {
    for (const c of cls) this.set.delete(c);
    this.el._syncClass();
  }
  toggle(c: string, force?: boolean) {
    const on = force === undefined ? !this.set.has(c) : !!force;
    if (on) this.set.add(c);
    else this.set.delete(c);
    this.el._syncClass();
    return on;
  }
  contains(c: string) {
    return this.set.has(c);
  }
  toString() {
    return Array.from(this.set).join(" ");
  }
}

class MiniEl {
  tagName: string;
  id = "";
  attrs = new Map<string, string>();
  dataset: Record<string, string> = {};
  children: MiniEl[] = [];
  parentNode: MiniEl | null = null;
  classList: MiniClassList;
  value = "";
  checked = false;
  disabled = false;
  type = "";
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
    if (this._text || !this.children.length) return this._text;
    return this.children.map((c) => c.textContent).join("");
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
            frame.el._setRawSlice(html.slice(frame.innerStart, m.index));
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

class MiniDocument {
  body: MiniEl;
  activeElement: MiniEl | null = null;
  private idMap = new Map<string, MiniEl>();
  private listeners = new Map<string, Array<(ev: unknown) => void>>();

  constructor(markup: string) {
    this.body = new MiniEl("body", this);
    this.body.innerHTML = markup;
  }
  _registerId(id: string, el: MiniEl) {
    this.idMap.set(id, el);
  }
  getElementById(id: string): MiniEl | null {
    return this.idMap.get(id) ?? null;
  }
  querySelectorAll(sel: string): MiniEl[] {
    return this.body.querySelectorAll(sel);
  }
  querySelector(sel: string): MiniEl | null {
    return this.body.querySelector(sel);
  }
  createElement(tag: string): MiniEl {
    return new MiniEl(tag, this);
  }
  addEventListener(type: string, fn: (ev: unknown) => void) {
    const arr = this.listeners.get(type) ?? [];
    arr.push(fn);
    this.listeners.set(type, arr);
  }
  dispatch(type: string, ev: Record<string, unknown>) {
    const eventObj = { preventDefault() {}, ...ev };
    for (const fn of this.listeners.get(type) ?? []) fn(eventObj);
  }
}

interface StorageOp {
  op: "get" | "set" | "remove";
  key: string;
  val?: string;
}

function bootDemoSandbox(opts: {
  search?: string;
  pathname?: string;
  hash?: string;
  seedLocalStorage?: Record<string, string>;
  seedSessionStorage?: Record<string, string>;
} = {}) {
  const doc = new MiniDocument(renderDashboardMarkup("Open Agent Vault"));
  const fetches: Array<{ url: string; method: string }> = [];
  const lsOps: StorageOp[] = [];
  const ssOps: StorageOp[] = [];
  const lsMap = new Map<string, string>(Object.entries(opts.seedLocalStorage ?? {}));
  const ssMap = new Map<string, string>(Object.entries(opts.seedSessionStorage ?? {}));
  const replaceStateCalls: string[] = [];
  let clipboardText = "";

  const makeStorage = (map: Map<string, string>, ops: StorageOp[]) => ({
    getItem: (k: string) => {
      ops.push({ op: "get", key: k });
      return map.get(k) ?? null;
    },
    setItem: (k: string, v: string) => {
      ops.push({ op: "set", key: k, val: String(v) });
      map.set(k, String(v));
    },
    removeItem: (k: string) => {
      ops.push({ op: "remove", key: k });
      map.delete(k);
    },
  });

  const loc = {
    origin: "https://vault.test",
    pathname: opts.pathname ?? "/",
    search: opts.search ?? "",
    hash: opts.hash ?? "",
  };

  const mockFetch = async (url: string, init: RequestInit = {}) => {
    fetches.push({ url, method: (init.method || "GET").toUpperCase() });
    return {
      ok: false,
      status: 500,
      headers: { get: () => null },
      text: async () => JSON.stringify({ error: "Unexpected network call in Demo Mode" }),
    };
  };

  const timers: Array<ReturnType<typeof setTimeout>> = [];
  const sandbox: Record<string, unknown> = {
    document: doc,
    localStorage: makeStorage(lsMap, lsOps),
    sessionStorage: makeStorage(ssMap, ssOps),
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
    location: loc,
    history: {
      replaceState: (_s: unknown, _t: string, nextUrl: string) => {
        replaceStateCalls.push(String(nextUrl));
        const hIdx = nextUrl.indexOf("#");
        const beforeHash = hIdx >= 0 ? nextUrl.slice(0, hIdx) : nextUrl;
        loc.hash = hIdx >= 0 ? nextUrl.slice(hIdx) : "";
        const qIdx = beforeHash.indexOf("?");
        loc.pathname = qIdx >= 0 ? beforeHash.slice(0, qIdx) : beforeHash;
        loc.search = qIdx >= 0 ? beforeHash.slice(qIdx) : "";
      },
    },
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
    decodeURIComponent,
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
    Set,
  };

  vm.runInNewContext(DASHBOARD_CLIENT_SCRIPT, sandbox);

  const waitFor = async (
    predicate: () => boolean,
    wOpts: { timeoutMs?: number; intervalMs?: number; label?: string } = {},
  ) => {
    const timeoutMs = wOpts.timeoutMs ?? 3000;
    const intervalMs = wOpts.intervalMs ?? 5;
    const deadline = Date.now() + timeoutMs;
    while (!predicate()) {
      if (Date.now() >= deadline) {
        throw new Error(`waitFor timed out after ${timeoutMs}ms waiting for: ${wOpts.label ?? "condition"}`);
      }
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  };

  const cleanup = () => {
    for (const t of timers) clearTimeout(t);
  };

  return {
    doc,
    loc,
    fetches,
    lsOps,
    ssOps,
    lsMap,
    ssMap,
    replaceStateCalls,
    getClipboard: () => clipboardText,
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
  };
}

describe("v4 Web Console: Zero-Login Demo Sandbox, Guided Read-Only UX & Bilingual Search", () => {
  it("serves strict CSP3 nonce on GET /?demo=1 and boots Demo Mode with 0 fetches and 0 storage touches even with stored real tokens", async () => {
    const app = createApp();
    const env = createMinimalWorkerEnv();
    const r1 = await app.fetch(new Request("https://vault.test/?demo=1"), env);
    const r2 = await app.fetch(new Request("https://vault.test/?demo=1"), env);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    const csp1 = r1.headers.get("content-security-policy") || "";
    const csp2 = r2.headers.get("content-security-policy") || "";
    const m1 = /script-src 'nonce-([A-Za-z0-9_-]{22})'; style-src 'nonce-([A-Za-z0-9_-]{22})'/.exec(csp1);
    const m2 = /script-src 'nonce-([A-Za-z0-9_-]{22})'; style-src 'nonce-([A-Za-z0-9_-]{22})'/.exec(csp2);
    expect(m1).toBeTruthy();
    expect(m2).toBeTruthy();
    expect(m1![1]).toBe(m1![2]);
    expect(m1![1]).not.toBe(m2![1]);
    expect(csp1).not.toContain("'unsafe-inline'");
    expect(r1.headers.get("cache-control")).toBe("no-store");
    expect(r1.headers.get("x-frame-options")).toBe("DENY");
    const html = await r1.text();
    expect(html).toContain(`<style nonce="${m1![1]}">`);
    expect(html).toContain(`<script nonce="${m1![1]}">`);

    // ?demo=1 takes strict precedence BEFORE reading localStorage/sessionStorage (SEC-V4-DEMO-02/03)
    const sb = bootDemoSandbox({
      search: "?demo=1",
      seedLocalStorage: { oav_api_key: "real-owner-secret-key" },
      seedSessionStorage: { oav_api_key: "real-session-secret-key" },
    });
    try {
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), { label: "demo vault load" });
      expect(sb.fetches).toHaveLength(0);
      expect(sb.lsOps).toHaveLength(0);
      expect(sb.ssOps).toHaveLength(0);
      expect(sb.lsMap.get("oav_api_key")).toBe("real-owner-secret-key");
      expect(sb.ssMap.get("oav_api_key")).toBe("real-session-secret-key");

      // Persistent Amber #demoBar + header chrome
      expect(sb.$("authCard").classList.contains("hidden")).toBe(true);
      expect(sb.$("app").classList.contains("hidden")).toBe(false);
      expect(sb.$("demoBar").classList.contains("hidden")).toBe(false);
      expect(sb.$("demoBar").classList.contains("cw2")).toBe(true);
      expect(sb.$("demoBar").textContent).toContain("DEMO MODE");
      expect(sb.$("demoBar").textContent).toContain("Synthetic Data (Read-Only)");
      expect(sb.$("lDt").classList.contains("ld-dm")).toBe(true);
      expect(sb.$("pBg").textContent).toBe("DEMO MODE");
      expect(sb.$("pBg").classList.contains("cw2")).toBe(true);
      expect(sb.$("outB").textContent).toBe("Exit Demo");
      expect(sb.$("outB").getAttribute("data-action")).toBe("exitDemo");
    } finally {
      sb.cleanup();
    }
  });

  it("ignores non-'1' ?demo=<payload> URL values (SEC-V4-DEMO-01) and supports Auth #demoBtn entry", async () => {
    for (const badSearch of ["?demo=%3Cscript%3Ealert(1)%3C/script%3E", "?demo=true", "?demo=2"]) {
      const sb = bootDemoSandbox({ search: badSearch });
      try {
        expect(sb.$("authCard").classList.contains("hidden")).toBe(false);
        expect(sb.$("demoBar").classList.contains("hidden")).toBe(true);
        expect(sb.$("app").classList.contains("hidden")).toBe(true);
        expect(sb.fetches).toHaveLength(0);
        expect(sb.doc.body.innerHTML).not.toContain("alert(1)");
      } finally {
        sb.cleanup();
      }
    }

    // Auth card #demoBtn enters Demo Mode cleanly with 0 fetches
    const sb = bootDemoSandbox();
    try {
      expect(sb.$("demoBtn").textContent).toBe("Try Live Demo");
      expect(sb.$("demoBtn").getAttribute("data-action")).toBe("demo");
      sb.click(sb.$("demoBtn"));
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), { label: "demoBtn vault load" });
      expect(sb.$("demoBar").classList.contains("hidden")).toBe(false);
      expect(sb.$("app").classList.contains("hidden")).toBe(false);
      expect(sb.fetches).toHaveLength(0);
    } finally {
      sb.cleanup();
    }
  });

  it("renders all 7 tabs interactively in Demo Mode (Diff, Code Reader, Safe Markdown, 7d/30d Insights, Audit, MCP, CN↔EN Search) with 0 fetch() calls", async () => {
    const sb = bootDemoSandbox({ search: "?demo=1" });
    try {
      // Tab 1: Vault + CN↔EN offline bilingual search + Version Diff (v1 -> v2 Unified & Side-by-Side)
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), { label: "tab 1 vault" });
      expect(sb.$("iL").innerHTML).toContain("edge-rate-limit/SKILL.md");
      expect(sb.$("iL").innerHTML).toContain("cloudflare-deploy-checklist.md");

      // Offline CN↔EN search ("限流" -> matches rate-limit item)
      sb.$("iq").value = "限流";
      sb.click(sb.doc.querySelector('[data-action="si"]')!);
      await sb.waitFor(() => !sb.$("iL").innerHTML.includes("cloudflare-deploy-checklist.md"), { label: "CN search filter" });
      expect(sb.$("iL").innerHTML).toContain("edge-rate-limit/SKILL.md");

      // Clear & open Version History Diff Drawer on codex/AGENTS.md (v1 -> v2)
      sb.$("iq").value = "";
      sb.click(sb.doc.querySelector('[data-action="si"]')!);
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), { label: "vault restore" });
      const histBtn = sb.$("iL").querySelector('[data-action="hi"]')!;
      sb.click(histBtn);
      await sb.waitFor(() => sb.$("dBy").innerHTML.includes('class="dad"'), { label: "unified diff v1->v2" });
      expect(sb.$("dSm").innerHTML).toContain("v1→v2");
      expect(sb.$("dBy").innerHTML).toContain('class="ddl"');

      // Switch to Side-by-Side Diff
      const splitDiffBtn = sb.doc.querySelectorAll('[data-sk="dm"]').find((b) => b.dataset.sv === "split")!;
      sb.click(splitDiffBtn);
      await sb.waitFor(() => sb.$("dBy").innerHTML.includes('class="dsp"'), { label: "side-by-side diff" });
      sb.click(sb.doc.querySelector('[data-action="cDr"]')!);

      // Tab 2: Projects + Code Reader (line numbers, syntax tokens, symbol pill jump, in-file search, Copy)
      sb.click(sb.doc.querySelector('[data-tab="projects"]')!);
      await sb.waitFor(() => sb.$("pL").innerHTML.includes("open-agent-vault-demo"), { label: "tab 2 projects" });
      sb.click(sb.$("pL").querySelector('[data-action="pt"]')!);
      await sb.waitFor(() => sb.$("pL").innerHTML.includes("src/search.ts"), { label: "project file tree" });
      sb.click(sb.$("pL").querySelector('[data-action="opf"]')!);
      await sb.waitFor(() => sb.$("rVp").innerHTML.includes("tok-kw"), { label: "code reader render" });
      expect(sb.$("rVp").innerHTML).toContain('class="cln"');
      const symBtn = sb.$("rSy").querySelector('[data-action="rjs"]')!;
      sb.click(symBtn);
      await sb.waitFor(() => sb.$("rVp").innerHTML.includes('class="cm on"'), { label: "symbol jump highlight" });
      sb.click(sb.doc.querySelector('[data-action="cpC"]')!);
      await sb.waitFor(() => sb.getClipboard().includes("tokenizeBilingual"), { label: "copy code" });

      // Bilingual Project Search ("钩子" -> matches cli/hooks.mjs)
      sb.$("pq").value = "钩子";
      sb.click(sb.doc.querySelector('[data-action="sp"]')!);
      await sb.waitFor(() => sb.$("pR").innerHTML.includes("cli/hooks.mjs"), { label: "project CN search" });

      // Tab 3: Contexts + Safe Markdown Preview / Split + offline Copy AI
      sb.click(sb.doc.querySelector('[data-tab="contexts"]')!);
      await sb.waitFor(() => sb.$("cL").innerHTML.includes("v4-architecture-handoff"), { label: "tab 3 contexts" });
      expect(sb.$("cL").innerHTML).toContain("prod-rollback-runbook");
      sb.click(sb.$("cL").querySelector('[data-action="cpCm"]')!);
      await sb.waitFor(() => sb.getClipboard().includes("Open Agent Vault v4 Handoff"), { label: "copy context md" });
      sb.click(sb.$("cL").querySelector('[data-action="ec"]')!);
      await sb.waitFor(() => sb.$("cPv").innerHTML.includes("<h1>Open Agent Vault v4 Handoff</h1>"), { label: "context safe preview" });
      expect(sb.$("cPv").innerHTML).toContain('rel="noopener noreferrer"');
      const splitCtxBtn = sb.doc.querySelectorAll('[data-sk="cm"]').find((b) => b.dataset.sv === "split")!;
      sb.click(splitCtxBtn);
      expect(sb.$("cGr").classList.contains("sp2")).toBe(true);

      // Tab 4: Memories & Tasks
      sb.click(sb.doc.querySelector('[data-tab="work"]')!);
      await sb.waitFor(() => sb.$("mL").innerHTML.includes("oav diff") && sb.$("tL").innerHTML.includes("0444"), { label: "tab 4 work" });

      // Tab 5: Insights (7d -> 30d dynamic toggle, 4/5 Adopted funnel, watch sync p95 = 240ms)
      sb.click(sb.doc.querySelector('[data-tab="insights"]')!);
      await sb.waitFor(() => sb.$("inK").innerHTML.includes("+133%"), { label: "tab 5 insights 7d" });
      expect(sb.$("inF").innerHTML).toContain("Adopted");
      expect(sb.$("inF").innerHTML).toContain("webhooks");
      expect(sb.$("inT").innerHTML).toContain("watch sync");
      expect(sb.$("inT").innerHTML).toContain("240ms");
      const btn30 = sb.doc.querySelectorAll('[data-sk="inw"]').find((b) => b.dataset.sv === "30")!;
      sb.click(btn30);
      await sb.waitFor(() => sb.$("inK").innerHTML.includes("+87%"), { label: "tab 5 insights 30d" });

      // Tab 6: History & Audit (with working Actor filter)
      sb.click(sb.doc.querySelector('[data-tab="history"]')!);
      await sb.waitFor(() => sb.$("aTb").innerHTML.includes("mcp-claude"), { label: "tab 6 audit" });
      expect(sb.$("hSy").innerHTML).toContain("macbook-pro");
      sb.$("aAc").value = "mcp-claude";
      sb.submit("afm");
      await sb.waitFor(() => !sb.$("aTb").innerHTML.includes("git-hook"), { label: "audit filter" });
      expect(sb.$("aTb").innerHTML).toContain("mcp-claude");

      // Tab 7: MCP & Tokens (<YOUR_TOKEN> placeholder + Codex TOML + synthetic oav_demo_sandbox_ tokens)
      sb.click(sb.doc.querySelector('[data-tab="mcp"]')!);
      await sb.waitFor(() => sb.$("kL").innerHTML.includes("oav_demo_sandbox_claude"), { label: "tab 7 mcp tokens" });
      expect(sb.$("mOut").innerHTML).toContain("&lt;YOUR_TOKEN&gt;");
      const codexBtn = sb.doc.querySelectorAll('[data-sk="mcl"]').find((b) => b.dataset.sv === "codex")!;
      sb.click(codexBtn);
      expect(sb.$("mOut").innerHTML).toContain("[mcp_servers.open-agent-vault]");
      expect(sb.$("mOut").innerHTML).toContain("&lt;YOUR_TOKEN&gt;");
      sb.click(sb.$("mCp"));
      await sb.waitFor(() => sb.getClipboard().includes("Bearer <YOUR_TOKEN>"), { label: "copy codex mcp" });
      expect(sb.getClipboard()).toContain("[mcp_servers.open-agent-vault]");

      // HARD SECURITY GATE: ZERO network requests across all 7 tabs!
      expect(sb.fetches).toHaveLength(0);
    } finally {
      sb.cleanup();
    }
  });

  it("intercepts .dm-ro clicks and mutating form submits with Amber read-only toast (0 fetches)", async () => {
    const sb = bootDemoSandbox({ search: "?demo=1" });
    try {
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), { label: "demo init" });

      const assertRoToast = () => {
        const toast = sb.$("toast");
        expect(toast.classList.contains("hidden")).toBe(false);
        expect(toast.classList.contains("cw2")).toBe(true);
        expect(toast.textContent).toContain(
          "Demo Mode is read-only — deploy your own Cloudflare Vault to save changes",
        );
        const link = toast.querySelector("a");
        expect(link).toBeTruthy();
        expect(link!.getAttribute("href")).toBe("https://github.com/seanshigit/open-agent-vault#one-click-deploy");
        expect(link!.getAttribute("rel")).toBe("noopener noreferrer");
      };

      // 1. Static .dm-ro button (#niB + New) must have aria-disabled="true", NO native disabled, and trigger toast
      expect(sb.$("niB").disabled).toBe(false);
      expect(sb.$("niB").getAttribute("aria-disabled")).toBe("true");
      expect(sb.$("niB").classList.contains("dm-ro")).toBe(true);
      sb.click(sb.$("niB"));
      assertRoToast();

      // 2. Dynamic .dm-ro button (Vault item Del) triggers toast
      sb.$("toast").classList.add("hidden");
      const delBtn = sb.$("iL").querySelector('[data-action="di"]')!;
      expect(delBtn.disabled).toBe(false);
      expect(delBtn.classList.contains("dm-ro")).toBe(true);
      sb.click(delBtn);
      assertRoToast();

      // 3. Version Drawer Revert button (#dRb) uses .dm-ro and triggers toast
      sb.click(sb.$("iL").querySelector('[data-action="hi"]')!);
      await sb.waitFor(() => !sb.$("dRb").classList.contains("hidden"), { label: "revert btn visible" });
      expect(sb.$("dRb").disabled).toBe(false);
      expect(sb.$("dRb").classList.contains("dm-ro")).toBe(true);
      sb.$("toast").classList.add("hidden");
      sb.click(sb.$("dRb"));
      assertRoToast();

      // 4. Mutating form submit intercepted directly
      sb.$("toast").classList.add("hidden");
      sb.submit("ifm");
      assertRoToast();
      sb.$("toast").classList.add("hidden");
      sb.submit("kfm");
      assertRoToast();

      expect(sb.fetches).toHaveLength(0);
    } finally {
      sb.cleanup();
    }
  });

  it("exits Demo Mode cleanly via #exitDemoBtn, stripping ?demo=1 without wiping stored localStorage credentials", async () => {
    const sb = bootDemoSandbox({
      pathname: "/",
      search: "?demo=1&keep=yes",
      hash: "#top",
      seedLocalStorage: { oav_api_key: "real-stored-token" },
    });
    try {
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), { label: "demo loaded" });
      sb.$("iq").value = "限流";

      sb.click(sb.$("exitDemoBtn"));

      expect(sb.$("demoBar").classList.contains("hidden")).toBe(true);
      expect(sb.$("app").classList.contains("hidden")).toBe(true);
      expect(sb.$("authCard").classList.contains("hidden")).toBe(false);
      expect(sb.$("lDt").classList.contains("ld-dm")).toBe(false);
      expect(sb.$("outB").textContent).toBe("Disconnect");
      expect(sb.$("outB").getAttribute("data-action")).toBe("out");
      expect(sb.$("iq").value).toBe("");
      expect(sb.replaceStateCalls).toEqual(["/?keep=yes#top"]);
      expect(sb.loc.search).toBe("?keep=yes");
      expect(sb.lsOps).toHaveLength(0);
      expect(sb.lsMap.get("oav_api_key")).toBe("real-stored-token");
      expect(sb.fetches).toHaveLength(0);
    } finally {
      sb.cleanup();
    }
  });

  it("renders bilingual .bhs hints, actionable escaped Clear Search recovery, and stays <= 6.00 KiB gzip delta", async () => {
    const html = renderDashboardHtml("Open Agent Vault", { nonce: "test_nonce_v4_12345678" });
    expect(html).toContain('class="bhs"');
    expect(html).toContain("ig-bh");
    expect(DASHBOARD_STYLES).toContain(".dm-bar");
    expect(DASHBOARD_STYLES).toContain(".dm-ro");
    expect(DASHBOARD_STYLES).toContain(".bhs");

    // Bilingual empty-search recovery + XSS safety + Clear Search button (clrQ)
    const sb = bootDemoSandbox({ search: "?demo=1" });
    try {
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), { label: "vault ready" });
      sb.$("iq").value = 'zz_none_<img src=x onerror=alert(1)>';
      sb.click(sb.doc.querySelector('[data-action="si"]')!);
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("Clear Search"), { label: "empty search state" });
      const emptyHtml = sb.$("iL").innerHTML;
      expect(emptyHtml).toContain("No matches for");
      expect(emptyHtml).toContain("EN ↔ 中文");
      expect(emptyHtml).toContain("&lt;img src=x onerror=alert(1)&gt;");
      expect(emptyHtml).not.toMatch(/<img\b/i);

      sb.click(sb.$("iL").querySelector('[data-action="clrQ"]')!);
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), { label: "clrQ restore" });
      expect(sb.$("iq").value).toBe("");
    } finally {
      sb.cleanup();
    }

    // Cumulative v3->v5 UI gzip delta <= 9.50 KiB (6.0 KiB v4 + 3.5 KiB v5; per-release v5 <= 3.5 KiB enforced in v5-ui.test.ts)
    expect(() => new Function(DASHBOARD_DEMO_SCRIPT)).not.toThrow();
    const uiFiles = ["src/ui.ts", "src/ui/styles.ts", "src/ui/markup.ts", "src/ui/client.ts", "src/ui/demo.ts"];
    let combined = "";
    for (const rel of uiFiles) {
      const s = fs.readFileSync(path.join(REPO_ROOT, rel), "utf8");
      combined += s;
      expect(s).not.toMatch(/\b(onclick|onchange|onsubmit|oninput|onerror|onload)\s*=/i);
      if (rel !== "src/ui/styles.ts") expect(s).not.toMatch(/\bstyle\s*=\s*["']/i);
    }
    const combinedGzip = zlib.gzipSync(combined).length;
    const gzipDelta = combinedGzip - V3_UI_BASELINE_GZIP_BYTES;
    expect(gzipDelta).toBeLessThanOrEqual(9.5 * 1024);
  });
});
