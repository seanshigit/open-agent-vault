import { webcrypto } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import zlib from "node:zlib";
import { describe, expect, it } from "vitest";
import { renderDashboardHtml } from "../src/ui";
import { DASHBOARD_CLIENT_SCRIPT } from "../src/ui/client";
import { DASHBOARD_DEMO_SCRIPT } from "../src/ui/demo";
import { renderDashboardMarkup } from "../src/ui/markup";
import { DASHBOARD_STYLES } from "../src/ui/styles";

const REPO_ROOT = path.resolve(__dirname, "..");
const V4_UI_BASELINE_GZIP_BYTES = 28_629; // Measured v4 baseline across all 5 src/ui* files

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
    if (this.tagName === "SELECT" && !this.value) {
      const opt = this.children.find((c) => c.tagName === "OPTION");
      if (opt) this.value = opt.value;
    }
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
            if (frame.el.tagName === "SELECT" && !frame.el.value) {
              const firstOpt = frame.el.children.find((c) => c.tagName === "OPTION");
              if (firstOpt) frame.el.value = firstOpt.value;
            }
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

interface MockFetchRes {
  status?: number;
  body?: unknown;
}

function bootV5Sandbox(opts: {
  search?: string;
  fetchHandler?: (url: string, init: { method: string; body?: string }) => Promise<MockFetchRes> | MockFetchRes;
} = {}) {
  const doc = new MiniDocument(renderDashboardMarkup("Open Agent Vault"));
  const fetches: Array<{ url: string; method: string; body?: string }> = [];
  const lsMap = new Map<string, string>();
  const ssMap = new Map<string, string>();
  const loc = { origin: "https://vault.test", pathname: "/", search: opts.search ?? "", hash: "" };
  const makeStorage = (map: Map<string, string>) => ({
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => void map.set(k, String(v)),
    removeItem: (k: string) => void map.delete(k),
  });
  const mockFetch = async (url: string, init: RequestInit = {}) => {
    const method = (init.method || "GET").toUpperCase();
    const bodyStr = typeof init.body === "string" ? init.body : undefined;
    fetches.push({ url, method, body: bodyStr });
    const res = opts.fetchHandler
      ? await opts.fetchHandler(url, { method, body: bodyStr })
      : { status: 500, body: { error: "Unexpected network call" } };
    const status = res.status ?? 200;
    const textPayload = typeof res.body === "string" ? res.body : JSON.stringify(res.body ?? {});
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: { get: () => null },
      text: async () => textPayload,
    };
  };
  const timers: Array<ReturnType<typeof setTimeout>> = [];
  const sandbox: Record<string, unknown> = {
    document: doc,
    localStorage: makeStorage(lsMap),
    sessionStorage: makeStorage(ssMap),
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
        const qIdx = nextUrl.indexOf("?");
        loc.pathname = qIdx >= 0 ? nextUrl.slice(0, qIdx) : nextUrl;
        loc.search = qIdx >= 0 ? nextUrl.slice(qIdx) : "";
      },
    },
    innerWidth: 1280,
    scrollTo: () => {},
    navigator: { clipboard: { writeText: async () => {} } },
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

  const waitFor = async (predicate: () => boolean, label = "condition", timeoutMs = 3000) => {
    const deadline = Date.now() + timeoutMs;
    while (!predicate()) {
      if (Date.now() >= deadline) throw new Error(`waitFor timed out: ${label}`);
      await new Promise((r) => setTimeout(r, 5));
    }
  };

  return {
    doc,
    fetches,
    waitFor,
    cleanup: () => timers.forEach(clearTimeout),
    $: (id: string) => {
      const el = doc.getElementById(id);
      if (!el) throw new Error(`Element #${id} not found`);
      return el;
    },
    click: (el: MiniEl) => doc.dispatch("click", { target: el }),
    submit: (formId: string) => doc.dispatch("submit", { target: doc.getElementById(formId)! }),
    async connectWith(token: string) {
      doc.getElementById("tkI")!.value = token;
      doc.dispatch("submit", { target: doc.getElementById("af")! });
      await waitFor(() => !doc.getElementById("app")!.classList.contains("hidden"), "app visible");
    },
  };
}

describe("v5 Web Console: Memory Governance UX, Feedback Loop, Insights Card & Demo Parity", () => {
  it("enforces DOM IDs, zero single/double-quoted inline styles, zero emojis, clean JS parse, and <= 3.5 KiB v5 gzip delta", () => {
    const html = renderDashboardHtml("Open Agent Vault", { nonce: "test_nonce_v5_12345678" });
    for (const id of ["mPj2", "mSt", "cSt", "inGA", "inG", "mPj"]) {
      expect(html).toContain(`id="${id}"`);
    }
    expect(html).toContain('data-sk="mst"');
    expect(html).toContain('data-sk="cst"');
    for (const cls of [".st-o", ".sf", ".sf-a", ".fb-r", ".fb-u", ".gv", ".gvc", ".gvn", ".gv-o", ".gv-p", ".gv-d"]) {
      expect(DASHBOARD_STYLES).toContain(cls);
    }

    // Strict static security checks across all 5 src/ui* files (incl. single-quoted style='')
    expect(() => new Function(DASHBOARD_DEMO_SCRIPT)).not.toThrow();
    expect(() => new Function(DASHBOARD_CLIENT_SCRIPT)).not.toThrow();
    const uiFiles = ["src/ui.ts", "src/ui/styles.ts", "src/ui/markup.ts", "src/ui/client.ts", "src/ui/demo.ts"];
    let combined = "";
    for (const rel of uiFiles) {
      const s = fs.readFileSync(path.join(REPO_ROOT, rel), "utf8");
      combined += s;
      expect(s).not.toMatch(/\b(onclick|onchange|onsubmit|oninput|onerror|onload)\s*=/i);
      expect(s).not.toMatch(/\bjavascript:/i);
      expect(s).not.toMatch(/\beval\s*\(|\bnew\s+Function\s*\(/);
      if (rel !== "src/ui/styles.ts") {
        expect(s).not.toMatch(/\bstyle\s*=\s*["']/i);
      }
      if (rel === "src/ui/markup.ts" || rel === "src/ui/client.ts") {
        expect(s).not.toMatch(/[\u{1F300}-\u{1FAFF}\u{2600}-\u{26FF}\u{2700}-\u{27BF}]/u);
      }
    }
    expect(html).not.toMatch(/\bstyle\s*=\s*["']/i);

    const v5CombinedGzip = zlib.gzipSync(combined).length;
    const v5GzipDelta = v5CombinedGzip - V4_UI_BASELINE_GZIP_BYTES;
    expect(v5GzipDelta).toBeLessThanOrEqual(3.5 * 1024);
  });

  it("renders status pills, safety micro-tags, status filters, quick-add #mPj2/#mSt, and dispatches POST /api/feedback (and hides write buttons for read-only)", async () => {
    const fbBodies: Array<Record<string, unknown>> = [];
    const memPosts: Array<Record<string, unknown>> = [];
    const ctxPuts: Array<Record<string, unknown>> = [];

    const memories = [
      {
        id: "m1",
        category: "habit",
        content: "Active rule",
        sourceAgent: "codex",
        status: "active",
        projectSlug: "alpha",
        useCount: 3,
        rejectCount: 0,
        referenceOnly: false,
        analogyOnly: false,
      },
      {
        id: "m2",
        category: "decision",
        content: "Pending auto-capture",
        sourceAgent: "claude",
        status: "pending_verification",
        projectSlug: "alpha",
        useCount: 0,
        rejectCount: 0,
        referenceOnly: true,
        analogyOnly: false,
      },
      {
        id: "m3",
        category: "decision",
        content: "Cross-project analogy",
        sourceAgent: "codex",
        status: "active",
        projectSlug: "other-repo",
        useCount: 1,
        rejectCount: 0,
        referenceOnly: true,
        analogyOnly: true,
      },
      {
        id: "m4",
        category: "habit",
        content: "Legacy outdated note",
        sourceAgent: "web",
        status: "outdated",
        projectSlug: "alpha",
        useCount: 1,
        rejectCount: 2,
        referenceOnly: true,
        analogyOnly: false,
      },
    ];
    const contexts = [
      {
        slug: "ctx-pending",
        title: "Pending Runbook",
        project: "alpha",
        summary: "Needs human verify",
        preview: "Step 1",
        content: "Step 1",
        version: 1,
        shared: false,
        status: "pending_verification",
        useCount: 0,
        rejectCount: 0,
        referenceOnly: true,
        analogyOnly: false,
      },
      {
        slug: "ctx-old",
        title: "Archived Spec",
        project: "alpha",
        summary: "Superseded",
        preview: "Old",
        content: "Old",
        version: 2,
        shared: false,
        status: "outdated",
        useCount: 2,
        rejectCount: 3,
        referenceOnly: true,
        analogyOnly: false,
      },
    ];

    const sb = bootV5Sandbox({
      fetchHandler: (url, init) => {
        if (url === "/api/summary") {
          return {
            body: {
              counts: { skills: 0, rules: 0, knowledge: 0, projects: 0, contexts: 2, memories: 4, tasks: 0 },
              recentSyncs: [],
              principal: { actor: "master", scopes: ["admin"], isAdmin: true },
            },
          };
        }
        if (url.startsWith("/api/items?")) return { body: { items: [] } };
        if (url === "/api/memories" && init.method === "POST") {
          memPosts.push(JSON.parse(init.body || "{}"));
          return { status: 201, body: { memory: { id: "m-new" } } };
        }
        if (url.startsWith("/api/memories?")) {
          const sp = new URLSearchParams(url.slice(url.indexOf("?") + 1));
          const st = sp.get("status");
          const ia = sp.get("includeInactive") === "1";
          const filtered = st
            ? memories.filter((m) => m.status === st)
            : ia
              ? memories
              : memories.filter((m) => m.status === "active" || m.status === "pending_verification");
          return { body: { memories: filtered } };
        }
        if (url.startsWith("/api/tasks")) return { body: { tasks: [] } };
        if (url === "/api/feedback" && init.method === "POST") {
          const parsed = JSON.parse(init.body || "{}");
          fbBodies.push(parsed);
          return { body: { ok: true, ...parsed } };
        }
        if (url.startsWith("/api/contexts/ctx-pending") && init.method === "GET") {
          return { body: { context: contexts[0] } };
        }
        if (url.startsWith("/api/contexts/") && init.method === "PUT") {
          ctxPuts.push(JSON.parse(init.body || "{}"));
          return { body: { context: { slug: "ctx-pending" } } };
        }
        if (url.startsWith("/api/contexts")) {
          const qi = url.indexOf("?");
          const sp = new URLSearchParams(qi >= 0 ? url.slice(qi + 1) : "");
          const st = sp.get("status");
          const ia = sp.get("includeInactive") === "1";
          const filtered = st
            ? contexts.filter((c) => c.status === st)
            : ia
              ? contexts
              : contexts.filter((c) => c.status === "active" || c.status === "pending_verification");
          return { body: { contexts: filtered } };
        }
        return { body: {} };
      },
    });

    try {
      await sb.connectWith("master-key");

      // Tab 4: Memories status pills, safety micro-tags, quick-add (#mPj2/#mSt) & feedback
      sb.click(sb.doc.querySelector('[data-tab="work"]')!);
      await sb.waitFor(() => sb.$("mL").innerHTML.includes("Pending auto-capture"), "memories load");
      const mHtml = sb.$("mL").innerHTML;
      expect(mHtml).toContain("Active rule");
      expect(mHtml).toContain("pending");
      expect(mHtml).toContain("reference_only");
      expect(mHtml).toContain("analogy_only");
      expect(mHtml).not.toContain("Legacy outdated note");

      // Filter to Outdated -> reveals .st-o strikethrough body
      const mOutBtn = sb.doc.querySelectorAll('[data-sk="mst"]').find((b) => b.dataset.sv === "outdated")!;
      sb.click(mOutBtn);
      await sb.waitFor(() => sb.$("mL").innerHTML.includes("Legacy outdated note"), "outdated filter");
      expect(sb.$("mL").innerHTML).toContain('class="st-o"');
      expect(sb.fetches.some((f) => f.url.includes("/api/memories?") && f.url.includes("status=outdated"))).toBe(true);

      // Filter to All -> passes includeInactive=1 and clicks Verify / Used / Stale
      const mAllBtn = sb.doc.querySelectorAll('[data-sk="mst"]').find((b) => b.dataset.sv === "all")!;
      sb.click(mAllBtn);
      await sb.waitFor(() => sb.$("mL").innerHTML.includes("Pending auto-capture"), "all memories");
      expect(sb.fetches.some((f) => f.url.includes("includeInactive=1"))).toBe(true);

      const verifyBtn = sb.$("mL").querySelectorAll('[data-action="fb"]').find((b) => b.dataset.fv === "1")!;
      sb.click(verifyBtn);
      await sb.waitFor(() => fbBodies.length === 1, "verify feedback");
      expect(fbBodies[0]).toEqual({ kind: "memory", id: "m2", outcome: "used", verify: true });

      const staleBtn = sb.$("mL").querySelectorAll('[data-action="fb"]').find((b) => b.dataset.fo === "outdated")!;
      sb.click(staleBtn);
      await sb.waitFor(() => fbBodies.length === 2, "stale feedback");
      expect(fbBodies[1]).toEqual({ kind: "memory", id: "m1", outcome: "outdated" });

      // Quick-add memory sends #mPj2 and #mSt
      sb.$("mPj2").value = "demo-proj";
      sb.$("mSt").value = "pending_verification";
      sb.$("mct").value = "New governed memory";
      sb.submit("mfm");
      await sb.waitFor(() => memPosts.length === 1, "memory post");
      expect(memPosts[0]).toMatchObject({
        projectSlug: "demo-proj",
        status: "pending_verification",
        content: "New governed memory",
      });

      // Tab 3: Contexts status filter, editor #cSt, and feedback
      sb.click(sb.doc.querySelector('[data-tab="contexts"]')!);
      await sb.waitFor(() => sb.$("cL").innerHTML.includes("Pending Runbook"), "contexts load");
      expect(sb.$("cL").innerHTML).toContain("reference_only");
      expect(sb.$("cL").innerHTML).not.toContain("Archived Spec");

      const ctxVerifyBtn = sb.$("cL").querySelectorAll('[data-action="fb"]').find((b) => b.dataset.fv === "1")!;
      sb.click(ctxVerifyBtn);
      await sb.waitFor(() => fbBodies.length === 3, "context verify feedback");
      expect(fbBodies[2]).toEqual({ kind: "context", id: "ctx-pending", outcome: "used", verify: true });

      // Edit context populates #cSt and submits status on PUT
      sb.click(sb.$("cL").querySelector('[data-action="ec"]')!);
      await sb.waitFor(() => sb.$("cSt").value === "pending_verification", "context edit cSt");
      sb.$("cSt").value = "active";
      sb.submit("cfm");
      await sb.waitFor(() => ctxPuts.length === 1, "context put");
      expect(ctxPuts[0]).toMatchObject({ status: "active" });
    } finally {
      sb.cleanup();
    }

    // Scoped Read-Only token hides feedback write actions (0 POST /api/feedback / 0 403s)
    const ro = bootV5Sandbox({
      fetchHandler: (url) => {
        if (url === "/api/summary") {
          return {
            body: {
              counts: { skills: 0, rules: 0, knowledge: 0, projects: 0, contexts: 1, memories: 1, tasks: 0 },
              recentSyncs: [],
              principal: { actor: "ro-viewer", scopes: ["read"], isAdmin: false },
            },
          };
        }
        if (url.startsWith("/api/memories")) return { body: { memories: [memories[1]] } };
        if (url.startsWith("/api/contexts")) return { body: { contexts: [contexts[0]] } };
        return { body: { items: [], tasks: [] } };
      },
    });
    try {
      await ro.connectWith("oav_ro_token");
      ro.click(ro.doc.querySelector('[data-tab="work"]')!);
      await ro.waitFor(() => ro.$("mL").innerHTML.includes("Pending auto-capture"), "ro memories");
      expect(ro.$("mL").querySelectorAll('[data-action="fb"]')).toHaveLength(0);
      ro.click(ro.doc.querySelector('[data-tab="contexts"]')!);
      await ro.waitFor(() => ro.$("cL").innerHTML.includes("Pending Runbook"), "ro contexts");
      expect(ro.$("cL").querySelectorAll('[data-action="fb"]')).toHaveLength(0);
      expect(ro.fetches.some((f) => f.url.includes("/api/feedback"))).toBe(false);
    } finally {
      ro.cleanup();
    }
  });

  it("renders Insights Memory Governance card (#inGA/#inG) including graceful em-dash when adoptionRate === null", async () => {
    let govPayload: unknown = {
      memoriesByStatus: { active: 3, pending_verification: 2, outdated: 1, archived: 1 },
      contextsByStatus: { active: 2, pending_verification: 0, outdated: 1, archived: 0 },
      feedback: { totalUsed: 0, totalRejected: 0, adoptionRate: null },
    };

    const sb = bootV5Sandbox({
      fetchHandler: (url) => {
        if (url === "/api/summary") {
          return {
            body: {
              counts: { skills: 0, rules: 0, knowledge: 0, projects: 0, contexts: 3, memories: 7, tasks: 0 },
              recentSyncs: [],
              principal: { actor: "master", scopes: ["admin"], isAdmin: true },
            },
          };
        }
        if (url.startsWith("/api/insights")) {
          return {
            body: {
              windowDays: 7,
              generatedAt: "2026-04-12T10:00:00Z",
              trends: {},
              adoptionFunnel: [],
              frictions: [],
              telemetry: { hasData: false, totalRuns: 0, commands: [] },
              governance: govPayload,
            },
          };
        }
        return { body: { items: [] } };
      },
    });

    try {
      await sb.connectWith("master-key");
      sb.click(sb.doc.querySelector('[data-tab="insights"]')!);
      await sb.waitFor(() => sb.$("inG").innerHTML.includes("No feedback yet"), "insights null adoption");
      expect(sb.$("inGA").textContent).toBe("Adoption: —");
      expect(sb.$("inG").innerHTML).toContain("3m · 2c");
      expect(sb.$("inG").innerHTML).not.toContain("NaN");

      // Switch to populated adoptionRate >= 50 -> emerald .co pill & .mto bar
      govPayload = {
        memoriesByStatus: { active: 5, pending_verification: 1, outdated: 0, archived: 0 },
        contextsByStatus: { active: 2, pending_verification: 0, outdated: 0, archived: 0 },
        feedback: { totalUsed: 12, totalRejected: 2, adoptionRate: 85.7 },
      };
      sb.click(sb.doc.querySelector('[data-action="rIn"]')!);
      await sb.waitFor(() => sb.$("inGA").textContent === "Adoption: 85.7%", "insights populated adoption");
      expect(sb.$("inGA").classList.contains("co")).toBe(true);
      expect(sb.$("inG").innerHTML).toContain("12 used · 2 rejected");
      expect(sb.$("inG").innerHTML).toContain('class="mt mto"');
    } finally {
      sb.cleanup();
    }
  });

  it("delivers full v5 Governance parity in Demo Mode (0 fetches, .dm-ro interception, clrSt, Insights governance, and Xd() filter reset)", async () => {
    const sb = bootV5Sandbox({ search: "?demo=1" });
    try {
      await sb.waitFor(() => sb.$("iL").innerHTML.includes("codex/AGENTS.md"), "demo boot");

      // Tab 4: Default hides outdated mem-demo-4; shows analogy_only (mem-demo-2) & pending Verify (mem-demo-3)
      sb.click(sb.doc.querySelector('[data-tab="work"]')!);
      await sb.waitFor(() => sb.$("mL").innerHTML.includes("Codex Stop hook"), "demo memories default");
      expect(sb.$("mL").innerHTML).toContain("analogy_only");
      expect(sb.$("mL").innerHTML).toContain("reference_only");
      expect(sb.$("mL").innerHTML).not.toContain("legacy fixed flush(20)");

      // Demo feedback buttons carry .dm-ro + aria-disabled="true" (NO native disabled) -> Amber toast
      const demoVerify = sb.$("mL").querySelectorAll('[data-action="fb"]').find((b) => b.dataset.fv === "1")!;
      expect(demoVerify.disabled).toBe(false);
      expect(demoVerify.getAttribute("aria-disabled")).toBe("true");
      expect(demoVerify.classList.contains("dm-ro")).toBe(true);
      sb.click(demoVerify);
      expect(sb.$("toast").classList.contains("cw2")).toBe(true);
      expect(sb.$("toast").textContent).toContain("Demo Mode is read-only");

      // Switch Memories filter to Outdated -> reveals mem-demo-4 with .st-o
      const demoOutBtn = sb.doc.querySelectorAll('[data-sk="mst"]').find((b) => b.dataset.sv === "outdated")!;
      sb.click(demoOutBtn);
      await sb.waitFor(() => sb.$("mL").innerHTML.includes("legacy fixed flush(20)"), "demo outdated");
      expect(sb.$("mL").innerHTML).toContain('class="st-o"');

      // Tab 3: Contexts Outdated filter -> empty recovery + clrSt Show All restores both contexts
      sb.click(sb.doc.querySelector('[data-tab="contexts"]')!);
      await sb.waitFor(() => sb.$("cL").innerHTML.includes("prod-rollback-runbook"), "demo contexts");
      expect(sb.$("cL").innerHTML).toContain("pending");
      const ctxOutBtn = sb.doc.querySelectorAll('[data-sk="cst"]').find((b) => b.dataset.sv === "outdated")!;
      sb.click(ctxOutBtn);
      await sb.waitFor(() => sb.$("cL").innerHTML.includes("Show All"), "demo ctx empty status");
      sb.click(sb.$("cL").querySelector('[data-action="clrSt"]')!);
      await sb.waitFor(() => sb.$("cL").innerHTML.includes("v4-architecture-handoff"), "demo ctx clrSt");

      // Tab 5: Insights Governance Card (7d -> 30d) + STALE_MEMORIES friction
      sb.click(sb.doc.querySelector('[data-tab="insights"]')!);
      await sb.waitFor(() => sb.$("inGA").textContent === "Adoption: 85.7%", "demo insights 7d gov");
      expect(sb.$("inFr").innerHTML).toContain("STALE_MEMORIES");
      const btn30 = sb.doc.querySelectorAll('[data-sk="inw"]').find((b) => b.dataset.sv === "30")!;
      sb.click(btn30);
      await sb.waitFor(() => sb.$("inGA").textContent === "Adoption: 87.2%", "demo insights 30d gov");

      // Xd() exitDemo resets mst, cst, inw segmented pills + #mPj2/#mSt/#cSt cleanly
      sb.$("mPj2").value = "leftover";
      sb.$("mSt").value = "pending_verification";
      sb.$("cSt").value = "outdated";
      sb.click(sb.$("exitDemoBtn"));

      expect(sb.$("mPj2").value).toBe("");
      expect(sb.$("mSt").value).toBe("active");
      expect(sb.$("cSt").value).toBe("active");
      expect(sb.doc.querySelectorAll('[data-sk="mst"]').find((b) => b.classList.contains("on"))?.dataset.sv).toBe("");
      expect(sb.doc.querySelectorAll('[data-sk="cst"]').find((b) => b.classList.contains("on"))?.dataset.sv).toBe("");
      expect(sb.doc.querySelectorAll('[data-sk="inw"]').find((b) => b.classList.contains("on"))?.dataset.sv).toBe("7");
      expect(sb.fetches).toHaveLength(0);
    } finally {
      sb.cleanup();
    }
  });
});
