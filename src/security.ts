import type { MiddlewareHandler } from "hono";
import { sha256Hex } from "./auth";
import { VaultInputError } from "./db";

export class VaultPayloadTooLargeError extends Error {
  constructor(msg = "Payload too large") { super(msg); this.name = "VaultPayloadTooLargeError"; }
}

export function safeDecodeURIComponent(raw: string): string {
  try { return decodeURIComponent(raw); } catch { throw new VaultInputError("Invalid URL encoding"); }
}

export function createCspNonce(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function applyNonceToHtml(html: string, nonce: string): string {
  return html
    .replace(/<style(?![^>]*\bnonce=)([^>]*)>/i, `<style nonce="${nonce}"$1>`)
    .replace(/<script(?![^>]*\bnonce=)([^>]*)>/i, `<script nonce="${nonce}"$1>`);
}

export const buildDashboardCsp = (n: string): string =>
  `default-src 'self'; script-src 'nonce-${n}'; style-src 'nonce-${n}'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`;

const BASE_HDRS: ReadonlyArray<readonly [string, string]> = [
  ["X-Content-Type-Options", "nosniff"], ["X-Frame-Options", "DENY"], ["Referrer-Policy", "no-referrer"],
  ["Permissions-Policy", "camera=(), microphone=(), geolocation=()"],
  ["Strict-Transport-Security", "max-age=31536000; includeSubDomains"], ["Cache-Control", "no-store"],
];

export function applySecurityHeaders(h: Headers, opts: { dashboardNonce?: string; isShare?: boolean } = {}): void {
  h.set("Content-Security-Policy", opts.dashboardNonce ? buildDashboardCsp(opts.dashboardNonce) : "default-src 'none'; frame-ancestors 'none'");
  for (const [k, v] of BASE_HDRS) h.set(k, v);
  if (opts.isShare) h.set("X-Robots-Tag", "noindex, nofollow");
}

const originOk = (o: string, raw: string | undefined): boolean => {
  if (!o || !raw) return false;
  for (const p of raw.split(",")) {
    const s = p.trim();
    if (!s || s === "*") continue;
    try { const u = new URL(s); if (/^https?:$/.test(u.protocol) && u.origin === o) return true; } catch { /* ignore */ }
  }
  return false;
}

export function createStrictCorsMiddleware<E extends { Bindings: { CORS_ALLOWED_ORIGINS?: string } }>(): MiddlewareHandler<E> {
  return async (c, next) => {
    const o = c.req.header("Origin")?.trim() ?? "", ok = originOk(o, c.env.CORS_ALLOWED_ORIGINS);
    if (c.req.method === "OPTIONS") {
      const h = new Headers();
      if (ok) {
        h.set("Access-Control-Allow-Origin", o); h.set("Vary", "Origin");
        h.set("Access-Control-Allow-Methods", c.req.path === "/mcp" ? "POST, OPTIONS" : "GET, POST, PUT, PATCH, DELETE, OPTIONS");
        h.set("Access-Control-Allow-Headers", "Authorization, Content-Type"); h.set("Access-Control-Max-Age", "600");
      }
      return new Response(null, { status: 204, headers: h });
    }
    await next();
    if (ok) {
      c.res.headers.set("Access-Control-Allow-Origin", o);
      const v = c.res.headers.get("Vary");
      c.res.headers.set("Vary", v ? `${v}, Origin` : "Origin");
    }
  };
}

export type RateLimitBucket = "auth" | "share";
export interface RateLimiterOptions { windowMs?: number; authMaxFailures?: number; shareMaxFailures?: number; maxBuckets?: number; now?: () => number; }
interface Entry { c: number; ws: number; r: number; l: boolean; }

export const extractClientIp = (req: Request): string =>
  req.headers.get("CF-Connecting-IP")?.trim() || req.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() || "local-unknown";

export function createEdgeRateLimiter(opts: RateLimiterOptions = {}) {
  const win = opts.windowMs ?? 300_000, maxB = opts.maxBuckets ?? 2048, nowFn = opts.now ?? Date.now;
  const lim: Record<RateLimitBucket, number> = { auth: opts.authMaxFailures ?? 10, share: opts.shareMaxFailures ?? 20 };
  const map = new Map<string, Entry>();
  let bw = 0, dw = 0, dr = 0;
  const kf = async (req: Request, b: RateLimitBucket) => { const h = (await sha256Hex(extractClientIp(req))).slice(0, 24); return { key: `${b}:${h}`, h }; };
  const secs = (u: number, now: number) => Math.max(1, Math.ceil((u - now) / 1000));

  return {
    async checkBlocked(req: Request, b: RateLimitBucket) {
      if (!map.size) return null;
      const { key } = await kf(req, b), e = map.get(key);
      if (!e) return null;
      const now = nowFn();
      if (e.r <= now) { map.delete(key); return null; }
      return e.c >= lim[b] ? { retryAfterSeconds: secs(e.r, now) } : null;
    },
    async resetOnSuccess(req: Request, b: RateLimitBucket) { if (map.size) map.delete((await kf(req, b)).key); },
    async recordFailure(req: Request, b: RateLimitBucket, db: D1Database | undefined, schedule?: (p: Promise<unknown>) => void) {
      const now = nowFn();
      if (now - bw >= win) { bw = now; dw = 0; dr = 0; }
      const { key, h } = await kf(req, b);
      let e = map.get(key);
      if (!e || e.r <= now) {
        if (map.size >= maxB) {
          for (const [k, v] of map) if (v.r <= now) map.delete(k);
          while (map.size >= maxB) { const k = map.keys().next().value; if (k === undefined) break; map.delete(k); }
        }
        if (db && dr++ < 200) {
          try {
            const row = await db.prepare("SELECT blocked_until_ms FROM auth_rate_limits WHERE client_key = ?").bind(key).first<{ blocked_until_ms: number }>();
            const u = Number(row?.blocked_until_ms ?? 0);
            if (u > now) { map.set(key, { c: lim[b], ws: now, r: u, l: true }); return { alreadyBlocked: true, retryAfterSeconds: secs(u, now) }; }
          } catch { /* fail-open */ }
        }
        map.set(key, (e = { c: 1, ws: now, r: now + win, l: false }));
      } else { e.c += 1; }

      const retryAfterSeconds = secs(e.r, now);
      if (e.c >= lim[b] && !e.l) {
        e.l = true;
        console.warn(JSON.stringify({ event: "rate_limit_locked", bucket: b, ipHash: h.slice(0, 12), retryAfterSeconds }));
        if (db && dw++ < 10) {
          const iso = new Date(now).toISOString();
          const job = Promise.allSettled([
            db.prepare("INSERT INTO audit_logs (id, actor, action, resource, detail, created_at) VALUES (?, ?, ?, ?, ?, ?)").bind(crypto.randomUUID(), "edge:ratelimit", "auth.rate_limit", b === "auth" ? "/api/*" : "/c/:token", `bucket=${b}`, iso).run(),
            db.prepare("INSERT OR REPLACE INTO auth_rate_limits (client_key, bucket, fail_count, window_start_ms, blocked_until_ms, updated_at) VALUES (?, ?, ?, ?, ?, ?)").bind(key, b, e.c, e.ws, e.r, iso).run(),
          ]);
          if (schedule) schedule(job); else await job;
        }
      }
      return { alreadyBlocked: false, retryAfterSeconds };
    },
  };
}
