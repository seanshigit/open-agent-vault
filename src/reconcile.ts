import { computeGovernanceMeta, type GovernanceStatus, type ReconcileCandidate, type ReconcileReason, type ReconcileRecommendation, type ReconcileResult } from "./db/types";
import { isEncryptedContent } from "./markdown";
import { planHybridSearch, type SearchPlan } from "./search";

export interface ReconcileInput { content: string; title?: string; tags?: string[]; project?: string | null; limit?: number; }
export interface ReconcileSourceCandidate { kind: "memory" | "context"; id: string; slug?: string; title?: string; summary?: string; content: string; tags?: string[]; status: GovernanceStatus; project: string; updatedAt: string; }

const CJK = /[\u4e00-\u9fff]/;
const T2 = /^(?:d1|r2|ci|cd|ui|db|go|ts|js|kv|ai)$/;
const XSTOP = /^(?:into|that|this|are|all|any|via|before|after|only|not|using|switch|instead)$/;
const NEG_RE = /\b(?:never|do\s+not|don'?t|avoid|forbid(?:den)?|disabled?|stop|drop|remove|no\s+longer|without|ban(?:ned)?|disallow)\b|禁止|不要|切勿|不得|禁用|停用|移除|关闭|不再|避免|严禁|废弃/i;
const POS_RE = /\b(?:always|must|enabled?|required?|allowed?|keep|enforce|use|prefer|mandatory)\b|必须|始终|总是|启用|开启|允许|保留|强制|采用|使用|坚持/i;
const OVERRIDE_RE = /\b(?:instead\s+of|replace\s+with|switch\s+to|migrate\s+from|override|supersede|deprecated?|change\s+from|lift|relax)\b|改用|替换为|替代|弃用|覆盖|改为|切换为|取代|不再使用|取消|解除|放开|推翻/i;

const min = Math.min;
const hitN = <T>(a: Set<T>, b: Set<T>) => { let n = 0; for (const x of a) if (b.has(x)) n += 1; return n; };
const cat = (xs: Array<string | undefined>) => xs.filter(Boolean).join(" ").trim();

function scan(full: string, body: string) {
  const cl = new Set<number>(), tok = new Set<string>(), bg = new Set<string>();
  for (let o = 0; o < min(full.length, 600); o += 180) {
    const p = planHybridSearch(full.slice(o, o + 200), 8);
    p.matchedClusterIds.forEach((i) => cl.add(i));
    p.cjkBigrams.forEach((g) => bg.add(g));
    for (const t of p.primaryTerms) {
      if (CJK.test(t) || XSTOP.test(t) || NEG_RE.test(t) || POS_RE.test(t)) continue;
      const c = t.length >= 4 && t.endsWith("s") && !t.endsWith("ss") ? t.slice(0, -1) : t;
      if ((c.length >= 3 || T2.test(c)) && !XSTOP.test(c)) tok.add(c);
    }
  }
  return { b: body.trim().toLowerCase().replace(/\s+/g, " "), cl, tok, bg, neg: NEG_RE.test(full), pos: POS_RE.test(full), ovr: OVERRIDE_RE.test(full) };
}

export function buildReconcileQuery(input: Pick<ReconcileInput, "content" | "title" | "tags">, maxLike = 8): SearchPlan {
  const full = cat([input.title, input.content, ...(input.tags ?? [])]);
  const q = [...scan(full, input.content).tok, ...(full.match(/[\u4e00-\u9fff]+/g) ?? [])].join(" ").slice(0, 200) || full;
  return { ...planHybridSearch(q, maxLike), preferLike: true };
}

export function evaluateReconcileCandidates(input: ReconcileInput, candidates: readonly ReconcileSourceCandidate[]): ReconcileResult {
  const lim = min(10, Math.max(1, Math.trunc(input.limit ?? 3))), curP = (input.project ?? "").trim();
  const a = scan(cat([input.title, input.content, ...(input.tags ?? [])]), input.content);
  const rows: Array<{ c: ReconcileCandidate; flip: boolean; ts: string; k: string }> = [];

  for (const r of candidates) {
    if (r.status === "outdated" || r.status === "archived" || isEncryptedContent(r.content)) continue;
    const p = (r.project ?? "").trim();
    if (curP && p && p !== curP) continue;
    const b = scan(cat([r.title, r.summary, r.content, ...(r.tags ?? [])]), r.content);
    const ex = a.b.length >= 16 && b.b.length >= 16 && (b.b.includes(a.b) || a.b.includes(b.b));
    const sc = min(100, (ex ? 95 : 0) + min(50, hitN(a.cl, b.cl) * 22) + min(40, hitN(a.tok, b.tok) * 15) + min(20, hitN(a.bg, b.bg) * 8));
    if (sc < 35) continue;
    const flip = a.neg !== b.neg && (a.neg || a.pos) && (b.neg || b.pos);
    const cand: ReconcileCandidate = {
      kind: r.kind, id: r.id,
      snippet: (r.content || r.summary || r.title || "").replace(/\s+/g, " ").trim().slice(0, 220),
      status: r.status, project: p, score: sc, conflictCue: flip || a.ovr,
      ...computeGovernanceMeta(r.status, p, curP || null),
    };
    if (r.slug) cand.slug = r.slug;
    if (r.title) cand.title = r.title;
    rows.push({ flip, ts: r.updatedAt, k: `${r.kind}:${r.slug ?? r.id}`, c: cand });
  }

  rows.sort((x, y) => y.c.score - x.c.score || (x.c.status === "active" ? 0 : 1) - (y.c.status === "active" ? 0 : 1) || y.ts.localeCompare(x.ts) || x.k.localeCompare(y.k));
  const candidatesOut = rows.slice(0, lim).map((x) => x.c);
  let recommendation: ReconcileRecommendation = "create_new", reason: ReconcileReason = candidatesOut.length ? "related_context" : "no_overlap";
  if (rows.some((x) => x.c.conflictCue)) { recommendation = "review_conflict"; reason = rows.some((x) => x.flip) ? "conflicting_directive" : "supersede_cue"; }
  else if (rows.filter((x) => x.c.status === "active" && x.c.score >= 45).length >= 2) { recommendation = "review_conflict"; reason = "multiple_active_overlaps"; }
  else if (candidatesOut[0] && candidatesOut[0].score >= 40) { recommendation = "update_existing"; reason = "high_overlap"; }
  return { recommendation, reason, candidates: candidatesOut };
}
