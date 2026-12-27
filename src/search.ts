import type { VaultEnv } from "./db/types";

const CJK = /[\u4e00-\u9fff]/;
const CJK_RUN = /[\u4e00-\u9fff]+/g;
const STOP = new Set("a an to of in on is it or as at by be for the and with from".split(" "));
const enc = new TextEncoder();
const MAX_LIKE_INNER = 48;

export const CONCEPT_CLUSTER_STRINGS: readonly string[] = `rate limit|brute force|throttle|cooldown|限流|防爆破|冷却
rollback|revert|undo|restore|recovery|回滚|上线回滚|撤销|回退|恢复
release|deploy|production|prod|上线|发布|部署
secret|credential|api key|leak|scanner|密钥|凭证|泄露
redact|redaction|mask|脱敏|遮罩|拦截
conflict|resolve|diff|冲突|差异|对比
merge|3-way|three-way|合并|三方合并
e2ee|end to end|encrypt|encryption|cipher|aes-gcm|pbkdf2|端到端|加密|密文
capture|auto-capture|捕获|自动捕获|沉淀
session|transcript|jsonl|会话|对话
token|bearer|auth|令牌|认证|鉴权
scope|permission|rbac|access|权限|作用域|隔离
database|db|d1|sqlite|schema|数据库|表结构
migration|migrate|迁移|变更
index|fts5|索引|全文索引
watch|daemon|监听|守护进程
sync|push|pull|incremental|同步|增量|推送|拉取
latency|fastpath|perf|optimize|延迟|耗时|性能|优化
rule|compile|adapter|agents.md|规则|编译
drift|mismatch|漂移|偏差
readonly|read-only|0444|只读|不可写
mirror|icloud|drive|backup|镜像|网盘|备份
local|disk|directory|本地|目录
symlink|traversal|软链|软链接|路径穿越
proxy|http_proxy|scutil|代理
network|http|fetch|网络|连通
timeout|retry|transient|超时|重试
version|snapshot|history|版本|快照
bilingual|cross-lingual|跨语言|双语
search|recall|semantic|hybrid|bm25|rerank|搜索|检索|召回|语义
git|commit|post-commit|post commit|branch|repo|提交|提交后|分支
hook|trigger|webhook|钩子|触发器
insight|metric|telemetry|trend|wow|数据|洞察|指标|遥测|趋势
funnel|adoption|漏斗|采纳|转化
security|audit|csp|xss|安全|审计
error|failure|bug|doctor|错误|异常|排障|诊断
test|vitest|e2e|测试|单测
ci|workflow|build|工作流|构建
mcp|claude|codex|cursor|客户端|协议
storage|r2|bucket|cache|存储|缓存
worker|cloudflare|edge|wrangler|边缘|云函数
memory|knowledge|context|记忆|知识|上下文
task|todo|issue|任务|待办
project|codebase|file|symbol|项目|代码库|符号
config|setting|env|配置|环境变量
upgrade|update|install|cli|升级|安装`.split("\n");

interface Cluster { cjk: string[]; ph: string[]; w: string[]; en: string[]; }
export interface SearchPlan { raw: string; normalized: string; hasCjk: boolean; primaryTerms: string[]; cjkBigrams: string[]; matchedClusterIds: number[]; ftsQuery: string; preferLike: boolean; likeTerms: string[]; }
export interface HybridDoc<T> { item: T; primary: string; mid: string; body: string; updatedAt: string; stableKey: string; ftsRankIndex?: number; }
export interface ScoredHybridItem<T> { item: T; score: number; text: string; updatedAt: string; stableKey: string; }

const pad = (s: string) => ` ${s.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim()} `;
const toks = (s: string) => s.replace(/([a-z0-9])([A-Z])/g, "$1 $2").replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2").toLowerCase().match(/[a-z0-9]+/g) ?? [];
const wSet = (ts: readonly string[]) => {
  const s = new Set<string>();
  for (const t of ts) {
    s.add(t);
    const n = t.length;
    if (n >= 5) {
      if (t.endsWith("ies")) s.add(`${t.slice(0, -3)}y`);
      else if (t.endsWith("es")) s.add(t.slice(0, -2));
      if (t.endsWith("ing")) { s.add(t.slice(0, -3)); s.add(`${t.slice(0, -3)}e`); }
      else if (t.endsWith("ed")) { s.add(t.slice(0, -2)); s.add(t.slice(0, -1)); }
    }
    if (n >= 4 && t.endsWith("s") && !t.endsWith("ss")) s.add(t.slice(0, -1));
  }
  return s;
};
const prep = (s: string): [string, Set<string>] => [s.toLowerCase(), wSet(toks(s))];

const CLUSTERS: readonly Cluster[] = CONCEPT_CLUSTER_STRINGS.map((row) => {
  const cjk: string[] = [], ph: string[] = [], w: string[] = [], en: string[] = [];
  for (const t of row.split("|")) {
    if (CJK.test(t)) cjk.push(t);
    else if (t) {
      en.push(t);
      const n = t.replace(/[^a-z0-9]+/g, " ").trim();
      (n.includes(" ") ? ph : w).push(n);
    }
  }
  return { cjk, ph, w, en };
});

export const hybridCandidateLimit = (n: number) => Math.min(Math.max(n * 3, 60), 200);
export const escapeLikeTerm = (t: string): string => {
  let out = "", used = 0;
  for (const ch of t) {
    const e = ch === "%" || ch === "_" || ch === "\\" ? `\\${ch}` : ch;
    const b = enc.encode(e).byteLength;
    if (used + b > MAX_LIKE_INNER) break;
    out += e;
    used += b;
  }
  return out;
};
export const toLikePattern = (t: string): string => `%${escapeLikeTerm(t.trim())}%`;
const fitsLike = (s: string) => enc.encode(s.replace(/([%_\\])/g, "\\$1")).byteLength <= MAX_LIKE_INNER;

const hitC = (c: Cluster, low: string, p: string, w: Set<string>, sk?: Set<string>) =>
  c.cjk.some((t) => !sk?.has(t) && low.includes(t)) ||
  c.ph.some((x) => !sk?.has(x) && p.includes(` ${x} `)) ||
  c.w.some((x) => !sk?.has(x) && w.has(x));

const uniq = (xs: readonly string[], max: number) => {
  const o: string[] = [], seen = new Set<string>();
  for (const x of xs) {
    const t = x.trim(), k = t.toLowerCase();
    if (t && !seen.has(k)) { seen.add(k); o.push(t); if (o.length >= max) break; }
  }
  return o;
};

export function planHybridSearch(rawQuery: string, maxLike = 8): SearchPlan {
  const raw = rawQuery.trim().slice(0, 200), normalized = raw.toLowerCase(), hasCjk = CJK.test(raw);
  const cap = Math.min(Math.max(maxLike, 1), 8), ascii = toks(raw), runs = raw.match(CJK_RUN) ?? [];
  const f = ascii.filter((t) => !STOP.has(t));
  const primaryTerms = uniq([...(f.length || runs.length ? f : ascii), ...runs], 32);
  const cjkBigrams = uniq(runs.flatMap((r) => Array.from({ length: Math.max(0, r.length - 1) }, (_, i) => r.slice(i, i + 2))), 8);
  const qW = wSet(ascii), qP = pad(raw), matchedClusterIds: number[] = [];
  CLUSTERS.forEach((c, i) => { if (hitC(c, normalized, qP, qW)) matchedClusterIds.push(i); });
  const ftsQuery = uniq(raw.match(/[A-Za-z0-9_\u4e00-\u9fff]+/g) ?? [], 12).map((t) => `"${t}"`).join(" OR ");
  const rr = (ls: string[][]) => {
    const o: string[] = [];
    for (let i = 0; o.length < cap * 2; i += 1) {
      const sz = o.length;
      for (const l of ls) if (i < l.length) o.push(l[i]!);
      if (o.length === sz) break;
    }
    return o;
  };
  const enL = matchedClusterIds.map((i) => CLUSTERS[i]!.en), cnL = matchedClusterIds.map((i) => CLUSTERS[i]!.cjk);
  const cands = matchedClusterIds.length
    ? hasCjk
      ? [raw, ...rr([rr(enL), [...rr(cnL.map((l) => l.filter((t) => normalized.includes(t) && t !== normalized))), ...primaryTerms, ...cjkBigrams]]), ...rr(cnL)]
      : [raw, ...rr([rr(cnL), primaryTerms]), ...rr(enL)]
    : [raw, ...primaryTerms, ...cjkBigrams];
  const likeTerms = uniq(cands.filter(fitsLike), cap);
  if (!likeTerms.length && raw) likeTerms.push(raw);
  return { raw, normalized, hasCjk, primaryTerms, cjkBigrams, matchedClusterIds, ftsQuery, preferLike: hasCjk || matchedClusterIds.length > 0 || !ftsQuery, likeTerms };
}

export function buildMultiTermLikeClause(cols: readonly string[], terms: readonly string[]) {
  if (!terms.length) return { sql: "1=0", binds: [] as string[] };
  const binds: string[] = [];
  const g = terms.map((t) => {
    const p = toLikePattern(t);
    cols.forEach(() => binds.push(p));
    return `(${cols.map((c) => `${c} LIKE ? ESCAPE '\\'`).join(" OR ")})`;
  });
  return { sql: g.length === 1 ? g[0]! : `(${g.join(" OR ")})`, binds };
}

const hitT = (t: string, low: string, w: Set<string>) => CJK.test(t) ? low.includes(t) : w.has(t) || (t.length >= 4 && low.includes(t));
const cmp = <T>(a: ScoredHybridItem<T>, b: ScoredHybridItem<T>) => b.score - a.score || b.updatedAt.localeCompare(a.updatedAt) || a.stableKey.localeCompare(b.stableKey);

export function rankHybridCandidates<T>(plan: SearchPlan, docs: readonly HybridDoc<T>[]): ScoredHybridItem<T>[] {
  const norm = plan.normalized;
  if (!norm) return [];
  const minBg = plan.cjkBigrams.length === 1 ? 1 : 2, skip = wSet(plan.primaryTerms), out: ScoredHybridItem<T>[] = [];
  for (const d of docs) {
    const [pL, pW] = prep(d.primary), [mL, mW] = prep(d.mid), [bL, bW] = prep(d.body), mbL = mL && bL ? `${mL} ${bL}` : mL || bL;
    let sc = (pL.includes(norm) ? 100 : mL.includes(norm) ? 75 : bL.includes(norm) ? 60 : 0) + (d.ftsRankIndex !== undefined ? Math.max(0, 18 - d.ftsRankIndex) : 0);
    let p2 = 0, m2 = 0, b2 = 0;
    for (const t of plan.primaryTerms) { if (hitT(t, pL, pW)) p2 += 24; if (hitT(t, mL, mW)) m2 += 16; if (hitT(t, bL, bW)) b2 += 10; }
    sc += Math.min(72, p2) + Math.min(48, m2) + Math.min(30, b2);
    if (plan.matchedClusterIds.length) {
      const pP = pad(d.primary), mbP = pad(mbL), mbW = new Set([...mW, ...bW]);
      let p4 = 0, b4 = 0;
      for (const id of plan.matchedClusterIds) { if (hitC(CLUSTERS[id]!, pL, pP, pW, skip)) p4 += 14; if (hitC(CLUSTERS[id]!, mbL, mbP, mbW, skip)) b4 += 8; }
      sc += Math.min(42, p4) + Math.min(24, b4);
    }
    if (plan.cjkBigrams.length) {
      const all = `${pL} ${mbL}`, h = plan.cjkBigrams.filter((g) => all.includes(g)).length;
      if (h >= minBg) sc += Math.min(16, h * 4);
    }
    if (sc > 0) out.push({ item: d.item, score: sc, text: `${d.primary}\n${d.mid}\n${d.body}`.trim(), updatedAt: d.updatedAt, stableKey: d.stableKey });
  }
  return out.sort(cmp);
}

export async function applyOptionalAiRerank<T>(env: Pick<VaultEnv, "AI">, query: string, scored: ScoredHybridItem<T>[], limit: number): Promise<T[]> {
  let list = scored;
  const el = env.AI && typeof env.AI.run === "function" && scored.length > 1
    ? scored.slice(0, 20).flatMap((s, idx) => (s.text.includes("oav-e2ee-v1:") ? [] : [{ idx, text: s.text.slice(0, 500) }]))
    : [];
  if (el.length >= 2) {
    let t: ReturnType<typeof setTimeout> | undefined;
    try {
      const raw = await Promise.race([
        env.AI!.run("@cf/baai/bge-reranker-base", { query: query.trim().slice(0, 200), contexts: el.map((e) => ({ text: e.text })) }),
        new Promise<never>((_, rej) => { t = setTimeout(() => rej(0), 1500); }),
      ]);
      const rows = Array.isArray(raw) ? raw : (raw as { response?: unknown; data?: unknown } | null)?.response ?? (raw as { data?: unknown } | null)?.data;
      if (Array.isArray(rows)) {
        list = scored.map((s) => ({ ...s }));
        for (const r of rows as Array<{ id?: unknown; score?: unknown }>) {
          const id = Number(r?.id), sc = Number(r?.score);
          if (Number.isInteger(id) && id >= 0 && id < el.length && Number.isFinite(sc)) list[el[id]!.idx]!.score += Math.min(1, Math.max(0, sc)) * 20;
        }
        list.sort(cmp);
      }
    } catch { /* fail open */ } finally { if (t !== undefined) clearTimeout(t); }
  }
  return list.slice(0, limit).map((s) => s.item);
}
