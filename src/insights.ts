import { sha256Hex } from "./auth";
import { VaultInputError, type InsightsGovernanceSummary, type SyncEventRow, type VaultEnv, type VaultItemKind } from "./db";
import { hasScope, type AuthPrincipal } from "./platform";
import { VaultPayloadTooLargeError } from "./security";

const DAY = 86_400_000;
const setOf = (s: string, empty = false) => new Set(empty ? ["", ...s.split(" ")] : s.split(" "));
const CMDS = setOf("init status push pull watch daemon rules capture history revert audit token memory task project context drive insights mcp doctor hooks diff resolve upgrade outline section note feedback unknown");
const SUBS = setOf("sync install uninstall status compile drift list create revoke save get search log push pull detect add remove share unshare delete export upload run stop auto-capture rules-recompile", true);
const ERRS = setOf("timeout http_401 http_403 http_404 http_409_conflict http_422_secret http_429_rate_limit http_5xx network config usage other", true);
const MODES = setOf("fast full noop", true);
const ISO_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/, HASH_RE = /^[a-f0-9]{8,16}$/, EID_RE = /^[a-zA-Z0-9_-]{8,64}$/;
const enc = new TextEncoder(), n0 = (v: unknown) => Number(v) || 0, isStr = (v: unknown): v is string => typeof v === "string";
const okOr = (c: boolean, m = "Invalid event") => { if (!c) throw new VaultInputError(m); };
const pct1 = (a: number, b: number) => Number(((a / b) * 100).toFixed(1));

export interface TrendMetric { current: number; previous: number; delta: number; deltaPct: number | null; direction: "up" | "down" | "flat" | "new"; }

export function computeTrend(curRaw: number, prevRaw: number): TrendMetric {
  const current = Math.max(0, Math.trunc(n0(curRaw))), previous = Math.max(0, Math.trunc(n0(prevRaw))), delta = current - previous;
  return !previous
    ? { current, previous: 0, delta, deltaPct: null, direction: current > 0 ? "new" : "flat" }
    : { current, previous, delta, deltaPct: pct1(delta, previous), direction: delta > 0 ? "up" : delta < 0 ? "down" : "flat" };
}

export interface VaultInsightsResponse {
  windowDays: number; generatedAt: string; currentPeriod: { start: string; end: string }; previousPeriod: { start: string; end: string };
  principal: { actor: string; scopes: string[]; isAdmin: boolean };
  inventory: { skills: number; rules: number; knowledge: number; items: number; projects: number; projectFiles: number; contexts: number; sharedContexts: number; memories: number; tasks: number; tasksByStatus: { open: number; in_progress: number; done: number; cancelled: number }; activeTokens: number | null };
  governance: InsightsGovernanceSummary;
  trends: { syncEvents: TrendMetric; itemWrites: TrendMetric; versionReverts: TrendMetric; projectSyncs: TrendMetric; contextWrites: TrendMetric; mcpCalls: TrendMetric; webhookIngresses: TrendMetric; auditEventsTotal: TrendMetric };
  adoptionFunnel: Array<{ capability: "items" | "projects" | "contexts" | "mcp" | "webhooks"; adopted: boolean; totalCount: number; recentActivityCount: number; previousActivityCount: number }>;
  mcpBreakdown: { current: { total: number; reads: number; writes: number; errors: number }; previous: { total: number; reads: number; writes: number; errors: number }; byTool: Array<{ tool: string; mode: "read" | "write"; calls: number; errors: number }> };
  telemetry: { hasData: boolean; totalRuns: number; okRuns: number; failedRuns: number; successRate: number; totalRetries: number; watchSyncFastPathRate: number | null; commands: Array<{ command: string; runs: number; ok: number; failed: number; p50Ms: number; p95Ms: number; prevP95Ms: number | null }>; errorCounts: Record<string, number> };
  topActions: Array<{ action: string; count: number }>; topActors: Array<{ actor: string; count: number }>;
  recentSyncs: Array<{ id: string; device: string; action: string; summary: string; createdAt: string }>;
  frictions: Array<{ severity: "high" | "medium" | "low"; code: string; evidence: string; recommendation: string }>;
}

export async function recordMcpUsage(env: VaultEnv, tool: string, mode: "read" | "write", actor: string, isError: boolean, nowMs = Date.now()): Promise<void> {
  const iso = new Date(nowMs).toISOString();
  await env.VAULT_DB.prepare("INSERT INTO mcp_usage_hourly (hour_bucket, tool, mode, actor, call_count, error_count, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?) ON CONFLICT(hour_bucket, tool, actor) DO UPDATE SET call_count = call_count + 1, error_count = error_count + excluded.error_count, updated_at = excluded.updated_at").bind(iso.slice(0, 13), tool, mode, actor, isError ? 1 : 0, iso).run();
}

export async function ingestTelemetryEvents(env: VaultEnv, rawBody: string, clHdr: string | undefined, actor: string, nowMs = Date.now()) {
  const cl = clHdr ? Number(clHdr) : 0;
  if ((Number.isFinite(cl) && cl > 16_384) || enc.encode(rawBody).byteLength > 16_384) throw new VaultPayloadTooLargeError("Telemetry payload exceeds 16 KB limit");
  let body: unknown;
  try { body = JSON.parse(rawBody); } catch { throw new VaultInputError("Invalid JSON body"); }
  const evs = body && typeof body === "object" && !Array.isArray(body) ? (body as { events?: unknown }).events : null;
  okOr(Array.isArray(evs) && evs.length >= 1 && evs.length <= 50, "events must be 1..50 items");

  const nowIso = new Date(nowMs).toISOString(), minTs = nowMs - 90 * DAY, maxTs = nowMs + 300_000, rows: unknown[][] = [];
  let droppedExpired = 0;

  for (const raw of evs as unknown[]) {
    okOr(Boolean(raw) && typeof raw === "object" && !Array.isArray(raw));
    const e = raw as Record<string, unknown>, tsMs = isStr(e.ts) && ISO_RE.test(e.ts) ? Date.parse(e.ts) : NaN;
    const sub = e.sub ?? "", err = e.errorCategory ?? "", ret = e.httpRetries ?? 0, prx = e.proxyActive ?? false, mode = e.mode ?? "", ch = e.clientHash ?? "", eid = e.eventId ?? "";
    okOr(
      Number.isFinite(tsMs) && tsMs <= maxTs && isStr(e.cmd) && CMDS.has(e.cmd) && isStr(sub) && SUBS.has(sub) &&
      typeof e.durationMs === "number" && Number.isFinite(e.durationMs) && e.durationMs >= 0 && e.durationMs <= 3_600_000 && typeof e.ok === "boolean" &&
      isStr(err) && ERRS.has(err) && typeof ret === "number" && Number.isInteger(ret) && ret >= 0 && ret <= 20 && typeof prx === "boolean" &&
      isStr(mode) && MODES.has(mode) && isStr(ch) && (!ch || HASH_RE.test(ch)) && isStr(eid) && (!eid || EID_RE.test(eid)),
    );
    if (tsMs < minTs) { droppedExpired += 1; continue; }
    const normTs = new Date(tsMs).toISOString(), dur = Math.round(e.durationMs as number), errCat = e.ok ? "" : (err as string);
    const id = (eid as string) || (await sha256Hex(`${actor}|${ch}|${normTs}|${e.cmd}|${sub}|${dur}|${e.ok ? 1 : 0}|${errCat}|${ret}|${mode}`)).slice(0, 32);
    rows.push([id, normTs, e.cmd, sub, dur, e.ok ? 1 : 0, errCat, ret, prx ? 1 : 0, mode, ch, nowIso]);
  }
  if (!rows.length) return { accepted: 0, inserted: 0, deduplicated: 0, droppedExpired };

  const db = env.VAULT_DB, stmts: D1PreparedStatement[] = [];
  let insN = 0;
  for (let i = 0; i < rows.length; i += 8) {
    const ck = rows.slice(i, i + 8);
    stmts.push(db.prepare(`INSERT OR IGNORE INTO telemetry_events (id, ts, cmd, sub, duration_ms, ok, error_category, http_retries, proxy_active, mode, client_hash, created_at) VALUES ${ck.map(() => "(?,?,?,?,?,?,?,?,?,?,?,?)").join(",")}`).bind(...ck.flat()));
    insN += 1;
  }
  const cutoff = new Date(minTs).toISOString();
  stmts.push(
    db.prepare("DELETE FROM telemetry_events WHERE ts < ?").bind(cutoff),
    db.prepare("DELETE FROM telemetry_events WHERE id IN (SELECT id FROM telemetry_events ORDER BY ts DESC, id DESC LIMIT -1 OFFSET 10000)"),
    db.prepare("DELETE FROM mcp_usage_hourly WHERE hour_bucket < ?").bind(cutoff.slice(0, 13)),
  );
  const res = await db.batch(stmts);
  let inserted = 0;
  for (let i = 0; i < insN; i += 1) inserted += n0(res[i]?.meta?.changes);
  return { accepted: rows.length, inserted, deduplicated: Math.max(0, rows.length - inserted), droppedExpired };
}

export async function getVaultInsights(env: VaultEnv, auth: AuthPrincipal, opts: { days?: unknown; nowMs?: number } = {}): Promise<VaultInsightsResponse> {
  const parsed = opts.days !== undefined && opts.days !== "" ? Number(opts.days) : NaN;
  const windowDays = Number.isFinite(parsed) ? Math.min(90, Math.max(1, Math.trunc(parsed))) : 7;
  const nowMs = opts.nowMs ?? Date.now(), nowIso = new Date(nowMs).toISOString();
  const curS = new Date(nowMs - windowDays * DAY).toISOString(), prevS = new Date(nowMs - 2 * windowDays * DAY).toISOString();
  const isAdmin = hasScope(auth.scopes, "admin"), db = env.VAULT_DB;
  const P = "CASE WHEN created_at >= ? THEN 'current' ELSE 'previous' END AS period", W = "WHERE created_at >= ? AND created_at <= ?";
  const C = (q: string, a: string) => `(SELECT COUNT(*) FROM ${q}) AS ${a}`;
  const SI = (c: string, a: string) => `SUM(CASE WHEN ${c} THEN 1 ELSE 0 END) AS ${a}`;
  const RN = (p: number, a: string) => `COALESCE(MAX(CASE WHEN rn = ((${p} * cnt + 99) / 100) THEN duration_ms END), 0) AS ${a}`;
  const G = (t: string, p: string) => `${C(`${t} WHERE status = 'active'`, `${p}_active`)}, ${C(`${t} WHERE status = 'pending_verification'`, `${p}_pending`)}, ${C(`${t} WHERE status = 'outdated'`, `${p}_outdated`)}, ${C(`${t} WHERE status = 'archived'`, `${p}_archived`)}, (SELECT COALESCE(SUM(use_count), 0) FROM ${t}) AS ${p}_used, (SELECT COALESCE(SUM(reject_count), 0) FROM ${t}) AS ${p}_rejected`;

  const stmts: D1PreparedStatement[] = [
    db.prepare("SELECT kind, COUNT(*) AS count FROM vault_items GROUP BY kind"),
    db.prepare(`SELECT ${C("memories", "memories")}, ${C("projects", "projects")}, ${C("project_files", "project_files")}, ${C("contexts", "contexts")}, ${C("contexts WHERE share_token_hash != ''", "shared_contexts")}, ${C("tasks WHERE status = 'open'", "tasks_open")}, ${C("tasks WHERE status = 'in_progress'", "tasks_in_progress")}, ${C("tasks WHERE status = 'done'", "tasks_done")}, ${C("tasks WHERE status = 'cancelled'", "tasks_cancelled")}, ${C("api_tokens WHERE revoked_at = ''", "active_tokens")}, (SELECT COALESCE(SUM(call_count), 0) FROM mcp_usage_hourly WHERE mode = 'read') AS mcp_reads_total, (SELECT COALESCE(SUM(call_count), 0) FROM mcp_usage_hourly WHERE mode = 'write') AS mcp_writes_total, ${C("audit_logs WHERE action >= 'mcp.' AND action < 'mcp/'", "mcp_audit_total")}, ${C("audit_logs WHERE action = 'webhook.ingress'", "webhook_total")}, ${G("memories", "mem")}, ${G("contexts", "ctx")}`),
    db.prepare(`SELECT ${P}, COUNT(*) AS count FROM sync_events ${W} GROUP BY period`).bind(curS, prevS, nowIso),
    db.prepare(`SELECT ${P}, COUNT(*) AS count FROM vault_versions ${W} GROUP BY period`).bind(curS, prevS, nowIso),
    db.prepare(`SELECT action, ${P}, COUNT(*) AS count FROM audit_logs ${W} GROUP BY action, period ORDER BY count DESC, action ASC`).bind(curS, prevS, nowIso),
    db.prepare("SELECT tool, mode, CASE WHEN hour_bucket > ? THEN 'current' ELSE 'previous' END AS period, SUM(call_count) AS calls, SUM(error_count) AS errors FROM mcp_usage_hourly WHERE hour_bucket > ? AND hour_bucket <= ? GROUP BY tool, mode, period ORDER BY calls DESC, tool ASC").bind(curS.slice(0, 13), prevS.slice(0, 13), nowIso.slice(0, 13)),
    db.prepare(`SELECT command, period, MAX(cnt) AS runs, ${SI("ok = 1", "ok_runs")}, ${SI("ok = 0", "failed_runs")}, SUM(http_retries) AS retries, ${SI("mode = 'fast'", "fast_runs")}, ${SI("mode = 'noop'", "noop_runs")}, ${SI("mode = 'full'", "full_runs")}, ${RN(50, "p50_ms")}, ${RN(95, "p95_ms")} FROM (SELECT command, period, duration_ms, ok, http_retries, mode, ROW_NUMBER() OVER (PARTITION BY command, period ORDER BY duration_ms ASC) AS rn, COUNT(*) OVER (PARTITION BY command, period) AS cnt FROM (SELECT CASE WHEN sub != '' THEN cmd || ' ' || sub ELSE cmd END AS command, CASE WHEN ts >= ? THEN 'current' ELSE 'previous' END AS period, duration_ms, ok, http_retries, mode FROM telemetry_events WHERE ts >= ? AND ts <= ? ORDER BY ts DESC LIMIT 5000)) AS ranked GROUP BY command, period`).bind(curS, prevS, nowIso),
    db.prepare("SELECT error_category, COUNT(*) AS count FROM telemetry_events WHERE ts >= ? AND ts <= ? AND ok = 0 AND error_category != '' GROUP BY error_category ORDER BY count DESC, error_category ASC").bind(curS, nowIso),
    db.prepare("SELECT id, device, action, summary, created_at FROM sync_events ORDER BY created_at DESC, id ASC LIMIT 10"),
  ];
  if (isAdmin) stmts.push(db.prepare(`SELECT actor, COUNT(*) AS count FROM audit_logs ${W} GROUP BY actor ORDER BY count DESC, actor ASC LIMIT 10`).bind(curS, nowIso));

  const res = await db.batch(stmts);
  const at = <T>(i: number) => (res[i]?.results ?? []) as T[];
  const byK: Record<VaultItemKind, number> = { skill: 0, rule: 0, knowledge: 0 };
  for (const r of at<{ kind: VaultItemKind; count: number }>(0)) if (r.kind in byK) byK[r.kind] = n0(r.count);

  const sc = (res[1]?.results?.[0] ?? {}) as Record<string, unknown>;
  const tbs = { open: n0(sc.tasks_open), in_progress: n0(sc.tasks_in_progress), done: n0(sc.tasks_done), cancelled: n0(sc.tasks_cancelled) };
  const inventory = {
    skills: byK.skill, rules: byK.rule, knowledge: byK.knowledge, items: byK.skill + byK.rule + byK.knowledge,
    projects: n0(sc.projects), projectFiles: n0(sc.project_files), contexts: n0(sc.contexts), sharedContexts: n0(sc.shared_contexts),
    memories: n0(sc.memories), tasks: tbs.open + tbs.in_progress + tbs.done + tbs.cancelled, tasksByStatus: tbs,
    activeTokens: isAdmin ? n0(sc.active_tokens) : null,
  };

  const split = (i: number) => {
    let c = 0, p = 0;
    for (const r of at<{ period: string; count: number }>(i)) { if (r.period === "current") c += n0(r.count); else if (r.period === "previous") p += n0(r.count); }
    return [c, p] as const;
  };
  const [syncC, syncP] = split(2), [verC, verP] = split(3);

  const aC = new Map<string, number>(), aP = new Map<string, number>();
  let aTotC = 0, aTotP = 0, aMcpC = 0, aMcpP = 0;
  for (const r of at<{ action: string; period: string; count: number }>(4)) {
    const cnt = n0(r.count), isC = r.period === "current";
    if (!isC && r.period !== "previous") continue;
    const m = isC ? aC : aP;
    m.set(r.action, (m.get(r.action) ?? 0) + cnt);
    if (isC) { aTotC += cnt; if (r.action.startsWith("mcp.")) aMcpC += cnt; } else { aTotP += cnt; if (r.action.startsWith("mcp.")) aMcpP += cnt; }
  }
  const ga = (m: Map<string, number>, k: string) => m.get(k) ?? 0;

  let mrC = 0, mwC = 0, meC = 0, mrP = 0, mwP = 0, meP = 0;
  const tMap = new Map<string, { tool: string; mode: "read" | "write"; calls: number; errors: number }>();
  for (const r of at<{ tool: string; mode: "read" | "write"; period: string; calls: number; errors: number }>(5)) {
    const calls = n0(r.calls), errs = n0(r.errors), isW = r.mode === "write";
    if (r.period === "current") {
      if (isW) mwC += calls; else mrC += calls;
      meC += errs;
      const cur = tMap.get(r.tool);
      if (cur) { cur.calls += calls; cur.errors += errs; } else tMap.set(r.tool, { tool: r.tool, mode: isW ? "write" : "read", calls, errors: errs });
    } else if (r.period === "previous") { if (isW) mwP += calls; else mrP += calls; meP += errs; }
  }
  const effWC = Math.max(mwC, aMcpC), effWP = Math.max(mwP, aMcpP);
  const mcpBreakdown = {
    current: { total: mrC + effWC, reads: mrC, writes: effWC, errors: meC },
    previous: { total: mrP + effWP, reads: mrP, writes: effWP, errors: meP },
    byTool: [...tMap.values()].sort((a, b) => b.calls - a.calls || a.tool.localeCompare(b.tool)),
  };

  type TR = { command: string; period: string; runs: number; ok_runs: number; failed_runs: number; retries: number; fast_runs: number; noop_runs: number; full_runs: number; p50_ms: number; p95_ms: number };
  const prevP95 = new Map<string, number>(), curT: TR[] = [];
  for (const r of at<TR>(6)) if (r.period === "previous") prevP95.set(r.command, n0(r.p95_ms)); else if (r.period === "current") curT.push(r);
  let totalRuns = 0, okRuns = 0, failedRuns = 0, totalRetries = 0, watchSyncFastPathRate: number | null = null;
  const rByC = new Map<string, number>();
  const commands = curT.map((r) => {
    const runs = n0(r.runs), ok = n0(r.ok_runs), failed = n0(r.failed_runs);
    totalRuns += runs; okRuns += ok; failedRuns += failed; totalRetries += n0(r.retries); rByC.set(r.command, runs);
    if (r.command === "watch sync") { const f = n0(r.fast_runs) + n0(r.noop_runs), t = f + n0(r.full_runs); if (t > 0) watchSyncFastPathRate = pct1(f, t); }
    return { command: r.command, runs, ok, failed, p50Ms: n0(r.p50_ms), p95Ms: n0(r.p95_ms), prevP95Ms: prevP95.get(r.command) ?? null };
  }).sort((a, b) => b.runs - a.runs || b.p95Ms - a.p95Ms || a.command.localeCompare(b.command));

  const errorCounts: Record<string, number> = {};
  for (const r of at<{ error_category: string; count: number }>(7).sort((a, b) => n0(b.count) - n0(a.count) || a.error_category.localeCompare(b.error_category))) errorCounts[r.error_category] = n0(r.count);
  const successRate = totalRuns > 0 ? pct1(okRuns, totalRuns) : 100;

  const ctxC = ga(aC, "context.upsert") + ga(aC, "mcp.context_save"), ctxP = ga(aP, "context.upsert") + ga(aP, "mcp.context_save");
  const projC = ga(aC, "project.sync"), projP = ga(aP, "project.sync"), hookC = ga(aC, "webhook.ingress"), hookP = ga(aP, "webhook.ingress");
  const mcpLife = n0(sc.mcp_reads_total) + Math.max(n0(sc.mcp_writes_total), n0(sc.mcp_audit_total));
  const stg = (capability: "items" | "projects" | "contexts" | "mcp" | "webhooks", totalCount: number, recentActivityCount: number, previousActivityCount: number) =>
    ({ capability, adopted: totalCount > 0 || recentActivityCount > 0, totalCount, recentActivityCount, previousActivityCount });
  const adoptionFunnel = [stg("items", inventory.items, verC, verP), stg("projects", inventory.projects, projC, projP), stg("contexts", inventory.contexts, ctxC, ctxP), stg("mcp", mcpLife, mcpBreakdown.current.total, mcpBreakdown.previous.total), stg("webhooks", n0(sc.webhook_total), hookC, hookP)];

  const govBy = (p: string, tot: number) =>
    sc[`${p}_active`] !== undefined || sc[`${p}_pending`] !== undefined || sc[`${p}_outdated`] !== undefined || sc[`${p}_archived`] !== undefined
      ? { active: n0(sc[`${p}_active`]), pending_verification: n0(sc[`${p}_pending`]), outdated: n0(sc[`${p}_outdated`]), archived: n0(sc[`${p}_archived`]) }
      : { active: tot, pending_verification: 0, outdated: 0, archived: 0 };
  const memoriesByStatus = govBy("mem", inventory.memories), contextsByStatus = govBy("ctx", inventory.contexts);
  const totalUsed = n0(sc.mem_used) + n0(sc.ctx_used), totalRejected = n0(sc.mem_rejected) + n0(sc.ctx_rejected), fbTotal = totalUsed + totalRejected;
  const adoptionRate = fbTotal > 0 ? pct1(totalUsed, fbTotal) : null;
  const governance: InsightsGovernanceSummary = { memoriesByStatus, contextsByStatus, feedback: { totalUsed, totalRejected, adoptionRate } };
  const totalGov = inventory.memories + inventory.contexts, pendingGov = memoriesByStatus.pending_verification + contextsByStatus.pending_verification, outdatedGov = memoriesByStatus.outdated + contextsByStatus.outdated;
  const staleGov = pendingGov + outdatedGov, staleRatio = totalGov > 0 ? staleGov / totalGov : 0;
  const staleMed = totalGov >= 5 && (staleGov >= 10 || staleRatio >= 0.5), staleLow = totalGov >= 5 && !staleMed && (staleGov >= 5 || staleRatio >= 0.3);
  const staleEv = `${staleGov}/${totalGov} memories/contexts are pending (${pendingGov}) or outdated (${outdatedGov}) (${totalGov > 0 ? pct1(staleGov, totalGov) : 0}%).`;
  const staleRec = "Verify pending records via `oav feedback used <id> --verify` or archive outdated entries.";

  const net = (errorCounts.timeout ?? 0) + (errorCounts.network ?? 0), rlA = ga(aC, "auth.rate_limit"), rlT = errorCounts.http_429_rate_limit ?? 0;
  const slow = commands.filter((c) => c.p95Ms >= 2000).sort((a, b) => b.p95Ms - a.p95Ms || a.command.localeCompare(b.command));
  const manual = (rByC.get("push") ?? 0) + (rByC.get("drive push") ?? 0);
  const unused = inventory.items > 0 ? adoptionFunnel.filter((s) => s.capability !== "items" && !s.adopted).map((s) => s.capability) : [];
  const rules: Array<[boolean, "high" | "medium" | "low", string, string, string]> = [
    [totalRuns >= 3 && (failedRuns >= 3 || failedRuns / totalRuns >= 0.15), "high", "HIGH_FAILURE_RATE", `${failedRuns}/${totalRuns} failed (${(100 - successRate).toFixed(1)}%).`, "Run `oav doctor`."],
    [net > 0 || totalRetries >= 3, "high", "NETWORK_OR_PROXY_FRICTION", `${net} network errors, ${totalRetries} retries (${windowDays}d).`, "Run `oav doctor` or `OAV_NO_PROXY=1`."],
    [rlA >= 3 || rlT >= 3, "high", "AUTH_RATE_LIMIT_SPIKE", `${rlA + rlT} rate-limit events (${windowDays}d).`, "Check tokens via `oav doctor`."],
    [(errorCounts.http_422_secret ?? 0) > 0, "medium", "SECRET_GUARD_FRICTION", `${errorCounts.http_422_secret} blocked by secret guard (422).`, "Remove raw secrets or enable E2EE."],
    [slow.length > 0, "medium", "SLOW_HOTPATH", slow.map((c) => `${c.command} (${c.p95Ms}ms)`).join(", "), "Use targeted `oav watch`."],
    [(errorCounts.http_409_conflict ?? 0) > 0, "medium", "SYNC_CONFLICT_FRICTION", `${errorCounts.http_409_conflict} conflicts (409).`, "Inspect with `oav diff` and resolve safely via `oav resolve <kind> <slug> --keep merge`."],
    [staleMed, "medium", "STALE_MEMORIES", staleEv, staleRec],
    [fbTotal >= 5 && adoptionRate !== null && adoptionRate < 50, "medium", "LOW_ADOPTION_MEMORY", `Recall adoption rate is ${adoptionRate}% (${totalUsed} used vs ${totalRejected} rejected).`, "Prune noisy memories via `oav feedback outdated <id>` and tighten project scoping."],
    [manual >= 5 && (rByC.get("watch sync") ?? 0) === 0, "low", "MANUAL_SYNC_REPETITION", `${manual} manual pushes without watch (${windowDays}d).`, "Run `oav daemon install`."],
    [staleLow, "low", "STALE_MEMORIES", staleEv, staleRec],
    [unused.length > 0, "low", "UNDERUSED_CAPABILITIES", `Unused: ${unused.join(", ")}.`, "Try `oav mcp install`, `oav project push`, or `oav context save`."],
  ];
  const sev = { high: 0, medium: 1, low: 2 } as const;
  const frictions = rules.filter((r) => r[0]).map(([, severity, code, evidence, recommendation]) => ({ severity, code, evidence, recommendation })).sort((a, b) => sev[a.severity] - sev[b.severity] || a.code.localeCompare(b.code));

  return {
    windowDays, generatedAt: nowIso, currentPeriod: { start: curS, end: nowIso }, previousPeriod: { start: prevS, end: curS },
    principal: { actor: auth.actor, scopes: auth.scopes, isAdmin }, inventory, governance,
    trends: { syncEvents: computeTrend(syncC, syncP), itemWrites: computeTrend(verC, verP), versionReverts: computeTrend(ga(aC, "version.revert"), ga(aP, "version.revert")), projectSyncs: computeTrend(projC, projP), contextWrites: computeTrend(ctxC, ctxP), mcpCalls: computeTrend(mcpBreakdown.current.total, mcpBreakdown.previous.total), webhookIngresses: computeTrend(hookC, hookP), auditEventsTotal: computeTrend(aTotC, aTotP) },
    adoptionFunnel, mcpBreakdown,
    telemetry: { hasData: totalRuns > 0, totalRuns, okRuns, failedRuns, successRate, totalRetries, watchSyncFastPathRate, commands, errorCounts },
    topActions: [...aC.entries()].map(([action, count]) => ({ action, count })).sort((a, b) => b.count - a.count || a.action.localeCompare(b.action)).slice(0, 10),
    topActors: isAdmin ? at<{ actor: string; count: number }>(9).map((r) => ({ actor: r.actor, count: n0(r.count) })).sort((a, b) => b.count - a.count || a.actor.localeCompare(b.actor)).slice(0, 10) : [],
    recentSyncs: at<SyncEventRow>(8).map((r) => ({ id: r.id, device: r.device, action: r.action, summary: r.summary, createdAt: r.created_at })),
    frictions,
  };
}
