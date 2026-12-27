import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  decryptContent,
  encryptContent,
  isEncryptedEnvelope,
  resolvePassphrase,
} from "./e2ee.mjs";
import { resolveAllowedPullTarget as defaultResolveAllowedPullTarget } from "./index.mjs";

const MAX_DIFF_LINES = 2000;
const MAX_DIFF_CELLS = 700_000;
const VALID_KINDS = new Set(["rule", "skill", "knowledge"]);
const VALID_KEEP_MODES = new Set(["local", "remote", "merge"]);

function sha256Hex(text) {
  return crypto.createHash("sha256").update(String(text || ""), "utf8").digest("hex");
}

function splitLines(text) {
  const normalized = String(text ?? "").replace(/\r\n/g, "\n");
  if (normalized.length === 0) return [];
  const trimmed = normalized.endsWith("\n") ? normalized.slice(0, -1) : normalized;
  return trimmed.split("\n");
}

function computeLineDiffArrays(oldLines, newLines) {
  const oldLen = oldLines.length;
  const newLen = newLines.length;

  let prefix = 0;
  const minLen = Math.min(oldLen, newLen);
  while (prefix < minLen && oldLines[prefix] === newLines[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    oldLines[oldLen - 1 - suffix] === newLines[newLen - 1 - suffix]
  ) {
    suffix += 1;
  }

  const midOld = oldLines.slice(prefix, oldLen - suffix);
  const midNew = newLines.slice(prefix, newLen - suffix);
  const m = midOld.length;
  const n = midNew.length;

  const midOps = [];
  if (m === 0 && n === 0) {
    // identical
  } else if (m === 0) {
    for (let j = 0; j < n; j += 1) midOps.push({ type: "insert", line: midNew[j] });
  } else if (n === 0) {
    for (let i = 0; i < m; i += 1) midOps.push({ type: "delete", line: midOld[i] });
  } else if (m > MAX_DIFF_LINES || n > MAX_DIFF_LINES || m * n > MAX_DIFF_CELLS) {
    // SEC-V4-MERGE-04: Bounded complexity cap — safe coarse fallback above DP ceiling
    for (let i = 0; i < m; i += 1) midOps.push({ type: "delete", line: midOld[i] });
    for (let j = 0; j < n; j += 1) midOps.push({ type: "insert", line: midNew[j] });
  } else {
    const cols = n + 1;
    const dp = new Int32Array((m + 1) * cols);
    for (let i = m - 1; i >= 0; i -= 1) {
      const rowOffset = i * cols;
      const nextRowOffset = (i + 1) * cols;
      const aLine = midOld[i];
      for (let j = n - 1; j >= 0; j -= 1) {
        if (aLine === midNew[j]) {
          dp[rowOffset + j] = dp[nextRowOffset + j + 1] + 1;
        } else {
          const down = dp[nextRowOffset + j];
          const right = dp[rowOffset + j + 1];
          dp[rowOffset + j] = down >= right ? down : right;
        }
      }
    }

    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (midOld[i] === midNew[j]) {
        midOps.push({ type: "equal", line: midOld[i] });
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)]) {
        midOps.push({ type: "delete", line: midOld[i] });
        i += 1;
      } else {
        midOps.push({ type: "insert", line: midNew[j] });
        j += 1;
      }
    }
    while (i < m) {
      midOps.push({ type: "delete", line: midOld[i] });
      i += 1;
    }
    while (j < n) {
      midOps.push({ type: "insert", line: midNew[j] });
      j += 1;
    }
  }

  const ops = [];
  let oldLineNo = 1;
  let newLineNo = 1;

  for (let p = 0; p < prefix; p += 1) {
    ops.push({ type: "equal", line: oldLines[p], oldLine: oldLineNo, newLine: newLineNo });
    oldLineNo += 1;
    newLineNo += 1;
  }

  for (const op of midOps) {
    if (op.type === "equal") {
      ops.push({ type: "equal", line: op.line, oldLine: oldLineNo, newLine: newLineNo });
      oldLineNo += 1;
      newLineNo += 1;
    } else if (op.type === "delete") {
      ops.push({ type: "delete", line: op.line, oldLine: oldLineNo, newLine: null });
      oldLineNo += 1;
    } else {
      ops.push({ type: "insert", line: op.line, oldLine: null, newLine: newLineNo });
      newLineNo += 1;
    }
  }

  for (let s = 0; s < suffix; s += 1) {
    const line = oldLines[oldLen - suffix + s];
    ops.push({ type: "equal", line, oldLine: oldLineNo, newLine: newLineNo });
    oldLineNo += 1;
    newLineNo += 1;
  }

  return ops;
}

/**
 * Pure zero-dependency prefix/suffix-trimmed LCS line diff using Int32Array
 * bounded at <= 2000 lines and <= 700,000 cells (coarse fallback above cap).
 */
export function computeLineDiff(oldText, newText) {
  return computeLineDiffArrays(splitLines(oldText), splitLines(newText));
}

/**
 * Formats a standard unified diff (`---` / `+++` / `@@`) between two text documents.
 * Returns empty string when documents have identical lines.
 */
export function formatUnifiedDiff(oldText, newText, opts = {}) {
  const oldLabel = opts.oldLabel || "a/file";
  const newLabel = opts.newLabel || "b/file";
  const contextLines =
    Number.isInteger(opts.contextLines) && opts.contextLines >= 0 ? opts.contextLines : 3;

  const ops = computeLineDiff(oldText, newText);
  const changedIndices = [];
  for (let i = 0; i < ops.length; i += 1) {
    if (ops[i].type !== "equal") changedIndices.push(i);
  }
  if (changedIndices.length === 0) return "";

  const hunks = [];
  let start = Math.max(0, changedIndices[0] - contextLines);
  let end = Math.min(ops.length - 1, changedIndices[0] + contextLines);

  for (let k = 1; k < changedIndices.length; k += 1) {
    const nextStart = Math.max(0, changedIndices[k] - contextLines);
    const nextEnd = Math.min(ops.length - 1, changedIndices[k] + contextLines);
    if (nextStart <= end + 1) {
      end = Math.max(end, nextEnd);
    } else {
      hunks.push([start, end]);
      start = nextStart;
      end = nextEnd;
    }
  }
  hunks.push([start, end]);

  const out = [`--- ${oldLabel}`, `+++ ${newLabel}`];
  for (const [hStart, hEnd] of hunks) {
    let oldCount = 0;
    let newCount = 0;
    let firstOld = null;
    let firstNew = null;

    for (let i = hStart; i <= hEnd; i += 1) {
      const op = ops[i];
      if (op.type === "equal" || op.type === "delete") {
        if (firstOld === null) firstOld = op.oldLine;
        oldCount += 1;
      }
      if (op.type === "equal" || op.type === "insert") {
        if (firstNew === null) firstNew = op.newLine;
        newCount += 1;
      }
    }

    if (oldCount === 0) {
      let prevOld = 0;
      for (let i = hStart - 1; i >= 0; i -= 1) {
        if (ops[i].oldLine !== null) {
          prevOld = ops[i].oldLine;
          break;
        }
      }
      firstOld = prevOld;
    }
    if (newCount === 0) {
      let prevNew = 0;
      for (let i = hStart - 1; i >= 0; i -= 1) {
        if (ops[i].newLine !== null) {
          prevNew = ops[i].newLine;
          break;
        }
      }
      firstNew = prevNew;
    }

    out.push(`@@ -${firstOld},${oldCount} +${firstNew},${newCount} @@`);
    for (let i = hStart; i <= hEnd; i += 1) {
      const op = ops[i];
      if (op.type === "equal") out.push(` ${op.line}`);
      else if (op.type === "delete") out.push(`-${op.line}`);
      else out.push(`+${op.line}`);
    }
  }

  return `${out.join("\n")}\n`;
}

function extractBaseEdits(baseLines, sideLines, side) {
  const ops = computeLineDiffArrays(baseLines, sideLines);
  const edits = [];
  let baseIdx = 0;
  let i = 0;

  while (i < ops.length) {
    if (ops[i].type === "equal") {
      baseIdx += 1;
      i += 1;
      continue;
    }
    const bStart = baseIdx;
    const replacement = [];
    while (i < ops.length && ops[i].type !== "equal") {
      if (ops[i].type === "delete") {
        baseIdx += 1;
      } else {
        replacement.push(ops[i].line);
      }
      i += 1;
    }
    edits.push({ bStart, bEnd: baseIdx, lines: replacement, side });
  }

  return edits;
}

function applyEditsToBaseSlice(baseLines, sliceStart, sliceEnd, sideEdits) {
  const out = [];
  let pos = sliceStart;
  for (const edit of sideEdits) {
    for (let k = pos; k < edit.bStart; k += 1) {
      out.push(baseLines[k]);
    }
    for (const line of edit.lines) {
      out.push(line);
    }
    pos = edit.bEnd;
  }
  for (let k = pos; k < sliceEnd; k += 1) {
    out.push(baseLines[k]);
  }
  return out;
}

function arraysEqual(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * True 3-way diff3 merge with clean 2-way fallback when `baseText === null`.
 * Returns `{ merged, clean, hasConflicts, conflictCount }`.
 */
export function threeWayMerge(baseText, localText, remoteText) {
  const localStr = String(localText ?? "");
  const remoteStr = String(remoteText ?? "");

  if (localStr === remoteStr) {
    return { merged: localStr, clean: true, hasConflicts: false, conflictCount: 0 };
  }

  if (baseText !== null && baseText !== undefined) {
    const baseStr = String(baseText);
    if (localStr === baseStr) {
      return { merged: remoteStr, clean: true, hasConflicts: false, conflictCount: 0 };
    }
    if (remoteStr === baseStr) {
      return { merged: localStr, clean: true, hasConflicts: false, conflictCount: 0 };
    }

    const baseLines = splitLines(baseStr);
    const localLines = splitLines(localStr);
    const remoteLines = splitLines(remoteStr);

    const localEdits = extractBaseEdits(baseLines, localLines, "local");
    const remoteEdits = extractBaseEdits(baseLines, remoteLines, "remote");

    const allEdits = [...localEdits, ...remoteEdits].sort((a, b) => {
      if (a.bStart !== b.bStart) return a.bStart - b.bStart;
      if (a.bEnd !== b.bEnd) return a.bEnd - b.bEnd;
      return a.side === "local" ? -1 : 1;
    });

    const outLines = [];
    let cursor = 0;
    let conflictCount = 0;
    let idx = 0;

    while (idx < allEdits.length) {
      let cStart = allEdits[idx].bStart;
      let cEnd = allEdits[idx].bEnd;
      const cLocal = [];
      const cRemote = [];

      const pushEdit = (e) => {
        if (e.side === "local") cLocal.push(e);
        else cRemote.push(e);
      };
      pushEdit(allEdits[idx]);
      idx += 1;

      while (idx < allEdits.length) {
        const next = allEdits[idx];
        const overlaps = cStart === cEnd ? next.bStart === cStart : next.bStart < cEnd;
        if (!overlaps) break;
        pushEdit(next);
        if (next.bEnd > cEnd) cEnd = next.bEnd;
        idx += 1;
      }

      for (let k = cursor; k < cStart; k += 1) {
        outLines.push(baseLines[k]);
      }

      if (cLocal.length > 0 && cRemote.length === 0) {
        outLines.push(...applyEditsToBaseSlice(baseLines, cStart, cEnd, cLocal));
      } else if (cRemote.length > 0 && cLocal.length === 0) {
        outLines.push(...applyEditsToBaseSlice(baseLines, cStart, cEnd, cRemote));
      } else {
        const localSlice = applyEditsToBaseSlice(baseLines, cStart, cEnd, cLocal);
        const remoteSlice = applyEditsToBaseSlice(baseLines, cStart, cEnd, cRemote);
        if (arraysEqual(localSlice, remoteSlice)) {
          outLines.push(...localSlice);
        } else {
          conflictCount += 1;
          outLines.push("<<<<<<< LOCAL");
          outLines.push(...localSlice);
          outLines.push("=======");
          outLines.push(...remoteSlice);
          outLines.push(">>>>>>> REMOTE");
        }
      }

      cursor = cEnd;
    }

    for (let k = cursor; k < baseLines.length; k += 1) {
      outLines.push(baseLines[k]);
    }

    const addNl = localStr.endsWith("\n") || remoteStr.endsWith("\n") || baseStr.endsWith("\n");
    const merged = outLines.length === 0 ? "" : outLines.join("\n") + (addNl ? "\n" : "");
    return {
      merged,
      clean: conflictCount === 0,
      hasConflicts: conflictCount > 0,
      conflictCount,
    };
  }

  // 2-way fallback when no common base ancestor snapshot is available
  const ops = computeLineDiff(localStr, remoteStr);
  const outLines = [];
  let conflictCount = 0;
  let i = 0;

  while (i < ops.length) {
    if (ops[i].type === "equal") {
      outLines.push(ops[i].line);
      i += 1;
      continue;
    }
    const localChunk = [];
    const remoteChunk = [];
    while (i < ops.length && ops[i].type !== "equal") {
      if (ops[i].type === "delete") localChunk.push(ops[i].line);
      else remoteChunk.push(ops[i].line);
      i += 1;
    }
    conflictCount += 1;
    outLines.push("<<<<<<< LOCAL");
    outLines.push(...localChunk);
    outLines.push("=======");
    outLines.push(...remoteChunk);
    outLines.push(">>>>>>> REMOTE");
  }

  const addNl = localStr.endsWith("\n") || remoteStr.endsWith("\n");
  const merged = outLines.length === 0 ? "" : outLines.join("\n") + (addNl ? "\n" : "");
  return {
    merged,
    clean: conflictCount === 0,
    hasConflicts: conflictCount > 0,
    conflictCount,
  };
}

function resolveCanonicalPath(targetAbs) {
  const parts = [];
  let cur = path.resolve(targetAbs);
  while (true) {
    try {
      fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") {
        const parent = path.dirname(cur);
        if (parent === cur) return path.resolve(targetAbs);
        parts.push(path.basename(cur));
        cur = parent;
        continue;
      }
      return null;
    }
    try {
      const real = fs.realpathSync(cur);
      return parts.length > 0 ? path.join(real, ...parts.reverse()) : real;
    } catch {
      return null;
    }
  }
}

function assertNotSymlinkFile(filePath, label) {
  let lst;
  try {
    lst = fs.lstatSync(filePath);
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw err;
  }
  if (lst.isSymbolicLink()) {
    throw new Error(`Security error: refusing symlink ${label} (${filePath})`);
  }
  if (!lst.isFile()) {
    throw new Error(`Security error: refusing non-regular ${label} (${filePath})`);
  }
  return lst;
}

function findConfiguredTargetPath(cfg, kind, slug) {
  if (kind === "rule") {
    const rules = cfg.rules || [
      { slug: "codex/AGENTS.md", targetPath: "~/.codex/AGENTS.md" },
      { slug: "antigravity/AGENTS.md", targetPath: "~/.gemini/config/AGENTS.md" },
      { slug: "claude/CLAUDE.md", targetPath: "~/.claude/CLAUDE.md" },
    ];
    const hit = rules.find((r) => r?.slug === slug);
    return hit?.targetPath || "";
  }
  if (kind === "knowledge") {
    const hit = (cfg.knowledge || []).find((k) => k?.slug === slug);
    return hit?.targetPath || "";
  }
  if (kind === "skill") {
    const roots = cfg.skillRoots || ["~/.agents/skills"];
    if (roots[0]) {
      return `${roots[0].replace(/\/+$/, "")}/${slug}`;
    }
  }
  return "";
}

function resolveValidatedLocalTarget(targetPath, cfg, ctx) {
  if (
    typeof targetPath !== "string" ||
    !targetPath.startsWith("~/") ||
    targetPath.includes("\0") ||
    targetPath.includes("\\") ||
    targetPath.split("/").some((s) => s === "..")
  ) {
    throw new Error(`Security error: refusing unsafe targetPath: ${String(targetPath)}`);
  }

  const homeDir = ctx?.homeDir || os.homedir();
  const unresolvedHome = path.resolve(homeDir);
  const unresolvedAbs = path.join(unresolvedHome, targetPath.slice(2));
  const relUnresolved = path.relative(unresolvedHome, unresolvedAbs);
  if (!relUnresolved || relUnresolved.startsWith("..") || path.isAbsolute(relUnresolved)) {
    throw new Error(`Security error: targetPath escapes home directory: ${targetPath}`);
  }

  // Walk every path segment BEFORE realpathSync/allowlist resolution to block symlinked parents & leaf symlinks
  const segs = relUnresolved.split(path.sep).filter(Boolean);
  let cur = unresolvedHome;
  for (let i = 0; i < segs.length; i += 1) {
    cur = path.join(cur, segs[i]);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === "ENOENT") break;
      throw err;
    }
    if (lst.isSymbolicLink()) {
      throw new Error(`Security error: refusing symlink along local target path (${cur})`);
    }
    const isFinal = i === segs.length - 1;
    if (isFinal) {
      if (!lst.isFile()) {
        throw new Error(`Security error: refusing non-regular local target file (${cur})`);
      }
    } else if (!lst.isDirectory()) {
      throw new Error(`Security error: refusing non-directory parent along target path (${cur})`);
    }
  }

  const canonHome = resolveCanonicalPath(unresolvedHome);
  const canonTarget = resolveCanonicalPath(unresolvedAbs);
  if (!canonHome || !canonTarget) {
    throw new Error(`Security error: unable to resolve canonical target path: ${targetPath}`);
  }
  const relCanon = path.relative(canonHome, canonTarget);
  if (!relCanon || relCanon.startsWith("..") || path.isAbsolute(relCanon)) {
    throw new Error(`Security error: canonical targetPath escapes home directory: ${targetPath}`);
  }

  const resolveTarget = ctx?.resolveAllowedPullTarget || defaultResolveAllowedPullTarget;
  const abs = resolveTarget(targetPath, cfg, homeDir);
  if (!abs) {
    const err = new Error(`Security error: refusing unconfigured targetPath: ${targetPath}`);
    err.code = "OAV_UNCONFIGURED_TARGET";
    throw err;
  }

  assertNotSymlinkFile(unresolvedAbs, "local target file");
  assertNotSymlinkFile(abs, "local target file");
  return abs;
}

function decryptOrFailClosed(content, flags, label, env = process.env) {
  if (!isEncryptedEnvelope(content)) {
    return { text: String(content ?? ""), encrypted: false, passphrase: "" };
  }
  const hasPassphrase =
    (typeof flags.passphrase === "string" && flags.passphrase.length > 0) ||
    Boolean(env.OAV_E2EE_PASSPHRASE);
  if (!hasPassphrase) {
    throw new Error(
      `Cannot diff/merge encrypted item (${label}): item uses E2EE (oav-e2ee-v1:) and no passphrase was provided via --passphrase or OAV_E2EE_PASSPHRASE.`,
    );
  }
  const passphrase = resolvePassphrase(flags, env);
  const text = decryptContent(content, passphrase);
  return { text, encrypted: true, passphrase };
}

function writeLocalFileAtomically(absPath, content, { noBackup = false } = {}) {
  const existingStat = assertNotSymlinkFile(absPath, "local target file");
  const backupPath = `${absPath}.bak`;

  if (!noBackup && existingStat) {
    assertNotSymlinkFile(backupPath, "backup file");
    const origBytes = fs.readFileSync(absPath);
    const bakTmp = `${backupPath}.oav-tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;
    try {
      fs.writeFileSync(bakTmp, origBytes, { flag: "wx", mode: 0o600 });
      if (process.platform !== "win32") {
        try {
          fs.chmodSync(bakTmp, 0o600);
        } catch {
          // ignore
        }
      }
      fs.renameSync(bakTmp, backupPath);
    } catch (err) {
      try {
        if (fs.existsSync(bakTmp)) fs.unlinkSync(bakTmp);
      } catch {
        // ignore
      }
      throw err;
    }
  }

  fs.mkdirSync(path.dirname(absPath), { recursive: true });
  const writeMode = existingStat && process.platform !== "win32" ? existingStat.mode & 0o777 : 0o644;
  const effectiveMode = writeMode & 0o200 ? writeMode : 0o644;
  const tmpPath = `${absPath}.oav-tmp-${process.pid}-${crypto.randomBytes(6).toString("hex")}`;

  try {
    fs.writeFileSync(tmpPath, content, { encoding: "utf8", flag: "wx", mode: effectiveMode });
    if (process.platform !== "win32") {
      try {
        fs.chmodSync(tmpPath, effectiveMode);
      } catch {
        // ignore
      }
    }
    fs.renameSync(tmpPath, absPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }

  return { backupPath: !noBackup && existingStat ? backupPath : null };
}

/**
 * CLI handler for `oav diff [kind] [slug] [--e2ee] [--passphrase <p>] [--json]`.
 */
export async function cmdDiff(ctx, rest = [], flags = {}) {
  const cfg = ctx.loadConfig();
  const state = ctx.loadSyncState();
  const env = ctx.env || process.env;
  const [kindArg, slugArg] = rest;

  if (kindArg && !VALID_KINDS.has(kindArg)) {
    throw new Error(`Invalid item kind '${kindArg}'. Expected one of: rule, skill, knowledge`);
  }

  const diffs = [];

  if (kindArg && slugArg) {
    const { item: remote } = await ctx.apiRequest(
      cfg,
      `/api/items/${encodeURIComponent(kindArg)}/${encodeURIComponent(slugArg)}`,
    );
    const targetPath = remote.targetPath || findConfiguredTargetPath(cfg, kindArg, slugArg);
    const abs = resolveValidatedLocalTarget(targetPath, cfg, ctx);
    const remoteDec = decryptOrFailClosed(remote.content, flags, `${kindArg}/${slugArg}`, env);
    const localExists = fs.existsSync(abs);
    const localText = localExists ? fs.readFileSync(abs, "utf8") : "";
    const localSha = sha256Hex(localText);

    const key = `${kindArg}:${slugArg}`;
    const basePlainSha = state[key];
    const baseRemoteSha = state.__remoteSha?.[key] || state[key];
    const localChanged = basePlainSha ? localSha !== basePlainSha : localText !== remoteDec.text;
    const remoteChanged = baseRemoteSha
      ? remote.sha256 !== baseRemoteSha
      : localText !== remoteDec.text;
    const conflict = Boolean(basePlainSha && localChanged && remoteChanged && localText !== remoteDec.text);

    const diff = formatUnifiedDiff(remoteDec.text, localText, {
      oldLabel: `remote/${kindArg}/${slugArg} (v${remote.version})`,
      newLabel: `local/${targetPath}`,
    });

    diffs.push({
      kind: kindArg,
      slug: slugArg,
      targetPath,
      localPath: abs,
      version: remote.version,
      changed: localText !== remoteDec.text,
      conflict,
      diff,
    });
  } else {
    const { items: remoteMetas } = await ctx.apiRequest(cfg, "/api/items?limit=500&compact=1");

    for (const meta of remoteMetas || []) {
      if (kindArg && meta.kind !== kindArg) continue;
      const targetPath = meta.targetPath || findConfiguredTargetPath(cfg, meta.kind, meta.slug);
      if (!targetPath) continue;

      let abs;
      try {
        abs = resolveValidatedLocalTarget(targetPath, cfg, ctx);
      } catch (err) {
        if (err && err.code === "OAV_UNCONFIGURED_TARGET") {
          console.warn(
            `  [blocked] Refusing unconfigured targetPath for ${meta.kind}/${meta.slug}: ${targetPath}`,
          );
          continue;
        }
        throw err;
      }

      const lst = assertNotSymlinkFile(abs, "local target file");
      const localText = lst ? fs.readFileSync(abs, "utf8") : "";
      const localSha = sha256Hex(localText);
      const key = `${meta.kind}:${meta.slug}`;
      const isTrackedE2ee = Boolean(state.__e2ee?.[key]);

      if (!isTrackedE2ee && lst && localSha === meta.sha256) {
        continue;
      }
      if (isTrackedE2ee && lst && state[key] === localSha && state.__remoteSha?.[key] === meta.sha256) {
        continue;
      }

      const { item: remote } = await ctx.apiRequest(
        cfg,
        `/api/items/${encodeURIComponent(meta.kind)}/${encodeURIComponent(meta.slug)}`,
      );
      const remoteDec = decryptOrFailClosed(remote.content, flags, `${meta.kind}/${meta.slug}`, env);
      if (localText === remoteDec.text) continue;

      const basePlainSha = state[key];
      const baseRemoteSha = state.__remoteSha?.[key] || state[key];
      const localChanged = basePlainSha ? localSha !== basePlainSha : true;
      const remoteChanged = baseRemoteSha ? remote.sha256 !== baseRemoteSha : true;
      const conflict = Boolean(basePlainSha && localChanged && remoteChanged);

      const diff = formatUnifiedDiff(remoteDec.text, localText, {
        oldLabel: `remote/${meta.kind}/${meta.slug} (v${remote.version})`,
        newLabel: `local/${targetPath}`,
      });

      diffs.push({
        kind: meta.kind,
        slug: meta.slug,
        targetPath,
        localPath: abs,
        version: remote.version,
        changed: true,
        conflict,
        diff,
      });
    }
  }

  if (flags.json) {
    console.log(JSON.stringify({ diffs }, null, 2));
  } else {
    const changed = diffs.filter((d) => d.changed);
    if (changed.length === 0) {
      console.log(
        kindArg && slugArg
          ? `No differences for ${kindArg}/${slugArg}.`
          : "All tracked items match cloud.",
      );
    } else {
      for (const d of changed) {
        if (d.conflict) {
          console.log(
            `[CONFLICT] ${d.kind}/${d.slug}: both local and remote diverged since last sync. Run 'oav resolve ${d.kind} ${d.slug} --keep merge'.`,
          );
        }
        process.stdout.write(d.diff);
      }
    }
  }

  return { diffs };
}

/**
 * CLI handler for `oav resolve <kind> <slug> --keep <local|remote|merge> [--no-push] [--no-backup] [--e2ee] [--allow-secrets]`.
 */
export async function cmdResolve(ctx, rest = [], flags = {}) {
  const [kind, slug] = rest;
  const keep = typeof flags.keep === "string" ? flags.keep.trim().toLowerCase() : "";
  if (!kind || !slug || !VALID_KINDS.has(kind) || !VALID_KEEP_MODES.has(keep)) {
    throw new Error(
      "Usage: oav resolve <rule|skill|knowledge> <slug> --keep <local|remote|merge> [--no-push] [--no-backup] [--e2ee] [--allow-secrets]",
    );
  }

  const cfg = ctx.loadConfig();
  const state = ctx.loadSyncState();
  const env = ctx.env || process.env;
  const key = `${kind}:${slug}`;

  const { item: remote } = await ctx.apiRequest(
    cfg,
    `/api/items/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}`,
  );
  const targetPath = remote.targetPath || findConfiguredTargetPath(cfg, kind, slug);
  const abs = resolveValidatedLocalTarget(targetPath, cfg, ctx);

  // SEC-V4-MERGE-04: Fail closed if remote is E2EE without passphrase
  const remoteDec = decryptOrFailClosed(remote.content, flags, `${kind}/${slug}`, env);
  const useE2ee = Boolean(remoteDec.encrypted || flags.e2ee || cfg.e2ee || state.__e2ee?.[key]);
  const passphrase = useE2ee ? remoteDec.passphrase || resolvePassphrase(flags, env) : "";

  if (keep === "local") {
    const localStat = assertNotSymlinkFile(abs, "local target file");
    if (!localStat) {
      throw new Error(`Local file not found at ${abs}; cannot resolve with --keep local.`);
    }
    const localText = fs.readFileSync(abs, "utf8");
    const payloadContent = useE2ee ? encryptContent(localText, passphrase) : localText;

    const putRes = await ctx.apiRequest(
      cfg,
      `/api/items/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}`,
      {
        method: "PUT",
        body: JSON.stringify({
          title: remote.title || path.basename(slug),
          content: payloadContent,
          targetPath,
          sourceDevice: cfg.device || os.hostname(),
          expectedSha256: remote.sha256,
          force: false,
          allowSecrets: Boolean(flags["allow-secrets"]),
        }),
      },
    );

    state[key] = sha256Hex(localText);
    state.__remoteSha = state.__remoteSha || {};
    state.__remoteSha[key] = putRes.item?.sha256 || sha256Hex(payloadContent);
    state.__e2ee = state.__e2ee || {};
    if (useE2ee) state.__e2ee[key] = true;
    else delete state.__e2ee[key];
    ctx.saveSyncState(state);

    const result = {
      strategy: "local",
      kind,
      slug,
      targetPath,
      localPath: abs,
      pushed: true,
      clean: true,
      hasConflicts: false,
      conflictCount: 0,
      version: putRes.item?.version,
      sha256: putRes.item?.sha256,
      exitCode: 0,
    };
    if (flags.json) console.log(JSON.stringify(result, null, 2));
    else console.log(`Resolved ${kind}/${slug} using local copy (pushed v${result.version ?? "?"}).`);
    return result;
  }

  if (keep === "remote") {
    const { backupPath } = writeLocalFileAtomically(abs, remoteDec.text, {
      noBackup: Boolean(flags["no-backup"]),
    });
    state[key] = sha256Hex(remoteDec.text);
    state.__remoteSha = state.__remoteSha || {};
    state.__remoteSha[key] = remote.sha256;
    state.__e2ee = state.__e2ee || {};
    if (remoteDec.encrypted) state.__e2ee[key] = true;
    else delete state.__e2ee[key];
    ctx.saveSyncState(state);

    const result = {
      strategy: "remote",
      kind,
      slug,
      targetPath,
      localPath: abs,
      backupPath,
      pushed: false,
      clean: true,
      hasConflicts: false,
      conflictCount: 0,
      version: remote.version,
      sha256: remote.sha256,
      exitCode: 0,
    };
    if (flags.json) console.log(JSON.stringify(result, null, 2));
    else console.log(`Resolved ${kind}/${slug} using remote v${remote.version} -> ${abs}`);
    return result;
  }

  // keep === "merge"
  const localStat = assertNotSymlinkFile(abs, "local target file");
  if (!localStat) {
    throw new Error(`Local file not found at ${abs}; cannot resolve with --keep merge.`);
  }
  const localText = fs.readFileSync(abs, "utf8");

  const baseSha = state.__remoteSha?.[key] || state[key] || "";
  let baseText = null;
  let baseVersion = null;

  if (baseSha) {
    let versions = [];
    try {
      const verRes = await ctx.apiRequest(
        cfg,
        `/api/versions/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}`,
      );
      versions = Array.isArray(verRes?.versions) ? verRes.versions : [];
    } catch {
      versions = [];
    }
    const baseMeta = versions.find((v) => v && v.sha256 === baseSha);
    if (baseMeta && Number.isInteger(baseMeta.version)) {
      let snapRes = null;
      try {
        snapRes = await ctx.apiRequest(
          cfg,
          `/api/versions/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}/${baseMeta.version}`,
        );
      } catch {
        snapRes = null;
      }
      if (typeof snapRes?.version?.content === "string") {
        // SEC-V4-MERGE-04: Fail closed if base snapshot is E2EE without passphrase
        const baseDec = decryptOrFailClosed(
          snapRes.version.content,
          flags,
          `${kind}/${slug}@v${baseMeta.version}`,
          env,
        );
        baseText = baseDec.text;
        baseVersion = baseMeta.version;
      }
    }
  }

  const mergeRes = threeWayMerge(baseText, localText, remoteDec.text);
  const { backupPath } = writeLocalFileAtomically(abs, mergeRes.merged, {
    noBackup: Boolean(flags["no-backup"]),
  });

  // SEC-V4-MERGE-03: NEVER push conflict markers to cloud!
  if (!mergeRes.clean) {
    if (!ctx.skipExitCode) {
      process.exitCode = 1;
    }
    const result = {
      strategy: "merge",
      kind,
      slug,
      targetPath,
      localPath: abs,
      backupPath,
      baseVersion,
      pushed: false,
      clean: false,
      hasConflicts: true,
      conflictCount: mergeRes.conflictCount,
      exitCode: 1,
    };
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.error(
        `Merge produced ${mergeRes.conflictCount} conflict(s) in ${abs}. Conflict markers were NOT pushed to cloud. Edit the file manually, then run: oav resolve ${kind} ${slug} --keep local`,
      );
    }
    return result;
  }

  let pushed = false;
  let version = remote.version;
  let newSha = remote.sha256;

  if (!flags["no-push"]) {
    const payloadContent = useE2ee ? encryptContent(mergeRes.merged, passphrase) : mergeRes.merged;
    const putRes = await ctx.apiRequest(
      cfg,
      `/api/items/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}`,
      {
        method: "PUT",
        body: JSON.stringify({
          title: remote.title || path.basename(slug),
          content: payloadContent,
          targetPath,
          sourceDevice: cfg.device || os.hostname(),
          expectedSha256: remote.sha256,
          force: false,
          allowSecrets: Boolean(flags["allow-secrets"]),
        }),
      },
    );
    pushed = true;
    version = putRes.item?.version ?? version;
    newSha = putRes.item?.sha256 || sha256Hex(payloadContent);

    state[key] = sha256Hex(mergeRes.merged);
    state.__remoteSha = state.__remoteSha || {};
    state.__remoteSha[key] = newSha;
    state.__e2ee = state.__e2ee || {};
    if (useE2ee) state.__e2ee[key] = true;
    else delete state.__e2ee[key];
    ctx.saveSyncState(state);
  }

  const result = {
    strategy: "merge",
    kind,
    slug,
    targetPath,
    localPath: abs,
    backupPath,
    baseVersion,
    pushed,
    clean: true,
    hasConflicts: false,
    conflictCount: 0,
    version,
    sha256: newSha,
    exitCode: 0,
  };
  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(
      `Cleanly merged ${kind}/${slug}${baseVersion ? ` (base v${baseVersion})` : ""} -> ${abs}${pushed ? ` and pushed v${version}` : " (local only, --no-push)"}.`,
    );
  }
  return result;
}
