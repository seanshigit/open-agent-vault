import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanLocalSecrets } from "./adapters.mjs";

export const MAX_NOTE_BYTES = 256 * 1024;
export const MAX_RECONCILE_BYTES = 64 * 1024;

const E2EE_PREFIX = "oav-e2ee-v1:";
const VALID_SLUG_RE = /^[a-zA-Z0-9._-]{1,64}$/;
const VALID_SECTION_ID_RE = /^s\d{4,6}$/;
const VALID_SHA256_RE = /^[a-f0-9]{64}$/i;
const VALID_OUTLINE_KINDS = new Set(["skill", "rule", "knowledge", "context"]);
const VALID_NOTE_STATUSES = new Set(["active", "pending_verification"]);
const VALID_FEEDBACK_OUTCOMES = new Set(["used", "rejected", "outdated"]);
const VALID_FEEDBACK_KINDS = new Set(["memory", "context"]);

function validateSlug(raw, label = "slug") {
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!s || s === "." || s === ".." || !VALID_SLUG_RE.test(s)) {
    throw new Error(`Invalid ${label}: must match /^[a-zA-Z0-9._-]{1,64}$/`);
  }
  return s;
}

function validateOptionalSlug(raw, label) {
  if (raw === undefined || raw === null || raw === "") return "";
  return validateSlug(raw, label);
}

/**
 * Linear-time fence detector (CommonMark: 0..3 leading spaces + >=3 backticks or tildes).
 * Zero backtracking regexes.
 */
function parseFenceMarker(line) {
  let i = 0;
  while (i < line.length && i < 3 && line[i] === " ") i += 1;
  const ch = line[i];
  if (ch !== "`" && ch !== "~") return null;
  let count = 0;
  while (i + count < line.length && line[i + count] === ch) count += 1;
  if (count < 3) return null;
  const rest = line.slice(i + count);
  return { ch, count, rest };
}

/**
 * Linear-time ATX heading parser (0..3 leading spaces + 1..6 '#' + space/tab/EOL).
 */
function parseAtxHeading(line) {
  let i = 0;
  while (i < line.length && i < 3 && line[i] === " ") i += 1;
  let level = 0;
  while (i + level < line.length && level < 7 && line[i + level] === "#") level += 1;
  if (level < 1 || level > 6) return null;
  const nextIdx = i + level;
  if (nextIdx < line.length && line[nextIdx] !== " " && line[nextIdx] !== "\t") {
    return null;
  }
  let text = line.slice(nextIdx).trim();
  // Strip optional CommonMark closing '#' sequence preceded by whitespace
  if (text.endsWith("#")) {
    let end = text.length;
    while (end > 0 && text[end - 1] === "#") end -= 1;
    if (end === 0 || text[end - 1] === " " || text[end - 1] === "\t") {
      text = text.slice(0, end).trim();
    }
  }
  return { level, text };
}

function normalizeHeadingInput(rawHeading) {
  let s = String(rawHeading ?? "").trim();
  if (/^#{1,6}(?:\s|$)/.test(s)) {
    s = s.replace(/^#{1,6}\s*/, "").trim();
  }
  return s;
}

function formatBulletLine(bulletLine, dateStr) {
  const normalized = String(bulletLine ?? "").replace(/\r\n/g, "\n").trim();
  if (!normalized) {
    throw new Error("Note content must be non-empty");
  }
  const lines = normalized.split("\n");
  if (/^[-*]\s+/.test(lines[0])) {
    return lines.map((l, idx) => (idx === 0 ? l : `  ${l}`)).join("\n");
  }
  const prefix = `- ${dateStr}: `;
  return lines.map((l, idx) => (idx === 0 ? `${prefix}${l}` : `  ${l}`)).join("\n");
}

/**
 * Pure linear-time fence-aware Markdown section bullet inserter (US-03 / V5-BASE-04).
 * - Fails closed if `markdown` starts with `oav-e2ee-v1:`.
 * - Ignores `#` headings inside ``` or ~~~ code fences (including unclosed fences).
 * - Case-insensitive trimmed heading match; inserts bullet at end of the matched section
 *   (before the next same-or-higher-level heading) or appends a new `## <heading>` section at EOF.
 */
export function insertBulletIntoMarkdownSection(markdown, heading, bulletLine, opts = {}) {
  const rawMd = String(markdown ?? "");
  if (rawMd.startsWith(E2EE_PREFIX)) {
    throw new Error(
      "Refusing to append plaintext note to an E2EE encrypted context (oav-e2ee-v1:). Decrypt locally first.",
    );
  }

  const cleanHeading = normalizeHeadingInput(heading);
  if (!cleanHeading) {
    throw new Error("Section heading must be non-empty");
  }
  if (/[\x00\r\n]/.test(cleanHeading)) {
    throw new Error("Section heading must be a single line without control characters");
  }

  const dateStr =
    typeof opts.date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(opts.date)
      ? opts.date
      : new Date().toISOString().slice(0, 10);
  const formattedBullet = formatBulletLine(bulletLine, dateStr);
  const bulletLines = formattedBullet.split("\n");

  const normalizedMd = rawMd.replace(/\r\n/g, "\n");
  if (!normalizedMd.trim()) {
    return `## ${cleanHeading}\n\n${formattedBullet}\n`;
  }

  const hasTrailingNl = normalizedMd.endsWith("\n");
  const lines = (hasTrailingNl ? normalizedMd.slice(0, -1) : normalizedMd).split("\n");
  const targetLower = cleanHeading.toLowerCase();

  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;
  let matchIdx = -1;
  let matchLevel = 0;
  let sectionEndIdx = lines.length;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const fence = parseFenceMarker(line);
    if (!inFence) {
      if (fence && !(fence.ch === "`" && fence.rest.includes("`"))) {
        inFence = true;
        fenceChar = fence.ch;
        fenceLen = fence.count;
        continue;
      }
      const h = parseAtxHeading(line);
      if (h) {
        if (matchIdx === -1) {
          if (h.text.toLowerCase() === targetLower) {
            matchIdx = i;
            matchLevel = h.level;
          }
        } else if (h.level <= matchLevel) {
          sectionEndIdx = i;
          break;
        }
      }
    } else if (fence && fence.ch === fenceChar && fence.count >= fenceLen && fence.rest.trim() === "") {
      inFence = false;
      fenceChar = "";
      fenceLen = 0;
    }
  }

  if (matchIdx === -1) {
    const trimmedBody = normalizedMd.trimEnd();
    return `${trimmedBody}\n\n## ${cleanHeading}\n\n${formattedBullet}\n`;
  }

  // Locate last non-blank line inside [matchIdx, sectionEndIdx - 1]
  let lastContentIdx = sectionEndIdx - 1;
  while (lastContentIdx > matchIdx && lines[lastContentIdx].trim() === "") {
    lastContentIdx -= 1;
  }

  const before = lines.slice(0, lastContentIdx + 1);
  const after = lines.slice(sectionEndIdx);
  const out = [...before];

  if (lastContentIdx === matchIdx) {
    out.push("");
  }
  out.push(...bulletLines);

  if (after.length > 0) {
    out.push("");
    out.push(...after);
  }

  return `${out.join("\n")}\n`;
}

/**
 * Reads UTF-8 text from a stream (default `process.stdin`) with a hard streaming byte ceiling
 * (default 256 KiB) to prevent OOM DoS on unbounded pipes (SEC-V5-REC-02).
 */
export function readBoundedStdin(stream = process.stdin, maxBytes = MAX_NOTE_BYTES) {
  const limit =
    Number.isFinite(maxBytes) && maxBytes > 0 ? Math.floor(maxBytes) : MAX_NOTE_BYTES;

  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      stream.off("data", onData);
      stream.off("end", onEnd);
      stream.off("error", onError);
    };

    const onData = (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
      totalBytes += buf.byteLength;
      if (totalBytes > limit) {
        settled = true;
        cleanup();
        try {
          if (typeof stream.pause === "function") stream.pause();
          if (typeof stream.destroy === "function") stream.destroy();
        } catch {
          // ignore stream cleanup error
        }
        reject(new Error(`Stdin input exceeds maximum allowed size of ${limit} bytes`));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks).toString("utf8"));
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    stream.on("data", onData);
    stream.on("end", onEnd);
    stream.on("error", onError);
  });
}

function readBoundedNoteFile(filePath, homeDir = os.homedir(), maxBytes = MAX_NOTE_BYTES) {
  if (typeof filePath !== "string" || !filePath.trim() || /[\x00\r\n]/.test(filePath)) {
    throw new Error("Invalid --file path: empty or contains control characters");
  }
  const trimmed = filePath.trim();
  const abs = trimmed.startsWith("~/")
    ? path.join(path.resolve(homeDir), trimmed.slice(2))
    : path.resolve(trimmed);
  const lst = fs.lstatSync(abs);
  if (lst.isSymbolicLink()) {
    throw new Error(`Security error: refusing to read symlink note file (${abs})`);
  }
  if (!lst.isFile()) {
    throw new Error(`Security error: refusing to read non-regular note file (${abs})`);
  }
  if (lst.size > maxBytes) {
    throw new Error(`Note file exceeds maximum allowed size of ${maxBytes} bytes (${lst.size} B)`);
  }
  return fs.readFileSync(abs, "utf8");
}

function resolveOutlineOrSectionTarget(rest, flags, expectSectionId) {
  const args = (rest || []).filter(Boolean);
  let kind;
  let slug;
  let sectionId = null;

  if (flags.context) {
    kind = "context";
    slug = args[0];
    if (expectSectionId) sectionId = args[1];
  } else {
    kind = args[0];
    slug = args[1];
    if (expectSectionId) sectionId = args[2];
  }

  if (!kind || !VALID_OUTLINE_KINDS.has(kind) || !slug) {
    throw new Error(
      expectSectionId
        ? "Usage: oav section <skill|rule|knowledge|context> <slug> <sectionId> [--offset N] [--max-bytes N] [--expected-sha256 <sha>] [--json]"
        : "Usage: oav outline <skill|rule|knowledge|context> <slug> [--json]",
    );
  }
  if (expectSectionId && (!sectionId || !VALID_SECTION_ID_RE.test(sectionId))) {
    throw new Error(`Invalid sectionId '${sectionId || ""}': expected format s0000..s999999`);
  }
  return { kind, slug, sectionId };
}

/**
 * CLI handler for `oav outline <kind> <slug> [--json]` (or `oav outline <slug> --context [--json]`).
 */
export async function cmdOutline(ctx, rest = [], flags = {}) {
  const { kind, slug } = resolveOutlineOrSectionTarget(rest, flags, false);
  const cfg = ctx.loadConfig();
  const basePath =
    kind === "context"
      ? `/api/contexts/${encodeURIComponent(slug)}`
      : `/api/items/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}`;

  const data = await ctx.apiRequest(cfg, `${basePath}?view=outline`);
  const outline = data.outline || data;

  if (flags.json) {
    console.log(JSON.stringify(data, null, 2));
    return data;
  }

  if (outline.encrypted) {
    console.log(
      `${kind}/${slug} (v${outline.version ?? "?"}, ${outline.totalBytes ?? 0} B) [ENCRYPTED: oav-e2ee-v1 — fetch full content and decrypt locally]`,
    );
    return data;
  }

  console.log(
    `Outline: ${kind}/${slug} (v${outline.version ?? "?"}, sha256:${String(outline.sha256 || "").slice(0, 12)}, ${outline.totalLines ?? 0} lines, ${outline.totalBytes ?? 0} B)`,
  );
  const sections = Array.isArray(outline.sections) ? outline.sections : [];
  if (sections.length === 0) {
    console.log("  (no sections)");
    return data;
  }
  console.log("  ID      | Lvl | Lines       | Bytes  | Heading");
  console.log("  --------+-----+-------------+--------+--------------------------------");
  for (const s of sections) {
    const idCol = String(s.sectionId || "").padEnd(7);
    const lvlCol = String(s.level ?? 0).padStart(3);
    const linesCol = `${s.startLine ?? 0}-${s.endLine ?? 0}`.padEnd(11);
    const bytesCol = String(s.byteLength ?? 0).padStart(6);
    console.log(`  ${idCol} | ${lvlCol} | ${linesCol} | ${bytesCol} | ${s.heading || ""}`);
  }
  return data;
}

/**
 * CLI handler for `oav section <kind> <slug> <sectionId> [--offset N] [--max-bytes N] [--expected-sha256 <sha>] [--json]`.
 */
export async function cmdSection(ctx, rest = [], flags = {}) {
  const { kind, slug, sectionId } = resolveOutlineOrSectionTarget(rest, flags, true);
  const cfg = ctx.loadConfig();

  const params = new URLSearchParams({ view: "section", sectionId });

  if (flags.offset !== undefined && flags.offset !== false && flags.offset !== "") {
    const offset = Number(flags.offset);
    if (!Number.isInteger(offset) || offset < 0) {
      throw new Error(`Invalid --offset '${flags.offset}': expected a non-negative integer`);
    }
    params.set("offset", String(offset));
  }

  const rawMaxBytes = flags["max-bytes"] ?? flags.maxBytes;
  if (rawMaxBytes !== undefined && rawMaxBytes !== false && rawMaxBytes !== "") {
    const maxBytes = Number(rawMaxBytes);
    if (!Number.isInteger(maxBytes) || maxBytes <= 0) {
      throw new Error(`Invalid --max-bytes '${rawMaxBytes}': expected a positive integer`);
    }
    params.set("maxBytes", String(maxBytes));
  }

  const rawExpectedSha = flags["expected-sha256"] ?? flags["expected-sha"] ?? flags.expectedSha256;
  if (typeof rawExpectedSha === "string" && rawExpectedSha.trim()) {
    const sha = rawExpectedSha.trim();
    if (!VALID_SHA256_RE.test(sha)) {
      throw new Error(`Invalid --expected-sha256 '${sha}': expected 64-char hex SHA-256`);
    }
    params.set("expectedSha256", sha);
  }

  const basePath =
    kind === "context"
      ? `/api/contexts/${encodeURIComponent(slug)}`
      : `/api/items/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}`;

  const data = await ctx.apiRequest(cfg, `${basePath}?${params.toString()}`);
  const section = data.section || data;

  if (flags.json) {
    console.log(JSON.stringify(data, null, 2));
    return data;
  }

  process.stdout.write(String(section.content ?? ""));
  if (section.content && !String(section.content).endsWith("\n")) {
    process.stdout.write("\n");
  }
  if (section.truncated) {
    console.error(
      `[truncated] Returned ${section.byteLength}/${section.totalSectionBytes} B. Continue with --offset ${section.nextOffset}`,
    );
  }
  return data;
}

function truncateUtf8Bytes(str, maxBytes) {
  const text = String(str ?? "");
  const buf = Buffer.from(text, "utf8");
  if (buf.byteLength <= maxBytes) return text;
  let end = maxBytes;
  while (end > 0 && (buf[end] & 0xc0) === 0x80) {
    end -= 1;
  }
  return buf.subarray(0, end).toString("utf8");
}

/**
 * CLI handler for `oav note <slug> [--section "<Heading>"] [--stdin | --text "..." | --file <path>]
 *   [--project <slug>] [--status active|pending_verification] [--reconcile]
 *   [--force] [--allow-secrets] [--json]`.
 */
export async function cmdNote(ctx, rest = [], flags = {}) {
  const slug = validateSlug(rest[0], "context slug");
  const project = validateOptionalSlug(flags.project, "project slug");
  const sectionHeading = typeof flags.section === "string" ? flags.section.trim() : "";

  let status;
  if (flags.status !== undefined && flags.status !== false && flags.status !== "") {
    const rawStatus = String(flags.status).trim();
    if (!VALID_NOTE_STATUSES.has(rawStatus)) {
      throw new Error(
        `Invalid --status '${rawStatus}': expected 'active' or 'pending_verification'`,
      );
    }
    status = rawStatus;
  }

  const hasStdin = Boolean(flags.stdin);
  const hasFile = typeof flags.file === "string" && flags.file.length > 0;
  const hasText = typeof flags.text === "string" && flags.text.length > 0;
  const sourceCount = Number(hasStdin) + Number(hasFile) + Number(hasText);
  if (sourceCount !== 1) {
    throw new Error(
      'Usage: oav note <slug> [--section "<Heading>"] (--stdin | --text "<note>" | --file <path>) [--project <slug>] [--status active|pending_verification] [--reconcile] [--force] [--json]',
    );
  }

  let noteText;
  if (hasStdin) {
    noteText = await readBoundedStdin(ctx?.stdin || process.stdin, MAX_NOTE_BYTES);
  } else if (hasFile) {
    noteText = readBoundedNoteFile(flags.file, ctx?.homeDir || os.homedir(), MAX_NOTE_BYTES);
  } else {
    noteText = String(flags.text);
    if (Buffer.byteLength(noteText, "utf8") > MAX_NOTE_BYTES) {
      throw new Error(`Note text exceeds maximum allowed size of ${MAX_NOTE_BYTES} bytes`);
    }
  }

  if (!noteText.trim()) {
    throw new Error("Note content must be non-empty");
  }

  // SEC-V5-REC-02 / V5-VETO-07: Local unified 10-rule secret scan BEFORE any network call;
  // Private Key Block (PEM) is UNCONDITIONALLY blocked even if --allow-secrets is passed.
  const localFindings = [
    ...scanLocalSecrets(noteText),
    ...(sectionHeading ? scanLocalSecrets(sectionHeading) : []),
  ];
  const pemFindings = localFindings.filter((f) => f.rule === "Private Key Block");
  if (pemFindings.length > 0) {
    const summary = pemFindings.map((f) => `${f.rule}@L${f.line}`).join(", ");
    throw new Error(
      `422 Blocked locally: Private Key Block detected (${summary}). PEM private keys cannot be overridden with --allow-secrets.`,
    );
  }
  if (localFindings.length > 0 && !flags["allow-secrets"]) {
    const summary = localFindings.map((f) => `${f.rule}@L${f.line}`).join(", ");
    throw new Error(
      `422 Blocked locally: secret pattern(s) detected in note (${summary}). Remove secrets or pass --allow-secrets.`,
    );
  }

  const cfg = ctx.loadConfig();

  // Opt-in prewrite reconciliation (POST /api/contexts/reconcile) with UTF-8 safe <= 64 KiB cap
  const runReconcile = Boolean(flags.reconcile);
  let reconcileRes = null;
  if (runReconcile) {
    const probeContent = truncateUtf8Bytes(noteText, MAX_RECONCILE_BYTES);
    reconcileRes = await ctx.apiRequest(cfg, "/api/contexts/reconcile", {
      method: "POST",
      body: JSON.stringify({
        content: probeContent,
        title: sectionHeading || slug,
        ...(project ? { project } : {}),
      }),
    });

    // SEC-V5-REC-03 / V5-VETO-07: Abort with exit code 2 and 0 PUT calls on review_conflict without --force
    if (reconcileRes?.recommendation === "review_conflict" && !flags.force) {
      if (!ctx?.skipExitCode) {
        process.exitCode = 2;
      }
      const blockedResult = {
        ok: false,
        written: false,
        blocked: true,
        slug,
        section: sectionHeading || null,
        reconcile: reconcileRes,
        exitCode: 2,
      };
      if (flags.json) {
        console.log(JSON.stringify(blockedResult, null, 2));
      } else {
        console.error(
          `Reconcile detected a conflict (${reconcileRes.reason || "review_conflict"}) for context '${slug}'. Zero writes performed. Re-run with --force to override.`,
        );
        for (const c of reconcileRes.candidates || []) {
          console.error(
            `  - ${c.kind}/${c.slug || c.id} [${c.status}] (score=${c.score}): ${String(c.snippet || "").slice(0, 120)}`,
          );
        }
      }
      return blockedResult;
    }
  }

  // Fetch existing context (404 -> create new context)
  let existing = null;
  try {
    const fetched = await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}`);
    existing = fetched?.context || null;
  } catch (err) {
    if (!String(err?.message || "").startsWith("404")) {
      throw err;
    }
  }

  const existingContent = existing?.content || "";
  if (existingContent.startsWith(E2EE_PREFIX)) {
    throw new Error(
      `Refusing to append plaintext note to E2EE encrypted context '${slug}' (oav-e2ee-v1:). Decrypt locally first.`,
    );
  }

  const dateStr =
    typeof ctx?.date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(ctx.date)
      ? ctx.date
      : new Date().toISOString().slice(0, 10);

  let mergedContent;
  if (sectionHeading) {
    mergedContent = insertBulletIntoMarkdownSection(existingContent, sectionHeading, noteText, {
      date: dateStr,
    });
  } else {
    const bullet = formatBulletLine(noteText, dateStr);
    mergedContent = existingContent.trim()
      ? `${existingContent.replace(/\r\n/g, "\n").trimEnd()}\n\n---\n\n${bullet}\n`
      : `${bullet}\n`;
  }

  const putBody = {
    title: existing?.title || (typeof flags.title === "string" && flags.title.trim()) || slug,
    summary: existing?.summary || `Notes for ${slug}`,
    content: mergedContent,
    project: project || existing?.project || "",
    sourceAgent: "cli-note",
    allowSecrets: Boolean(flags["allow-secrets"]),
    force: Boolean(flags.force),
    ...(status ? { status } : !existing ? { status: "active" } : {}),
    ...(existing && !flags.force ? { expectedSha256: existing.sha256 } : {}),
  };

  const saved = await ctx.apiRequest(cfg, `/api/contexts/${encodeURIComponent(slug)}`, {
    method: "PUT",
    body: JSON.stringify(putBody),
  });

  const result = {
    ok: true,
    written: true,
    slug,
    section: sectionHeading || null,
    reconcile: reconcileRes,
    context: saved?.context || saved,
    exitCode: 0,
  };

  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    const ver = result.context?.version ?? "?";
    const st = result.context?.status ?? status ?? "active";
    console.log(
      `Saved note to context '${slug}'${sectionHeading ? ` under "${sectionHeading}"` : ""} (v${ver}, status=${st}).`,
    );
  }
  return result;
}

/**
 * CLI handler for `oav feedback <used|rejected|outdated> <id-or-slug> [--kind memory|context] [--verify] [--superseded-by <id>] [--json]`.
 */
export async function cmdFeedback(ctx, rest = [], flags = {}) {
  const outcome = typeof rest[0] === "string" ? rest[0].trim().toLowerCase() : "";
  const id = typeof rest[1] === "string" ? rest[1].trim() : "";
  const kind =
    typeof flags.kind === "string" && flags.kind.trim()
      ? flags.kind.trim().toLowerCase()
      : "memory";

  if (!VALID_FEEDBACK_OUTCOMES.has(outcome) || !id || !VALID_FEEDBACK_KINDS.has(kind)) {
    throw new Error(
      "Usage: oav feedback <used|rejected|outdated> <id-or-slug> [--kind memory|context] [--verify] [--superseded-by <id>] [--json]",
    );
  }
  validateSlug(id, "record id");

  const supersededBy = validateOptionalSlug(flags["superseded-by"], "supersededBy");
  const verify = Boolean(flags.verify);
  if (verify && outcome !== "used") {
    throw new Error(
      `Invalid --verify flag with outcome '${outcome}': --verify is only valid when outcome is 'used'.`,
    );
  }
  const cfg = ctx.loadConfig();

  const res = await ctx.apiRequest(cfg, "/api/feedback", {
    method: "POST",
    body: JSON.stringify({
      kind,
      id,
      outcome,
      ...(verify ? { verify: true } : {}),
      ...(supersededBy ? { supersededBy } : {}),
    }),
  });

  if (flags.json) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(
      `Recorded '${outcome}' feedback on ${kind}/${id} (status=${res.status ?? "?"}, used=${res.useCount ?? 0}, rejected=${res.rejectCount ?? 0}).`,
    );
  }
  return res;
}
