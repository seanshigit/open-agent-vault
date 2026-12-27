import {
  VaultInputError,
  computeGovernanceMeta,
  isValidGovernanceStatus,
  type MarkdownOutlineResult,
  type MarkdownSectionMeta,
  type MarkdownSectionResult,
} from "./db/types";

export { computeGovernanceMeta, isValidGovernanceStatus };

const enc = new TextEncoder();
const dec = new TextDecoder();
const SECTION_ID_RE = /^s\d{4,6}$/;
const DEFAULT_MAX_BYTES = 8192;
const MIN_MAX_BYTES = 256;
const MAX_MAX_BYTES = 65536;

export function isEncryptedContent(content: string): boolean {
  return content.startsWith("oav-e2ee-v1:");
}

function stripClosingHashes(raw: string): string {
  const s = raw.trim();
  if (!s.endsWith("#")) return s;
  let i = s.length - 1;
  while (i >= 0 && s.charCodeAt(i) === 0x23) i -= 1;
  if (i < 0) return "";
  const prev = s.charCodeAt(i);
  return prev === 0x20 || prev === 0x09 ? s.slice(0, i).trim() : s;
}

function hasNonSpace(buf: Uint8Array, start: number, end: number): boolean {
  for (let i = start; i < end; i += 1) {
    const b = buf[i]!;
    if (b !== 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d) return true;
  }
  return false;
}

function scanOutline(rawBytes: Uint8Array): { totalLines: number; sections: MarkdownSectionMeta[] } {
  const len = rawBytes.byteLength;
  if (len === 0) return { totalLines: 0, sections: [] };

  const headings: Array<{ level: number; heading: string; startLine: number; byteStart: number }> = [];
  let pos = 0;
  let lineNo = 0;
  let fenceChar = 0;
  let fenceLen = 0;

  while (pos < len) {
    lineNo += 1;
    const lineStart = pos;
    let nl = pos;
    while (nl < len && rawBytes[nl] !== 0x0a) nl += 1;
    const contentEnd = nl > lineStart && rawBytes[nl - 1] === 0x0d ? nl - 1 : nl;
    pos = nl < len ? nl + 1 : len;

    // Count up to 4 leading ASCII spaces (4+ spaces is indented code, not fence/heading)
    let p = lineStart;
    while (p < contentEnd && p - lineStart < 4 && rawBytes[p] === 0x20) p += 1;
    const indent = p - lineStart;

    if (fenceChar !== 0) {
      if (indent <= 3 && p < contentEnd && rawBytes[p] === fenceChar) {
        let q = p;
        while (q < contentEnd && rawBytes[q] === fenceChar) q += 1;
        if (q - p >= fenceLen) {
          let onlyWs = true;
          for (let k = q; k < contentEnd; k += 1) {
            if (rawBytes[k] !== 0x20 && rawBytes[k] !== 0x09) {
              onlyWs = false;
              break;
            }
          }
          if (onlyWs) {
            fenceChar = 0;
            fenceLen = 0;
          }
        }
      }
      continue;
    }

    if (indent <= 3 && p < contentEnd) {
      const ch = rawBytes[p]!;
      // CommonMark fenced code block opener (``` or ~~~)
      if (ch === 0x60 || ch === 0x7e) {
        let q = p;
        while (q < contentEnd && rawBytes[q] === ch) q += 1;
        const runLen = q - p;
        if (runLen >= 3) {
          let validOpener = true;
          if (ch === 0x60) {
            for (let k = q; k < contentEnd; k += 1) {
              if (rawBytes[k] === 0x60) {
                validOpener = false;
                break;
              }
            }
          }
          if (validOpener) {
            fenceChar = ch;
            fenceLen = runLen;
            continue;
          }
        }
      }

      // CommonMark ATX heading (H1-H6)
      if (ch === 0x23) {
        let q = p;
        while (q < contentEnd && rawBytes[q] === 0x23 && q - p < 7) q += 1;
        const level = q - p;
        if (level >= 1 && level <= 6 && (q === contentEnd || rawBytes[q] === 0x20 || rawBytes[q] === 0x09)) {
          const text = stripClosingHashes(dec.decode(rawBytes.subarray(q, contentEnd))).slice(0, 200);
          headings.push({ level, heading: text, startLine: lineNo, byteStart: lineStart });
        }
      }
    }
  }

  const sections: MarkdownSectionMeta[] = [];
  if (headings.length === 0) {
    sections.push({
      sectionId: "s0000",
      level: 0,
      heading: "(preamble)",
      startLine: 1,
      endLine: lineNo,
      byteStart: 0,
      byteEnd: len,
      byteLength: len,
    });
    return { totalLines: lineNo, sections };
  }

  const first = headings[0]!;
  if (first.byteStart > 0 && hasNonSpace(rawBytes, 0, first.byteStart)) {
    sections.push({
      sectionId: "s0000",
      level: 0,
      heading: "(preamble)",
      startLine: 1,
      endLine: Math.max(1, first.startLine - 1),
      byteStart: 0,
      byteEnd: first.byteStart,
      byteLength: first.byteStart,
    });
  }

  for (let i = 0; i < headings.length; i += 1) {
    const h = headings[i]!;
    const next = headings[i + 1];
    const byteEnd = next ? next.byteStart : len;
    sections.push({
      sectionId: `s${String(i + 1).padStart(4, "0")}`,
      level: h.level,
      heading: h.heading,
      startLine: h.startLine,
      endLine: next ? Math.max(h.startLine, next.startLine - 1) : lineNo,
      byteStart: h.byteStart,
      byteEnd,
      byteLength: byteEnd - h.byteStart,
    });
  }

  return { totalLines: lineNo, sections };
}

/**
 * Pure linear-time O(N) fence-aware Markdown outline parser.
 * Fails closed on E2EE payloads (`oav-e2ee-v1:`), returning zero sections.
 */
export function parseMarkdownOutline(content: string, sha256?: string): MarkdownOutlineResult {
  const rawBytes = enc.encode(content);
  if (isEncryptedContent(content)) {
    return {
      encrypted: true,
      totalBytes: rawBytes.byteLength,
      totalLines: 0,
      ...(sha256 !== undefined ? { sha256 } : {}),
      sections: [],
    };
  }
  const { totalLines, sections } = scanOutline(rawBytes);
  return {
    encrypted: false,
    totalBytes: rawBytes.byteLength,
    totalLines,
    ...(sha256 !== undefined ? { sha256 } : {}),
    sections,
  };
}

/**
 * Extracts a UTF-8 boundary-safe byte slice of a specific Markdown section.
 * Rejects E2EE payloads, malformed sectionIds, and out-of-range offsets with VaultInputError.
 */
export function readMarkdownSection(
  content: string,
  opts: { sectionId: string; offset?: number; maxBytes?: number },
): MarkdownSectionResult | null {
  if (isEncryptedContent(content)) {
    throw new VaultInputError(
      "Encrypted document cannot be sliced server-side; fetch full content and decrypt locally.",
    );
  }
  if (typeof opts.sectionId !== "string" || !SECTION_ID_RE.test(opts.sectionId)) {
    throw new VaultInputError("Invalid sectionId: expected format s0000..s999999");
  }
  const offset = opts.offset ?? 0;
  if (typeof offset !== "number" || !Number.isInteger(offset) || offset < 0) {
    throw new VaultInputError("Invalid offset: expected non-negative integer");
  }
  const rawMax = opts.maxBytes ?? DEFAULT_MAX_BYTES;
  if (typeof rawMax !== "number" || !Number.isInteger(rawMax) || rawMax <= 0) {
    throw new VaultInputError("Invalid maxBytes: expected positive integer");
  }
  const maxBytes = Math.min(MAX_MAX_BYTES, Math.max(MIN_MAX_BYTES, rawMax));

  const rawBytes = enc.encode(content);
  const { sections } = scanOutline(rawBytes);
  const sec = sections.find((s) => s.sectionId === opts.sectionId);
  if (!sec) return null;

  const sectionBytes = rawBytes.subarray(sec.byteStart, sec.byteEnd);
  const totalSectionBytes = sectionBytes.byteLength;
  if (offset > totalSectionBytes) {
    throw new VaultInputError(
      `Invalid offset ${offset}: exceeds section byteLength ${totalSectionBytes}`,
    );
  }

  let end = Math.min(totalSectionBytes, offset + maxBytes);
  // UTF-8 continuation-byte rollback: never split a multi-byte sequence mid-character
  if (end < totalSectionBytes) {
    while (end > offset && (sectionBytes[end]! & 0xc0) === 0x80) {
      end -= 1;
    }
  }

  const truncated = end < totalSectionBytes;
  return {
    sectionId: sec.sectionId,
    level: sec.level,
    heading: sec.heading,
    startLine: sec.startLine,
    endLine: sec.endLine,
    offset,
    byteLength: end - offset,
    totalSectionBytes,
    truncated,
    hasMore: truncated,
    nextOffset: truncated ? end : null,
    content: dec.decode(sectionBytes.subarray(offset, end)),
  };
}
