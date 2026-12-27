export interface SecretFinding {
  rule: string;
  line: number;
  snippet: string;
}

export class VaultSecretError extends Error {
  readonly secrets: SecretFinding[];

  constructor(secrets: SecretFinding[], message = "Blocked: secret patterns detected") {
    super(message);
    this.name = "VaultSecretError";
    this.secrets = secrets;
  }
}

export function assertNoSecrets(
  content: string,
  allowSecrets = false,
  message?: string,
): void {
  if (allowSecrets) return;
  const secrets = scanForSecrets(content);
  if (secrets.length > 0) {
    throw new VaultSecretError(secrets, message);
  }
}

const ALLOW_SECRET_RE = /\boav:allow-secret\b/;
const KNOWN_SECRET_PREFIX_RE =
  /^(?:sk-|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|AKIA|AIza|xox[baprs]-|oav_)/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const PURE_HEX_HASH_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})$/i;
const REPEATED_CHAR_RE = /^(.)\1{15,}$/;
const ANGLE_PLACEHOLDER_RE = /^<[^>]{2,64}>$/;
const PLACEHOLDER_STEM_RE =
  /^(?:your[_-]|replace[_-]?me|example[_-]|placeholder|dummy[_-]|changeme|change[_-]?me|sample[_-]|fake[_-]|test[_-]?token|todo[_-]|insert[_-]?here)|(?:[_-](?:here|placeholder|example|dummy|sample|fake))$/i;

const PRIVATE_KEY_RULE = {
  name: "Private Key Block",
  pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
} as const;

const HIGH_CONFIDENCE_RULES: ReadonlyArray<{ name: string; pattern: RegExp }> = [
  { name: "Open Agent Vault Token", pattern: /\boav_[A-Za-z0-9_-]{24,}\b/ },
  { name: "OpenAI / Stripe Key", pattern: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: "Anthropic API Key", pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { name: "GitHub Token", pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { name: "GitHub Fine-Grained PAT", pattern: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { name: "AWS Access Key", pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Google API Key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: "Slack Token", pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
];

const GENERIC_ASSIGNMENT_NAME = "Hardcoded Secret Assignment";
const GENERIC_ASSIGNMENT_RE =
  /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*(["'])([A-Za-z0-9_\-.+/=<>]{16,})\1/gi;

/**
 * Evaluates whether a captured literal value from Rule #10 (Hardcoded Secret Assignment)
 * is a known-benign UUID, pure cryptographic hash, repeated mask, or placeholder template.
 * NEVER exempts values with known secret prefixes or Rules #1-#9.
 */
export function isExemptGenericSecretValue(val: string): boolean {
  if (!val || KNOWN_SECRET_PREFIX_RE.test(val)) return false;
  return (
    UUID_RE.test(val) ||
    PURE_HEX_HASH_RE.test(val) ||
    REPEATED_CHAR_RE.test(val) ||
    ANGLE_PLACEHOLDER_RE.test(val) ||
    PLACEHOLDER_STEM_RE.test(val)
  );
}

function maskSnippet(raw: string): string {
  return raw.length > 10 ? `${raw.slice(0, 4)}...${raw.slice(-4)}` : "***";
}

/**
 * Scans plain text for common credential patterns before persisting to cloud storage.
 * Enforces 10-rule parity, per-match Rule #10 exemption checks (anti-smuggling),
 * single-line case-sensitive `oav:allow-secret` suppression (Rules #2-#10 only),
 * and unconditional blocking of PEM Private Key Blocks (Rule #1).
 */
export function scanForSecrets(content: string): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const lineNo = i + 1;

    // Rule #1 (Private Key Block): NEVER suppressed by oav:allow-secret (SEC-V4-RED-03)
    const pemMatch = PRIVATE_KEY_RULE.pattern.exec(line);
    if (pemMatch) {
      findings.push({
        rule: PRIVATE_KEY_RULE.name,
        line: lineNo,
        snippet: maskSnippet(pemMatch[0]),
      });
    }

    // Single-line case-sensitive suppression for Rules #2-#10 ONLY
    if (ALLOW_SECRET_RE.test(line)) {
      continue;
    }

    // Rules #2-#9 (High-Confidence Provider Rules — NEVER exempted by UUID/hex/placeholder)
    for (const rule of HIGH_CONFIDENCE_RULES) {
      const match = rule.pattern.exec(line);
      if (match) {
        findings.push({
          rule: rule.name,
          line: lineNo,
          snippet: maskSnippet(match[0]),
        });
      }
    }

    // Rule #10 (Hardcoded Secret Assignment): iterate ALL matches on the line (closes V4-BASE-03)
    for (const match of line.matchAll(GENERIC_ASSIGNMENT_RE)) {
      const val = match[2] ?? "";
      if (isExemptGenericSecretValue(val)) continue;
      findings.push({
        rule: GENERIC_ASSIGNMENT_NAME,
        line: lineNo,
        snippet: maskSnippet(match[0]),
      });
    }
  }

  return findings;
}
