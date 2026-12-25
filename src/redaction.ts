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

const SECRET_RULES: ReadonlyArray<{ name: string; pattern: RegExp }> = [
  { name: "Private Key Block", pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
  { name: "Open Agent Vault Token", pattern: /\boav_[A-Za-z0-9_-]{24,}\b/ },
  { name: "OpenAI / Stripe Key", pattern: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/ },
  { name: "Anthropic API Key", pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/ },
  { name: "GitHub Token", pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { name: "GitHub Fine-Grained PAT", pattern: /\bgithub_pat_[A-Za-z0-9_]{30,}\b/ },
  { name: "AWS Access Key", pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: "Google API Key", pattern: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { name: "Slack Token", pattern: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  {
    name: "Hardcoded Secret Assignment",
    pattern: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*["'][A-Za-z0-9_\-.+/]{16,}["']/i,
  },
];

/**
 * Scans plain text for common credential patterns before persisting to cloud storage.
 */
export function scanForSecrets(content: string): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    for (const rule of SECRET_RULES) {
      const match = rule.pattern.exec(line);
      if (match) {
        const raw = match[0];
        const masked =
          raw.length > 10 ? `${raw.slice(0, 4)}...${raw.slice(-4)}` : "***";
        findings.push({
          rule: rule.name,
          line: i + 1,
          snippet: masked,
        });
      }
    }
  }

  return findings;
}
