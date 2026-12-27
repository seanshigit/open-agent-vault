import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { redactProxyUrl } from "./doctor.mjs";
import { fetchWithRetry } from "./index.mjs";

export const NPM_LATEST_URL = "https://registry.npmjs.org/open-agent-vault/latest";
export const GITHUB_LATEST_URL =
  "https://api.github.com/repos/seanshigit/open-agent-vault/releases/latest";

const DEFAULT_NPM_PACKAGE_URL = "https://www.npmjs.com/package/open-agent-vault";
const DEFAULT_GITHUB_RELEASES_URL = "https://github.com/seanshigit/open-agent-vault/releases";
const ALLOWED_GITHUB_REPO_PREFIX = "https://github.com/seanshigit/open-agent-vault/";

const MAX_TIMEOUT_MS = 8000;
const MAX_SEMVER_LEN = 64;
const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/;
const URL_IN_ERROR_RE = /https?:\/\/[^\s'"]+/gi;

function scrubErrorMessage(raw) {
  return String(raw || "Unknown error").replace(URL_IN_ERROR_RE, (u) => redactProxyUrl(u));
}

function getDefaultPackageRoot() {
  const thisFile = fileURLToPath(import.meta.url);
  return path.resolve(path.dirname(thisFile), "..");
}

function readLocalPackageVersion(packageJsonPath) {
  const pkgPath = packageJsonPath || path.join(getDefaultPackageRoot(), "package.json");
  const parsed = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  if (!parsed || typeof parsed.version !== "string") {
    throw new Error(`Unable to read valid version from ${pkgPath}`);
  }
  return validateSemver(parsed.version);
}

function detectGitCheckout(packageRoot) {
  const root = packageRoot || getDefaultPackageRoot();
  try {
    return fs.existsSync(path.join(root, ".git"));
  } catch {
    return false;
  }
}

function validateReleaseUrl(rawUrl, fallbackUrl) {
  if (typeof rawUrl !== "string") return fallbackUrl;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 256 || /[\s\x00-\x1f\x7f]/.test(trimmed)) {
    return fallbackUrl;
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return fallbackUrl;
  }
  if (parsed.protocol !== "https:") return fallbackUrl;
  const normalized = parsed.toString();
  const allowed =
    normalized === DEFAULT_NPM_PACKAGE_URL ||
    normalized.startsWith(`${DEFAULT_NPM_PACKAGE_URL}/`) ||
    normalized.startsWith(ALLOWED_GITHUB_REPO_PREFIX);
  return allowed ? normalized : fallbackUrl;
}

/**
 * Validates and normalizes a semantic version string (strips optional leading `v`).
 * Throws on invalid format or length > 64 chars (SEC-V4-REL-01).
 */
export function validateSemver(raw) {
  if (typeof raw !== "string") {
    throw new Error("Invalid semver version: expected a string");
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_SEMVER_LEN) {
    throw new Error(`Invalid semver version: '${trimmed.slice(0, 32)}'`);
  }
  const match = SEMVER_RE.exec(trimmed);
  if (!match) {
    throw new Error(`Invalid semver version: '${trimmed}'`);
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    throw new Error(`Invalid semver numeric segment: '${trimmed}'`);
  }
  const pre = match[4] || "";
  if (pre) {
    const ids = pre.split(".");
    if (ids.some((id) => id.length === 0)) {
      throw new Error(`Invalid semver prerelease: '${trimmed}'`);
    }
  }
  return pre ? `${major}.${minor}.${patch}-${pre}` : `${major}.${minor}.${patch}`;
}

function parseSemverParts(raw) {
  const normalized = validateSemver(raw);
  const match = SEMVER_RE.exec(normalized);
  return {
    major: Number(match[1]),
    minor: Number(match[2]),
    patch: Number(match[3]),
    prerelease: match[4] ? match[4].split(".") : [],
  };
}

/**
 * Pure SemVer 2.0.0 comparator: returns -1 if a < b, 0 if a === b, 1 if a > b.
 */
export function compareSemver(a, b) {
  const pa = parseSemverParts(a);
  const pb = parseSemverParts(b);

  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;

  const aPre = pa.prerelease;
  const bPre = pb.prerelease;
  if (aPre.length === 0 && bPre.length === 0) return 0;
  if (aPre.length === 0) return 1;
  if (bPre.length === 0) return -1;

  const len = Math.max(aPre.length, bPre.length);
  for (let i = 0; i < len; i += 1) {
    if (i >= aPre.length) return -1;
    if (i >= bPre.length) return 1;
    const ai = aPre[i];
    const bi = bPre[i];
    if (ai === bi) continue;

    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number(ai) - Number(bi);
      if (diff !== 0) return diff < 0 ? -1 : 1;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

async function fetchJsonBounded(url, headers, timeoutMs, customFetch) {
  const signal = AbortSignal.timeout(timeoutMs);
  const reqOpts = { method: "GET", headers, signal };
  const res = customFetch
    ? await customFetch(url, reqOpts)
    : await fetchWithRetry(url, reqOpts, { maxRetries: 1, timeoutMs });
  if (!res.ok) {
    const err = new Error(`HTTP ${res.status}`);
    err.httpStatus = res.status;
    throw err;
  }
  return res.json();
}

/**
 * Checks pinned HTTPS registries (npm primary -> GitHub Releases fallback) with <= 8000ms timeout.
 * Gracefully returns structured `status: "unpublished"` (both 404) or `status: "offline"` (network/timeout/5xx)
 * without throwing raw unhandled exceptions.
 */
export async function checkForUpgrade(opts = {}) {
  const currentVersion = opts.currentVersion
    ? validateSemver(opts.currentVersion)
    : readLocalPackageVersion(opts.packageJsonPath);
  const timeoutMs =
    Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
      ? Math.min(Math.floor(opts.timeoutMs), MAX_TIMEOUT_MS)
      : MAX_TIMEOUT_MS;
  const customFetch = typeof opts.fetch === "function" ? opts.fetch : null;
  const isGitCheckout =
    typeof opts.isGitCheckout === "boolean"
      ? opts.isGitCheckout
      : detectGitCheckout(opts.packageRoot);

  let latestVersion = null;
  let source = null;
  let releaseUrl = DEFAULT_NPM_PACKAGE_URL;
  let npmStatus = null;
  let ghStatus = null;
  const errors = [];

  // 1. Primary: pinned npm registry HTTPS endpoint
  try {
    const npmData = await fetchJsonBounded(
      NPM_LATEST_URL,
      { Accept: "application/json" },
      timeoutMs,
      customFetch,
    );
    latestVersion = validateSemver(npmData?.version);
    source = "npm";
    releaseUrl = validateReleaseUrl(npmData?.homepage, DEFAULT_NPM_PACKAGE_URL);
  } catch (err) {
    npmStatus = typeof err?.httpStatus === "number" ? err.httpStatus : null;
    errors.push(`npm: ${scrubErrorMessage(err?.message || err)}`);
  }

  // 2. Fallback: pinned GitHub Releases HTTPS endpoint
  if (!latestVersion) {
    try {
      const ghData = await fetchJsonBounded(
        GITHUB_LATEST_URL,
        {
          Accept: "application/vnd.github+json",
          "User-Agent": `open-agent-vault-cli/${currentVersion}`,
        },
        timeoutMs,
        customFetch,
      );
      latestVersion = validateSemver(ghData?.tag_name || ghData?.name);
      source = "github";
      releaseUrl = validateReleaseUrl(ghData?.html_url, DEFAULT_GITHUB_RELEASES_URL);
    } catch (err) {
      ghStatus = typeof err?.httpStatus === "number" ? err.httpStatus : null;
      errors.push(`github: ${scrubErrorMessage(err?.message || err)}`);
    }
  }

  if (!latestVersion) {
    if (npmStatus === 404 && ghStatus === 404) {
      return {
        status: "unpublished",
        currentVersion,
        latestVersion: null,
        updateAvailable: false,
        source: null,
        releaseUrl: DEFAULT_GITHUB_RELEASES_URL,
        isGitCheckout,
        recommendedCommand: isGitCheckout ? "git pull --ff-only" : null,
        message: "No published npm or GitHub release found yet.",
      };
    }

    return {
      status: "offline",
      currentVersion,
      latestVersion: null,
      updateAvailable: false,
      source: null,
      releaseUrl: null,
      isGitCheckout,
      recommendedCommand: isGitCheckout ? "git pull --ff-only" : null,
      error: errors.join("; "),
    };
  }

  const updateAvailable = compareSemver(currentVersion, latestVersion) < 0;
  return {
    status: updateAvailable ? "update_available" : "up_to_date",
    currentVersion,
    latestVersion,
    updateAvailable,
    source,
    releaseUrl,
    isGitCheckout,
    recommendedCommand: isGitCheckout
      ? "git pull --ff-only"
      : "npm install -g open-agent-vault@latest",
  };
}

/**
 * CLI handler for `oav upgrade [--check] [--json]`.
 * - Enforces .git checkout guard (prints `git pull --ff-only`, refuses `npm install -g`).
 * - Executes strictly hardcoded `spawnSync("npm", ["install", "-g", "open-agent-vault@latest"], { stdio: "inherit" })`.
 * - Direct arg-array spawning only (no shell interpolation).
 */
export async function cmdUpgrade(ctx, flags = {}, opts = {}) {
  const info = await checkForUpgrade({
    ...opts,
    fetch: opts.fetch || ctx?.fetch,
  });

  if (info.status === "unpublished" || info.status === "offline") {
    const result = {
      ...info,
      upgraded: false,
      skippedReason: info.status,
    };
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (info.status === "unpublished") {
      console.log(`open-agent-vault v${info.currentVersion}: ${info.message}`);
      if (info.isGitCheckout) {
        console.log("Detected local .git checkout. Update with: git pull --ff-only");
      }
    } else {
      console.log(
        `open-agent-vault v${info.currentVersion}: unable to check releases (${info.error}).`,
      );
      if (info.isGitCheckout) {
        console.log("Detected local .git checkout. Update with: git pull --ff-only");
      }
    }
    return result;
  }

  if (flags.check || !info.updateAvailable) {
    const result = {
      ...info,
      upgraded: false,
      skippedReason: !info.updateAvailable ? "up_to_date" : "check_only",
    };
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (!info.updateAvailable) {
      console.log(
        `open-agent-vault v${info.currentVersion} is already up to date (latest: v${info.latestVersion} via ${info.source}).`,
      );
    } else {
      console.log(
        `Update available: v${info.currentVersion} -> v${info.latestVersion} (${info.source})`,
      );
      console.log(`Release: ${info.releaseUrl}`);
      console.log(`Run: ${info.recommendedCommand}`);
    }
    return result;
  }

  if (info.isGitCheckout) {
    const result = {
      ...info,
      upgraded: false,
      skippedReason: "git_checkout",
    };
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(
        `Update available: v${info.currentVersion} -> v${info.latestVersion} (${info.releaseUrl}).`,
      );
      console.log(
        "Detected local .git checkout; refusing 'npm install -g'. Update with: git pull --ff-only",
      );
    }
    return result;
  }

  if (info.source !== "npm") {
    const result = {
      ...info,
      upgraded: false,
      skippedReason: "not_on_npm",
    };
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(
        `Update available on GitHub (v${info.latestVersion}: ${info.releaseUrl}), not yet published on npm.`,
      );
    }
    return result;
  }

  const spawnSyncFn = typeof opts.spawnSync === "function" ? opts.spawnSync : spawnSync;
  const res = spawnSyncFn("npm", ["install", "-g", "open-agent-vault@latest"], {
    stdio: "inherit",
  });
  if (res.error) {
    throw new Error(`Failed to execute npm upgrade: ${scrubErrorMessage(res.error.message)}`);
  }
  if ((res.status ?? 1) !== 0) {
    throw new Error(`npm install -g open-agent-vault@latest exited with status ${res.status}`);
  }

  const result = {
    ...info,
    upgraded: true,
    exitStatus: res.status ?? 0,
  };
  if (flags.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`Upgraded open-agent-vault to v${info.latestVersion}.`);
  }
  return result;
}
