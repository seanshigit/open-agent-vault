import crypto from "node:crypto";

export const E2EE_PREFIX = "oav-e2ee-v1:";
const DEFAULT_ITERATIONS = 100_000;
const SALT_BYTES = 16;
const IV_BYTES = 12;
const KEY_BYTES = 32;
const AUTH_TAG_BYTES = 16;
const MAX_KEY_CACHE_ENTRIES = 64;

const derivedKeyCache = new Map();

export function clearKeyCache() {
  derivedKeyCache.clear();
}

function deriveKey(passphrase, saltBuf, iter) {
  const cacheKey = crypto
    .createHash("sha256")
    .update(`${passphrase}:${saltBuf.toString("base64")}:${iter}`, "utf8")
    .digest("hex");

  const cached = derivedKeyCache.get(cacheKey);
  if (cached) return cached;

  const key = crypto.pbkdf2Sync(passphrase, saltBuf, iter, KEY_BYTES, "sha256");
  if (derivedKeyCache.size >= MAX_KEY_CACHE_ENTRIES) {
    const oldest = derivedKeyCache.keys().next().value;
    if (oldest !== undefined) derivedKeyCache.delete(oldest);
  }
  derivedKeyCache.set(cacheKey, key);
  return key;
}

export function isEncryptedEnvelope(text) {
  return typeof text === "string" && text.startsWith(E2EE_PREFIX);
}

export function resolvePassphrase(flags = {}, env = process.env) {
  const raw =
    typeof flags.passphrase === "string" && flags.passphrase.length > 0
      ? flags.passphrase
      : env.OAV_E2EE_PASSPHRASE || "";
  if (!raw) {
    throw new Error(
      "E2EE requires a passphrase via --passphrase <secret> or OAV_E2EE_PASSPHRASE env var.",
    );
  }
  return raw;
}

/**
 * Encrypts UTF-8 plaintext using AES-256-GCM with PBKDF2-SHA256 key derivation.
 * Envelope format is 100% interoperable with browser Web Crypto API (ciphertext + 16B tag in `ct`).
 */
export function encryptContent(plaintext, passphrase, opts = {}) {
  if (typeof plaintext !== "string") {
    throw new Error("E2EE plaintext must be a string");
  }
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("E2EE passphrase is required");
  }

  const iter = Number.isInteger(opts.iterations) && opts.iterations >= 10_000
    ? opts.iterations
    : DEFAULT_ITERATIONS;
  const salt = opts.salt ? Buffer.from(opts.salt) : crypto.randomBytes(SALT_BYTES);
  const iv = opts.iv ? Buffer.from(opts.iv) : crypto.randomBytes(IV_BYTES);

  const key = deriveKey(passphrase, salt, iter);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  const combined = Buffer.concat([encrypted, tag]);

  const envelope = {
    v: 1,
    alg: "AES-256-GCM",
    kdf: "PBKDF2-SHA256",
    iter,
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    ct: combined.toString("base64"),
  };

  return `${E2EE_PREFIX}${Buffer.from(JSON.stringify(envelope), "utf8").toString("base64")}`;
}

/**
 * Decrypts an `oav-e2ee-v1:` envelope back to UTF-8 plaintext.
 * Throws if the envelope is malformed, tampered with, or the passphrase is wrong.
 */
export function decryptContent(envelopeText, passphrase) {
  if (!isEncryptedEnvelope(envelopeText)) {
    throw new Error("Input is not a valid oav-e2ee-v1 envelope");
  }
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("E2EE passphrase is required for decryption");
  }

  let payload;
  try {
    const jsonStr = Buffer.from(envelopeText.slice(E2EE_PREFIX.length), "base64").toString("utf8");
    payload = JSON.parse(jsonStr);
  } catch {
    throw new Error("Malformed E2EE envelope JSON/base64");
  }

  if (
    !payload ||
    payload.v !== 1 ||
    payload.alg !== "AES-256-GCM" ||
    payload.kdf !== "PBKDF2-SHA256" ||
    typeof payload.iter !== "number" ||
    payload.iter < 1 ||
    typeof payload.salt !== "string" ||
    typeof payload.iv !== "string" ||
    typeof payload.ct !== "string"
  ) {
    throw new Error("Unsupported or invalid E2EE envelope fields");
  }

  const salt = Buffer.from(payload.salt, "base64");
  const iv = Buffer.from(payload.iv, "base64");
  const combined = Buffer.from(payload.ct, "base64");
  if (combined.length < AUTH_TAG_BYTES) {
    throw new Error("Corrupted E2EE ciphertext (missing auth tag)");
  }

  const ciphertext = combined.subarray(0, combined.length - AUTH_TAG_BYTES);
  const authTag = combined.subarray(combined.length - AUTH_TAG_BYTES);

  const key = deriveKey(passphrase, salt, payload.iter);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(authTag);

  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  } catch {
    throw new Error("E2EE decryption failed (wrong passphrase or tampered ciphertext)");
  }
}
