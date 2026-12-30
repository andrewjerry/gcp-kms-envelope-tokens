import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { decryptTokenStatic, type StaticKeyInput } from "./static.js";

const ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const DEK_LENGTH = 32;
const MIN_AES_LEN = IV_LENGTH + TAG_LENGTH;
const DEFAULT_TIMEOUT_MS = 10_000;
const ERROR_BODY_LIMIT = 200;

const DEFAULT_KMS_BASE_URL = "https://cloudkms.googleapis.com/v1";

// Restrict project/location to lowercase alphanumeric + hyphens per GCP resource naming rules,
// preventing path traversal or query/fragment injection into the REST URL.
const KMS_KEY_PATTERN =
  /^projects\/[a-z0-9-]+\/locations\/[a-z0-9-]+\/keyRings\/[\w-]+\/cryptoKeys\/[\w-]+$/;

// Node's Buffer.from(str, "base64") silently strips invalid characters; validate strictly first.
const STRICT_BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export type GetTokenFn = () => Promise<string>;

export interface KmsRequestOptions {
  /** Additional Authenticated Data bound to AES-256-GCM (and Cloud KMS unless `sendAadToKms` is false). */
  aad?: string | Uint8Array;
  /** When `aad` is provided, also forward it as Cloud KMS `additionalAuthenticatedData`. Defaults to `true`. */
  sendAadToKms?: boolean;
  /** Request timeout in milliseconds passed to `AbortSignal.timeout`. Defaults to `10000`. */
  timeoutMs?: number;
  /** Custom `fetch` implementation for testing or custom transports. */
  fetchFn?: typeof fetch;
  /** Base URL for the Cloud KMS REST v1 API. Defaults to `https://cloudkms.googleapis.com/v1`. */
  kmsBaseUrl?: string;
  /** Allow non-HTTPS `kmsBaseUrl` values (intended only for local test servers). Defaults to `false`. */
  allowInsecureBaseUrl?: boolean;
}

export interface KmsEncryptOptions extends KmsRequestOptions {}

export interface KmsDecryptOptions extends KmsRequestOptions {}

export interface DecryptAnyOptions extends KmsDecryptOptions {
  /** Static key (or `{ key, envVar, aad }`) used only when the token lacks the `v2:` prefix. */
  legacyKey?: StaticKeyInput;
}

function assertValidKmsKeyName(kmsKeyName: string): void {
  if (typeof kmsKeyName !== "string" || !KMS_KEY_PATTERN.test(kmsKeyName)) {
    throw new Error(
      "Invalid KMS key name: expected projects/{project}/locations/{location}/keyRings/{ring}/cryptoKeys/{key}",
    );
  }
}

function normalizeAad(aad: string | Uint8Array | undefined): Buffer | undefined {
  if (aad === undefined) {
    return undefined;
  }
  return typeof aad === "string" ? Buffer.from(aad, "utf8") : Buffer.from(aad);
}

function resolveTimeoutMs(timeoutMs: number | undefined): number {
  const value = timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    throw new Error("Invalid timeoutMs: expected a positive finite number");
  }
  return value;
}

function resolveKmsBaseUrl(
  baseUrl: string | undefined,
  allowInsecureBaseUrl: boolean | undefined,
): string {
  const raw = (baseUrl ?? DEFAULT_KMS_BASE_URL).replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    throw new Error("Invalid kmsBaseUrl: must be a valid URL");
  }

  if (parsed.protocol !== "https:" && !allowInsecureBaseUrl) {
    throw new Error("Invalid kmsBaseUrl: HTTPS is required");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Invalid kmsBaseUrl: unsupported protocol");
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("Invalid kmsBaseUrl: credentials, query strings, and fragments are not allowed");
  }

  return raw;
}

function decodeStrictBase64(value: string, label: string): Buffer {
  if (typeof value !== "string" || value.length === 0 || !STRICT_BASE64_PATTERN.test(value)) {
    throw new Error(`Invalid ${label}: expected non-empty standard base64`);
  }
  return Buffer.from(value, "base64");
}

function truncateBody(text: string): string {
  return text.length > ERROR_BODY_LIMIT ? `${text.slice(0, ERROR_BODY_LIMIT)}...` : text;
}

/**
 * Encrypt a plaintext string using GCP Cloud KMS envelope encryption.
 *
 * A fresh 32-byte DEK is generated per call, wrapped by Cloud KMS, and zeroized
 * in a `finally` block before returning `v2:<base64(wrappedDek)>:<base64(iv+authTag+ciphertext)>`.
 */
export async function encryptTokenKms(
  plaintext: string,
  kmsKeyName: string,
  getToken: GetTokenFn,
  options: KmsEncryptOptions = {},
): Promise<string> {
  if (typeof plaintext !== "string") {
    throw new TypeError("plaintext must be a string");
  }
  assertValidKmsKeyName(kmsKeyName);

  const aad = normalizeAad(options.aad);
  const sendAadToKms = options.sendAadToKms ?? true;
  const timeoutMs = resolveTimeoutMs(options.timeoutMs);
  const fetchFn = options.fetchFn ?? fetch;
  const baseUrl = resolveKmsBaseUrl(options.kmsBaseUrl, options.allowInsecureBaseUrl);

  const dek = randomBytes(DEK_LENGTH);
  try {
    const kmsWrappedDek = await kmsEncryptDek(
      dek,
      kmsKeyName,
      getToken,
      fetchFn,
      baseUrl,
      timeoutMs,
      sendAadToKms ? aad : undefined,
    );

    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv(ALGORITHM, dek, iv);
    if (aad !== undefined) {
      cipher.setAAD(aad);
    }
    const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const authTag = cipher.getAuthTag();

    const aesPacked = Buffer.concat([iv, authTag, ciphertext]);
    return `v2:${kmsWrappedDek.toString("base64")}:${aesPacked.toString("base64")}`;
  } finally {
    dek.fill(0);
  }
}

/**
 * Decrypt a `v2:<wrappedDek>:<iv+authTag+ciphertext>` token using GCP Cloud KMS.
 *
 * Validates key name, token framing, wrapped DEK encoding, and minimum AES blob length
 * before making any network call. Zeroizes the unwrapped 32-byte DEK in `finally`.
 */
export async function decryptTokenKms(
  packed: string,
  kmsKeyName: string,
  getToken: GetTokenFn,
  options: KmsDecryptOptions = {},
): Promise<string> {
  if (typeof packed !== "string" || !packed.startsWith("v2:")) {
    throw new Error("Invalid v2 token format: expected v2: prefix");
  }
  assertValidKmsKeyName(kmsKeyName);

  const withoutPrefix = packed.slice("v2:".length);
  const firstColon = withoutPrefix.indexOf(":");
  if (firstColon === -1) {
    throw new Error("Invalid v2 token format: missing separator");
  }

  const wrappedDekB64 = withoutPrefix.slice(0, firstColon);
  const aesPackedB64 = withoutPrefix.slice(firstColon + 1);

  // Reject malformed wrapped DEK and truncated AES blobs before calling KMS.
  const wrappedDek = decodeStrictBase64(wrappedDekB64, "wrapped DEK");
  const aesBuf = decodeStrictBase64(aesPackedB64, "AES payload");
  if (aesBuf.byteLength < MIN_AES_LEN) {
    throw new Error(
      `Invalid v2 token: AES blob too short (${aesBuf.byteLength} bytes, need >= ${MIN_AES_LEN})`,
    );
  }

  const aad = normalizeAad(options.aad);
  const sendAadToKms = options.sendAadToKms ?? true;
  const timeoutMs = resolveTimeoutMs(options.timeoutMs);
  const fetchFn = options.fetchFn ?? fetch;
  const baseUrl = resolveKmsBaseUrl(options.kmsBaseUrl, options.allowInsecureBaseUrl);

  const dek = await kmsDecryptDek(
    wrappedDek,
    kmsKeyName,
    getToken,
    fetchFn,
    baseUrl,
    timeoutMs,
    sendAadToKms ? aad : undefined,
  );

  try {
    const iv = aesBuf.subarray(0, IV_LENGTH);
    const authTag = aesBuf.subarray(IV_LENGTH, MIN_AES_LEN);
    const ciphertext = aesBuf.subarray(MIN_AES_LEN);

    const decipher = createDecipheriv(ALGORITHM, dek, iv);
    if (aad !== undefined) {
      decipher.setAAD(aad);
    }
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString("utf8");
  } finally {
    dek.fill(0);
  }
}

/**
 * Dual-read migration helper that decrypts either:
 * - `v2:<wrappedDek>:<aesBlob>` via Cloud KMS
 * - legacy static-key base64 tokens via `options.legacyKey`
 */
export async function decryptTokenAny(
  packed: string,
  kmsKeyName: string,
  getToken: GetTokenFn,
  options: DecryptAnyOptions = {},
): Promise<string> {
  if (typeof packed !== "string") {
    throw new TypeError("packed token must be a string");
  }
  if (!packed.startsWith("v2:")) {
    if (options.legacyKey === undefined) {
      throw new Error(
        "Legacy static token encountered, but no legacyKey option was provided",
      );
    }
    const legacyKey = options.legacyKey;
    let effectiveLegacyKey: StaticKeyInput = legacyKey;
    if (options.aad !== undefined) {
      if (
        typeof legacyKey === "object" &&
        legacyKey !== null &&
        !(legacyKey instanceof Uint8Array)
      ) {
        if (legacyKey.aad !== undefined) {
          const topAad = normalizeAad(options.aad)!;
          const legacyAad = normalizeAad(legacyKey.aad)!;
          if (!topAad.equals(legacyAad)) {
            throw new Error("Conflicting AAD: options.aad does not match options.legacyKey.aad");
          }
        } else {
          effectiveLegacyKey = { ...legacyKey, aad: options.aad };
        }
      } else {
        effectiveLegacyKey = { key: legacyKey, aad: options.aad };
      }
    }
    return decryptTokenStatic(packed, effectiveLegacyKey);
  }

  return decryptTokenKms(packed, kmsKeyName, getToken, options);
}

// ---- Internal KMS REST v1 helpers ------------------------------------------

async function kmsEncryptDek(
  dek: Buffer,
  kmsKeyName: string,
  getToken: GetTokenFn,
  fetchFn: typeof fetch,
  baseUrl: string,
  timeoutMs: number,
  kmsAad: Buffer | undefined,
): Promise<Buffer> {
  const token = await getToken();
  const url = `${baseUrl}/${kmsKeyName}:encrypt`;
  const payload: Record<string, string> = { plaintext: dek.toString("base64") };
  if (kmsAad !== undefined) {
    payload.additionalAuthenticatedData = kmsAad.toString("base64");
  }

  const response = await fetchFn(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`KMS encrypt failed (${response.status}): ${truncateBody(text)}`);
  }

  const data = (await response.json()) as { ciphertext?: unknown };
  if (typeof data?.ciphertext !== "string") {
    throw new Error("KMS encrypt response missing ciphertext string");
  }
  return decodeStrictBase64(data.ciphertext, "KMS encrypt ciphertext");
}

async function kmsDecryptDek(
  wrappedDek: Buffer,
  kmsKeyName: string,
  getToken: GetTokenFn,
  fetchFn: typeof fetch,
  baseUrl: string,
  timeoutMs: number,
  kmsAad: Buffer | undefined,
): Promise<Buffer> {
  const token = await getToken();
  const url = `${baseUrl}/${kmsKeyName}:decrypt`;
  const payload: Record<string, string> = { ciphertext: wrappedDek.toString("base64") };
  if (kmsAad !== undefined) {
    payload.additionalAuthenticatedData = kmsAad.toString("base64");
  }

  const response = await fetchFn(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${token}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
    redirect: "error",
    signal: AbortSignal.timeout(timeoutMs),
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`KMS decrypt failed (${response.status}): ${truncateBody(text)}`);
  }

  const data = (await response.json()) as { plaintext?: unknown };
  if (typeof data?.plaintext !== "string") {
    throw new Error("KMS decrypt response missing plaintext string");
  }

  const dek = decodeStrictBase64(data.plaintext, "KMS decrypt plaintext");
  if (dek.byteLength !== DEK_LENGTH) {
    const actual = dek.byteLength;
    dek.fill(0);
    throw new Error(`KMS returned invalid DEK length: expected ${DEK_LENGTH} bytes, got ${actual}`);
  }
  return dek;
}
