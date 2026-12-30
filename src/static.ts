import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

const ALGORITHM = "aes-256-gcm";
const IV_LENGTH = 12;
const TAG_LENGTH = 16;
const KEY_LENGTH = 32;
const MIN_AES_LEN = IV_LENGTH + TAG_LENGTH;
const HEX_KEY_PATTERN = /^[0-9a-fA-F]{64}$/;
const STRICT_BASE64_PATTERN =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export interface StaticKeyOptions {
  /** 32-byte key as raw bytes or a 64-character hex string. */
  key?: string | Uint8Array;
  /** Name of the environment variable holding a 64-character hex key (used only when `key` is omitted). */
  envVar?: string;
  /** Optional Additional Authenticated Data bound to AES-256-GCM. */
  aad?: string | Uint8Array;
}

export type StaticKeyInput = string | Uint8Array | StaticKeyOptions;

function isOptionsObject(input: StaticKeyInput): input is StaticKeyOptions {
  return typeof input === "object" && input !== null && !(input instanceof Uint8Array);
}

function resolveKeyMaterial(input: StaticKeyInput): { key: Buffer; aad?: Buffer } {
  let rawKey: string | Uint8Array | undefined;
  let aad: Buffer | undefined;

  if (isOptionsObject(input)) {
    if (input.key !== undefined) {
      rawKey = input.key;
    } else if (typeof input.envVar === "string" && input.envVar.length > 0) {
      rawKey = process.env[input.envVar];
      if (!rawKey) {
        throw new Error(`Environment variable ${input.envVar} is not set`);
      }
    } else {
      throw new Error("Static key required: provide a 32-byte key or non-empty envVar option");
    }

    if (input.aad !== undefined) {
      aad =
        typeof input.aad === "string" ? Buffer.from(input.aad, "utf8") : Buffer.from(input.aad);
    }
  } else {
    rawKey = input;
  }

  if (typeof rawKey === "string") {
    if (!HEX_KEY_PATTERN.test(rawKey)) {
      throw new Error("Invalid static key: expected a 64-character hex string (32 bytes)");
    }
    return { key: Buffer.from(rawKey, "hex"), aad };
  }

  if (rawKey instanceof Uint8Array) {
    if (rawKey.byteLength !== KEY_LENGTH) {
      throw new Error(
        `Invalid static key: expected ${KEY_LENGTH} bytes, got ${rawKey.byteLength}`,
      );
    }
    // Copy so zeroizing our working buffer never mutates the caller's input.
    return { key: Buffer.from(rawKey), aad };
  }

  throw new Error("Invalid static key: expected a 64-character hex string or 32-byte Uint8Array");
}

function decodeStrictBase64(value: string, label: string): Buffer {
  if (value.length === 0 || !STRICT_BASE64_PATTERN.test(value)) {
    throw new Error(`Invalid ${label}: expected non-empty standard base64`);
  }
  return Buffer.from(value, "base64");
}

/**
 * Encrypt a plaintext string using a static 32-byte AES-256-GCM key.
 * Returns base64 containing `iv (12) + authTag (16) + ciphertext`.
 */
export function encryptTokenStatic(plaintext: string, keyOrOptions: StaticKeyInput): string {
  if (typeof plaintext !== "string") {
    throw new TypeError("plaintext must be a string");
  }

  const { key, aad } = resolveKeyMaterial(keyOrOptions);
  try {
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv(ALGORITHM, key, iv);
    if (aad !== undefined) {
      cipher.setAAD(aad);
    }

    const encrypted = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return Buffer.concat([iv, authTag, encrypted]).toString("base64");
  } finally {
    key.fill(0);
  }
}

/**
 * Decrypt a token encrypted with {@link encryptTokenStatic}.
 */
export function decryptTokenStatic(packed: string, keyOrOptions: StaticKeyInput): string {
  if (typeof packed !== "string") {
    throw new TypeError("packed token must be a string");
  }

  const buf = decodeStrictBase64(packed, "static token");
  if (buf.byteLength < MIN_AES_LEN) {
    throw new Error(
      `Invalid static token: AES blob too short (${buf.byteLength} bytes, need >= ${MIN_AES_LEN})`,
    );
  }

  const { key, aad } = resolveKeyMaterial(keyOrOptions);
  try {
    const iv = buf.subarray(0, IV_LENGTH);
    const authTag = buf.subarray(IV_LENGTH, MIN_AES_LEN);
    const ciphertext = buf.subarray(MIN_AES_LEN);

    const decipher = createDecipheriv(ALGORITHM, key, iv);
    if (aad !== undefined) {
      decipher.setAAD(aad);
    }
    decipher.setAuthTag(authTag);

    const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return decrypted.toString("utf8");
  } finally {
    key.fill(0);
  }
}
