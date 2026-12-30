import { describe, it, expect, vi, afterEach } from "vitest";
import { encryptTokenStatic, decryptTokenStatic } from "../src/static.js";

const TEST_ENV_VAR = "TEST_SYNTHETIC_STATIC_KEY";

describe("static token encryption (./static)", () => {
  afterEach(() => {
    delete process.env[TEST_ENV_VAR];
  });

  it("round-trips with a 64-char hex key", () => {
    const keyHex = Buffer.alloc(32, 0x77).toString("hex");
    const token = encryptTokenStatic("static-secret", keyHex);
    expect(token.startsWith("v2:")).toBe(false);
    expect(decryptTokenStatic(token, keyHex)).toBe("static-secret");
  });

  it("round-trips with a 32-byte Uint8Array without mutating caller buffer", () => {
    const keyBytes = new Uint8Array(32).fill(0x55);
    const snapshot = new Uint8Array(keyBytes);
    const token = encryptTokenStatic("bytes-secret", keyBytes);
    expect(keyBytes).toEqual(snapshot);

    expect(decryptTokenStatic(token, keyBytes)).toBe("bytes-secret");
    expect(keyBytes).toEqual(snapshot);
  });

  it("supports configurable envVar when explicit key is omitted", () => {
    const keyHex = Buffer.alloc(32, 0x99).toString("hex");
    process.env[TEST_ENV_VAR] = keyHex;

    const token = encryptTokenStatic("env-secret", { envVar: TEST_ENV_VAR });
    expect(decryptTokenStatic(token, { envVar: TEST_ENV_VAR })).toBe("env-secret");
  });

  it("binds optional AAD and rejects mismatch or tampered payload", () => {
    const keyHex = Buffer.alloc(32, 0x11).toString("hex");
    const token = encryptTokenStatic("aad-secret", { key: keyHex, aad: "scope:a" });
    expect(decryptTokenStatic(token, { key: keyHex, aad: "scope:a" })).toBe("aad-secret");
    expect(() => decryptTokenStatic(token, { key: keyHex, aad: "scope:b" })).toThrow();

    const buf = Buffer.from(token, "base64");
    buf[buf.length - 1] = buf[buf.length - 1]! ^ 0xff;
    expect(() => decryptTokenStatic(buf.toString("base64"), { key: keyHex, aad: "scope:a" })).toThrow();
  });

  it("rejects invalid key lengths, non-hex keys, missing envVar, and truncated tokens", () => {
    expect(() => encryptTokenStatic("x", "short")).toThrow(/64-character hex string/);
    expect(() => encryptTokenStatic("x", new Uint8Array(16))).toThrow(/expected 32 bytes/);
    expect(() => encryptTokenStatic("x", {})).toThrow(/Static key required/);
    expect(() => encryptTokenStatic("x", { envVar: "UNSET_TEST_KEY_NAME" })).toThrow(
      /not set/,
    );
    const keyHex = Buffer.alloc(32, 0x22).toString("hex");
    expect(() => decryptTokenStatic(Buffer.alloc(10).toString("base64"), keyHex)).toThrow(
      /AES blob too short/,
    );
  });

  it("zeroizes the working key buffer in finally", () => {
    const keyHex = Buffer.alloc(32, 0x44).toString("hex");
    const fillSpy = vi.spyOn(Buffer.prototype, "fill");
    const token = encryptTokenStatic("wipe-me", keyHex);
    expect(
      fillSpy.mock.calls.some(
        (args, idx) => args[0] === 0 && (fillSpy.mock.contexts[idx] as Buffer).byteLength === 32,
      ),
    ).toBe(true);

    fillSpy.mockClear();
    expect(decryptTokenStatic(token, keyHex)).toBe("wipe-me");
    expect(
      fillSpy.mock.calls.some(
        (args, idx) => args[0] === 0 && (fillSpy.mock.contexts[idx] as Buffer).byteLength === 32,
      ),
    ).toBe(true);
  });
});
