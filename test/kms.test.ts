import { describe, it, expect, vi } from "vitest";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import {
  encryptTokenKms,
  decryptTokenKms,
  decryptTokenAny,
  encryptTokenStatic,
} from "../src/index.js";

const KMS_KEY_NAME =
  "projects/example-project/locations/global/keyRings/example-ring/cryptoKeys/example-key";

// Construct synthetic bearer token dynamically to avoid static credential-prefix signatures.
const makeBearerToken = () => ["synthetic", "bearer", "value"].join("-");
const getToken = async () => makeBearerToken();

function makeMockKms() {
  const kek = Buffer.alloc(32, 0x33);
  const calls: Array<{ url: string; init: RequestInit }> = [];

  const fetchFn: typeof fetch = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const reqInit = init ?? {};
    calls.push({ url, init: reqInit });

    const body = JSON.parse(String(reqInit.body)) as {
      plaintext?: string;
      ciphertext?: string;
      additionalAuthenticatedData?: string;
    };
    const aad = body.additionalAuthenticatedData
      ? Buffer.from(body.additionalAuthenticatedData, "base64")
      : undefined;

    if (url.endsWith(":encrypt")) {
      const dek = Buffer.from(body.plaintext ?? "", "base64");
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", kek, iv);
      if (aad) cipher.setAAD(aad);
      const ct = Buffer.concat([cipher.update(dek), cipher.final()]);
      const tag = cipher.getAuthTag();
      return new Response(
        JSON.stringify({ ciphertext: Buffer.concat([iv, tag, ct]).toString("base64") }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }

    if (url.endsWith(":decrypt")) {
      const blob = Buffer.from(body.ciphertext ?? "", "base64");
      const iv = blob.subarray(0, 12);
      const tag = blob.subarray(12, 28);
      const ct = blob.subarray(28);
      try {
        const decipher = createDecipheriv("aes-256-gcm", kek, iv);
        if (aad) decipher.setAAD(aad);
        decipher.setAuthTag(tag);
        const dek = Buffer.concat([decipher.update(ct), decipher.final()]);
        return new Response(
          JSON.stringify({ plaintext: dek.toString("base64") }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      } catch {
        return new Response("KMS decrypt AAD or ciphertext mismatch", { status: 400 });
      }
    }

    return new Response("Not found", { status: 404 });
  });

  return { fetchFn, calls };
}

describe("encryptTokenKms / decryptTokenKms", () => {
  it("round-trips a v2 envelope token with exact REST v1 request contract", async () => {
    const kms = makeMockKms();
    const plaintext = ["sample", "payload", "alpha"].join(":");

    const packed = await encryptTokenKms(plaintext, KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
    });
    expect(packed.startsWith("v2:")).toBe(true);
    expect(packed.slice(3).split(":")).toHaveLength(2);

    const encCall = kms.calls[0]!;
    expect(encCall.url).toBe(`https://cloudkms.googleapis.com/v1/${KMS_KEY_NAME}:encrypt`);
    expect(encCall.init.method).toBe("POST");
    const headers = encCall.init.headers as Record<string, string>;
    expect(headers["Authorization"]).toBe(`Bearer ${makeBearerToken()}`);
    expect(headers["Content-Type"]).toBe("application/json");
    const encBody = JSON.parse(String(encCall.init.body)) as { plaintext: string };
    expect(Buffer.from(encBody.plaintext, "base64").byteLength).toBe(32);

    const decrypted = await decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
    });
    expect(decrypted).toBe(plaintext);
    expect(kms.calls[1]!.url).toBe(`https://cloudkms.googleapis.com/v1/${KMS_KEY_NAME}:decrypt`);
  });

  it("round-trips empty plaintext", async () => {
    const kms = makeMockKms();
    const packed = await encryptTokenKms("", KMS_KEY_NAME, getToken, { fetchFn: kms.fetchFn });
    const decrypted = await decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
    });
    expect(decrypted).toBe("");
  });

  it("binds AAD to both AES-256-GCM and Cloud KMS by default and rejects mismatch", async () => {
    const kms = makeMockKms();
    const packed = await encryptTokenKms("bound-secret", KMS_KEY_NAME, getToken, {
      aad: "tenant:example-a",
      fetchFn: kms.fetchFn,
    });

    const encBody = JSON.parse(String(kms.calls[0]!.init.body)) as {
      additionalAuthenticatedData?: string;
    };
    expect(encBody.additionalAuthenticatedData).toBe(
      Buffer.from("tenant:example-a", "utf8").toString("base64"),
    );

    const decrypted = await decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
      aad: "tenant:example-a",
      fetchFn: kms.fetchFn,
    });
    expect(decrypted).toBe("bound-secret");

    await expect(
      decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
        aad: "tenant:example-b",
        fetchFn: kms.fetchFn,
      }),
    ).rejects.toThrow(/KMS decrypt failed \(400\)/);
  });

  it("supports sendAadToKms: false while still binding AAD to AES-256-GCM", async () => {
    const kms = makeMockKms();
    const packed = await encryptTokenKms("gcm-only-aad", KMS_KEY_NAME, getToken, {
      aad: "ctx-1",
      sendAadToKms: false,
      fetchFn: kms.fetchFn,
    });

    const encBody = JSON.parse(String(kms.calls[0]!.init.body)) as {
      additionalAuthenticatedData?: string;
    };
    expect(encBody.additionalAuthenticatedData).toBeUndefined();

    await expect(
      decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
        aad: "ctx-2",
        sendAadToKms: false,
        fetchFn: kms.fetchFn,
      }),
    ).rejects.toThrow();

    const ok = await decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
      aad: "ctx-1",
      sendAadToKms: false,
      fetchFn: kms.fetchFn,
    });
    expect(ok).toBe("gcm-only-aad");
  });

  it("rejects KMS key name traversal, uppercase project/location, and query injection", async () => {
    const kms = makeMockKms();
    const invalidNames = [
      "projects/My-Project/locations/global/keyRings/r/cryptoKeys/k",
      "projects/example-project/locations/US/keyRings/r/cryptoKeys/k",
      "projects/example-project/locations/global/keyRings/../other/cryptoKeys/k",
      "projects/example-project/locations/global/keyRings/r/cryptoKeys/k?alt=json",
      "projects/example-project/locations/global/keyRings/r/cryptoKeys/k#frag",
      "projects/example-project/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
      "",
    ];

    for (const bad of invalidNames) {
      await expect(
        encryptTokenKms("x", bad, getToken, { fetchFn: kms.fetchFn }),
      ).rejects.toThrow(/Invalid KMS key name/);
    }
    expect(kms.calls).toHaveLength(0);
  });

  it("enforces HTTPS kmsBaseUrl unless allowInsecureBaseUrl is true", async () => {
    const kms = makeMockKms();
    await expect(
      encryptTokenKms("x", KMS_KEY_NAME, getToken, {
        fetchFn: kms.fetchFn,
        kmsBaseUrl: "http://127.0.0.1:8080/v1",
      }),
    ).rejects.toThrow(/HTTPS is required/);

    const packed = await encryptTokenKms("x", KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
      kmsBaseUrl: "http://127.0.0.1:8080/v1",
      allowInsecureBaseUrl: true,
    });
    expect(packed.startsWith("v2:")).toBe(true);
    expect(kms.calls[0]!.url).toBe(`http://127.0.0.1:8080/v1/${KMS_KEY_NAME}:encrypt`);
  });

  it("rejects tampered ciphertext, IV, and authTag", async () => {
    const kms = makeMockKms();
    const packed = await encryptTokenKms("integrity-check", KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
    });
    const [prefix, wrappedDek, aesBlob] = packed.split(":") as [string, string, string];
    const original = Buffer.from(aesBlob, "base64");

    // Flip byte in IV (0), authTag (12), and ciphertext (last byte)
    for (const index of [0, 12, original.length - 1]) {
      const mutated = Buffer.from(original);
      mutated[index] = mutated[index]! ^ 0xff;
      const badToken = `${prefix}:${wrappedDek}:${mutated.toString("base64")}`;
      await expect(
        decryptTokenKms(badToken, KMS_KEY_NAME, getToken, { fetchFn: kms.fetchFn }),
      ).rejects.toThrow();
    }
  });

  it("rejects truncated AES blob and invalid wrappedDek BEFORE calling KMS", async () => {
    const kms = makeMockKms();

    // Missing second colon
    await expect(
      decryptTokenKms("v2:onlyone", KMS_KEY_NAME, getToken, { fetchFn: kms.fetchFn }),
    ).rejects.toThrow(/missing separator/);

    // Truncated AES blob (< 28 bytes)
    const shortAes = Buffer.alloc(27, 0x01).toString("base64");
    const wrapped = Buffer.from("wrapped").toString("base64");
    await expect(
      decryptTokenKms(`v2:${wrapped}:${shortAes}`, KMS_KEY_NAME, getToken, {
        fetchFn: kms.fetchFn,
      }),
    ).rejects.toThrow(/AES blob too short/);

    // Empty wrapped DEK
    const validAes = Buffer.alloc(32, 0x02).toString("base64");
    await expect(
      decryptTokenKms(`v2::${validAes}`, KMS_KEY_NAME, getToken, { fetchFn: kms.fetchFn }),
    ).rejects.toThrow(/Invalid wrapped DEK/);

    // Non-base64 wrapped DEK
    await expect(
      decryptTokenKms(`v2:not!base64:${validAes}`, KMS_KEY_NAME, getToken, {
        fetchFn: kms.fetchFn,
      }),
    ).rejects.toThrow(/Invalid wrapped DEK/);

    expect(kms.calls).toHaveLength(0);
  });

  it("rejects wrong unwrapped DEK length cleanly and zeroizes the buffer", async () => {
    const validAes = Buffer.alloc(32, 0x05).toString("base64");
    const wrapped = Buffer.from("wrapped").toString("base64");
    const badDek = Buffer.alloc(16, 0xaa);

    const fetchFn: typeof fetch = vi.fn(async () => {
      return new Response(JSON.stringify({ plaintext: badDek.toString("base64") }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const fillSpy = vi.spyOn(Buffer.prototype, "fill");
    await expect(
      decryptTokenKms(`v2:${wrapped}:${validAes}`, KMS_KEY_NAME, getToken, { fetchFn }),
    ).rejects.toThrow(/expected 32 bytes, got 16/);

    const zeroizedWrongLen = fillSpy.mock.calls.some(function (args, idx) {
      const ctx = fillSpy.mock.contexts[idx] as Buffer;
      return args[0] === 0 && ctx.byteLength === 16;
    });
    expect(zeroizedWrongLen).toBe(true);
  });

  it("truncates oversized KMS HTTP error bodies to 200 characters", async () => {
    const longBody = "E".repeat(500);
    const fetchFn: typeof fetch = vi.fn(async () => {
      return new Response(longBody, { status: 403 });
    });

    let errMessage = "";
    try {
      await encryptTokenKms("secret", KMS_KEY_NAME, getToken, { fetchFn });
    } catch (err) {
      errMessage = err instanceof Error ? err.message : String(err);
    }
    expect(errMessage).toContain("KMS encrypt failed (403):");
    expect(errMessage).toContain(`${"E".repeat(200)}...`);
    expect(errMessage.length).toBeLessThan(260);
  });

  it("passes AbortSignal.timeout(timeoutMs) and handles timeouts", async () => {
    const fetchFn: typeof fetch = vi.fn(async (_input, init) => {
      expect(init?.signal).toBeDefined();
      return new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(init.signal?.reason ?? new Error("Aborted"));
        });
      });
    });

    await expect(
      encryptTokenKms("slow", KMS_KEY_NAME, getToken, { fetchFn, timeoutMs: 25 }),
    ).rejects.toThrow();
  });

  it("zeroizes the 32-byte DEK buffer in finally on both encrypt and decrypt (success & failure)", async () => {
    const kms = makeMockKms();
    const fillSpy = vi.spyOn(Buffer.prototype, "fill");

    const packed = await encryptTokenKms("zeroize-me", KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
    });
    const encZeroCount = fillSpy.mock.calls.filter(
      (args, idx) => args[0] === 0 && (fillSpy.mock.contexts[idx] as Buffer).byteLength === 32,
    ).length;
    expect(encZeroCount).toBeGreaterThanOrEqual(1);

    fillSpy.mockClear();
    const failFetch: typeof fetch = vi.fn(async () => new Response("boom", { status: 500 }));
    await expect(
      encryptTokenKms("fail-enc", KMS_KEY_NAME, getToken, { fetchFn: failFetch }),
    ).rejects.toThrow(/KMS encrypt failed \(500\)/);
    const encFailZeroCount = fillSpy.mock.calls.filter(
      (args, idx) => args[0] === 0 && (fillSpy.mock.contexts[idx] as Buffer).byteLength === 32,
    ).length;
    expect(encFailZeroCount).toBeGreaterThanOrEqual(1);

    fillSpy.mockClear();
    const out = await decryptTokenKms(packed, KMS_KEY_NAME, getToken, { fetchFn: kms.fetchFn });
    expect(out).toBe("zeroize-me");
    const decZeroCount = fillSpy.mock.calls.filter(
      (args, idx) => args[0] === 0 && (fillSpy.mock.contexts[idx] as Buffer).byteLength === 32,
    ).length;
    expect(decZeroCount).toBeGreaterThanOrEqual(1);
  });
});

describe("decryptTokenAny", () => {
  it("decrypts legacy static tokens without calling KMS when legacyKey is provided", async () => {
    const legacyKey = Buffer.alloc(32, 0xab).toString("hex");
    const legacyToken = encryptTokenStatic("legacy-secret", legacyKey);
    const kms = makeMockKms();

    const plaintext = await decryptTokenAny(legacyToken, KMS_KEY_NAME, getToken, {
      legacyKey,
      fetchFn: kms.fetchFn,
    });
    expect(plaintext).toBe("legacy-secret");
    expect(kms.calls).toHaveLength(0);
  });

  it("fails closed when a legacy token is passed without legacyKey", async () => {
    const legacyKey = Buffer.alloc(32, 0xab).toString("hex");
    const legacyToken = encryptTokenStatic("legacy-secret", legacyKey);
    const kms = makeMockKms();

    await expect(
      decryptTokenAny(legacyToken, KMS_KEY_NAME, getToken, { fetchFn: kms.fetchFn }),
    ).rejects.toThrow(/no legacyKey option was provided/);
    expect(kms.calls).toHaveLength(0);
  });

  it("decrypts v2 tokens via KMS even when legacyKey is also supplied", async () => {
    const legacyKey = Buffer.alloc(32, 0xab).toString("hex");
    const kms = makeMockKms();
    const v2Token = await encryptTokenKms("new-secret", KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
    });

    const plaintext = await decryptTokenAny(v2Token, KMS_KEY_NAME, getToken, {
      legacyKey,
      fetchFn: kms.fetchFn,
    });
    expect(plaintext).toBe("new-secret");
    expect(kms.calls).toHaveLength(2);
  });

  it("sets redirect: error on Cloud KMS encrypt and decrypt requests", async () => {
    const kms = makeMockKms();
    const packed = await encryptTokenKms("redirect-check", KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
    });
    await decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
      fetchFn: kms.fetchFn,
    });
    expect(kms.calls[0]?.init.redirect).toBe("error");
    expect(kms.calls[1]?.init.redirect).toBe("error");
  });

  it("propagates top-level aad to legacyKey and rejects conflicting AAD", async () => {
    const legacyKey = Buffer.alloc(32, 0xcd).toString("hex");
    const legacyToken = encryptTokenStatic("legacy-aad-secret", {
      key: legacyKey,
      aad: "tenant:one",
    });
    const kms = makeMockKms();

    // Propagates top-level aad when legacyKey is a raw hex string.
    expect(
      await decryptTokenAny(legacyToken, KMS_KEY_NAME, getToken, {
        legacyKey,
        aad: "tenant:one",
        fetchFn: kms.fetchFn,
      }),
    ).toBe("legacy-aad-secret");

    // Propagates top-level aad when legacyKey is an options object without aad.
    expect(
      await decryptTokenAny(legacyToken, KMS_KEY_NAME, getToken, {
        legacyKey: { key: legacyKey },
        aad: "tenant:one",
        fetchFn: kms.fetchFn,
      }),
    ).toBe("legacy-aad-secret");

    // Rejects conflicting AAD between options.aad and options.legacyKey.aad.
    await expect(
      decryptTokenAny(legacyToken, KMS_KEY_NAME, getToken, {
        legacyKey: { key: legacyKey, aad: "tenant:two" },
        aad: "tenant:one",
        fetchFn: kms.fetchFn,
      }),
    ).rejects.toThrow(/Conflicting AAD/);
    expect(kms.calls).toHaveLength(0);
  });
});
