import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { decryptTokenKms, encryptTokenKms } from "../dist/index.js";

const KMS_KEY_NAME =
  "projects/example-project/locations/global/keyRings/example-ring/cryptoKeys/example-key";

// Deterministic local stand-in for Cloud KMS wrap/unwrap using a mock KEK.
const mockKek = Buffer.alloc(32, 0x42);

async function mockKmsFetch(url, init) {
  const body = JSON.parse(String(init.body));
  const aad = body.additionalAuthenticatedData
    ? Buffer.from(body.additionalAuthenticatedData, "base64")
    : undefined;

  if (String(url).endsWith(":encrypt")) {
    const dek = Buffer.from(body.plaintext, "base64");
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", mockKek, iv);
    if (aad) cipher.setAAD(aad);
    const ct = Buffer.concat([cipher.update(dek), cipher.final()]);
    const tag = cipher.getAuthTag();
    return new Response(
      JSON.stringify({ ciphertext: Buffer.concat([iv, tag, ct]).toString("base64") }),
      { status: 200, headers: { "Content-Type": "application/json" } },
    );
  }

  if (String(url).endsWith(":decrypt")) {
    const blob = Buffer.from(body.ciphertext, "base64");
    const iv = blob.subarray(0, 12);
    const tag = blob.subarray(12, 28);
    const ct = blob.subarray(28);
    try {
      const decipher = createDecipheriv("aes-256-gcm", mockKek, iv);
      if (aad) decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      const dek = Buffer.concat([decipher.update(ct), decipher.final()]);
      return new Response(
        JSON.stringify({ plaintext: dek.toString("base64") }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    } catch {
      return new Response("KMS decryption failed: AAD or ciphertext mismatch", { status: 400 });
    }
  }

  return new Response("Not found", { status: 404 });
}

const getToken = async () => ["mock", "bearer", "credential"].join("-");
const aad = "tenant:example-tenant:credential:01";
const secret = ["synthetic", "sample", "value"].join("_");

const packed = await encryptTokenKms(secret, KMS_KEY_NAME, getToken, {
  aad,
  fetchFn: mockKmsFetch,
});
console.log("prefix:", packed.slice(0, 3));
console.log("parts:", packed.split(":").length);

const roundTripped = await decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
  aad,
  fetchFn: mockKmsFetch,
});
console.log("roundtrip_ok:", roundTripped === secret);

// Verify AAD mismatch is rejected
let aadMismatchRejected = false;
try {
  await decryptTokenKms(packed, KMS_KEY_NAME, getToken, {
    aad: "tenant:other-tenant:credential:01",
    fetchFn: mockKmsFetch,
  });
} catch {
  aadMismatchRejected = true;
}
console.log("aad_mismatch_rejected:", aadMismatchRejected);

// Verify ciphertext tamper is rejected
const [prefix, wrappedDek, aesBlob] = packed.split(":");
const rawAes = Buffer.from(aesBlob, "base64");
rawAes[rawAes.length - 1] ^= 0xff;
const tampered = `${prefix}:${wrappedDek}:${rawAes.toString("base64")}`;

let tamperRejected = false;
try {
  await decryptTokenKms(tampered, KMS_KEY_NAME, getToken, {
    aad,
    fetchFn: mockKmsFetch,
  });
} catch {
  tamperRejected = true;
}
console.log("tamper_rejected:", tamperRejected);

if (!roundTripped || !aadMismatchRejected || !tamperRejected) {
  process.exitCode = 1;
}
