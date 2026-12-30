# gcp-kms-envelope-tokens

[![CI](https://github.com/andrewjerry/gcp-kms-envelope-tokens/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/gcp-kms-envelope-tokens/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/gcp-kms-envelope-tokens)](https://github.com/andrewjerry/gcp-kms-envelope-tokens/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node 22+](https://img.shields.io/badge/node-22%2B-339933.svg)](package.json)

Zero-dependency GCP Cloud KMS REST v1 envelope encryption for Node.js using per-record 32-byte random DEKs, AES-256-GCM, and explicit buffer zeroization.

## Quickstart

```sh
npm install gcp-kms-envelope-tokens
```

```js
import { encryptTokenKms, decryptTokenKms } from "gcp-kms-envelope-tokens";

const keyName = "projects/example-project/locations/global/keyRings/example-ring/cryptoKeys/example-key";
const getToken = async () => fetchAccessTokenFromMetadataServer();

const packed = await encryptTokenKms("sample-value", keyName, getToken, { aad: "tenant:example-tenant" });
const plaintext = await decryptTokenKms(packed, keyName, getToken, { aad: "tenant:example-tenant" });
```

Run the offline quickstart with a mocked local KMS wrap/unwrap handler:

```sh
npm run build && npm run quickstart
```

```text
prefix: v2:
parts: 3
roundtrip_ok: true
aad_mismatch_rejected: true
tamper_rejected: true
```

For dual-read migrations from legacy static AES-256-GCM tokens, pass `legacyKey` to `decryptTokenAny(packed, keyName, getToken, { legacyKey })`. Standalone static helpers are exported from `gcp-kms-envelope-tokens/static`. A sanitized Pulumi reference snippet for provisioning a rotating Cloud KMS key ring lives in [`examples/pulumi-kms.ts`](examples/pulumi-kms.ts).

## What's included

- Envelope encrypt/decrypt for short UTF-8 secrets (`v2:<wrappedDek>:<iv+tag+ciphertext>`) using per-record 32-byte random DEKs, AES-256-GCM, and the Cloud KMS REST v1 API (`node:crypto`, `fetch`, and `AbortSignal.timeout`).
- KMS resource name validation, strict base64 framing, unwrapped DEK length checks (32 bytes), optional Additional Authenticated Data (AAD), and `finally`-block zeroization of DEK and static key buffers.
- A `./static` entrypoint and `decryptTokenAny` helper for dual-read migration from legacy static-key AES-256-GCM tokens. Top-level `options.aad` propagates to `legacyKey` when omitted there and throws on conflicts.

GCP auth/service accounts, IAM bindings, key rotation schedules, streaming encryption for large files, asymmetric signing, HSM attestation, and client-side DEK caching are out of scope.

## Design notes

- **Fail-closed pre-network validation:** `kmsKeyName` is restricted to `^projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings/[\w-]+/cryptoKeys/[\w-]+$`, `kmsBaseUrl` enforces HTTPS by default, KMS requests set `redirect: "error"`, and malformed wrapped DEKs or truncated AES blobs (`< 28` bytes) are rejected before calling Cloud KMS.
- **Buffer hygiene and AAD binding:** Per-record DEKs and copied static keys are overwritten with zeros in `finally` blocks on both success and failure paths. Optional `aad` is bound to AES-256-GCM and forwarded as Cloud KMS `additionalAuthenticatedData` unless `sendAadToKms: false` is passed.

## Status

Pre-1.0 (`v0.x`). APIs may change before `v1.0`.

## License

Licensed under the [Apache License 2.0](LICENSE).
