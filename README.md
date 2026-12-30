# gcp-kms-envelope-tokens

[![CI](https://github.com/andrewjerry/gcp-kms-envelope-tokens/actions/workflows/ci.yml/badge.svg)](https://github.com/andrewjerry/gcp-kms-envelope-tokens/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/andrewjerry/gcp-kms-envelope-tokens)](https://github.com/andrewjerry/gcp-kms-envelope-tokens/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D22-brightgreen.svg)](package.json)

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

Verified output:

```text
prefix: v2:
parts: 3
roundtrip_ok: true
aad_mismatch_rejected: true
tamper_rejected: true
```

For dual-read migrations from legacy static AES-256-GCM tokens, pass `legacyKey` to `decryptTokenAny(packed, keyName, getToken, { legacyKey })`. Standalone static helpers are exported from `gcp-kms-envelope-tokens/static`. A sanitized Pulumi reference snippet for provisioning a rotating Cloud KMS key ring lives in [`examples/pulumi-kms.ts`](examples/pulumi-kms.ts).

## Scope & Non-Goals

**Does**
- Envelope-encrypt and decrypt short UTF-8 secrets (`v2:<wrappedDek>:<iv+tag+ciphertext>`) using per-record 32-byte random DEKs, AES-256-GCM, and the Cloud KMS REST v1 API.
- Validate KMS resource names, strict base64 framing, unwrapped DEK length (32 bytes), and optional Additional Authenticated Data (AAD), zeroizing DEK and static key buffers in `finally` blocks.
- Provide a `./static` entrypoint and `decryptTokenAny` helper for zero-downtime dual-read migration from legacy static-key AES-256-GCM tokens.

**Does not**
- Manage GCP authentication, service account credentials, IAM bindings, or key rotation schedules (callers supply a `getToken` callback; `examples/pulumi-kms.ts` is a standalone reference only).
- Provide streaming encryption for large files or arbitrary binary payloads (designed for small string tokens and credentials buffered in memory).
- Replace full KMS SDK features such as asymmetric signing, HSM attestation verification, or client-side caching of unwrapped DEKs.

## Design Notes

- **Fail-closed pre-network validation:** `kmsKeyName` is restricted to `^projects/[a-z0-9-]+/locations/[a-z0-9-]+/keyRings/[\w-]+/cryptoKeys/[\w-]+$`, `kmsBaseUrl` enforces HTTPS by default, and malformed wrapped DEKs or truncated AES blobs (`< 28` bytes) are rejected before calling Cloud KMS.
- **Buffer hygiene and AAD binding:** Per-record DEKs and copied static keys are overwritten with zeros in `finally` blocks on both success and failure paths. Optional `aad` is bound to AES-256-GCM and forwarded as Cloud KMS `additionalAuthenticatedData` unless `sendAadToKms: false` is passed.
- **Zero runtime dependencies:** Uses only `node:crypto`, standard `fetch`, and `AbortSignal.timeout(timeoutMs)` (default `10000` ms) to avoid shipping heavy cloud SDK dependency trees.

## Status

Active v0.x — APIs may shift before v1.0.

## License

Licensed under the [Apache License 2.0](LICENSE).
