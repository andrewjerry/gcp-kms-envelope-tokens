# gcp-kms-envelope-tokens

Zero-dependency GCP Cloud KMS REST v1 envelope encryption for Node.js with DEK buffer zeroization.

**Target format:** TypeScript / npm package (`node:crypto` + `fetch`)

## Planned Capabilities

- Per-record 32-byte random DEKs encrypted with AES-256-GCM
- Cloud KMS REST v1 wrapping without heavy SDK dependencies
- Explicit DEK buffer zeroization in `finally` blocks
- Dual-read migration path from legacy static keys to KMS-wrapped tokens

## Status

Repository scaffolded. Code extraction, test suites, and initial `v0.1.0` release are in progress.

## License

Licensed under the [Apache License 2.0](LICENSE). Copyright 2026 Andrew Jerry.
