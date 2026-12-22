# Changelog

## 0.1.0 (unreleased)

First public version: phase 1 of the roadmap in SPEC.md.

- Per-origin signed, hash-chained logs (`Origin`) and checkpoints.
- Receiver (`Ledger`) with duplicate detection, conflict evidence, per-carrier rejection counts and the gap report.
- Wire format version 1: COSE_Sign1 with Ed25519, CBOR payloads, BLAKE3 IDs, packed hybrid logical clocks.
- `SigningKey` and `VerifyingKey` re-exported from `ed25519-dalek`.
