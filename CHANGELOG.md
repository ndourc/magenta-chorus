# Changelog

## Unreleased

Receiver changes (SPEC.md §3.11). The wire format is unchanged.

- The `Ledger` keeps every valid checkpoint, not only the newest. A checkpoint that a higher one overtakes is still compared with the record at its head when that record arrives, in any arrival order. Before, it was replaced and never checked (eval variant C10).
- A rollback is detected whichever of the two checkpoints arrives first.
- Every signed version of a record is kept, conflicting ones included (`Ledger::versions`). All valid checkpoints can be listed (`Ledger::checkpoints`).
- New `GapReport::disputed`: after a conflict, the records held above the last confirmed checkpoint below it. They are not counted in `received`, `verified_to` or `missing_by_class`, so a restored or cloned history can no longer clear a committed gap by arriving first (eval variants R3, R7, R9, R10).
- `Outcome::Conflict` items are now kept as evidence, not kept out. `Outcome::Stale` checkpoints are kept.
- New `Conflict::lowest_seq`.
- `judge_checkpoint` still describes a receiver that keeps one checkpoint per origin; the `Ledger` no longer uses it.

## 0.1.0 (unreleased)

First public version: phase 1 of the roadmap in SPEC.md.

- Per-origin signed, hash-chained logs (`Origin`) and checkpoints.
- Receiver (`Ledger`) with duplicate detection, conflict evidence, per-carrier rejection counts and the gap report.
- Wire format version 1: COSE_Sign1 with Ed25519, CBOR payloads, BLAKE3 IDs, packed hybrid logical clocks.
- `SigningKey` and `VerifyingKey` re-exported from `ed25519-dalek`.
