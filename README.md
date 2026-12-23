# Magenta Chorus

Signed, hash-chained logs per device, checkpoints small enough for one SMS, and **verifiable loss accounting**, for systems that report over unreliable and untrusted links.

A device writes every event into its own append-only log and, from time to time, signs a checkpoint of the log's head. A receiver takes records and checkpoints in any order, through any carrier (LAN, satellite, SMS, a USB stick in someone's pocket), any number of times, and can say:

- exactly which records it holds, which are missing, and since when;
- that the missing ones exist, because the device committed to them;
- that nobody in between dropped, changed or invented anything without it showing.

A relay can delay or lose records. It can't hide that it did.

Chorus comes from Magenta, an endpoint management platform built for sites where the network is denied, degraded, intermittent or limited. The design is in [SPEC.md](SPEC.md).

## Status

Version 0.1. Phase 1 of the [roadmap](SPEC.md#6-roadmap) is implemented: logs, checkpoints and the gap report. Site nodes, reconciliation sessions, priority scheduling, sealed bundles and capabilities are designed but not built yet. The wire format (SPEC.md §3.10) may still change before 1.0.

## Quick start

```toml
[dependencies]
magenta-chorus = { git = "https://github.com/ndourc/magenta-chorus" }
```

```rust
use std::collections::HashMap;
use magenta_chorus::{key_id, Class, Ledger, Origin, SigningKey};

// On the device.
let key = SigningKey::from_bytes(&[42; 32]); // use a real random key
let mut device = Origin::new(key.clone());
let record = device.append(Class::Critical, "alert", b"disk failing".to_vec(), wall_clock_ms);
let checkpoint = device.checkpoint(wall_clock_ms);
// Persist device.state() before handing record.bytes to any carrier.

// At the receiver.
let mut keys = HashMap::new();
keys.insert(key_id(&key.verifying_key()), key.verifying_key());
let mut hq = Ledger::new(keys);
hq.ingest_record(&record.bytes, "satellite")?;
hq.ingest_checkpoint(&checkpoint.bytes, "sms")?;

let report = hq.report(&device.id());
// report.missing, report.missing_by_class, report.verified_to,
// report.head_verified, report.last_heard, report.conflicts, report.disputed
```

A complete program: [examples/quickstart.rs](examples/quickstart.rs) (`cargo run --example quickstart`).

## What's in the crate

| Module | Role |
|---|---|
| `origin` | The device side: appends records, signs checkpoints. Its state is small and serializable. |
| `ledger` | The receiver side: verifies, slots records in by sequence number, reports gaps and conflicts. It keeps every signed version and every checkpoint, and marks records as disputed after a conflict (SPEC.md §3.11). The same rules are exposed as plain functions (`judge_record_versions`, `judge_checkpoint_versions`, `confirms`, `settled_to`, `disputed`, `gaps`, `verified_to`) so a database-backed receiver judges exactly as the `Ledger` does. `judge_record` and `judge_checkpoint` are the older one-version, one-checkpoint rules. |
| `wire` | Encoding and verification: COSE_Sign1 with Ed25519, CBOR payloads, BLAKE3 IDs. |
| `hlc` | Hybrid logical clocks, so ordering never depends on a machine's wall clock. |

Standard parts only: CBOR (RFC 8949), COSE (RFC 9052), Ed25519, BLAKE3. No custom serialization. A checkpoint is 135 bytes for a log of 1,000 records, at most 140 bytes (one SMS) at 100,000, and 142 bytes at 1,000,000.

## Tests

```sh
cargo test
```

The integration tests in [tests/phase1.rs](tests/phase1.rs) are the phase 1 exit criteria. Carriers there drop, reorder, replay, tamper and forge, including a hostile relay that drops 10% of records and replays old ones, and a courier carrying overlapping USB exports. The ledger has to catch all of it, and nothing else.

`examples/forge.rs` makes signed records and checkpoints from commands on stdin, for testing implementations in other languages.

## Security

Chorus is young and hasn't been independently reviewed. Please report vulnerabilities privately through GitHub's security advisories for this repository rather than in a public issue.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Unless you state otherwise, any contribution you submit for inclusion in this project is licensed under the Apache License 2.0, without any additional terms or conditions.
