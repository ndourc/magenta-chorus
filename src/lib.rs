//! Magenta Chorus, phase 1 ([SPEC.md] §3.2, §3.3, §3.7, §6).
//!
//! Every origin (a device, a site node, an approver's key) keeps one
//! append-only log of signed, hash-chained records, and from time to time
//! signs a small checkpoint of its head. A receiver ([`Ledger`]) takes
//! records and checkpoints in any order, through any carrier, and can say
//! exactly what it holds, what is missing and since when, and that nobody
//! in between dropped, changed or invented anything without it showing.
//!
//! Standard parts only: CBOR (RFC 8949), COSE_Sign1 with Ed25519
//! (RFC 9052), BLAKE3, hybrid logical clocks. Not yet here: site nodes,
//! reconciliation sessions, priority scheduling, sealed bundles, capabilities.
//!
//! [SPEC.md]: https://github.com/ndourc/magenta-chorus/blob/main/SPEC.md

pub mod hlc;
pub mod ledger;
pub mod origin;
pub mod wire;

pub use hlc::{Clock, Hlc};
pub use ledger::{
    agree_to, agreed_to, confirms, disputed, gaps, judge_checkpoint, judge_checkpoint_versions, judge_record, judge_record_versions, settled_to, verified_to, Conflict, Gap, GapReport, HeldForCheckpoint, HeldNear,
    Judgement, Ledger, Neighbours, Outcome, Span, Verdict,
};
pub use origin::{Origin, OriginState};
pub use wire::{hash, key_id, open_checkpoint, open_record, Checkpoint, Class, Hash, KeyId, Keys, Record, Signed, WireError};

/// Re-exported so callers can make and hold keys without naming the
/// ed25519 crate themselves.
pub use ed25519_dalek::{SigningKey, VerifyingKey};
