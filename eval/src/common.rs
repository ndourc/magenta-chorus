//! Shared pieces: keys from seeds, the record mix, conflict labels.

use std::collections::HashMap;

use magenta_chorus::{key_id, Class, Conflict, KeyId, SigningKey, VerifyingKey};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

/// Simulated start time (ms since the Unix epoch). Only an origin for the
/// hybrid logical clocks; results are reported relative to it.
pub const T0: u64 = 1_766_000_000_000;

/// Salt that keeps a run's signing key independent of its drop draws.
pub const KEY_SALT: u64 = 0x6b65_795f_7361_6c74;

pub fn key_for(seed: u64) -> SigningKey {
    let mut r = StdRng::seed_from_u64(seed ^ KEY_SALT);
    SigningKey::from_bytes(&r.gen::<[u8; 32]>())
}

pub fn keys_of(key: &SigningKey) -> HashMap<KeyId, VerifyingKey> {
    let mut m = HashMap::new();
    m.insert(key_id(&key.verifying_key()), key.verifying_key());
    m
}

/// The record mix of the library's own tests: mostly bulk, some normal, a few critical.
pub fn class_for(i: u64) -> Class {
    match i % 50 {
        0 => Class::Critical,
        1..=9 => Class::Normal,
        _ => Class::Bulk,
    }
}

pub const CLASS_MIX: &str = "i % 50 == 0 critical, 1..=9 normal, else bulk (as in tests/phase1.rs)";

pub fn conflict_label(c: &Conflict) -> String {
    match c {
        Conflict::SameSeq { seq, .. } => format!("same-seq@{seq}"),
        Conflict::BrokenLink { seq, .. } => format!("broken-link@{seq}"),
        Conflict::CheckpointMismatch { seq, .. } => format!("checkpoint-mismatch@{seq}"),
        Conflict::CheckpointsDisagree { seq, .. } => format!("checkpoints-disagree@{seq}"),
        Conflict::RolledBack { from_seq, to_seq } => format!("rolled-back@{from_seq}->{to_seq}"),
    }
}

pub fn seeds_text(seeds: &[u64]) -> String {
    match (seeds.first(), seeds.last()) {
        (Some(a), Some(b)) if seeds.len() > 1 && seeds.windows(2).all(|w| w[1] == w[0] + 1) => format!("{a}..={b} ({} seeds)", seeds.len()),
        _ => seeds.iter().map(|s| s.to_string()).collect::<Vec<_>>().join(" "),
    }
}
