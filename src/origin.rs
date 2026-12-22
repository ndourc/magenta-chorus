//! The producer's side: one origin's append-only log (spec §3.2).
//!
//! An origin (a device, a site node, an approver's key) numbers its records
//! 1, 2, 3, ... with no gaps, links each to the previous one's hash, and
//! from time to time signs a checkpoint of its head. Its state is small and
//! serializable, so the caller keeps it on disk next to its outbox. Losing
//! that state and starting again would reuse sequence numbers, which the
//! ledger reports as a conflict, so it must be written before a record is
//! handed to any carrier.

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::hlc::{Clock, Hlc};
use crate::wire::{key_id, Checkpoint, Class, Hash, KeyId, Record, Signed};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OriginState {
    pub seq: u64,
    pub head: Option<Hash>,
    pub counts: [u64; 3],
    pub hlc: Hlc,
}

pub struct Origin {
    key: SigningKey,
    id: KeyId,
    state: OriginState,
    clock: Clock,
}

impl Origin {
    pub fn new(key: SigningKey) -> Self {
        Self::resume(key, OriginState::default())
    }

    pub fn resume(key: SigningKey, state: OriginState) -> Self {
        let id = key_id(&key.verifying_key());
        let clock = Clock::resume(state.hlc);
        Self { key, id, state, clock }
    }

    pub fn id(&self) -> KeyId {
        self.id
    }

    pub fn state(&self) -> &OriginState {
        &self.state
    }

    pub fn verifying_key(&self) -> ed25519_dalek::VerifyingKey {
        self.key.verifying_key()
    }

    pub fn signing_key(&self) -> &SigningKey {
        &self.key
    }

    /// Adds a record to the log.
    pub fn append(&mut self, class: Class, typ: &str, body: Vec<u8>, wall_ms: u64) -> Signed<Record> {
        let hlc = self.clock.now(wall_ms);
        let record = Record { origin: self.id, seq: self.state.seq + 1, prev: self.state.head, hlc, class, typ: typ.to_string(), body }.sign(&self.key);
        self.state.seq += 1;
        self.state.head = Some(record.hash);
        self.state.counts[class as usize] += 1;
        self.state.hlc = hlc;
        record
    }

    /// A signed statement of the log's head: small enough for one SMS.
    pub fn checkpoint(&mut self, wall_ms: u64) -> Signed<Checkpoint> {
        let hlc = self.clock.now(wall_ms);
        self.state.hlc = hlc;
        Checkpoint { origin: self.id, seq_head: self.state.seq, hash_head: self.state.head.unwrap_or([0; 32]), hlc, counts: self.state.counts }.sign(&self.key)
    }
}
