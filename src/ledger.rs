//! The receiver's side: what HQ (or a site node) holds for each origin,
//! and the gap report (spec §3.3, verifiable loss accounting).
//!
//! Records and checkpoints arrive in any order, through any carrier, any
//! number of times. Each is verified (signature, origin key) and slotted in
//! by sequence number. Links between neighbours are checked as soon as both
//! are present, so a run of consecutive records is always a valid chain.
//!
//! From the newest checkpoint the ledger knows how far the origin's log
//! goes, so it can say exactly which records are missing, how many of each
//! class, and since when. A carrier can drop records but can't hide that it
//! did, and can't add or change one. Two different records signed for one
//! sequence number, or a checkpoint that disagrees with a record, are kept
//! as conflicts: proof the origin's key misbehaved (or its state was lost
//! and reused), never silently resolved.

use std::collections::{BTreeMap, HashMap};
use std::ops::RangeInclusive;

use serde::Serialize;

use crate::hlc::Hlc;
use crate::wire::{open_checkpoint, open_record, Checkpoint, Class, Hash, KeyId, Keys, WireError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Conflict {
    /// Two different signed records for one sequence number.
    SameSeq { seq: u64, kept: Hash, other: Hash },
    /// A record whose `prev` isn't the hash of the record before it.
    BrokenLink { seq: u64, expected_prev: Hash, found_prev: Option<Hash> },
    /// A checkpoint naming a different record at its head.
    CheckpointMismatch { seq: u64, checkpoint: Hash, record: Hash },
    /// Two checkpoints for the same head with different hashes.
    CheckpointsDisagree { seq: u64, a: Hash, b: Hash },
    /// A later checkpoint with a lower head: the origin's log went backwards.
    RolledBack { from_seq: u64, to_seq: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    New,
    /// Already held: replays and second copies are free to ignore.
    Duplicate,
    /// An older checkpoint than the one held.
    Stale,
    /// Kept out, and recorded in the origin's conflicts.
    Conflict,
}

#[derive(Debug, Clone)]
struct Entry {
    hash: Hash,
    prev: Option<Hash>,
    class: Class,
    hlc: Hlc,
}

#[derive(Debug, Clone)]
struct HeldCheckpoint {
    cp: Checkpoint,
    via: String,
}

#[derive(Debug, Clone, Default)]
struct Book {
    records: BTreeMap<u64, Entry>,
    checkpoint: Option<HeldCheckpoint>,
    conflicts: Vec<Conflict>,
    last_heard: Option<Hlc>,
}

impl Book {
    fn heard(&mut self, h: Hlc) {
        self.last_heard = Some(self.last_heard.map_or(h, |l| l.max(h)));
    }
}

/// One stretch of missing records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Gap {
    pub from: u64,
    pub to: u64,
    /// When the last record before the gap was made, if it's held.
    pub since: Option<Hlc>,
    /// Inside a checkpoint: the origin committed to these records, so they
    /// exist and are signed, whatever any carrier says.
    pub committed: bool,
}

impl Gap {
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        self.to - self.from + 1
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GapReport {
    pub origin: KeyId,
    pub received: u64,
    /// The newest checkpoint's head, if one has arrived.
    pub head: Option<u64>,
    pub committed_at: Option<Hlc>,
    pub committed_via: Option<String>,
    pub missing: Vec<Gap>,
    /// Missing records within the checkpoint, per class: [critical, normal, bulk].
    pub missing_by_class: Option<[u64; 3]>,
    /// Records 1..=verified_to are all held and form one valid chain.
    pub verified_to: u64,
    /// Everything up to the checkpoint is held, and hashes up to it.
    pub head_verified: bool,
    pub last_heard: Option<Hlc>,
    pub conflicts: Vec<Conflict>,
}

impl GapReport {
    pub fn missing_count(&self) -> u64 {
        self.missing.iter().map(Gap::len).sum()
    }

    pub fn missing_seqs(&self) -> Vec<u64> {
        self.missing.iter().flat_map(|g| g.from..=g.to).collect()
    }
}

/// What a receiver holds next to an incoming record, for [`judge_record`].
#[derive(Debug, Clone, Default)]
pub struct Neighbours {
    /// The record already held at the same sequence number.
    pub same: Option<Hash>,
    /// The hash of the record held at seq - 1.
    pub before: Option<Hash>,
    /// The `prev` of the record held at seq + 1 (outer None: none held).
    pub after_prev: Option<Option<Hash>>,
    /// The held checkpoint's head (seq, hash).
    pub checkpoint: Option<(u64, Hash)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement {
    New,
    Duplicate,
    Stale,
    Conflict(Conflict),
}

/// Whether a verified record fits what's held. The same rules for the
/// in-memory [`Ledger`] and for a database-backed receiver.
pub fn judge_record(seq: u64, hash: Hash, prev: Option<Hash>, n: &Neighbours) -> Judgement {
    if let Some(held) = n.same {
        return if held == hash { Judgement::Duplicate } else { Judgement::Conflict(Conflict::SameSeq { seq, kept: held, other: hash }) };
    }
    if let Some(before) = n.before {
        if prev != Some(before) {
            return Judgement::Conflict(Conflict::BrokenLink { seq, expected_prev: before, found_prev: prev });
        }
    }
    if let Some(after_prev) = n.after_prev {
        if after_prev != Some(hash) {
            return Judgement::Conflict(Conflict::BrokenLink { seq: seq + 1, expected_prev: hash, found_prev: after_prev });
        }
    }
    if let Some((head, head_hash)) = n.checkpoint {
        if head == seq && head_hash != hash {
            return Judgement::Conflict(Conflict::CheckpointMismatch { seq, checkpoint: head_hash, record: hash });
        }
    }
    Judgement::New
}

/// Whether a verified checkpoint replaces the one held.
pub fn judge_checkpoint(new: &Checkpoint, held: Option<&Checkpoint>, record_at_head: Option<Hash>) -> Judgement {
    if let Some(old) = held {
        if new.seq_head == old.seq_head {
            return if new.hash_head != old.hash_head { Judgement::Conflict(Conflict::CheckpointsDisagree { seq: new.seq_head, a: old.hash_head, b: new.hash_head }) } else { Judgement::Duplicate };
        }
        if new.seq_head < old.seq_head {
            return if new.hlc > old.hlc { Judgement::Conflict(Conflict::RolledBack { from_seq: old.seq_head, to_seq: new.seq_head }) } else { Judgement::Stale };
        }
    }
    if let Some(h) = record_at_head {
        if h != new.hash_head {
            return Judgement::Conflict(Conflict::CheckpointMismatch { seq: new.seq_head, checkpoint: new.hash_head, record: h });
        }
    }
    Judgement::New
}

/// The missing stretches, from the stretches held and the checkpoint's
/// head. `since(seq)` gives the clock of a held record.
pub fn gaps(held: &[RangeInclusive<u64>], head: Option<u64>, since: impl Fn(u64) -> Option<Hlc>) -> Vec<Gap> {
    let top_held = held.last().map(|r| *r.end()).unwrap_or(0);
    let top = top_held.max(head.unwrap_or(0));
    let committed_to = head.unwrap_or(0);
    let mut missing = vec![];
    let mut push = |from: u64, to: u64| {
        if from > to {
            return;
        }
        let s = from.checked_sub(1).filter(|p| *p >= 1).and_then(&since);
        if from <= committed_to && to > committed_to {
            missing.push(Gap { from, to: committed_to, since: s, committed: true });
            missing.push(Gap { from: committed_to + 1, to, since: None, committed: false });
        } else {
            missing.push(Gap { from, to, since: s, committed: to <= committed_to });
        }
    };
    let mut expect = 1u64;
    for r in held {
        if *r.start() > expect {
            push(expect, r.start() - 1);
        }
        expect = r.end() + 1;
    }
    if expect <= top {
        push(expect, top);
    }
    missing
}

/// Records 1..=n are all held (and so form one valid chain).
pub fn verified_to(held: &[RangeInclusive<u64>]) -> u64 {
    held.first().filter(|r| *r.start() == 1).map(|r| *r.end()).unwrap_or(0)
}

pub struct Ledger<K: Keys> {
    keys: K,
    books: BTreeMap<KeyId, Book>,
    /// Records and checkpoints that failed verification, per carrier.
    rejected: HashMap<String, u64>,
}

impl<K: Keys> Ledger<K> {
    pub fn new(keys: K) -> Self {
        Self { keys, books: BTreeMap::new(), rejected: HashMap::new() }
    }

    pub fn keys_mut(&mut self) -> &mut K {
        &mut self.keys
    }

    pub fn origins(&self) -> impl Iterator<Item = &KeyId> {
        self.books.keys()
    }

    /// Forged, altered or garbled items, by the carrier that brought them.
    pub fn rejected(&self) -> &HashMap<String, u64> {
        &self.rejected
    }

    fn reject(&mut self, via: &str, e: WireError) -> Result<Outcome, WireError> {
        *self.rejected.entry(via.to_string()).or_default() += 1;
        Err(e)
    }

    fn apply(book: &mut Book, j: Judgement) -> Outcome {
        match j {
            Judgement::New => Outcome::New,
            Judgement::Duplicate => Outcome::Duplicate,
            Judgement::Stale => Outcome::Stale,
            Judgement::Conflict(c) => {
                if !book.conflicts.contains(&c) {
                    book.conflicts.push(c);
                }
                Outcome::Conflict
            }
        }
    }

    pub fn ingest_record(&mut self, bytes: &[u8], via: &str) -> Result<Outcome, WireError> {
        let r = match open_record(bytes, &self.keys) {
            Ok(r) => r,
            Err(e) => return self.reject(via, e),
        };
        let rec = r.value;
        let book = self.books.entry(rec.origin).or_default();
        book.heard(rec.hlc);
        let n = Neighbours {
            same: book.records.get(&rec.seq).map(|e| e.hash),
            before: rec.seq.checked_sub(1).and_then(|s| book.records.get(&s)).map(|e| e.hash),
            after_prev: book.records.get(&(rec.seq + 1)).map(|e| e.prev),
            checkpoint: book.checkpoint.as_ref().map(|h| (h.cp.seq_head, h.cp.hash_head)),
        };
        let j = judge_record(rec.seq, r.hash, rec.prev, &n);
        let fresh = j == Judgement::New;
        let out = Self::apply(book, j);
        if fresh {
            book.records.insert(rec.seq, Entry { hash: r.hash, prev: rec.prev, class: rec.class, hlc: rec.hlc });
        }
        Ok(out)
    }

    pub fn ingest_checkpoint(&mut self, bytes: &[u8], via: &str) -> Result<Outcome, WireError> {
        let c = match open_checkpoint(bytes, &self.keys) {
            Ok(c) => c.value,
            Err(e) => return self.reject(via, e),
        };
        let book = self.books.entry(c.origin).or_default();
        book.heard(c.hlc);
        let j = judge_checkpoint(&c, book.checkpoint.as_ref().map(|h| &h.cp), book.records.get(&c.seq_head).map(|e| e.hash));
        let fresh = j == Judgement::New;
        let out = Self::apply(book, j);
        if fresh {
            book.checkpoint = Some(HeldCheckpoint { cp: c, via: via.to_string() });
        }
        Ok(out)
    }

    /// The stretches of records held for an origin: what a peer sends to
    /// ask for the rest (the first step of reconciliation, spec §3.4).
    pub fn held(&self, origin: &KeyId) -> Vec<RangeInclusive<u64>> {
        let mut out: Vec<RangeInclusive<u64>> = vec![];
        if let Some(book) = self.books.get(origin) {
            for &s in book.records.keys() {
                match out.last_mut() {
                    Some(r) if *r.end() + 1 == s => *r = *r.start()..=s,
                    _ => out.push(s..=s),
                }
            }
        }
        out
    }

    pub fn report(&self, origin: &KeyId) -> GapReport {
        let empty = Book::default();
        let book = self.books.get(origin).unwrap_or(&empty);
        let cp = book.checkpoint.as_ref();
        let head = cp.map(|h| h.cp.seq_head);
        let held = self.held(origin);
        let missing = gaps(&held, head, |s| book.records.get(&s).map(|e| e.hlc));
        let verified_to = verified_to(&held);
        let head_verified = match cp {
            Some(h) => h.cp.seq_head == 0 || (verified_to >= h.cp.seq_head && book.records.get(&h.cp.seq_head).is_some_and(|e| e.hash == h.cp.hash_head)),
            None => false,
        };
        let missing_by_class = cp.map(|h| {
            let mut have = [0u64; 3];
            for e in book.records.range(1..=h.cp.seq_head).map(|(_, e)| e) {
                have[e.class as usize] += 1;
            }
            [0, 1, 2].map(|i| h.cp.counts[i].saturating_sub(have[i]))
        });
        GapReport {
            origin: *origin,
            received: book.records.len() as u64,
            head,
            committed_at: cp.map(|h| h.cp.hlc),
            committed_via: cp.map(|h| h.via.clone()),
            missing,
            missing_by_class,
            verified_to,
            head_verified,
            last_heard: book.last_heard,
            conflicts: book.conflicts.clone(),
        }
    }
}
