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
//!
//! Every valid checkpoint is kept, not only the newest, so each one is
//! compared with the record at its head whenever that record turns up,
//! whatever order things arrive in. Every signed version of a record is
//! kept too. Once there is a conflict, the records after the fork are
//! *disputed*: held, both versions kept, but not counted as received, so
//! neither version wins by arriving first. The fork is where the two
//! histories' hash chains provably meet; when the receiver can't see that,
//! the dispute reaches back to the last confirmed checkpoint.

use std::collections::{BTreeMap, HashMap};
use std::ops::RangeInclusive;

use serde::{Deserialize, Serialize};

use crate::hlc::Hlc;
use crate::wire::{open_checkpoint, open_record, Checkpoint, Class, Hash, KeyId, Keys, WireError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl Conflict {
    /// The lowest sequence number this conflict can put in doubt. A broken
    /// link may be the fault of either record, so it starts one lower.
    pub fn lowest_seq(&self) -> u64 {
        match self {
            Conflict::SameSeq { seq, .. } | Conflict::CheckpointMismatch { seq, .. } | Conflict::CheckpointsDisagree { seq, .. } => *seq,
            Conflict::BrokenLink { seq, .. } => seq.saturating_sub(1).max(1),
            Conflict::RolledBack { to_seq, .. } => to_seq + 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    New,
    /// Already held: replays and second copies are free to ignore.
    Duplicate,
    /// A checkpoint with a lower head than the newest one held. Kept, and
    /// checked against the record at its head.
    Stale,
    /// Recorded in the origin's conflicts. The item is kept as evidence,
    /// and the records it puts in doubt are reported as disputed.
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
    /// Every signed version per sequence number, first arrival first.
    records: BTreeMap<u64, Vec<Entry>>,
    /// Every valid checkpoint per head, first arrival first.
    checkpoints: BTreeMap<u64, Vec<HeldCheckpoint>>,
    conflicts: Vec<Conflict>,
    last_heard: Option<Hlc>,
}

impl Book {
    fn heard(&mut self, h: Hlc) {
        self.last_heard = Some(self.last_heard.map_or(h, |l| l.max(h)));
    }

    fn note(&mut self, c: Conflict) {
        if !self.conflicts.contains(&c) {
            self.conflicts.push(c);
        }
    }

    fn first(&self, seq: u64) -> Option<&Entry> {
        self.records.get(&seq).and_then(|v| v.first())
    }

    fn settled_to(&self) -> Option<u64> {
        let prev_of = |s: u64, w: Hash| self.records.get(&s).and_then(|v| v.iter().find(|e| e.hash == w)).map(|e| e.prev);
        let checkpoints_at = |s: u64| -> Vec<Hash> { self.checkpoints.get(&s).map(|v| v.iter().map(|h| h.cp.hash_head).collect()).unwrap_or_default() };
        let confirmed_below = |low: u64| -> u64 {
            self.checkpoints.range(..low).rev().find(|(head, vs)| vs.iter().any(|h| confirms(**head, h.cp.hash_head, prev_of))).map_or(0, |(head, _)| *head)
        };
        settled_to(&self.conflicts, |c| agreed_to(c, prev_of, checkpoints_at), confirmed_below)
    }
}

/// A stretch of sequence numbers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Span {
    pub from: u64,
    pub to: u64,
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
    /// Records held and not disputed.
    pub received: u64,
    /// The newest checkpoint's head, if one has arrived.
    pub head: Option<u64>,
    pub committed_at: Option<Hlc>,
    pub committed_via: Option<String>,
    pub missing: Vec<Gap>,
    /// Records within the checkpoint not received (missing or disputed),
    /// per class: [critical, normal, bulk].
    pub missing_by_class: Option<[u64; 3]>,
    /// Held, but in doubt: after a conflict, every record held above the
    /// point where the two histories provably meet (or, if that can't be
    /// told, the last confirmed checkpoint below it). All signed versions
    /// are kept.
    pub disputed: Vec<Span>,
    /// Records 1..=verified_to are all held, form one valid chain, and none
    /// is disputed.
    pub verified_to: u64,
    /// Everything up to the checkpoint is held, undisputed, and hashes up to it.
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

    pub fn disputed_count(&self) -> u64 {
        self.disputed.iter().map(|s| s.to - s.from + 1).sum()
    }

    pub fn disputed_seqs(&self) -> Vec<u64> {
        self.disputed.iter().flat_map(|s| s.from..=s.to).collect()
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

/// Whether a verified checkpoint replaces the one held: the rule of a
/// receiver that keeps one checkpoint per origin, as 0.1.0 did. [`Ledger`]
/// now keeps every checkpoint, so that one left behind by a higher one is
/// still checked when its record arrives (see `tests/forks.rs`).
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

// ---- The receiver rules as plain functions (SPEC.md §3.11), used by
// [`Ledger`] and by any database-backed receiver, so both judge alike.

/// What a receiver holds around an incoming record: every version.
#[derive(Debug, Clone, Default)]
pub struct HeldNear<'a> {
    /// Hashes of the versions held at the same sequence number.
    pub same: &'a [Hash],
    /// Hashes of the versions held at seq - 1.
    pub before: &'a [Hash],
    /// The `prev` of each version held at seq + 1.
    pub after_prevs: &'a [Option<Hash>],
    /// `hash_head` of every checkpoint held with its head at this seq.
    pub checkpoints: &'a [Hash],
}

/// What happens to an incoming item: its outcome, the conflicts it
/// proves, and whether to keep it (everything but a duplicate is kept).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub outcome: Outcome,
    pub conflicts: Vec<Conflict>,
    pub keep: bool,
}

impl Verdict {
    fn of(conflicts: Vec<Conflict>, quiet: Outcome, keep: bool) -> Self {
        let outcome = if conflicts.is_empty() { quiet } else { Outcome::Conflict };
        Self { outcome, conflicts, keep }
    }
}

/// Judges a verified record against every version held around it.
pub fn judge_record_versions(seq: u64, hash: Hash, prev: Option<Hash>, h: &HeldNear) -> Verdict {
    if h.same.contains(&hash) {
        return Verdict { outcome: Outcome::Duplicate, conflicts: vec![], keep: false };
    }
    // Neighbours: the version that links, if any does, else the first.
    let n = Neighbours {
        same: h.same.first().copied(),
        before: h.before.iter().find(|b| Some(**b) == prev).or(h.before.first()).copied(),
        after_prev: h.after_prevs.iter().find(|p| **p == Some(hash)).or(h.after_prevs.first()).copied(),
        checkpoint: None,
    };
    let mut found = vec![];
    if let Judgement::Conflict(c) = judge_record(seq, hash, prev, &n) {
        found.push(c);
    }
    for cp in h.checkpoints {
        if *cp != hash {
            found.push(Conflict::CheckpointMismatch { seq, checkpoint: *cp, record: hash });
        }
    }
    Verdict::of(found, Outcome::New, true)
}

/// What a receiver holds that bears on an incoming checkpoint.
#[derive(Debug, Clone, Default)]
pub struct HeldForCheckpoint<'a> {
    /// `hash_head` of the checkpoints held with the same head.
    pub same_head: &'a [Hash],
    /// The highest head held.
    pub top_head: Option<u64>,
    /// The highest head held above the new one with an earlier HLC.
    pub higher_and_earlier: Option<u64>,
    /// The lowest head held below the new one with a later HLC.
    pub lower_and_later: Option<u64>,
    /// Hashes of the record versions held at the new head.
    pub at_head: &'a [Hash],
}

/// Judges a verified checkpoint against every checkpoint and record held.
pub fn judge_checkpoint_versions(new: &Checkpoint, h: &HeldForCheckpoint) -> Verdict {
    let mut found = vec![];
    let duplicate = h.same_head.contains(&new.hash_head);
    if let Some(first) = h.same_head.first().filter(|_| !duplicate) {
        found.push(Conflict::CheckpointsDisagree { seq: new.seq_head, a: *first, b: new.hash_head });
    }
    // The log went backwards, whichever of the two arrives first.
    if let Some(from) = h.higher_and_earlier {
        found.push(Conflict::RolledBack { from_seq: from, to_seq: new.seq_head });
    }
    if let Some(to) = h.lower_and_later {
        found.push(Conflict::RolledBack { from_seq: new.seq_head, to_seq: to });
    }
    if let Some(first) = h.at_head.first() {
        if !duplicate && !h.at_head.contains(&new.hash_head) {
            found.push(Conflict::CheckpointMismatch { seq: new.seq_head, checkpoint: new.hash_head, record: *first });
        }
    }
    let quiet = if h.top_head.is_some_and(|t| new.seq_head < t) {
        Outcome::Stale
    } else if duplicate {
        Outcome::Duplicate
    } else {
        Outcome::New
    };
    Verdict::of(found, quiet, !duplicate)
}

/// Whether records 1..=head are held and link, version by version, down
/// from `hash`: a checkpoint with that head and hash is then confirmed.
/// `prev_of(seq, hash)` gives the `prev` of the version held at `seq` with
/// that hash (outer None: no such version).
pub fn confirms(head: u64, hash: Hash, prev_of: impl Fn(u64, Hash) -> Option<Option<Hash>>) -> bool {
    let mut want = Some(hash);
    for s in (1..=head).rev() {
        let Some(w) = want else { return false };
        match prev_of(s, w) {
            Some(p) => want = p,
            None => return false,
        }
    }
    head == 0 || want.is_none()
}

/// How far two histories provably agree: given two hashes claimed for
/// `seq`, walk both chains down through held versions until they meet.
/// Hash chaining makes everything below the meeting point identical.
/// None if either chain runs into a record that isn't held first.
pub fn agree_to(seq: u64, a: Hash, b: Hash, prev_of: impl Fn(u64, Hash) -> Option<Option<Hash>>) -> Option<u64> {
    let (mut s, mut a, mut b) = (seq, Some(a), Some(b));
    loop {
        if a == b {
            return Some(s);
        }
        let (Some(x), Some(y)) = (a, b) else { return None };
        if s == 0 {
            return None;
        }
        a = prev_of(s, x)?;
        b = prev_of(s, y)?;
        s -= 1;
    }
}

/// The hash at `to` on the chain running down from `hash` at `from`.
fn hash_at(from: u64, hash: Hash, to: u64, prev_of: &impl Fn(u64, Hash) -> Option<Option<Hash>>) -> Option<Hash> {
    let mut h = hash;
    for s in (to + 1..=from).rev() {
        h = prev_of(s, h)??;
    }
    Some(h)
}

/// The highest seq up to which both sides of a conflict provably agree:
/// the record before the fork. None when the receiver can't tell (one
/// side's records below the conflict aren't held). `checkpoints_at(seq)`
/// gives the `hash_head` of every checkpoint held at that head.
pub fn agreed_to(c: &Conflict, prev_of: impl Fn(u64, Hash) -> Option<Option<Hash>>, checkpoints_at: impl Fn(u64) -> Vec<Hash>) -> Option<u64> {
    match c {
        Conflict::SameSeq { seq, kept: a, other: b } | Conflict::CheckpointMismatch { seq, checkpoint: a, record: b } | Conflict::CheckpointsDisagree { seq, a, b } => {
            agree_to(*seq, *a, *b, &prev_of)
        }
        // The two disagree about record seq - 1.
        Conflict::BrokenLink { seq, expected_prev, found_prev } => agree_to(seq.checked_sub(1)?, *expected_prev, (*found_prev)?, &prev_of),
        Conflict::RolledBack { from_seq, to_seq } => {
            if *to_seq == 0 {
                return Some(0);
            }
            let mut low: Option<u64> = None;
            for hf in checkpoints_at(*from_seq) {
                for ht in checkpoints_at(*to_seq) {
                    let p = agree_to(*to_seq, hash_at(*from_seq, hf, *to_seq, &prev_of)?, ht, &prev_of)?;
                    low = Some(low.map_or(p, |l| l.min(p)));
                }
            }
            low
        }
    }
}

/// Where disputes end. None with no conflict. Otherwise, for each
/// conflict, the point where its two histories provably meet
/// (`agreed`, see [`agreed_to`]), or if that can't be told, the head of
/// the last confirmed checkpoint below it (`confirmed_below(lowest_seq)`,
/// 0 if none); the lowest of these over all conflicts.
pub fn settled_to(conflicts: &[Conflict], agreed: impl Fn(&Conflict) -> Option<u64>, confirmed_below: impl Fn(u64) -> u64) -> Option<u64> {
    conflicts.iter().map(|c| agreed(c).unwrap_or_else(|| confirmed_below(c.lowest_seq()))).min()
}

/// The disputed stretches: everything held above `settled`.
pub fn disputed(held: &[RangeInclusive<u64>], settled: Option<u64>) -> Vec<Span> {
    let Some(c) = settled else { return vec![] };
    held.iter().filter(|r| *r.end() > c).map(|r| Span { from: (*r.start()).max(c + 1), to: *r.end() }).collect()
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

    pub fn ingest_record(&mut self, bytes: &[u8], via: &str) -> Result<Outcome, WireError> {
        let r = match open_record(bytes, &self.keys) {
            Ok(r) => r,
            Err(e) => return self.reject(via, e),
        };
        let rec = r.value;
        let book = self.books.entry(rec.origin).or_default();
        book.heard(rec.hlc);
        let hashes = |s: Option<u64>| -> Vec<Hash> { s.and_then(|s| book.records.get(&s)).map(|v| v.iter().map(|e| e.hash).collect()).unwrap_or_default() };
        let same = hashes(Some(rec.seq));
        let before = hashes(rec.seq.checked_sub(1));
        let after_prevs: Vec<Option<Hash>> = book.records.get(&(rec.seq + 1)).map(|v| v.iter().map(|e| e.prev).collect()).unwrap_or_default();
        let checkpoints: Vec<Hash> = book.checkpoints.get(&rec.seq).map(|v| v.iter().map(|h| h.cp.hash_head).collect()).unwrap_or_default();
        let v = judge_record_versions(rec.seq, r.hash, rec.prev, &HeldNear { same: &same, before: &before, after_prevs: &after_prevs, checkpoints: &checkpoints });
        if v.keep {
            book.records.entry(rec.seq).or_default().push(Entry { hash: r.hash, prev: rec.prev, class: rec.class, hlc: rec.hlc });
        }
        for c in v.conflicts {
            book.note(c);
        }
        Ok(v.outcome)
    }

    pub fn ingest_checkpoint(&mut self, bytes: &[u8], via: &str) -> Result<Outcome, WireError> {
        let c = match open_checkpoint(bytes, &self.keys) {
            Ok(c) => c.value,
            Err(e) => return self.reject(via, e),
        };
        let book = self.books.entry(c.origin).or_default();
        book.heard(c.hlc);
        let same_head: Vec<Hash> = book.checkpoints.get(&c.seq_head).map(|v| v.iter().map(|h| h.cp.hash_head).collect()).unwrap_or_default();
        let at_head: Vec<Hash> = book.records.get(&c.seq_head).map(|v| v.iter().map(|e| e.hash).collect()).unwrap_or_default();
        let held = HeldForCheckpoint {
            same_head: &same_head,
            top_head: book.checkpoints.keys().next_back().copied(),
            higher_and_earlier: book.checkpoints.range(c.seq_head + 1..).rev().find(|(_, v)| v.iter().any(|h| h.cp.hlc < c.hlc)).map(|(s, _)| *s),
            lower_and_later: book.checkpoints.range(..c.seq_head).find(|(_, v)| v.iter().any(|h| h.cp.hlc > c.hlc)).map(|(s, _)| *s),
            at_head: &at_head,
        };
        let v = judge_checkpoint_versions(&c, &held);
        if v.keep {
            book.checkpoints.entry(c.seq_head).or_default().push(HeldCheckpoint { cp: c, via: via.to_string() });
        }
        for x in v.conflicts {
            book.note(x);
        }
        Ok(v.outcome)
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

    /// Every signed version held for one sequence number, first arrival first.
    pub fn versions(&self, origin: &KeyId, seq: u64) -> Vec<Hash> {
        self.books.get(origin).and_then(|b| b.records.get(&seq)).map(|v| v.iter().map(|e| e.hash).collect()).unwrap_or_default()
    }

    /// Every valid checkpoint held, by head, first arrival first.
    pub fn checkpoints(&self, origin: &KeyId) -> Vec<Checkpoint> {
        self.books.get(origin).map(|b| b.checkpoints.values().flatten().map(|h| h.cp.clone()).collect()).unwrap_or_default()
    }

    pub fn report(&self, origin: &KeyId) -> GapReport {
        let empty = Book::default();
        let book = self.books.get(origin).unwrap_or(&empty);
        let cp = book.checkpoints.values().next_back().map(|v| &v[0]);
        let head = cp.map(|h| h.cp.seq_head);
        let held = self.held(origin);
        let missing = gaps(&held, head, |s| book.first(s).map(|e| e.hlc));
        let settled = book.settled_to();
        let disputed = disputed(&held, settled);
        let n_disputed: u64 = disputed.iter().map(|d| d.to - d.from + 1).sum();
        let verified_to = verified_to(&held).min(settled.unwrap_or(u64::MAX));
        let head_verified = match cp {
            Some(h) => h.cp.seq_head == 0 || (verified_to >= h.cp.seq_head && book.first(h.cp.seq_head).is_some_and(|e| e.hash == h.cp.hash_head)),
            None => false,
        };
        let missing_by_class = cp.map(|h| {
            let upto = h.cp.seq_head.min(settled.unwrap_or(u64::MAX));
            let mut have = [0u64; 3];
            for v in book.records.range(1..upto.saturating_add(1)).map(|(_, v)| v) {
                have[v[0].class as usize] += 1;
            }
            [0, 1, 2].map(|i| h.cp.counts[i].saturating_sub(have[i]))
        });
        GapReport {
            origin: *origin,
            received: book.records.len() as u64 - n_disputed,
            head,
            committed_at: cp.map(|h| h.cp.hlc),
            committed_via: cp.map(|h| h.via.clone()),
            missing,
            missing_by_class,
            disputed,
            verified_to,
            head_verified,
            last_heard: book.last_heard,
            conflicts: book.conflicts.clone(),
        }
    }
}
