//! Fork and restore: one origin key signing two histories.
//!
//! Clone: a log is copied after record 3 and both copies (A and B) keep
//! writing with the same key. Restore: a device writes 1-8, is restored
//! from a backup taken after record 5, and writes again from 6.
//! Each variant delivers a different subset, in a fixed order, to a fresh
//! ledger. Every step's outcome and gap report is written down, and the
//! summary says whether, when and by what the fork was detected, and which
//! diverging records were never flagged.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use magenta_chorus::{Conflict, Ledger, Origin, OriginState, Outcome, SigningKey};

use crate::common::{class_for, conflict_label, key_for, keys_of, T0};
use crate::out::{opt, Csv, Meta};
use crate::row;

const MIN: u64 = 60_000;
const SEC: u64 = 1_000;

#[derive(Clone)]
struct Item {
    label: String,
    branch: &'static str,
    is_cp: bool,
    seq: u64,
    bytes: Vec<u8>,
    hash: magenta_chorus::Hash,
    /// For a checkpoint: the record hash it commits to.
    head_hash: Option<magenta_chorus::Hash>,
    created: u64,
}

fn rec(o: &mut Origin, branch: &'static str, i: u64, t: u64) -> Item {
    let r = o.append(class_for(i), "event", format!("{branch} {i}").into_bytes(), T0 + t);
    Item { label: format!("{branch}#{i}"), branch, is_cp: false, seq: i, bytes: r.bytes, hash: r.hash, head_hash: None, created: t }
}

fn cp(o: &mut Origin, branch: &'static str, t: u64) -> Item {
    let c = o.checkpoint(T0 + t);
    Item { label: format!("checkpoint {branch}@{}", c.value.seq_head), branch, is_cp: true, seq: c.value.seq_head, bytes: c.bytes, hash: c.hash, head_hash: Some(c.value.hash_head), created: t }
}

struct Variant {
    scenario: &'static str,
    name: &'static str,
    description: &'static str,
    event_ms: u64,
    order: Vec<Item>,
    made: Vec<Item>,
}

fn conflict_seqs(c: &Conflict) -> Vec<u64> {
    match c {
        Conflict::SameSeq { seq, .. } | Conflict::BrokenLink { seq, .. } | Conflict::CheckpointMismatch { seq, .. } | Conflict::CheckpointsDisagree { seq, .. } => vec![*seq],
        Conflict::RolledBack { from_seq, to_seq } => (*to_seq + 1..=*from_seq).collect(),
    }
}

fn outcome_text(r: &Result<Outcome, magenta_chorus::WireError>) -> String {
    match r {
        Ok(o) => format!("{o:?}").to_lowercase(),
        Err(e) => format!("rejected: {e}"),
    }
}

fn clone_variants(key: &SigningKey) -> Vec<Variant> {
    let mut a = Origin::new(key.clone());
    let common: Vec<Item> = (1..=3).map(|i| rec(&mut a, "common", i, i * MIN)).collect();
    let saved: OriginState = a.state().clone();
    let event = 3 * MIN + 15 * SEC;
    let a_recs: Vec<Item> = (4..=8).map(|i| rec(&mut a, "A", i, i * MIN)).collect();
    let a_cp = cp(&mut a, "A", 8 * MIN + 45 * SEC);
    let mut b = Origin::resume(key.clone(), saved.clone());
    let b_recs: Vec<Item> = (4..=8).map(|i| rec(&mut b, "B", i, i * MIN + 30 * SEC)).collect();
    let b_cp = cp(&mut b, "B", 9 * MIN);
    let mut b2 = Origin::resume(key.clone(), saved.clone());
    let b2_recs: Vec<Item> = (4..=6).map(|i| rec(&mut b2, "B", i, i * MIN + 30 * SEC)).collect();
    let b2_cp = cp(&mut b2, "B", 9 * MIN);
    // C8-C11: B writes 4-10 and checkpoints at 11 min, so its checkpoint is ahead of A's.
    let mut b3 = Origin::resume(key.clone(), saved);
    let b3_recs: Vec<Item> = (4..=10).map(|i| rec(&mut b3, "B", i, i * MIN + 30 * SEC)).collect();
    let b3_cp = cp(&mut b3, "B", 11 * MIN);

    let cat = |parts: &[&[Item]]| -> Vec<Item> { parts.iter().flat_map(|p| p.iter().cloned()).collect() };
    let full: Vec<Item> = cat(&[&common, &a_recs, std::slice::from_ref(&a_cp), &b_recs, std::slice::from_ref(&b_cp)]);
    let mut by_time = full.clone();
    by_time.sort_by_key(|i| i.created);
    let v = |name, description, order: Vec<Item>, made: &Vec<Item>| Variant { scenario: "clone", name, description, event_ms: event, order, made: made.clone() };
    let short_made = cat(&[&common, &a_recs, std::slice::from_ref(&a_cp), &b2_recs, std::slice::from_ref(&b2_cp)]);
    let mut out = vec![
        v("C1", "all of A, then all of B", full.clone(), &full),
        v("C2", "A and B interleaved by creation time", by_time, &full),
        v("C3", "B's records only, then both checkpoints", cat(&[&common, &b_recs, &[a_cp.clone(), b_cp.clone()]]), &full),
        v("C4", "only B ever reaches the receiver", cat(&[&common, &b_recs, std::slice::from_ref(&b_cp)]), &full),
        v("C5", "only the two checkpoints after the common part", cat(&[&common, &[a_cp.clone(), b_cp.clone()]]), &full),
        v("C6", "all of A; B stops at 6 and checkpoints later", cat(&[&common, &a_recs, std::slice::from_ref(&a_cp), &b2_recs, &[b2_cp]]), &short_made),
        v("C7", "A's records, then only B's checkpoint", cat(&[&common, &a_recs, std::slice::from_ref(&b_cp)]), &full),
    ];
    let made10 = cat(&[&common, &a_recs, std::slice::from_ref(&a_cp), &b3_recs, std::slice::from_ref(&b3_cp)]);
    let cps = [a_cp.clone(), b3_cp.clone()];
    out.extend([
        v("C8", "only checkpoints A@8 and B@10 after the common part, no records", cat(&[&common, &cps]), &made10),
        v("C9", "C8, then A's linking records 4-8", cat(&[&common, &cps, &a_recs]), &made10),
        v("C10", "C8, then B's linking records 4-10", cat(&[&common, &cps, &b3_recs]), &made10),
        v("C11", "C8, then A's records 4-8 and B's records 4-10", cat(&[&common, &cps, &a_recs, &b3_recs]), &made10),
    ]);
    out
}

fn restore_variants(key: &SigningKey) -> Vec<Variant> {
    let mut o = Origin::new(key.clone());
    let common: Vec<Item> = (1..=5).map(|i| rec(&mut o, "common", i, i * MIN)).collect();
    let backup = o.state().clone();
    let orig: Vec<Item> = (6..=8).map(|i| rec(&mut o, "original", i, i * MIN)).collect();
    let orig_cp = cp(&mut o, "original", 8 * MIN + 45 * SEC);
    let event = 10 * MIN;
    // The restored device writes `n` records from 6, a minute apart from 11 min, then checkpoints.
    let restored = |n: u64| -> Vec<Item> {
        let mut r = Origin::resume(key.clone(), backup.clone());
        let mut v: Vec<Item> = (6..6 + n).map(|i| rec(&mut r, "restored", i, (i + 5) * MIN)).collect();
        v.push(cp(&mut r, "restored", (n + 10) * MIN + 45 * SEC));
        v
    };
    let cat = |parts: &[&[Item]]| -> Vec<Item> { parts.iter().flat_map(|p| p.iter().cloned()).collect() };
    let mk = |name, description, order: Vec<Item>, r: &Vec<Item>| Variant {
        scenario: "restore",
        name,
        description,
        event_ms: event,
        order,
        made: cat(&[&common, &orig, std::slice::from_ref(&orig_cp), r]),
    };
    let r3 = restored(3);
    let r1 = restored(1);
    let r5 = restored(5);
    let r0 = restored(0);
    let r3_records: Vec<Item> = r3.iter().filter(|i| !i.is_cp).cloned().collect();
    let late: Vec<Item> = orig.clone();
    vec![
        mk("R1", "receiver had 1-8 and checkpoint 8; restored writes 6-8 and checkpoints", cat(&[&common, &orig, std::slice::from_ref(&orig_cp), &r3]), &r3),
        mk("R2", "receiver had 1-5 only (6-8 and their checkpoint never arrived); restored writes 6-8 and checkpoints", cat(&[&common, &r3]), &r3),
        mk("R3", "receiver had 1-5 and checkpoint 8 (records 6-8 lost); restored writes 6-8 and checkpoints", cat(&[&common, std::slice::from_ref(&orig_cp), &r3]), &r3),
        mk("R4", "receiver had 1-8 and checkpoint 8; restored writes only 6, then checkpoints", cat(&[&common, &orig, std::slice::from_ref(&orig_cp), &r1]), &r1),
        mk("R5", "receiver had 1-8 and checkpoint 8; restored writes 6-10 and checkpoints", cat(&[&common, &orig, std::slice::from_ref(&orig_cp), &r5]), &r5),
        mk("R6", "receiver had 1-8 and checkpoint 8; restored writes nothing, only a checkpoint", cat(&[&common, &orig, std::slice::from_ref(&orig_cp), &r0]), &r0),
        mk("R7", "receiver had only checkpoint 8 (by a side path); then 1-5 and the restored 6-8 with its checkpoint", cat(&[std::slice::from_ref(&orig_cp), &common, &r3]), &r3),
        mk("R8", "receiver had 1-8, no checkpoint; restored records 6-8 arrive, its checkpoint never does", cat(&[&common, &orig, &r3_records]), &r3),
        mk("R9", "R3, then the original records 6-8 arrive late", cat(&[&common, std::slice::from_ref(&orig_cp), &r3, &late]), &r3),
        mk("R10", "R7, then the original records 6-8 arrive late", cat(&[std::slice::from_ref(&orig_cp), &common, &r3, &late]), &r3),
    ]
}

pub fn run(dir: &Path, meta: &Meta, key_seed: u64) -> std::io::Result<()> {
    let params = [
        ("key_seed", format!("{key_seed} (signing key from seed ^ KEY_SALT; no other randomness)")),
        ("clone", "records 1-3 common at 1,2,3 min; copy made at 3 min 15 s; A writes 4-8 at 4..8 min and checkpoints at 8 min 45 s; B writes 4-8 at 4 min 30 s..8 min 30 s and checkpoints at 9 min (C6: B writes 4-6; C8-C11: B writes 4-10 to 10 min 30 s and checkpoints at 11 min)".into()),
        ("restore", "records 1-5 at 1..5 min; backup after 5; original 6-8 at 6..8 min, checkpoint at 8 min 45 s; restored at 10 min; restored writes from 6 at 11 min on, one a minute, then checkpoints 45 s after its last minute; R9/R10: the original 6-8 (same signed bytes) are delivered last".into()),
        ("arrival_ms", "max(the item's creation time, the previous arrival): items arrive in the listed order, never before they exist".into()),
        ("detected", "the ledger recorded at least one conflict".into()),
        ("unflagged_divergent_seqs", "sequence numbers with two different signed versions where no conflict names that number".into()),
        ("held_versions", "records the ledger accepted without a conflict (outcome New), by branch".into()),
        ("versions_kept", "every signed version the ledger holds (Ledger::versions), by branch, at each sequence number with more than one".into()),
        ("disputed", "GapReport::disputed: held but in doubt after a conflict, not counted as received".into()),
    ];
    let mut steps = Csv::create(
        dir,
        "fork_steps.csv",
        meta,
        "fork-and-restore (every delivery)",
        &params,
        &["scenario", "variant", "step", "item", "branch", "kind", "created_ms", "arrival_ms", "outcome", "new_conflicts", "conflicts_total", "received", "head", "missing", "verified_to", "head_verified", "disputed"],
    )?;
    let mut summary = Csv::create(
        dir,
        "fork_summary.csv",
        meta,
        "fork-and-restore (per variant)",
        &params,
        &[
            "scenario", "variant", "description", "event_ms", "items_delivered", "detected", "first_detected_step", "first_detected_by",
            "first_detected_arrival_ms", "detection_lag_ms", "conflicts", "final_head", "final_missing", "final_verified_to",
            "held_versions", "unflagged_divergent_seqs", "made_never_delivered", "never_delivered_but_reported_missing",
            "final_received", "final_disputed", "versions_kept", "checkpoints_kept", "never_delivered_but_disputed",
        ],
    )?;
    let key = key_for(key_seed);
    for v in clone_variants(&key).into_iter().chain(restore_variants(&key)) {
        let mut ledger = Ledger::new(keys_of(&key));
        let id = magenta_chorus::key_id(&key.verifying_key());
        let mut prev_arrival = 0u64;
        let mut seen = 0usize;
        let mut first: Option<(usize, String, u64)> = None;
        let mut held: BTreeMap<u64, &'static str> = BTreeMap::new();
        for (k, it) in v.order.iter().enumerate() {
            let arrival = it.created.max(prev_arrival);
            prev_arrival = arrival;
            let r = if it.is_cp { ledger.ingest_checkpoint(&it.bytes, "carrier") } else { ledger.ingest_record(&it.bytes, "carrier") };
            if !it.is_cp && r == Ok(Outcome::New) {
                held.insert(it.seq, it.branch);
            }
            let rep = ledger.report(&id);
            let new: Vec<String> = rep.conflicts[seen..].iter().map(conflict_label).collect();
            seen = rep.conflicts.len();
            if first.is_none() && !new.is_empty() {
                first = Some((k + 1, it.label.clone(), arrival));
            }
            steps.row(row![
                v.scenario, v.name, k + 1, it.label, it.branch, if it.is_cp { "checkpoint" } else { "record" }, it.created, arrival,
                outcome_text(&r), new.join(" "), rep.conflicts.len(), rep.received, opt(rep.head), rep.missing_count(), rep.verified_to,
                rep.head_verified, rep.disputed_count(),
            ])?;
        }
        let rep = ledger.report(&id);
        let flagged: BTreeSet<u64> = rep.conflicts.iter().flat_map(conflict_seqs).collect();
        let mut versions: BTreeMap<u64, BTreeSet<&[u8]>> = BTreeMap::new();
        for it in v.made.iter().filter(|i| !i.is_cp) {
            versions.entry(it.seq).or_default().insert(&it.bytes);
        }
        let divergent: Vec<String> = versions.iter().filter(|(s, vs)| vs.len() > 1 && !flagged.contains(s)).map(|(s, _)| s.to_string()).collect();
        let delivered: BTreeSet<&[u8]> = v.order.iter().map(|i| i.bytes.as_slice()).collect();
        let missing: BTreeSet<u64> = rep.missing_seqs().into_iter().collect();
        let never: Vec<&Item> = v.made.iter().filter(|i| !delivered.contains(i.bytes.as_slice())).collect();
        let never_reported: Vec<String> = never.iter().filter(|i| !i.is_cp && missing.contains(&i.seq)).map(|i| i.label.clone()).collect();
        let disputed: BTreeSet<u64> = rep.disputed_seqs().into_iter().collect();
        let never_disputed: Vec<String> = never.iter().filter(|i| !i.is_cp && disputed.contains(&i.seq)).map(|i| i.label.clone()).collect();
        let branch_of: BTreeMap<magenta_chorus::Hash, &str> = v.made.iter().map(|i| (i.hash, i.branch)).collect();
        let top = v.made.iter().map(|i| i.seq).max().unwrap_or(0);
        let kept: Vec<String> = (1..=top)
            .filter_map(|s| {
                let vs = ledger.versions(&id, s);
                (vs.len() > 1).then(|| format!("{s}:{}", vs.iter().map(|h| branch_of.get(h).copied().unwrap_or("?")).collect::<Vec<_>>().join("+")))
            })
            .collect();
        let disputed_text: Vec<String> = rep.disputed.iter().map(|d| if d.from == d.to { d.from.to_string() } else { format!("{}-{}", d.from, d.to) }).collect();
        let cp_branch: BTreeMap<(u64, magenta_chorus::Hash), &str> = v.made.iter().filter_map(|i| i.head_hash.map(|h| ((i.seq, h), i.branch))).collect();
        let cps_kept: Vec<String> = ledger.checkpoints(&id).iter().map(|c| format!("{}@{}", cp_branch.get(&(c.seq_head, c.hash_head)).copied().unwrap_or("?"), c.seq_head)).collect();
        let mut held_text = vec![];
        let mut run: Option<(u64, u64, &str)> = None;
        for (&s, &b) in &held {
            run = match run {
                Some((a, e, rb)) if rb == b && e + 1 == s => Some((a, s, b)),
                Some((a, e, rb)) => {
                    held_text.push(format!("{a}-{e}:{rb}"));
                    Some((s, s, b))
                }
                None => Some((s, s, b)),
            };
        }
        if let Some((a, e, rb)) = run {
            held_text.push(format!("{a}-{e}:{rb}"));
        }
        summary.row(row![
            v.scenario, v.name, v.description, v.event_ms, v.order.len(), if first.is_some() { "yes" } else { "no" },
            opt(first.as_ref().map(|f| f.0)), first.as_ref().map(|f| f.1.clone()).unwrap_or_default(), opt(first.as_ref().map(|f| f.2)),
            opt(first.as_ref().map(|f| f.2.saturating_sub(v.event_ms))), rep.conflicts.iter().map(conflict_label).collect::<Vec<_>>().join(" "),
            opt(rep.head), rep.missing_count(), rep.verified_to, held_text.join(" "), divergent.join(" "),
            never.iter().map(|i| i.label.clone()).collect::<Vec<_>>().join(" "), never_reported.join(" "),
            rep.received, disputed_text.join(" "), kept.join(" "), cps_kept.join(" "), never_disputed.join(" "),
        ])?;
    }
    steps.finish()?;
    summary.finish()
}
