//! Burst loss: the drops experiment with one outage instead of random loss.
//!
//! Per (log size, seed) the same log as in drops (a record a minute, a
//! checkpoint every `checkpoint_every` records). Per (outage, checkpoint
//! path) one outage of the given length starts at a random moment within
//! the log's time span; everything made during it is lost: records always,
//! checkpoints only on the "relay" path. Replays and shuffling as in drops.
//! Same columns as drops.csv, with the outage in place of the loss rate.

use std::collections::BTreeSet;
use std::path::Path;

use magenta_chorus::{Checkpoint, Ledger, Origin, Outcome, Record, Signed};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

use crate::common::{class_for, key_for, keys_of, seeds_text, CLASS_MIX, T0};
use crate::out::{opt, Csv, Meta};
use crate::row;

pub struct Params {
    pub sizes: Vec<u64>,
    pub outages_min: Vec<u64>,
    pub seeds: Vec<u64>,
    pub checkpoint_every: u64,
    pub replay: f64,
    pub record_every_ms: u64,
}

const MIN: u64 = 60_000;
const PATHS: [&str; 2] = ["separate", "relay"];

pub fn run(dir: &Path, meta: &Meta, p: &Params) -> std::io::Result<()> {
    let params = [
        ("sizes", format!("{:?}", p.sizes)),
        ("outages_min", format!("{:?}", p.outages_min)),
        ("seeds", seeds_text(&p.seeds)),
        ("seed_use", "StdRng::seed_from_u64(seed): first draw = outage start, uniform in [0, records x record_every_ms); then replay and shuffle draws as in drops; the signing key comes from seed ^ KEY_SALT".into()),
        ("outage", "one per run; an item is lost if it was made at a time t with start <= t < start + outage (records always; checkpoints only on the relay path). An outage may run past the end of the log.".into()),
        ("checkpoint_every_records", p.checkpoint_every.to_string()),
        ("replay_share", p.replay.to_string()),
        ("record_every_ms", p.record_every_ms.to_string()),
        ("class_mix", CLASS_MIX.into()),
        ("missed", "truly dropped but not in the final gap report".into()),
        ("false_reports", "in the final gap report but not dropped".into()),
    ];
    let cols = [
        "seed", "records", "outage_min", "outage_start_ms", "checkpoint_path", "truly_dropped", "reported_missing", "missed", "false_reports",
        "reported_committed", "reported_uncommitted", "checkpoints_sent", "checkpoints_delivered", "head", "verified_to", "head_verified",
        "items_delivered", "replays", "outcome_new", "outcome_duplicate", "outcome_stale", "outcome_conflict", "ingest_errors", "conflicts",
    ];
    let mut csv = Csv::create(dir, "burst.csv", meta, "burst loss", &params, &cols)?;
    for &n in &p.sizes {
        for &seed in &p.seeds {
            let key = key_for(seed);
            let mut origin = Origin::new(key.clone());
            let mut records: Vec<(u64, Signed<Record>)> = Vec::with_capacity(n as usize);
            let mut checkpoints: Vec<(u64, Signed<Checkpoint>)> = vec![];
            for i in 1..=n {
                let t = i * p.record_every_ms;
                records.push((t, origin.append(class_for(i), "telemetry", format!("reading {i}").into_bytes(), T0 + t)));
                if i % p.checkpoint_every == 0 || i == n {
                    checkpoints.push((t, origin.checkpoint(T0 + t)));
                }
            }
            for &outage in &p.outages_min {
                for path in PATHS {
                    let mut rng = StdRng::seed_from_u64(seed);
                    let start = rng.gen_range(0..n * p.record_every_ms);
                    let end = start + outage * MIN;
                    let out = |t: u64| t >= start && t < end;
                    let mut dropped = BTreeSet::new();
                    let mut stream: Vec<(&[u8], bool)> = vec![];
                    for (t, r) in &records {
                        if out(*t) {
                            dropped.insert(r.value.seq);
                        } else {
                            stream.push((&r.bytes, false));
                        }
                    }
                    let replays: Vec<(&[u8], bool)> = stream.iter().filter(|_| rng.gen_bool(p.replay)).copied().collect();
                    let n_replays = replays.len();
                    stream.extend(replays);
                    let mut side: Vec<&[u8]> = vec![];
                    let mut cps_delivered = 0u64;
                    for (t, c) in &checkpoints {
                        if path == "separate" {
                            side.push(&c.bytes);
                            cps_delivered += 1;
                        } else if !out(*t) {
                            stream.push((&c.bytes, true));
                            cps_delivered += 1;
                        }
                    }
                    stream.shuffle(&mut rng);
                    let mut ledger = Ledger::new(keys_of(&key));
                    let mut outcomes = [0u64; 4];
                    let mut errors = 0u64;
                    let mut tally = |r: Result<Outcome, _>| match r {
                        Ok(Outcome::New) => outcomes[0] += 1,
                        Ok(Outcome::Duplicate) => outcomes[1] += 1,
                        Ok(Outcome::Stale) => outcomes[2] += 1,
                        Ok(Outcome::Conflict) => outcomes[3] += 1,
                        Err(_) => errors += 1,
                    };
                    for (bytes, is_cp) in &stream {
                        tally(if *is_cp { ledger.ingest_checkpoint(bytes, "relay") } else { ledger.ingest_record(bytes, "relay") });
                    }
                    for bytes in &side {
                        tally(ledger.ingest_checkpoint(bytes, "side"));
                    }
                    let rep = ledger.report(&origin.id());
                    let reported: BTreeSet<u64> = rep.missing_seqs().into_iter().collect();
                    let committed: u64 = rep.missing.iter().filter(|g| g.committed).map(|g| g.len()).sum();
                    let uncommitted: u64 = rep.missing.iter().filter(|g| !g.committed).map(|g| g.len()).sum();
                    csv.row(row![
                        seed, n, outage, start, path, dropped.len(), reported.len(), dropped.difference(&reported).count(),
                        reported.difference(&dropped).count(), committed, uncommitted, checkpoints.len(), cps_delivered, opt(rep.head),
                        rep.verified_to, rep.head_verified, stream.len() + side.len(), n_replays, outcomes[0], outcomes[1], outcomes[2],
                        outcomes[3], errors, rep.conflicts.len(),
                    ])?;
                }
            }
        }
        eprintln!("  burst: {n}-record logs done");
    }
    csv.finish()
}
