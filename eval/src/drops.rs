//! Drops: the hostile-relay test (tests/phase1.rs) widened to several loss
//! rates, two log sizes and many seeds.
//!
//! Per (log size, seed) one origin signs a log, with a checkpoint every
//! `checkpoint_every` records. Per (loss, checkpoint path) a relay drops
//! each record with probability `loss`, replays a share of what it passes
//! on, and shuffles everything. Checkpoints either travel by a separate
//! path the relay can't touch ("separate", as in the library test), or go
//! through the same relay and are dropped at the same rate ("relay").
//! The ledger's final gap report is then compared with what was really
//! dropped.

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
    pub losses: Vec<f64>,
    pub seeds: Vec<u64>,
    pub checkpoint_every: u64,
    pub replay: f64,
    pub record_every_ms: u64,
}

const PATHS: [&str; 2] = ["separate", "relay"];

pub fn run(dir: &Path, meta: &Meta, p: &Params) -> std::io::Result<()> {
    let params = [
        ("sizes", format!("{:?}", p.sizes)),
        ("losses", format!("{:?}", p.losses)),
        ("seeds", seeds_text(&p.seeds)),
        ("seed_use", "the row's seed seeds the drop/replay/shuffle generator (StdRng::seed_from_u64(seed)); the signing key comes from seed ^ KEY_SALT".into()),
        ("checkpoint_every_records", p.checkpoint_every.to_string()),
        ("replay_share", p.replay.to_string()),
        ("record_every_ms", p.record_every_ms.to_string()),
        ("class_mix", CLASS_MIX.into()),
        ("checkpoint_paths", "separate = every checkpoint by a lossless side path; relay = checkpoints dropped at the same rate as records, shuffled in with them".into()),
        ("missed", "truly dropped but not in the final gap report".into()),
        ("false_reports", "in the final gap report but not dropped".into()),
    ];
    let cols = [
        "seed", "records", "loss", "checkpoint_path", "truly_dropped", "reported_missing", "missed", "false_reports",
        "reported_committed", "reported_uncommitted", "checkpoints_sent", "checkpoints_delivered", "head", "verified_to",
        "head_verified", "items_delivered", "replays", "outcome_new", "outcome_duplicate", "outcome_stale", "outcome_conflict",
        "ingest_errors", "conflicts",
    ];
    let mut csv = Csv::create(dir, "drops.csv", meta, "drops", &params, &cols)?;
    for &n in &p.sizes {
        for &seed in &p.seeds {
            let key = key_for(seed);
            let mut origin = Origin::new(key.clone());
            let mut records: Vec<Signed<Record>> = Vec::with_capacity(n as usize);
            let mut checkpoints: Vec<Signed<Checkpoint>> = vec![];
            for i in 1..=n {
                let wall = T0 + i * p.record_every_ms;
                records.push(origin.append(class_for(i), "telemetry", format!("reading {i}").into_bytes(), wall));
                if i % p.checkpoint_every == 0 || i == n {
                    checkpoints.push(origin.checkpoint(wall));
                }
            }
            for &loss in &p.losses {
                for path in PATHS {
                    let mut rng = StdRng::seed_from_u64(seed);
                    let mut dropped = BTreeSet::new();
                    let mut stream: Vec<(&[u8], bool)> = vec![];
                    for r in &records {
                        if rng.gen_bool(loss) {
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
                    for c in &checkpoints {
                        if path == "separate" {
                            side.push(&c.bytes);
                            cps_delivered += 1;
                        } else if !rng.gen_bool(loss) {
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
                    let missed = dropped.difference(&reported).count();
                    let false_reports = reported.difference(&dropped).count();
                    csv.row(row![
                        seed, n, loss, path, dropped.len(), reported.len(), missed, false_reports, committed, uncommitted,
                        checkpoints.len(), cps_delivered, opt(rep.head), rep.verified_to, rep.head_verified,
                        stream.len() + side.len(), n_replays, outcomes[0], outcomes[1], outcomes[2], outcomes[3], errors,
                        rep.conflicts.len(),
                    ])?;
                }
            }
        }
        eprintln!("  drops: {n}-record logs done");
    }
    csv.finish()
}
