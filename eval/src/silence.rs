//! Silence: an origin's records stop arriving at a random moment and never
//! resume (the origin keeps writing; nothing more of it gets through).
//!
//! With checkpoints, they still arrive by a separate path, every interval,
//! after the delivery delay. Without checkpoints, only the records from
//! before the silence ever arrive. After every arrival the ledger's gap
//! report is read: the silence counts as detected the first time the report
//! names any record from the silence on.

use std::path::Path;

use magenta_chorus::{Ledger, Origin};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use crate::common::{class_for, key_for, keys_of, seeds_text, CLASS_MIX, T0};
use crate::out::{opt, Csv, Meta};
use crate::row;

pub struct Params {
    pub record_every_ms: u64,
    pub duration_ms: u64,
    pub tail_ms: u64,
    pub intervals_min: Vec<u64>,
    pub delays_min: Vec<u64>,
    pub seeds: Vec<u64>,
}

const MIN: u64 = 60_000;

pub fn run(dir: &Path, meta: &Meta, p: &Params) -> std::io::Result<()> {
    let params = [
        ("record_every_ms", p.record_every_ms.to_string()),
        ("duration_ms", p.duration_ms.to_string()),
        ("checkpoints_continue_after_last_record_ms", p.tail_ms.to_string()),
        ("checkpoint_intervals_min", format!("{:?} and none", p.intervals_min)),
        ("delivery_delays_min", format!("{:?} (records and checkpoints alike)", p.delays_min)),
        ("seeds", seeds_text(&p.seeds)),
        ("seed_use", "StdRng::seed_from_u64(seed) draws the first lost record uniformly from all records; the signing key comes from seed ^ KEY_SALT".into()),
        ("silence", "every record from first_lost_seq on is never delivered; checkpoints (when used) are never lost".into()),
        ("class_mix", CLASS_MIX.into()),
        ("detected_ms", "first arrival after which the gap report names any record of the silence; empty = never".into()),
        ("last_heard_ms", "the ledger's last_heard at the end, as ms since the simulated start".into()),
    ];
    let cols = [
        "seed", "checkpoints", "delivery_delay_min", "silence_start_ms", "first_lost_seq", "records_lost", "detected_ms",
        "detection_delay_ms", "detected_by", "lost_named_at_end", "lost_never_named", "last_heard_ms", "head_at_end",
    ];
    let mut csv = Csv::create(dir, "silence.csv", meta, "silence", &params, &cols)?;
    let mut modes: Vec<Option<u64>> = p.intervals_min.iter().map(|i| Some(*i)).collect();
    modes.push(None);
    for &mode in &modes {
        for &delay in &p.delays_min {
            for &seed in &p.seeds {
                let key = key_for(seed);
                let mut origin = Origin::new(key.clone());
                let n = p.duration_ms / p.record_every_ms;
                let first_lost = StdRng::seed_from_u64(seed).gen_range(1..=n);
                let mut plan: Vec<(u64, bool)> = (1..=n).map(|i| (i * p.record_every_ms, false)).collect();
                if let Some(iv) = mode {
                    let mut t = iv * MIN;
                    while t <= p.duration_ms + p.tail_ms {
                        plan.push((t, true));
                        t += iv * MIN;
                    }
                }
                plan.sort();
                // (arrival, seq or None for a checkpoint, bytes)
                let mut arrivals: Vec<(u64, Option<u64>, Vec<u8>)> = vec![];
                let mut i = 0u64;
                let mut silence_start = 0u64;
                for (t, is_cp) in plan {
                    if is_cp {
                        arrivals.push((t + delay * MIN, None, origin.checkpoint(T0 + t).bytes));
                    } else {
                        i += 1;
                        let r = origin.append(class_for(i), "telemetry", format!("reading {i}").into_bytes(), T0 + t);
                        if i == first_lost {
                            silence_start = t;
                        }
                        if i < first_lost {
                            arrivals.push((t + delay * MIN, Some(i), r.bytes));
                        }
                    }
                }
                arrivals.sort_by_key(|a| a.0);
                let mut ledger = Ledger::new(keys_of(&key));
                let mut detected: Option<(u64, &str)> = None;
                for (at, seq, bytes) in &arrivals {
                    let by = match seq {
                        Some(_) => {
                            let _ = ledger.ingest_record(bytes, "records");
                            "record"
                        }
                        None => {
                            let _ = ledger.ingest_checkpoint(bytes, "side");
                            "checkpoint"
                        }
                    };
                    if detected.is_none() && ledger.report(&origin.id()).missing_seqs().iter().any(|s| *s >= first_lost) {
                        detected = Some((*at, by));
                    }
                }
                let rep = ledger.report(&origin.id());
                let lost = n - first_lost + 1;
                let named = rep.missing_seqs().iter().filter(|s| **s >= first_lost).count() as u64;
                csv.row(row![
                    seed, mode.map(|m| format!("every {m} min")).unwrap_or_else(|| "none".into()), delay, silence_start, first_lost, lost,
                    opt(detected.map(|d| d.0)), opt(detected.map(|d| d.0 - silence_start)), detected.map(|d| d.1).unwrap_or(""),
                    named, lost - named, opt(rep.last_heard.map(|h| h.ms - T0)), opt(rep.head),
                ])?;
            }
        }
        eprintln!("  silence: checkpoints {mode:?} min done");
    }
    csv.finish()
}
