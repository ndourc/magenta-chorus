//! Detection time on a simulated clock.
//!
//! An origin writes a record every `record_every_ms` for `duration_ms`, and
//! signs a checkpoint every `interval` (continuing for `tail_ms` after the
//! last record, so late drops can still be covered). The carrier drops each
//! record with probability `loss` (checkpoints are not dropped) and delivers
//! everything else `delay` after it was made. After every arrival the
//! ledger's gap report is read; a record counts as reported the first time
//! the report names it. One row per record made.

use std::collections::HashMap;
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
    pub loss: f64,
    pub intervals_min: Vec<u64>,
    pub delays_min: Vec<u64>,
    pub seeds: Vec<u64>,
}

const MIN: u64 = 60_000;

struct Made {
    t: u64,
    seq: Option<u64>,
    bytes: Vec<u8>,
    dropped: bool,
}

pub fn run(dir: &Path, meta: &Meta, p: &Params) -> std::io::Result<()> {
    let params = [
        ("record_every_ms", p.record_every_ms.to_string()),
        ("duration_ms", p.duration_ms.to_string()),
        ("checkpoints_continue_after_last_record_ms", p.tail_ms.to_string()),
        ("record_loss", p.loss.to_string()),
        ("checkpoint_loss", "0 (checkpoints are never dropped here)".into()),
        ("checkpoint_intervals_min", format!("{:?}", p.intervals_min)),
        ("delivery_delays_min", format!("{:?}", p.delays_min)),
        ("seeds", seeds_text(&p.seeds)),
        ("seed_use", "the row's seed seeds the drop generator (StdRng::seed_from_u64(seed)); the signing key comes from seed ^ KEY_SALT".into()),
        ("class_mix", CLASS_MIX.into()),
        ("times", "ms since the simulated start; a record and a checkpoint made at the same instant: record first".into()),
        ("reported_ms", "first arrival after which the gap report names the record; empty = never named".into()),
        ("reported_by", "what had just arrived when it was first named: record (a later record exposed the gap) or checkpoint".into()),
        ("named_while_in_flight_ms", "for a delivered record: first time the report named it as missing before it arrived; empty = never".into()),
    ];
    let cols = [
        "seed", "checkpoint_interval_min", "delivery_delay_min", "seq", "created_ms", "dropped", "arrived_ms", "reported_ms",
        "detection_delay_ms", "reported_by", "named_while_in_flight_ms",
    ];
    let mut csv = Csv::create(dir, "detection.csv", meta, "detection", &params, &cols)?;
    for &interval in &p.intervals_min {
        for &delay in &p.delays_min {
            for &seed in &p.seeds {
                let key = key_for(seed);
                let mut origin = Origin::new(key.clone());
                let mut rng = StdRng::seed_from_u64(seed);
                // Make everything in time order.
                let mut plan: Vec<(u64, bool)> = vec![]; // (t, is_checkpoint)
                let mut t = p.record_every_ms;
                while t <= p.duration_ms {
                    plan.push((t, false));
                    t += p.record_every_ms;
                }
                let mut t = interval * MIN;
                while t <= p.duration_ms + p.tail_ms {
                    plan.push((t, true));
                    t += interval * MIN;
                }
                plan.sort();
                let mut made = vec![];
                let mut i = 0u64;
                for (t, is_cp) in plan {
                    if is_cp {
                        made.push(Made { t, seq: None, bytes: origin.checkpoint(T0 + t).bytes, dropped: false });
                    } else {
                        i += 1;
                        let r = origin.append(class_for(i), "telemetry", format!("reading {i}").into_bytes(), T0 + t);
                        made.push(Made { t, seq: Some(i), bytes: r.bytes, dropped: rng.gen_bool(p.loss) });
                    }
                }
                // Deliver, in arrival order (stable, so equal times keep creation order).
                let mut arrivals: Vec<(u64, &Made)> = made.iter().filter(|m| !m.dropped).map(|m| (m.t + delay * MIN, m)).collect();
                arrivals.sort_by_key(|a| a.0);
                let mut ledger = Ledger::new(keys_of(&key));
                let mut first: HashMap<u64, (u64, &str)> = HashMap::new();
                let mut arrived: HashMap<u64, u64> = HashMap::new();
                for (at, m) in arrivals {
                    let by = match m.seq {
                        Some(s) => {
                            arrived.insert(s, at);
                            let _ = ledger.ingest_record(&m.bytes, "carrier");
                            "record"
                        }
                        None => {
                            let _ = ledger.ingest_checkpoint(&m.bytes, "carrier");
                            "checkpoint"
                        }
                    };
                    for s in ledger.report(&origin.id()).missing_seqs() {
                        first.entry(s).or_insert((at, by));
                    }
                }
                for m in made.iter().filter(|m| m.seq.is_some()) {
                    let s = m.seq.unwrap();
                    let f = first.get(&s);
                    let (rep, lag, by, in_flight) = if m.dropped {
                        (opt(f.map(|x| x.0)), opt(f.map(|x| x.0 - m.t)), f.map(|x| x.1).unwrap_or("").to_string(), String::new())
                    } else {
                        (String::new(), String::new(), String::new(), opt(f.map(|x| x.0)))
                    };
                    csv.row(row![seed, interval, delay, s, m.t, m.dropped as u8, opt(arrived.get(&s)), rep, lag, by, in_flight])?;
                }
            }
            eprintln!("  detection: checkpoint every {interval} min, delay {delay} min done");
        }
    }
    csv.finish()
}
