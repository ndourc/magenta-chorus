//! Cost: checkpoint size against log length, bytes a record adds on top of
//! its body, and the time to sign and verify.

use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use magenta_chorus::{key_id, open_checkpoint, open_record, Class, Hlc, Ledger, Origin, Record};

use crate::common::{class_for, key_for, keys_of, CLASS_MIX, T0};
use crate::out::{Csv, Meta};
use crate::row;

pub struct Params {
    pub key_seed: u64,
    pub milestones: Vec<u64>,
    pub record_every_ms: u64,
    pub seqs: Vec<u64>,
    pub bodies: Vec<usize>,
    pub type_lens: Vec<usize>,
    pub timing_bodies: Vec<usize>,
    pub repeats: usize,
    pub iterations: usize,
    pub warmup: usize,
    pub checkpoint_log: u64,
}

fn stats(mut ns: Vec<u128>) -> (u128, u128, u128, u128, u128) {
    ns.sort_unstable();
    let n = ns.len();
    let mean = ns.iter().sum::<u128>() / n as u128;
    let rank = |q: f64| ns[((q * n as f64).ceil() as usize).clamp(1, n) - 1];
    (mean, rank(0.5), rank(0.95), ns[0], ns[n - 1])
}

pub fn run(dir: &Path, meta: &Meta, p: &Params) -> std::io::Result<()> {
    let key = key_for(p.key_seed);
    let keys = keys_of(&key);
    let base = [("key_seed", format!("{} (signing key from seed ^ KEY_SALT; no other randomness)", p.key_seed))];

    // 1. Checkpoint bytes as one log grows.
    {
        let mut params = base.to_vec();
        params.extend([
            ("milestones", format!("{:?}", p.milestones)),
            ("record_every_ms", p.record_every_ms.to_string()),
            ("class_mix", CLASS_MIX.into()),
            ("records", "type \"telemetry\", empty body".into()),
            ("checkpoint_wall_ms", "the wall time of the milestone's last record".into()),
        ]);
        let mut csv = Csv::create(dir, "cost_checkpoint.csv", meta, "cost: checkpoint size", &params, &["records", "checkpoint_bytes", "critical", "normal", "bulk", "verifies", "build_ms_since_previous_milestone"])?;
        let mut o = Origin::new(key.clone());
        let max = p.milestones.iter().copied().max().unwrap_or(0);
        let mut next = p.milestones.iter().copied().peekable();
        let mut since = Instant::now();
        for i in 1..=max {
            black_box(o.append(class_for(i), "telemetry", vec![], T0 + i * p.record_every_ms));
            if next.peek() == Some(&i) {
                next.next();
                let build_ms = since.elapsed().as_millis();
                let c = o.checkpoint(T0 + i * p.record_every_ms);
                let ok = open_checkpoint(&c.bytes, &keys).map(|x| x.value == c.value).unwrap_or(false);
                csv.row(row![i, c.bytes.len(), c.value.counts[0], c.value.counts[1], c.value.counts[2], ok, build_ms])?;
                eprintln!("  cost: checkpoint at {i} records done");
                since = Instant::now();
            }
        }
        csv.finish()?;
    }

    // 2. Bytes a record adds to its body.
    {
        let mut params = base.to_vec();
        params.extend([
            ("seqs", format!("{:?}", p.seqs)),
            ("body_bytes", format!("{:?}", p.bodies)),
            ("type_bytes", format!("{:?} (ASCII 't' repeated)", p.type_lens)),
            ("hlc", format!("{{ ms: {T0}, c: 0 }}")),
            ("prev", "none for seq 1, otherwise 32 bytes".into()),
            ("class", "bulk".into()),
        ]);
        let mut csv = Csv::create(dir, "cost_record.csv", meta, "cost: record overhead", &params, &["seq", "body_bytes", "type_bytes", "record_bytes", "overhead_bytes", "overhead_excluding_type", "verifies"])?;
        let origin = key_id(&key.verifying_key());
        for &seq in &p.seqs {
            for &tl in &p.type_lens {
                for &b in &p.bodies {
                    let r = Record { origin, seq, prev: if seq == 1 { None } else { Some([0xAB; 32]) }, hlc: Hlc { ms: T0, c: 0 }, class: Class::Bulk, typ: "t".repeat(tl), body: vec![0x5A; b] }.sign(&key);
                    let ok = open_record(&r.bytes, &keys).map(|x| x.value == r.value).unwrap_or(false);
                    let len = r.bytes.len();
                    csv.row(row![seq, b, tl, len, len - b, len - b - tl, ok])?;
                }
            }
        }
        csv.finish()?;
    }

    // 3. Time to sign and verify.
    {
        let mut params = base.to_vec();
        params.extend([
            ("timing_body_bytes", format!("{:?}", p.timing_bodies)),
            ("repeats", p.repeats.to_string()),
            ("iterations_per_repeat", p.iterations.to_string()),
            ("warmup_iterations", format!("{} per repeat, not counted", p.warmup)),
            ("method", "std::time::Instant around each single call; p95 = nearest rank".into()),
            ("append_sign", "Origin::append: clock, CBOR, Ed25519 signature, BLAKE3 hash (body cloned into the call)".into()),
            ("open_record_verify", "open_record: COSE decode, key lookup, Ed25519 verification, field checks, BLAKE3".into()),
            ("ledger_ingest_record", "Ledger::ingest_record of the next record in order, fresh ledger per repeat".into()),
            ("checkpoint_sign / open_checkpoint_verify", format!("the same for checkpoints, of a log of {} records", p.checkpoint_log)),
        ]);
        let mut csv = Csv::create(dir, "cost_timing.csv", meta, "cost: sign and verify time", &params, &["operation", "body_bytes", "repeat", "iterations", "mean_ns", "median_ns", "p95_ns", "min_ns", "max_ns"])?;
        let n = p.warmup + p.iterations;
        for &b in &p.timing_bodies {
            for rep in 1..=p.repeats {
                let body = vec![0x5A; b];
                let mut o = Origin::new(key.clone());
                let mut recs = Vec::with_capacity(n);
                let mut t = vec![];
                for i in 0..n {
                    let s = Instant::now();
                    let r = o.append(Class::Normal, "telemetry", body.clone(), T0 + i as u64);
                    let e = s.elapsed().as_nanos();
                    if i >= p.warmup {
                        t.push(e);
                    }
                    recs.push(r);
                }
                let (m, med, p95, lo, hi) = stats(t);
                csv.row(row!["append_sign", b, rep, p.iterations, m, med, p95, lo, hi])?;

                let mut t = vec![];
                for (i, r) in recs.iter().enumerate() {
                    let s = Instant::now();
                    let x = black_box(open_record(black_box(&r.bytes), &keys));
                    let e = s.elapsed().as_nanos();
                    assert!(x.is_ok(), "a freshly signed record failed to verify: {:?}", x.err());
                    if i >= p.warmup {
                        t.push(e);
                    }
                }
                let (m, med, p95, lo, hi) = stats(t);
                csv.row(row!["open_record_verify", b, rep, p.iterations, m, med, p95, lo, hi])?;

                let mut ledger = Ledger::new(keys.clone());
                let mut t = vec![];
                for (i, r) in recs.iter().enumerate() {
                    let s = Instant::now();
                    let x = black_box(ledger.ingest_record(black_box(&r.bytes), "bench"));
                    let e = s.elapsed().as_nanos();
                    assert!(x.is_ok(), "ingest failed: {:?}", x.err());
                    if i >= p.warmup {
                        t.push(e);
                    }
                }
                let (m, med, p95, lo, hi) = stats(t);
                csv.row(row!["ledger_ingest_record", b, rep, p.iterations, m, med, p95, lo, hi])?;
            }
        }
        for rep in 1..=p.repeats {
            let mut o = Origin::new(key.clone());
            for i in 1..=p.checkpoint_log {
                o.append(class_for(i), "telemetry", vec![], T0 + i);
            }
            let mut cps = Vec::with_capacity(n);
            let mut t = vec![];
            for i in 0..n {
                let s = Instant::now();
                let c = o.checkpoint(T0 + 10_000 + i as u64);
                let e = s.elapsed().as_nanos();
                if i >= p.warmup {
                    t.push(e);
                }
                cps.push(c);
            }
            let (m, med, p95, lo, hi) = stats(t);
            csv.row(row!["checkpoint_sign", 0, rep, p.iterations, m, med, p95, lo, hi])?;
            let mut t = vec![];
            for (i, c) in cps.iter().enumerate() {
                let s = Instant::now();
                let x = black_box(open_checkpoint(black_box(&c.bytes), &keys));
                let e = s.elapsed().as_nanos();
                assert!(x.is_ok(), "a freshly signed checkpoint failed to verify: {:?}", x.err());
                if i >= p.warmup {
                    t.push(e);
                }
            }
            let (m, med, p95, lo, hi) = stats(t);
            csv.row(row!["open_checkpoint_verify", 0, rep, p.iterations, m, med, p95, lo, hi])?;
        }
        eprintln!("  cost: timing done");
        csv.finish()?;
    }
    Ok(())
}
