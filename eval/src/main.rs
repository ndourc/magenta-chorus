//! chorus-eval: experiments on Magenta Chorus's own code, written as CSV.
//!
//!     cargo run --release --manifest-path eval/Cargo.toml -- [--out DIR] [--only drops,detection,fork,cost,silence,burst,baseline] [--quick]
//!
//! Writes into DIR (default eval/results/<UTC time>): drops.csv,
//! detection.csv, fork_steps.csv, fork_summary.csv, cost_checkpoint.csv,
//! cost_record.csv, cost_timing.csv, silence.csv, burst.csv, baseline.csv,
//! baseline_loss.csv,
//! and failures.csv if anything failed.
//! Every file starts with the commit, machine and parameters. A failure in
//! one experiment is written down and the others still run; nothing is
//! retried or corrected. Tables: python eval/tables.py DIR

mod baseline;
mod burst;
mod common;
mod cost;
mod detection;
mod drops;
mod fork;
mod out;
mod silence;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::time::Instant;

const MIN: u64 = 60_000;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut out_dir: Option<PathBuf> = None;
    let mut only: Option<Vec<String>> = None;
    let mut quick = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--out" => out_dir = it.next().map(PathBuf::from),
            "--only" => only = it.next().map(|s| s.split(',').map(str::to_string).collect()),
            "--quick" => quick = true,
            "-h" | "--help" => {
                println!("chorus-eval [--out DIR] [--only drops,detection,fork,cost,silence,burst,baseline] [--quick]");
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }
    let meta = {
        let mut m = out::collect();
        m.lines.push(("mode".into(), if quick { "quick (smoke test: fewer seeds and sizes)" } else { "full" }.into()));
        m
    };
    let stamp = meta.lines.iter().find(|(k, _)| k == "run_started_utc").map(|(_, v)| v.replace(':', "-")).unwrap_or_default();
    let dir = out_dir.unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("results").join(stamp));
    std::fs::create_dir_all(&dir).expect("create the output folder");
    eprintln!("chorus-eval writing to {}", dir.display());
    for (k, v) in &meta.lines {
        eprintln!("  {k}: {v}");
    }
    if cfg!(debug_assertions) {
        eprintln!("  note: debug build; timings are not representative (use --release)");
    }

    let seeds: Vec<u64> = if quick { (1..=2).collect() } else { (1..=30).collect() };
    let drops = drops::Params {
        sizes: if quick { vec![100, 1_000] } else { vec![100, 10_000] },
        losses: vec![0.0, 0.01, 0.10, 0.50],
        seeds: seeds.clone(),
        checkpoint_every: 100,
        replay: 0.05,
        record_every_ms: MIN,
    };
    let detection = detection::Params {
        record_every_ms: 30_000,
        duration_ms: 120 * MIN,
        tail_ms: 30 * MIN,
        loss: 0.10,
        intervals_min: vec![1, 5, 10],
        delays_min: vec![0, 5],
        seeds: seeds.clone(),
    };
    let cost = cost::Params {
        key_seed: 1,
        milestones: if quick { vec![10, 100, 1_000, 10_000] } else { vec![10, 100, 1_000, 10_000, 100_000, 1_000_000] },
        record_every_ms: MIN,
        seqs: vec![1, 2, 1_000, 1_000_000, 1_000_000_000],
        bodies: vec![0, 16, 64, 256, 1_024, 4_096],
        type_lens: vec![1, 9, 64],
        timing_bodies: vec![0, 256, 4_096],
        repeats: if quick { 2 } else { 5 },
        iterations: if quick { 200 } else { 2_000 },
        warmup: if quick { 20 } else { 200 },
        checkpoint_log: 1_000,
    };

    let silence = silence::Params {
        record_every_ms: 30_000,
        duration_ms: 120 * MIN,
        tail_ms: 30 * MIN,
        intervals_min: vec![1, 5, 10],
        delays_min: vec![0, 5],
        seeds: seeds.clone(),
    };
    let burst = burst::Params {
        sizes: if quick { vec![100, 1_000] } else { vec![100, 10_000] },
        outages_min: vec![5, 30, 120],
        seeds: seeds.clone(),
        checkpoint_every: 100,
        replay: 0.05,
        record_every_ms: MIN,
    };
    let baseline = baseline::Params {
        sizes: if quick { vec![100, 1_000] } else { vec![100, 10_000] },
        proof_losses: vec![0.0, 0.10, 0.50],
        seeds: seeds.clone(),
        checkpoint_every: 100,
        record_every_ms: MIN,
        max_hashes: 99,
        max_block_bytes: 2_048,
        hostname: "device-17.example",
        app_name: "chorus-eval",
        losses_together: vec![0.0, 0.10, 0.50],
        block_copies: vec![1, 2],
    };

    let wanted = |name: &str| only.as_ref().is_none_or(|o| o.iter().any(|x| x == name));
    let mut failures: Vec<(String, String, u128)> = vec![];
    type Job<'a> = (&'a str, Box<dyn Fn() -> std::io::Result<()> + 'a>);
    let jobs: [Job; 7] = [
        ("drops", Box::new(|| drops::run(&dir, &meta, &drops))),
        ("detection", Box::new(|| detection::run(&dir, &meta, &detection))),
        ("fork", Box::new(|| fork::run(&dir, &meta, 1))),
        ("cost", Box::new(|| cost::run(&dir, &meta, &cost))),
        ("silence", Box::new(|| silence::run(&dir, &meta, &silence))),
        ("burst", Box::new(|| burst::run(&dir, &meta, &burst))),
        ("baseline", Box::new(|| baseline::run(&dir, &meta, &baseline).and_then(|_| baseline::run_loss(&dir, &meta, &baseline)))),
    ];
    let mut timings = vec![];
    for (name, job) in &jobs {
        if !wanted(name) {
            continue;
        }
        eprintln!("{name} ...");
        let start = Instant::now();
        let result = catch_unwind(AssertUnwindSafe(job));
        let ms = start.elapsed().as_millis();
        match result {
            Ok(Ok(())) => eprintln!("{name}: done in {ms} ms"),
            Ok(Err(e)) => {
                eprintln!("{name}: FAILED (I/O): {e}");
                failures.push((name.to_string(), format!("I/O error: {e}"), ms));
            }
            Err(panic) => {
                let msg = panic.downcast_ref::<String>().cloned().or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string())).unwrap_or_else(|| "panic without a message".into());
                eprintln!("{name}: FAILED (panic): {msg}");
                failures.push((name.to_string(), format!("panic: {msg}"), ms));
            }
        }
        timings.push((name.to_string(), ms));
    }
    let mut t = out::Csv::create(&dir, "run.csv", &meta, "run (wall time per experiment)", &[], &["experiment", "wall_ms", "failed"]).expect("write run.csv");
    for (name, ms) in &timings {
        t.row(row![name, ms, failures.iter().any(|f| &f.0 == name)]).expect("write run.csv");
    }
    t.finish().expect("write run.csv");
    if !failures.is_empty() {
        let mut f = out::Csv::create(&dir, "failures.csv", &meta, "failures", &[], &["experiment", "error", "wall_ms_until_failure"]).expect("write failures.csv");
        for (e, m, ms) in &failures {
            f.row(row![e, m, ms]).expect("write failures.csv");
        }
        f.finish().expect("write failures.csv");
        eprintln!("{} experiment(s) failed; see failures.csv", failures.len());
        println!("{}", dir.display());
        std::process::exit(1);
    }
    println!("{}", dir.display());
}
