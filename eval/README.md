# chorus-eval

Experiments on Magenta Chorus. The binary calls the library's own code (`Origin`, `Ledger`, `open_record`, `open_checkpoint`) and writes CSV files. It doesn't change or reimplement anything in the library.

## Run everything

From the repository root:

```sh
cargo run --release --manifest-path eval/Cargo.toml
```

This writes a new folder, `eval/results/<UTC time>/`, and prints its path. Then make the tables:

```sh
python eval/tables.py eval/results/<UTC time>
```

`tables.md` appears in the same folder. Options: `--out DIR`, `--only drops,detection,fork,cost`, and `--quick` (a smoke test with fewer seeds and sizes; its files say so).

## What each file holds

Every CSV starts with `# key: value` lines: the commit (and whether it had uncommitted changes), the start time, the build profile, rustc, the CPU, cores, RAM, OS, the command line, the experiment's parameters and how its seeds were used. The column header comes after those lines.

| File | Experiment |
|---|---|
| `drops.csv` | The hostile-relay test of `tests/phase1.rs`, widened: loss of 0, 1, 10 and 50%, logs of 100 and 10,000 records, 30 seeds, with checkpoints either on a lossless side path (*separate*) or through the same lossy relay (*relay*). One row per run: truly dropped, reported missing, missed, false reports, and more. |
| `detection.csv` | Simulated clock: a record every 30 s for 2 hours, 10% record loss, checkpoints every 1, 5 or 10 minutes, delivery delay 0 or 5 minutes, 30 seeds. One row per record: when it was created, whether it was dropped, when the gap report first named it, and by what. |
| `fork_steps.csv`, `fork_summary.csv` | A log cloned after record 3 (both copies keep signing), and a device restored from a backup. Several delivery orders each. Every delivery's outcome, and per variant: detected or not, when, by which item, which conflicts, and which diverging records were never flagged. |
| `cost_checkpoint.csv` | Checkpoint bytes for one log at 10, 100, …, 1,000,000 records. |
| `cost_record.csv` | Bytes a record adds to its body, by sequence number, type length and body size. |
| `cost_timing.csv` | Time to sign (`Origin::append`, `Origin::checkpoint`) and verify (`open_record`, `open_checkpoint`, `Ledger::ingest_record`). |
| `run.csv` | Wall time per experiment. |
| `failures.csv` | Present only if an experiment failed: its error. The other experiments still run, and nothing is retried or corrected. |

Runs are deterministic apart from the timings: the same commit and seeds give the same rows.
