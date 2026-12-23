"""Make Markdown tables from a chorus-eval results folder.

    python eval/tables.py eval/results/<run>

Writes <run>/tables.md and prints it. Every number comes from the CSV files
in that folder; nothing is typed in here.
"""

import csv
import math
import os
import statistics
import sys
from collections import defaultdict


def read(path):
    """Returns (metadata dict, rows) from a chorus-eval CSV."""
    meta, lines = {}, []
    with open(path, encoding="utf-8", newline="") as f:
        for line in f:
            if line.startswith("# "):
                k, _, v = line[2:].rstrip("\r\n").partition(": ")
                meta[k] = v
            else:
                lines.append(line)
    return meta, list(csv.DictReader(lines))


def pct(values, q):
    """Nearest-rank percentile."""
    s = sorted(values)
    if not s:
        return None
    return s[max(1, math.ceil(q * len(s))) - 1]


def fmt(v, digits=1):
    if v is None or v == "":
        return "–"
    if isinstance(v, float):
        return f"{v:,.{digits}f}"
    return f"{v:,}" if isinstance(v, int) else str(v)


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(fmt(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def main(folder):
    out = []
    files = {n: os.path.join(folder, n) for n in os.listdir(folder) if n.endswith(".csv")}
    first = next(iter(sorted(files.values())), None)
    if first is None:
        sys.exit(f"no CSV files in {folder}")
    meta, _ = read(files.get("run.csv", first))
    out.append("# chorus-eval results\n")
    keys = ["run_started_utc", "commit", "commit_has_uncommitted_changes", "mode", "build_profile", "rustc", "cpu",
            "cpu_physical_cores", "cpu_logical_cpus", "ram_bytes", "os", "kernel", "arch"]
    out.append(table(["", ""], [[k, meta.get(k, "")] for k in keys]))

    if "run.csv" in files:
        _, rows = read(files["run.csv"])
        out.append("\n## Run\n")
        out.append(table(["experiment", "wall time (s)", "failed"], [[r["experiment"], int(r["wall_ms"]) / 1000, r["failed"]] for r in rows]))
    if "failures.csv" in files:
        _, rows = read(files["failures.csv"])
        out.append("\n## Failures\n")
        out.append(table(["experiment", "error"], [[r["experiment"], r["error"]] for r in rows]))

    if "drops.csv" in files:
        m, rows = read(files["drops.csv"])
        g = defaultdict(list)
        for r in rows:
            g[(r["checkpoint_path"], int(r["records"]), float(r["loss"]))].append(r)
        body = []
        for (path, n, loss), rs in sorted(g.items()):
            iv = lambda k: [int(r[k]) for r in rs]
            body.append([
                path, n, f"{loss:g}", len(rs), statistics.mean(iv("truly_dropped")), statistics.mean(iv("reported_missing")),
                sum(iv("missed")), sum(1 for x in iv("missed") if x), sum(iv("false_reports")), sum(1 for x in iv("false_reports") if x),
                statistics.mean(iv("checkpoints_delivered")), sum(iv("ingest_errors")), sum(iv("conflicts")),
            ])
        out.append("\n## Drops\n")
        out.append(f"Seeds {m.get('param.seeds')}; a checkpoint every {m.get('param.checkpoint_every_records')} records; "
                   f"replay share {m.get('param.replay_share')}. *separate*: checkpoints by a lossless side path; "
                   "*relay*: checkpoints dropped at the same rate as records. Missed = dropped but not reported; "
                   "false = reported but not dropped.\n")
        out.append(table(["checkpoints", "records", "loss", "runs", "dropped (mean)", "reported (mean)", "missed (total)",
                          "runs with a miss", "false (total)", "runs with a false report", "checkpoints delivered (mean)",
                          "ingest errors", "conflicts"], body))

    if "detection.csv" in files:
        m, rows = read(files["detection.csv"])
        g = defaultdict(list)
        for r in rows:
            g[(int(r["checkpoint_interval_min"]), int(r["delivery_delay_min"]))].append(r)
        body = []
        for (iv, dl), rs in sorted(g.items()):
            dropped = [r for r in rs if r["dropped"] == "1"]
            rep = [r for r in dropped if r["reported_ms"]]
            lags = [int(r["detection_delay_ms"]) / 60000 for r in rep]
            by_cp = sum(1 for r in rep if r["reported_by"] == "checkpoint")
            body.append([
                iv, dl, len(rs), len(dropped), len(rep), len(dropped) - len(rep),
                min(lags) if lags else None, statistics.median(lags) if lags else None, pct(lags, 0.95), max(lags) if lags else None,
                by_cp, len(rep) - by_cp, sum(1 for r in rs if r["named_while_in_flight_ms"]),
            ])
        out.append("\n## Detection time\n")
        out.append(f"A record every {int(m.get('param.record_every_ms', 0)) / 1000:g} s for "
                   f"{int(m.get('param.duration_ms', 0)) / 60000:g} min, record loss {m.get('param.record_loss')}, "
                   f"seeds {m.get('param.seeds')}. Times in minutes from a record's creation to the first gap report that names it.\n")
        out.append(table(["checkpoint every (min)", "delay (min)", "records", "dropped", "reported", "never reported",
                          "min", "median", "p95", "max", "first named by a checkpoint", "first named by a later record",
                          "delivered records named missing in flight"], body))

    if "fork_summary.csv" in files:
        _, rows = read(files["fork_summary.csv"])
        out.append("\n## Fork and restore\n")
        out.append(table(["variant", "what happened", "detected", "first detected by", "after the event (s)", "conflicts",
                          "diverging records never flagged", "never delivered, reported missing"],
                         [[r["variant"], r["description"], r["detected"], r["first_detected_by"],
                           int(r["detection_lag_ms"]) / 1000 if r["detection_lag_ms"] else "", r["conflicts"],
                           r["unflagged_divergent_seqs"], r["never_delivered_but_reported_missing"]] for r in rows]))
        if rows and "final_disputed" in rows[0]:
            out.append("\nWhat the receiver holds at the end. *Disputed*: held, but in doubt after a conflict, and not counted as received.\n")
            out.append(table(["variant", "received", "disputed", "seqs with more than one signed version kept", "checkpoints kept",
                              "never delivered, reported disputed"],
                             [[r["variant"], r["final_received"], r["final_disputed"], r["versions_kept"], r["checkpoints_kept"],
                               r["never_delivered_but_disputed"]] for r in rows]))

    if "cost_checkpoint.csv" in files:
        _, rows = read(files["cost_checkpoint.csv"])
        out.append("\n## Cost: checkpoint size\n")
        out.append(table(["records in the log", "checkpoint bytes", "verifies", "time to sign the records since the previous row (s)"],
                         [[int(r["records"]), int(r["checkpoint_bytes"]), r["verifies"], int(r["build_ms_since_previous_milestone"]) / 1000] for r in rows]))

    if "cost_record.csv" in files:
        _, rows = read(files["cost_record.csv"])
        bodies = sorted({int(r["body_bytes"]) for r in rows})
        g = defaultdict(dict)
        ok = all(r["verifies"] == "true" for r in rows)
        for r in rows:
            g[(int(r["seq"]), int(r["type_bytes"]))][int(r["body_bytes"])] = int(r["overhead_bytes"])
        out.append("\n## Cost: bytes a record adds to its body\n")
        out.append(f"Record bytes minus body bytes (so the type string is included). All records verified: {ok}.\n")
        out.append(table(["seq", "type bytes"] + [f"body {b}" for b in bodies],
                         [[s, t] + [g[(s, t)].get(b) for b in bodies] for (s, t) in sorted(g)]))

    if "cost_timing.csv" in files:
        m, rows = read(files["cost_timing.csv"])
        g = defaultdict(list)
        for r in rows:
            g[(r["operation"], int(r["body_bytes"]))].append(r)
        out.append("\n## Cost: time per operation\n")
        out.append(f"{m.get('param.repeats')} repeats of {m.get('param.iterations_per_repeat')} calls each. Microseconds.\n")
        body = []
        for (op, b), rs in g.items():
            meds = [int(r["median_ns"]) / 1000 for r in rs]
            body.append([op, b, statistics.median(meds), min(meds), max(meds), max(int(r["p95_ns"]) for r in rs) / 1000,
                         statistics.mean(int(r["mean_ns"]) for r in rs) / 1000])
        out.append(table(["operation", "body bytes", "median", "lowest repeat median", "highest repeat median", "worst p95", "mean"], body))

    if "silence.csv" in files:
        m, rows = read(files["silence.csv"])
        g = defaultdict(list)
        for r in rows:
            g[(r["checkpoints"], int(r["delivery_delay_min"]))].append(r)
        order = lambda k: (k[0] == "none", int(k[0].split()[1]) if k[0] != "none" else 0, k[1])
        body = []
        for key in sorted(g, key=order):
            rs = g[key]
            det = [int(r["detection_delay_ms"]) / 60000 for r in rs if r["detected_ms"]]
            body.append([key[0], key[1], len(rs), len(det), len(rs) - len(det), min(det) if det else None,
                         statistics.median(det) if det else None, pct(det, 0.95), max(det) if det else None,
                         sum(int(r["records_lost"]) for r in rs), sum(int(r["lost_never_named"]) for r in rs)])
        out.append("\n## Silence\n")
        out.append(f"Records stop arriving at a random record and never resume; checkpoints (if any) still arrive by a separate path. "
                   f"Seeds {m.get('param.seeds')}. Detection = first gap report naming any record of the silence; minutes after the first lost record was made.\n")
        out.append(table(["checkpoints", "delay (min)", "runs", "detected", "never detected", "min", "median", "p95", "max",
                          "records lost", "lost records never named"], body))

    if "burst.csv" in files:
        m, rows = read(files["burst.csv"])
        g = defaultdict(list)
        for r in rows:
            g[(r["checkpoint_path"], int(r["records"]), int(r["outage_min"]))].append(r)
        body = []
        for (path, n, om), rs in sorted(g.items()):
            iv = lambda k: [int(r[k]) for r in rs]
            body.append([path, n, om, len(rs), statistics.mean(iv("truly_dropped")), statistics.mean(iv("reported_missing")),
                         sum(iv("missed")), sum(1 for x in iv("missed") if x), sum(iv("false_reports")), sum(1 for x in iv("false_reports") if x),
                         statistics.mean(iv("checkpoints_delivered")), sum(iv("ingest_errors")), sum(iv("conflicts"))])
        out.append("\n## Burst loss\n")
        out.append(f"One outage per run at a random time; everything made during it is lost (checkpoints only on the relay path). Seeds {m.get('param.seeds')}.\n")
        out.append(table(["checkpoints", "records", "outage (min)", "runs", "dropped (mean)", "reported (mean)", "missed (total)",
                          "runs with a miss", "false (total)", "runs with a false report", "checkpoints delivered (mean)",
                          "ingest errors", "conflicts"], body))

    if "baseline.csv" in files:
        m, rows = read(files["baseline.csv"])
        g = defaultdict(list)
        for r in rows:
            g[(r["scheme"], int(r["records"]), float(r["proof_loss"]))].append(r)
        body = []
        for (sch, n, loss), rs in sorted(g.items(), key=lambda kv: (kv[0][1], kv[0][2], kv[0][0])):
            iv = lambda k: [int(r[k]) for r in rs]
            hb = f"{min(iv('hashes_per_block_min'))}-{max(iv('hashes_per_block_max'))}" if rs[0]["hashes_per_block_min"] else ""
            body.append([sch, n, f"{loss:g}", len(rs), statistics.mean(iv("proofs_sent")), statistics.mean(iv("slow_path_bytes_sent")),
                         statistics.mean(iv("proofs_lost")), statistics.mean(iv("records_unverifiable")), max(iv("records_unverifiable")),
                         statistics.mean(iv("main_path_bytes_added")), hb])
        out.append("\n## Baseline: Chorus vs a model of RFC 5848\n")
        out.append("**RFC 5848 here is a model of its signature blocks, not a full implementation** (see baseline.csv header: SHA-256 hashes in base64, "
                   "at most 99 hashes and 2048 bytes per block, Ed25519 in place of DSA, one copy per block, no certificate blocks). "
                   f"All records arrive; only proofs are lost. Seeds {m.get('param.seeds')}.\n")
        out.append(table(["scheme", "records", "proof loss", "runs", "proofs sent", "slow-path bytes", "proofs lost (mean)",
                          "records unverifiable (mean)", "records unverifiable (max)", "bytes added to the main path", "hashes per block"], body))

    if "baseline_loss.csv" in files:
        m, rows = read(files["baseline_loss.csv"])
        g = defaultdict(list)
        for r in rows:
            g[(int(r["records"]), float(r["loss"]), r["scheme"], int(r["block_copies"]))].append(r)
        body = []
        for (n, loss, sch, copies), rs in sorted(g.items()):
            iv = lambda k: [int(r[k]) for r in rs]
            body.append([n, f"{loss:g}", sch if sch == "chorus" else f"{sch} x{copies}", len(rs), statistics.mean(iv("truly_dropped")),
                         sum(iv("missing_not_named")), sum(1 for x in iv("missing_not_named") if x), max(iv("missing_not_named")),
                         sum(iv("false_reports")), statistics.mean(iv("slow_path_bytes")), statistics.mean(iv("total_bytes")),
                         statistics.mean(iv("received_unverifiable"))])
        out.append("\n## Baseline with records and proofs lost together\n")
        out.append("**RFC 5848 here is a model of its signature blocks, not a full implementation.** Records and proofs (checkpoints or block copies) "
                   "are lost at the same rate, drawn independently; every scheme loses the same records. The model names a missing message only "
                   f"when a received block lists its hash. Bytes are as sent. Seeds {m.get('param.seeds')}.\n")
        out.append(table(["records", "loss", "scheme", "runs", "truly dropped (mean)", "missing not named (total)", "runs with any not named",
                          "missing not named (max)", "false reports (total)", "slow-path bytes (mean)", "total bytes (mean)",
                          "received but unverifiable (mean)"], body))

    text = "\n".join(out) + "\n"
    with open(os.path.join(folder, "tables.md"), "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
