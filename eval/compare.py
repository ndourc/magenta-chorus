"""List every row that changed between two chorus-eval result folders.

    python eval/compare.py OLD_DIR NEW_DIR

Rows are matched by each file's key columns. Only columns present in both
files are compared; columns added or removed are listed once per file.
Timings are left out (they differ on every run): cost_timing.csv and
run.csv entirely, and cost_checkpoint.csv's build time. Writes
NEW_DIR/changes.md and prints it.
"""

import csv
import os
import sys

KEYS = {
    "drops.csv": ["seed", "records", "loss", "checkpoint_path"],
    "burst.csv": ["seed", "records", "outage_min", "checkpoint_path"],
    "detection.csv": ["seed", "checkpoint_interval_min", "delivery_delay_min", "seq"],
    "silence.csv": ["seed", "checkpoints", "delivery_delay_min"],
    "fork_steps.csv": ["scenario", "variant", "step"],
    "fork_summary.csv": ["scenario", "variant"],
    "cost_checkpoint.csv": ["records"],
    "cost_record.csv": ["seq", "body_bytes", "type_bytes"],
    "baseline.csv": ["seed", "records", "proof_loss", "scheme"],
    "baseline_loss.csv": ["seed", "records", "loss", "scheme", "block_copies"],
}
TIMING_FILES = {"cost_timing.csv", "run.csv"}
TIMING_COLUMNS = {"build_ms_since_previous_milestone"}


def read(path):
    with open(path, encoding="utf-8") as f:
        lines = [l for l in f if not l.startswith("#")]
    reader = csv.DictReader(lines)
    rows = list(reader)
    return list(reader.fieldnames or []), rows


def main(old, new):
    out = [f"# Changed rows\n", f"Old: `{old}`  \nNew: `{new}`\n",
           "Timings are not compared (cost_timing.csv, run.csv, and the build time in cost_checkpoint.csv).\n"]
    names = sorted(set(os.listdir(old)) | set(os.listdir(new)))
    summary = []
    for name in [n for n in names if n.endswith(".csv")]:
        if name in TIMING_FILES:
            continue
        if name not in KEYS:
            summary.append([name, "no key columns defined; not compared"])
            continue
        in_old, in_new = os.path.exists(os.path.join(old, name)), os.path.exists(os.path.join(new, name))
        if not in_old or not in_new:
            summary.append([name, "only in the new run" if in_new else "only in the old run"])
            continue
        ocols, orows = read(os.path.join(old, name))
        ncols, nrows = read(os.path.join(new, name))
        key = KEYS[name]
        common = [c for c in ncols if c in ocols and c not in key and c not in TIMING_COLUMNS]
        added = [c for c in ncols if c not in ocols]
        removed = [c for c in ocols if c not in ncols]
        om = {tuple(r[k] for k in key): r for r in orows}
        nm = {tuple(r[k] for k in key): r for r in nrows}
        changed, gone, new_rows = [], [k for k in om if k not in nm], [k for k in nm if k not in om]
        for k, nr in nm.items():
            orow = om.get(k)
            if orow is None:
                continue
            diffs = [(c, orow[c], nr[c]) for c in common if orow[c] != nr[c]]
            if diffs:
                changed.append((k, diffs))
        note = f"{len(changed)} of {len(nm)} rows changed"
        if new_rows:
            note += f", {len(new_rows)} new"
        if gone:
            note += f", {len(gone)} gone"
        if added:
            note += f"; columns added: {', '.join(added)}"
        if removed:
            note += f"; columns removed: {', '.join(removed)}"
        summary.append([name, note])
        if changed or new_rows or gone:
            out.append(f"\n## {name}\n")
            out.append(f"Key: {', '.join(key)}. Each line: the row's key, then column: old → new.\n")
            for k, diffs in changed:
                out.append(f"- **{' / '.join(k)}**: " + "; ".join(f"{c}: `{a}` → `{b}`" for c, a, b in diffs))
            for k in new_rows:
                out.append(f"- **{' / '.join(k)}**: new row")
            for k in gone:
                out.append(f"- **{' / '.join(k)}**: row gone")
    out.insert(3, "\n| file | result |\n|---|---|\n" + "\n".join(f"| {a} | {b} |" for a, b in summary) + "\n")
    text = "\n".join(out) + "\n"
    with open(os.path.join(new, "changes.md"), "w", encoding="utf-8") as f:
        f.write(text)
    sys.stdout.reconfigure(encoding="utf-8")
    print(text)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
