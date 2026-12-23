# R3 and R7: why restored records 6 and 7 clear the gap

Status: analysis and proposal. **No production code has been changed.**
Evidence: `eval/results/2026-12-23T03-08-37Z/fork_steps.csv` (commit 3697dcd), variants R3, R7, R9, R10 and C8–C11.

## What happens

The device writes records 1–8 and signs checkpoint `original@8`, which commits to the hash of original #8. It is then restored from a backup taken after record 5 and writes new records 6, 7 and 8 (call them 6′, 7′, 8′) with the same key.

In R3 the receiver holds 1–5 and `original@8`; the original records 6–8 never arrived. Then the restored records come in:

| Step | Item | Outcome | Missing afterwards |
|---|---|---|---|
| 6 | checkpoint original@8 | new | 6, 7, 8 |
| 7 | restored #6 (6′) | **new** | 7, 8 |
| 8 | restored #7 (7′) | **new** | 8 |
| 9 | restored #8 (8′) | conflict: checkpoint-mismatch@8 | 8 |
| 10 | checkpoint restored@8 | conflict: checkpoints-disagree@8 | 8 |

The fork is detected at step 9. But 6′ and 7′ were accepted, and the gap report now shows only #8 missing, as if 6 and 7 had been received. They were not: the checkpoint committed to the original 6 and 7. R7 is the same, with the checkpoint arriving first.

R9 and R10 show the consequence. When the device's real records 6–8 arrive later, all three are refused:

| Step | Item | Outcome |
|---|---|---|
| 11 | original #6 | conflict: same-seq@6 (6′ is held) |
| 12 | original #7 | conflict: same-seq@7 (7′ is held) |
| 13 | original #8 | conflict: broken-link@8 (its `prev` isn't the hash of the held 7′) |

Original #8 is the exact record the checkpoint committed to, and it is turned away. The receiver keeps the wrong branch, and #8 stays "missing" for good.

## Why

Three rules in `src/ledger.rs` combine:

1. **A checkpoint is checked only against the record at its own head.** In `judge_record` (line 166–167) the held checkpoint is compared with an incoming record only when `head == seq`. A checkpoint's `hash_head` commits to every earlier record through the `prev` links, but the ledger never follows that chain down. It can't until the head record is held, because it doesn't know the hash of original #7 without original #8. So 6′ and 7′ are judged only against their neighbours: 6′'s `prev` matches the held #5 (line 156), and 7′'s matches 6′. Both look valid.
2. **Acceptance is final.** A record that is `New` is inserted (line 291) and never reconsidered. When 8′ conflicts with the checkpoint, nothing goes back to 7′, even though 8′ is validly signed, contradicts the checkpoint, and its `prev` is exactly the hash of the held 7′. That is proof 7′ (and through it 6′) is on the branch the checkpoint did not commit to.
3. **The gap report counts held records, not records proven to be on the committed chain.** `missing` is "not held", and `verified_to` (line 225) is "1..=n held and linked to each other", not "linked to the checkpoint". Only `head_verified` (line 335) is false, and it says nothing about which records are in doubt.

When the original records arrive later, rule 1 works against them. Original #6 and #7 collide with the held 6′ and 7′ (`SameSeq`), and original #8 fails the neighbour check against 7′ (`BrokenLink`) before the checkpoint rule is ever reached. A held record that no checkpoint vouches for outranks one that the checkpoint does.

The same family of rules explains C8–C10. The ledger keeps one checkpoint per origin (line 68). A checkpoint with a higher head replaces the held one without comparing them (`judge_checkpoint`, line 175–180, only rejects equal or lower heads), so B@10 silently replaces A@8. A's records 4–8 then fill in under B@10 without conflict (C9), or B's 4–10 verify cleanly and A@8 is simply forgotten (C10). Only C11, with both branches' records, raises conflicts.

## Proposed fix (not implemented)

The principle: **evidence signed into a checkpoint outranks records that nothing has yet tied to a checkpoint.**

1. **Track anchoring.** Mark a held record *anchored* when it is on the chain that runs down from a held checkpoint's `hash_head`: the head record matches `hash_head`, and each record below matches the `prev` of the anchored record above it. Records inside a checkpoint's range that are held but not anchored are *provisional*. Anchoring is extended whenever a record arrives that links an anchored record to a provisional run.
2. **Report provisional records separately.** Add to `GapReport` the stretches of provisional records, for example `unanchored: Vec<Range>`, next to `missing`. A committed gap then counts as closed only when its records are anchored. In R3 the report would read: missing 8; received but not tied to the checkpoint: 1–7; conflict at 8. That is the truth: the receiver cannot yet prove which of 1–7 belong to the committed log. In the normal case the head record arrives, everything anchors, and nothing changes for the operator.
3. **Let checkpoint evidence displace provisional records.** If an incoming record matches the checkpoint at its head, or links to an anchored record above it, accept it even when a provisional record holds its sequence number or breaks its link. Move the displaced record into the conflict evidence instead of rejecting the anchored one. In R9 this accepts original #8 (it matches `hash_head`), then original #7 and #6 as they anchor, and keeps 6′ and 7′ only as proof of the fork.
4. **Name the branch in the conflict.** When a record contradicts the checkpoint (`CheckpointMismatch`), record which held record its `prev` points to (in R3, 7′). The conflict then says which held records sit on the other branch, not only that one exists.
5. **Keep more than one checkpoint per origin.** At least keep each checkpoint until the records between it and the next one are anchored, and check a new, higher checkpoint against the older one once the records between them arrive. This closes C8–C10, where A@8 is discarded unchecked.

Where it has to change:

- `judge_record`, `judge_checkpoint` and `gaps` in `src/ledger.rs`, plus `Neighbours`, which would need to say whether each neighbour is anchored.
- Magenta's database-backed receiver, `crates/backend/src/routes/chorus.rs`, calls the same functions (lines 24, 170, 176), so it would need the anchored flag stored per record. It changes with the library, as intended, but it is a migration.
- New regression tests: R3, R7, R9, R10 and C8–C10 from this benchmark, each asserting the corrected outcome.

A longer-term alternative is to have checkpoints commit to a Merkle root of all record hashes (a tamper-evident log in the style of Crosby and Wallach, cited in SPEC.md). With inclusion proofs, any single record can be anchored without waiting for the chain to fill in. That changes the wire format, so it belongs in version 2, not in a fix.

## What was built (2026-12-23, commit 2df4c21)

Henry chose a stricter rule than point 3 above: no version wins at all, not even the one a checkpoint matches. What `Ledger` does now (SPEC.md §3.11):

- **Every valid checkpoint is kept**, stale ones included, and each is compared with the record at its head whenever that record arrives. Rollbacks are caught whichever of the two checkpoints arrives first. This closes C10. C8 and C9 stay undetected: nothing in them proves a fork.
- **Every signed version of a record is kept** (`Ledger::versions`), conflicting ones included. `Outcome::Conflict` now means "kept as evidence", not "kept out".
- **Disputed records.** Once an origin has a conflict, every record held above the last confirmed checkpoint below the lowest conflict is disputed (`GapReport::disputed`). A checkpoint is confirmed when records 1 to its head are held and link, version by version, to its hash. Disputed records are not counted in `received`, `verified_to` or `missing_by_class`.

Results (run 2026-12-23T07-59-43Z, `changes.md` lists every changed row): R3, R7, R9 and R10 end with 1–8 disputed, nothing received, and both checkpoints at 8 kept. R9 and R10 also keep both signed versions of 6, 7 and 8. The dispute reaches back to record 1 because no confirmed checkpoint lies below 6. With a checkpoint at 5 (tests/forks.rs) only 6–8 are disputed.

Not done: points 1, 3 and 4 (anchoring, displacement, naming the branch), and the Merkle root. Magenta's backend (`crates/backend/src/routes/chorus.rs`) still applies the 0.1.0 rules. It is pinned to dc871cc, so nothing changes there until the pin is moved. Moving it needs the same rules in the database (all versions, all checkpoints, disputed ranges), which means a migration.
