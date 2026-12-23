//! One key signing two histories, with checkpoints arriving in any order.
//!
//! Clone: a log is copied and both copies keep signing (eval variants
//! C8-C11). Restore: a device goes back to a backup and reuses sequence
//! numbers (eval variants R3, R7, R9, R10). The receiver must keep every
//! checkpoint until it can check it, and must never let whichever version
//! arrived first win without saying so.

use std::collections::HashMap;

use magenta_chorus::{key_id, Class, Conflict, Hash, KeyId, Ledger, Origin, SigningKey, VerifyingKey};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::SeedableRng;

const T0: u64 = 1_766_000_000_000;
const MIN: u64 = 60_000;

#[derive(Clone, Debug)]
struct Item {
    label: String,
    cp: bool,
    bytes: Vec<u8>,
    hash: Hash,
}

fn keys(key: &SigningKey) -> HashMap<KeyId, VerifyingKey> {
    HashMap::from([(key_id(&key.verifying_key()), key.verifying_key())])
}

fn rec(o: &mut Origin, branch: &str, i: u64, t: u64) -> Item {
    let r = o.append(Class::Normal, "event", format!("{branch} {i}").into_bytes(), T0 + t);
    Item { label: format!("{branch}#{i}"), cp: false, bytes: r.bytes, hash: r.hash }
}

fn cp(o: &mut Origin, branch: &str, t: u64) -> Item {
    let c = o.checkpoint(T0 + t);
    Item { label: format!("{branch}@{}", c.value.seq_head), cp: true, bytes: c.bytes, hash: c.hash }
}

fn deliver(key: &SigningKey, order: &[Item]) -> Ledger<HashMap<KeyId, VerifyingKey>> {
    let mut l = Ledger::new(keys(key));
    for it in order {
        let r = if it.cp { l.ingest_checkpoint(&it.bytes, "carrier") } else { l.ingest_record(&it.bytes, "carrier") };
        r.unwrap_or_else(|e| panic!("{} rejected: {e}", it.label));
    }
    l
}

fn labels(order: &[Item]) -> String {
    order.iter().map(|i| i.label.as_str()).collect::<Vec<_>>().join(", ")
}

/// Every ordering of `items`, by Heap's algorithm.
fn permutations(items: &[Item]) -> Vec<Vec<Item>> {
    let mut a = items.to_vec();
    let n = a.len();
    let mut c = vec![0usize; n];
    let mut out = vec![a.clone()];
    let mut i = 0;
    while i < n {
        if c[i] < i {
            if i % 2 == 0 { a.swap(0, i) } else { a.swap(c[i], i) }
            out.push(a.clone());
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    out
}

/// The eval's clone, C8-C11: records 1-3 common; A writes 4-8 and
/// checkpoints at 8; B, a copy taken after 3, writes 4-10 and checkpoints
/// at 10.
struct Clone {
    key: SigningKey,
    common: Vec<Item>,
    a: Vec<Item>,
    a_cp: Item,
    b: Vec<Item>,
    b_cp: Item,
}

fn clone_after(common_n: u64, a_n: u64, b_n: u64) -> Clone {
    let key = SigningKey::from_bytes(&[21; 32]);
    let mut a = Origin::new(key.clone());
    let common: Vec<Item> = (1..=common_n).map(|i| rec(&mut a, "common", i, i * MIN)).collect();
    let saved = a.state().clone();
    let a_recs: Vec<Item> = (common_n + 1..=a_n).map(|i| rec(&mut a, "A", i, i * MIN)).collect();
    let a_cp = cp(&mut a, "A", a_n * MIN + 45_000);
    let mut b = Origin::resume(key.clone(), saved);
    let b_recs: Vec<Item> = (common_n + 1..=b_n).map(|i| rec(&mut b, "B", i, i * MIN + 30_000)).collect();
    let b_cp = cp(&mut b, "B", (b_n + 1) * MIN);
    Clone { key, common, a: a_recs, a_cp, b: b_recs, b_cp }
}

fn cat(parts: &[&[Item]]) -> Vec<Item> {
    parts.iter().flat_map(|p| p.iter().cloned()).collect()
}

fn mismatch_at(l: &Ledger<HashMap<KeyId, VerifyingKey>>, id: &KeyId, seq: u64) -> bool {
    l.report(id).conflicts.iter().any(|c| matches!(c, Conflict::CheckpointMismatch { seq: s, .. } if *s == seq))
}

#[test]
fn c10_the_left_behind_checkpoint_is_still_checked() {
    let c = clone_after(3, 8, 10);
    let id = key_id(&c.key.verifying_key());
    // Exactly the eval's C10: common, A@8, B@10, then B's records 4-10.
    let l = deliver(&c.key, &cat(&[&c.common, &[c.a_cp.clone(), c.b_cp.clone()], &c.b]));
    assert!(mismatch_at(&l, &id, 8), "A@8 never compared with B#8: {:?}", l.report(&id).conflicts);
}

#[test]
fn c10_in_every_arrival_order() {
    // A smaller clone of the same shape, so every order can be tried:
    // record 1 common, A writes 2 and checkpoints at 2, B writes 2-3 and
    // checkpoints at 3. Five items, 120 orders.
    let c = clone_after(1, 2, 3);
    let id = key_id(&c.key.verifying_key());
    let items = cat(&[&c.common, &[c.a_cp.clone(), c.b_cp.clone()], &c.b]);
    let all = permutations(&items);
    assert_eq!(all.len(), 120);
    for order in &all {
        assert!(mismatch_at(&deliver(&c.key, order), &id, 2), "undetected: {}", labels(order));
    }
    // The full C10 (twelve items): seeded shuffles, the reverse order, and
    // the checkpoints last.
    let c = clone_after(3, 8, 10);
    let id = key_id(&c.key.verifying_key());
    let items = cat(&[&c.common, &[c.a_cp.clone(), c.b_cp.clone()], &c.b]);
    let mut orders = vec![items.iter().rev().cloned().collect::<Vec<_>>(), cat(&[&c.common, &c.b, &[c.b_cp.clone(), c.a_cp.clone()]])];
    let mut rng = StdRng::seed_from_u64(10);
    for _ in 0..100 {
        let mut o = items.clone();
        o.shuffle(&mut rng);
        orders.push(o);
    }
    for order in &orders {
        assert!(mismatch_at(&deliver(&c.key, order), &id, 8), "undetected: {}", labels(order));
    }
}

#[test]
fn c8_and_c9_stay_undetected_in_every_arrival_order() {
    // Nothing here proves a fork: two checkpoints at different heads, and
    // at most records of the branch that agrees with the lower one.
    let small = clone_after(1, 2, 3);
    let c8 = cat(&[&small.common, &[small.a_cp.clone(), small.b_cp.clone()]]);
    let c9 = cat(&[&c8, &small.a]);
    let full = clone_after(3, 8, 10);
    let f8 = cat(&[&full.common, &[full.a_cp.clone(), full.b_cp.clone()]]);
    let f9 = cat(&[&f8, &full.a]);
    let mut rng = StdRng::seed_from_u64(9);
    let mut shuffles = vec![];
    for _ in 0..100 {
        let mut o = f9.clone();
        o.shuffle(&mut rng);
        shuffles.push(o);
    }
    for (key, orders) in [(&small.key, permutations(&c8)), (&small.key, permutations(&c9)), (&full.key, permutations(&f8)), (&full.key, shuffles)] {
        let id = key_id(&key.verifying_key());
        for order in &orders {
            let r = deliver(key, order).report(&id);
            assert!(r.conflicts.is_empty(), "flagged {:?}: {}", r.conflicts, labels(order));
        }
    }
}

/// The eval's restore: records 1-5, a backup, the original 6-8 and a
/// checkpoint at 8; then the device is restored from the backup and writes
/// 6-8 again, with its own checkpoint at 8. `cp5`: the origin also
/// checkpointed at 5, just before the backup.
struct Restore {
    key: SigningKey,
    common: Vec<Item>,
    cp5: Item,
    orig: Vec<Item>,
    orig_cp: Item,
    restored: Vec<Item>,
    restored_cp: Item,
}

fn restore() -> Restore {
    let key = SigningKey::from_bytes(&[31; 32]);
    let mut o = Origin::new(key.clone());
    let common: Vec<Item> = (1..=5).map(|i| rec(&mut o, "common", i, i * MIN)).collect();
    let cp5 = cp(&mut o, "common", 5 * MIN + 30_000);
    let backup = o.state().clone();
    let orig: Vec<Item> = (6..=8).map(|i| rec(&mut o, "original", i, i * MIN)).collect();
    let orig_cp = cp(&mut o, "original", 8 * MIN + 45_000);
    let mut r = Origin::resume(key.clone(), backup);
    let restored: Vec<Item> = (6..=8).map(|i| rec(&mut r, "restored", i, (i + 5) * MIN)).collect();
    let restored_cp = cp(&mut r, "restored", 13 * MIN + 45_000);
    Restore { key, common, cp5, orig, orig_cp, restored, restored_cp }
}

#[test]
fn r3_r7_r9_r10_restored_records_are_disputed_not_received() {
    let r = restore();
    let id = key_id(&r.key.verifying_key());
    let r3 = cat(&[&r.common, std::slice::from_ref(&r.orig_cp), &r.restored, std::slice::from_ref(&r.restored_cp)]);
    let r7 = cat(&[std::slice::from_ref(&r.orig_cp), &r.common, &r.restored, std::slice::from_ref(&r.restored_cp)]);
    let r9 = cat(&[&r3, &r.orig]);
    let r10 = cat(&[&r7, &r.orig]);
    for (name, order, late) in [("R3", &r3, false), ("R7", &r7, false), ("R9", &r9, true), ("R10", &r10, true)] {
        let l = deliver(&r.key, order);
        let rep = l.report(&id);
        if late {
            // Both versions of 6 link to the same 5: the fork is proven to
            // be at 6, so only 6-8 are in doubt.
            assert_eq!(rep.disputed_seqs(), vec![6, 7, 8], "{name}");
            assert_eq!((rep.received, rep.verified_to, rep.head_verified), (5, 5, false), "{name}");
        } else {
            // The original 6-8 never arrive, so where the histories part
            // can't be told, and no confirmed checkpoint lies below the
            // conflict: everything held is in doubt.
            assert_eq!(rep.disputed_seqs(), (1..=8).collect::<Vec<_>>(), "{name}");
            assert_eq!((rep.received, rep.verified_to, rep.head_verified), (0, 0, false), "{name}");
        }
        assert!(rep.missing.is_empty(), "{name}: held, so not missing");
        assert!(rep.conflicts.iter().any(|c| matches!(c, Conflict::CheckpointsDisagree { seq: 8, .. })), "{name}: {:?}", rep.conflicts);
        // Both signed checkpoints at 8 are kept.
        assert_eq!(l.checkpoints(&id).iter().filter(|c| c.seq_head == 8).count(), 2, "{name}");
        // Both signed versions of 6-8 are kept once both have arrived.
        for (k, s) in (6..=8u64).enumerate() {
            let mut want = vec![r.restored[k].hash];
            if late {
                want.push(r.orig[k].hash);
            }
            assert_eq!(l.versions(&id, s), want, "{name} seq {s}");
        }
    }
}

#[test]
fn without_a_visible_fork_the_dispute_stops_at_the_last_confirmed_checkpoint() {
    // As R3 (the fork can't be seen), but the checkpoint at 5 also arrives:
    // 1-5 are confirmed by it, so only 6-8 are disputed.
    let r = restore();
    let id = key_id(&r.key.verifying_key());
    let order = cat(&[&r.common, std::slice::from_ref(&r.cp5), std::slice::from_ref(&r.orig_cp), &r.restored, std::slice::from_ref(&r.restored_cp)]);
    let rep = deliver(&r.key, &order).report(&id);
    assert_eq!(rep.disputed_seqs(), vec![6, 7, 8]);
    assert_eq!((rep.received, rep.verified_to, rep.head_verified), (5, 5, false));
}

#[test]
fn the_first_arrival_never_wins_whatever_the_order() {
    // Every item of R9 plus the checkpoint at 5, in 100 orders: the same
    // records disputed, the same versions and checkpoints kept.
    let r = restore();
    let id = key_id(&r.key.verifying_key());
    for with_cp5 in [false, true] {
        let mut items = cat(&[&r.common, std::slice::from_ref(&r.orig_cp), &r.restored, std::slice::from_ref(&r.restored_cp), &r.orig]);
        if with_cp5 {
            items.push(r.cp5.clone());
        }
        let summary = |l: &Ledger<HashMap<KeyId, VerifyingKey>>| {
            let rep = l.report(&id);
            let versions: Vec<usize> = (1..=8).map(|s| l.versions(&id, s).len()).collect();
            (rep.disputed_seqs(), rep.received, rep.verified_to, rep.head_verified, versions, l.checkpoints(&id).len(), rep.conflicts.is_empty())
        };
        let want = summary(&deliver(&r.key, &items));
        assert_eq!(want.0, vec![6, 7, 8]);
        let mut rng = StdRng::seed_from_u64(42);
        for _ in 0..100 {
            let mut o = items.clone();
            o.shuffle(&mut rng);
            assert_eq!(summary(&deliver(&r.key, &o)), want, "{}", labels(&o));
        }
    }
}

#[test]
fn a_clone_is_disputed_from_the_fork_on() {
    // Both copies' records arrive (C11): every version of 4 links to the
    // same 3, so 1-3 stay received and 4-10 are disputed. Before B's or A's
    // records arrive, the fork can't be seen and everything is disputed.
    let c = clone_after(3, 8, 10);
    let id = key_id(&c.key.verifying_key());
    let r = deliver(&c.key, &cat(&[&c.common, &[c.a_cp.clone(), c.b_cp.clone()], &c.b])).report(&id);
    assert_eq!(r.disputed_seqs(), (1..=10).collect::<Vec<_>>(), "C10: A's records never arrive");
    let r = deliver(&c.key, &cat(&[&c.common, &[c.a_cp.clone(), c.b_cp.clone()], &c.a, &c.b])).report(&id);
    assert_eq!(r.disputed_seqs(), (4..=10).collect::<Vec<_>>());
    assert_eq!((r.received, r.verified_to), (3, 3));
}

#[test]
fn agree_to_walks_both_chains_down_to_where_they_meet() {
    let c = clone_after(3, 8, 10);
    let l = deliver(&c.key, &cat(&[&c.common, &c.a, &c.b]));
    let id = key_id(&c.key.verifying_key());
    let versions = |s: u64| l.versions(&id, s);
    // Look a version's prev up by opening it again from the item list.
    let all: Vec<&Item> = c.common.iter().chain(&c.a).chain(&c.b).collect();
    let prev_of = |_s: u64, h: Hash| -> Option<Option<Hash>> {
        let it = all.iter().find(|i| i.hash == h)?;
        Some(magenta_chorus::open_record(&it.bytes, &keys(&c.key)).ok()?.value.prev)
    };
    let (a8, b8) = (c.a[4].hash, c.b[4].hash);
    assert_eq!(versions(8).len(), 2);
    assert_eq!(magenta_chorus::agree_to(8, a8, b8, prev_of), Some(3));
    assert_eq!(magenta_chorus::agree_to(8, a8, a8, prev_of), Some(8));
    // A chain that runs into a record nobody holds: can't tell.
    assert_eq!(magenta_chorus::agree_to(8, a8, [9; 32], prev_of), None);
}
