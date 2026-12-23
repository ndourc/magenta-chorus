//! Phase 1 exit criteria (spec §6): the gap report is correct in every
//! scenario, including a hostile relay. Carriers here are in-process: they
//! drop, reorder, replay, tamper and forge, and the ledger must notice all
//! of it, and nothing else.

use std::collections::{BTreeSet, HashMap};

use magenta_chorus::{key_id, Class, Conflict, Ledger, Origin, Outcome, Record, WireError};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};

const T0: u64 = 1_766_000_000_000;

fn device(seed: u8) -> (Origin, HashMap<magenta_chorus::KeyId, VerifyingKey>) {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let mut keys = HashMap::new();
    keys.insert(key_id(&key.verifying_key()), key.verifying_key());
    (Origin::new(key), keys)
}

/// A realistic stream: mostly bulk telemetry, some alerts, a few critical.
fn class_for(i: u64) -> Class {
    match i % 50 {
        0 => Class::Critical,
        1..=9 => Class::Normal,
        _ => Class::Bulk,
    }
}

struct Stream {
    records: Vec<magenta_chorus::Signed<Record>>,
    checkpoints: Vec<magenta_chorus::Signed<magenta_chorus::Checkpoint>>,
}

fn emit(origin: &mut Origin, n: u64, every: u64) -> Stream {
    let mut s = Stream { records: vec![], checkpoints: vec![] };
    for i in 1..=n {
        let wall = T0 + i * 60_000;
        s.records.push(origin.append(class_for(i), "telemetry", format!("reading {i}").into_bytes(), wall));
        if i % every == 0 {
            s.checkpoints.push(origin.checkpoint(wall));
        }
    }
    s
}

#[test]
fn a_checkpoint_fits_in_one_sms() {
    let (mut o, _) = device(1);
    for i in 0..100_000u64 {
        o.append(class_for(i), "t", vec![], T0 + i);
    }
    let cp = o.checkpoint(T0 + 200_000);
    // One SMS carries 140 bytes of binary data.
    eprintln!("checkpoint of 100,000 records: {} bytes", cp.bytes.len());
    assert!(cp.bytes.len() <= 140, "checkpoint is {} bytes", cp.bytes.len());
    let (mut small, _) = device(11);
    for i in 0..1_000u64 {
        small.append(class_for(i), "t", vec![], T0 + i);
    }
    let cp = small.checkpoint(T0 + 2_000);
    eprintln!("checkpoint of 1,000 records: {} bytes", cp.bytes.len());
    assert!(cp.bytes.len() <= 135);
}

#[test]
fn records_arrive_in_any_order_and_any_number_of_times() {
    let (mut o, keys) = device(2);
    let s = emit(&mut o, 500, 100);
    let mut ledger = Ledger::new(keys);
    let mut all: Vec<&Vec<u8>> = s.records.iter().map(|r| &r.bytes).chain(s.records.iter().take(200).map(|r| &r.bytes)).collect();
    all.shuffle(&mut StdRng::seed_from_u64(7));
    let mut dupes = 0;
    for b in all {
        if ledger.ingest_record(b, "lan").unwrap() == Outcome::Duplicate {
            dupes += 1;
        }
    }
    ledger.ingest_checkpoint(&s.checkpoints.last().unwrap().bytes, "lan").unwrap();
    let r = ledger.report(&o.id());
    assert_eq!(dupes, 200);
    assert_eq!((r.received, r.head, r.verified_to, r.head_verified), (500, Some(500), 500, true));
    assert!(r.missing.is_empty() && r.conflicts.is_empty());
}

/// Scenario 5: the site node drops 10% of upstream records at random,
/// replays old bundles and reorders everything. Checkpoints also reach HQ
/// by SMS, which the site node doesn't carry.
#[test]
fn a_hostile_relay_cant_hide_what_it_dropped() {
    let (mut o, keys) = device(3);
    let s = emit(&mut o, 3000, 100);
    let mut rng = StdRng::seed_from_u64(42);
    let mut ledger = Ledger::new(keys);

    let mut dropped = BTreeSet::new();
    let mut relayed = vec![];
    for r in &s.records {
        if rng.gen_bool(0.10) {
            dropped.insert(r.value.seq);
        } else {
            relayed.push(r);
        }
    }
    // Replays of old bundles: 5% sent again.
    let replays: Vec<_> = relayed.iter().filter(|_| rng.gen_bool(0.05)).copied().collect();
    relayed.extend(replays);
    relayed.shuffle(&mut rng);
    // The relay also drops every checkpoint it carries.
    for r in &relayed {
        let out = ledger.ingest_record(&r.bytes, "site-node").unwrap();
        assert!(matches!(out, Outcome::New | Outcome::Duplicate));
    }
    // Before any checkpoint, HQ still sees the gaps between what it holds,
    // but can't know about records after the last one it got.
    let before = ledger.report(&o.id());
    assert!(before.head.is_none());

    // The latest checkpoint arrives by SMS.
    ledger.ingest_checkpoint(&s.checkpoints.last().unwrap().bytes, "sms").unwrap();
    let r = ledger.report(&o.id());
    assert_eq!(r.head, Some(3000));
    assert_eq!(r.committed_via.as_deref(), Some("sms"));
    assert_eq!(r.missing_seqs().into_iter().collect::<BTreeSet<_>>(), dropped, "every drop, and nothing else");
    assert!(r.missing.iter().all(|g| g.committed));
    // It knows how many of each class are missing.
    let mut by_class = [0u64; 3];
    for s in &dropped {
        by_class[class_for(*s) as usize] += 1;
    }
    assert_eq!(r.missing_by_class, Some(by_class));
    assert!(!r.head_verified);
    // A gap's "since" is when the record before it was made.
    let g = r.missing.iter().find(|g| g.from > 1).unwrap();
    assert_eq!(g.since.unwrap().ms, T0 + (g.from - 1) * 60_000);

    // The missing records come later, by courier: the chain then verifies
    // all the way up to the checkpoint.
    for r in s.records.iter().filter(|r| dropped.contains(&r.value.seq)) {
        assert_eq!(ledger.ingest_record(&r.bytes, "usb").unwrap(), Outcome::New);
    }
    let r = ledger.report(&o.id());
    assert!(r.missing.is_empty() && r.head_verified && r.conflicts.is_empty());
    assert_eq!(r.verified_to, 3000);
}

#[test]
fn dropping_the_tail_shows_once_a_checkpoint_covers_it() {
    let (mut o, keys) = device(4);
    let s = emit(&mut o, 1000, 1000);
    let mut ledger = Ledger::new(keys);
    for r in &s.records[..950] {
        ledger.ingest_record(&r.bytes, "wan").unwrap();
    }
    let r = ledger.report(&o.id());
    assert!(r.missing.is_empty(), "without a checkpoint the tail can't be known");
    ledger.ingest_checkpoint(&s.checkpoints[0].bytes, "satellite").unwrap();
    let r = ledger.report(&o.id());
    assert_eq!(r.missing.len(), 1);
    assert_eq!((r.missing[0].from, r.missing[0].to, r.missing[0].committed), (951, 1000, true));
    assert_eq!(r.verified_to, 950);
}

#[test]
fn altered_and_forged_records_are_rejected_and_counted_per_carrier() {
    let (mut o, keys) = device(5);
    let s = emit(&mut o, 10, 10);
    let mut ledger = Ledger::new(keys);

    // A changed byte anywhere breaks the signature or the encoding.
    let mut changed = s.records[3].bytes.clone();
    let n = changed.len();
    changed[n - 70] ^= 0x01;
    assert!(ledger.ingest_record(&changed, "relay-a").is_err());

    // A record signed by some other key, claiming to be this origin.
    let thief = SigningKey::from_bytes(&[99; 32]);
    let forged = Record { origin: o.id(), seq: 4, prev: Some(s.records[2].hash), hlc: s.records[3].value.hlc, class: Class::Critical, typ: "alert".into(), body: b"all clear".to_vec() }.sign(&thief);
    assert_eq!(ledger.ingest_record(&forged.bytes, "relay-a"), Err(WireError::BadSignature));

    // A record from an origin nobody enrolled.
    let (mut stranger, _) = device(6);
    let r = stranger.append(Class::Critical, "alert", vec![], T0);
    assert_eq!(ledger.ingest_record(&r.bytes, "relay-b"), Err(WireError::UnknownKey));

    // A forged checkpoint claiming the log ends earlier.
    let fake_cp = magenta_chorus::Checkpoint { origin: o.id(), seq_head: 5, hash_head: s.records[4].hash, hlc: s.records[9].value.hlc, counts: [0, 5, 0] }.sign(&thief);
    assert!(ledger.ingest_checkpoint(&fake_cp.bytes, "relay-a").is_err());

    assert_eq!(ledger.rejected().get("relay-a"), Some(&3));
    assert_eq!(ledger.rejected().get("relay-b"), Some(&1));
    // None of it got in.
    assert_eq!(ledger.report(&o.id()).received, 0);
}

#[test]
fn an_origin_signing_two_histories_is_caught() {
    // The device's state was restored from an old backup, so it reuses
    // sequence numbers with different records.
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut keys = HashMap::new();
    keys.insert(key_id(&key.verifying_key()), key.verifying_key());
    let mut o = Origin::new(key.clone());
    for i in 1..=5 {
        o.append(Class::Normal, "t", vec![i], T0 + i as u64);
    }
    let saved = o.state().clone();
    let a6 = o.append(Class::Normal, "t", b"first".to_vec(), T0 + 6);
    let a7 = o.append(Class::Normal, "t", b"first".to_vec(), T0 + 7);
    let cp_a = o.checkpoint(T0 + 8);
    let mut o2 = Origin::resume(key, saved);
    let b6 = o2.append(Class::Normal, "t", b"second".to_vec(), T0 + 100);
    let cp_b = o2.checkpoint(T0 + 101);

    let mut ledger = Ledger::new(keys);
    ledger.ingest_record(&a6.bytes, "lan").unwrap();
    ledger.ingest_record(&a7.bytes, "lan").unwrap();
    assert_eq!(ledger.ingest_record(&b6.bytes, "lan").unwrap(), Outcome::Conflict);
    ledger.ingest_checkpoint(&cp_a.bytes, "sms").unwrap();
    assert_eq!(ledger.ingest_checkpoint(&cp_b.bytes, "sms").unwrap(), Outcome::Conflict);
    let r = ledger.report(&o.id());
    assert!(r.conflicts.iter().any(|c| matches!(c, Conflict::SameSeq { seq: 6, .. })));
    assert!(r.conflicts.iter().any(|c| matches!(c, Conflict::RolledBack { from_seq: 7, to_seq: 6 })));
}

#[test]
fn a_record_that_doesnt_link_is_kept_as_evidence_not_received() {
    let (mut o, keys) = device(8);
    let s = emit(&mut o, 3, 3);
    // Same origin key, a record 3 that points at the wrong record 2.
    let key = SigningKey::from_bytes(&[8; 32]);
    let bad3 = Record { origin: o.id(), seq: 3, prev: Some([0xAB; 32]), hlc: s.records[2].value.hlc, class: Class::Bulk, typ: "t".into(), body: vec![] }.sign(&key);
    let mut ledger = Ledger::new(keys);
    ledger.ingest_record(&s.records[1].bytes, "lan").unwrap();
    assert_eq!(ledger.ingest_record(&bad3.bytes, "lan").unwrap(), Outcome::Conflict);
    // The real record 3 is a second signed version of 3: both are kept,
    // and neither counts as received while the conflict stands.
    assert_eq!(ledger.ingest_record(&s.records[2].bytes, "lan").unwrap(), Outcome::Conflict);
    let r = ledger.report(&o.id());
    assert!(matches!(r.conflicts[0], Conflict::BrokenLink { seq: 3, .. }));
    assert!(matches!(r.conflicts[1], Conflict::SameSeq { seq: 3, .. }));
    assert_eq!(ledger.versions(&o.id(), 3), vec![bad3.hash, s.records[2].hash]);
    assert_eq!(r.disputed_seqs(), vec![2, 3]);
    assert_eq!(r.received, 0);
}

/// Scenario 4: no network at all; a USB export every 48 hours. Old exports
/// imported again are harmless.
#[test]
fn a_courier_with_overlapping_exports() {
    let (mut o, keys) = device(9);
    let s = emit(&mut o, 2880, 60); // two days of one record a minute
    let mut ledger = Ledger::new(keys);
    let export = |upto: usize| -> Vec<Vec<u8>> { s.records[..upto].iter().map(|r| r.bytes.clone()).collect() };
    for b in export(1440) {
        ledger.ingest_record(&b, "usb").unwrap();
    }
    ledger.ingest_checkpoint(&s.checkpoints[23].bytes, "usb").unwrap();
    // The next export includes everything again.
    let mut new = 0;
    for b in export(2880) {
        if ledger.ingest_record(&b, "usb").unwrap() == Outcome::New {
            new += 1;
        }
    }
    ledger.ingest_checkpoint(&s.checkpoints.last().unwrap().bytes, "usb").unwrap();
    assert_eq!(ledger.ingest_checkpoint(&s.checkpoints[23].bytes, "usb").unwrap(), Outcome::Stale);
    let r = ledger.report(&o.id());
    assert_eq!(new, 1440);
    assert!(r.head_verified && r.missing.is_empty());
    assert_eq!(ledger.held(&o.id()), vec![1..=2880]);
}

#[test]
fn held_ranges_are_what_a_peer_asks_against() {
    let (mut o, keys) = device(10);
    let s = emit(&mut o, 20, 20);
    let mut ledger = Ledger::new(keys);
    for i in [1usize, 2, 3, 7, 8, 15] {
        ledger.ingest_record(&s.records[i - 1].bytes, "lan").unwrap();
    }
    assert_eq!(ledger.held(&o.id()), vec![1..=3, 7..=8, 15..=15]);
    ledger.ingest_checkpoint(&s.checkpoints[0].bytes, "sms").unwrap();
    let r = ledger.report(&o.id());
    assert_eq!(r.missing.iter().map(|g| (g.from, g.to)).collect::<Vec<_>>(), vec![(4, 6), (9, 14), (16, 20)]);
}
