//! One device, one unreliable carrier, one receiver.
//!
//!     cargo run --example quickstart

use std::collections::HashMap;

use magenta_chorus::{key_id, Class, Ledger, Origin, SigningKey};

fn main() {
    // The device's key. In real use: SigningKey::generate(&mut OsRng), kept on disk.
    let key = SigningKey::from_bytes(&[42; 32]);
    let mut device = Origin::new(key.clone());

    // The receiver enrols the device's public key.
    let mut keys = HashMap::new();
    keys.insert(key_id(&key.verifying_key()), key.verifying_key());
    let mut hq = Ledger::new(keys);

    // The device records ten events and signs a checkpoint of its log.
    let t0 = 1_766_000_000_000; // wall clock, ms since the Unix epoch
    let records: Vec<_> = (1..=10u64)
        .map(|i| device.append(Class::Normal, "alert", format!("event {i}").into_bytes(), t0 + i * 1000))
        .collect();
    let checkpoint = device.checkpoint(t0 + 11_000);

    // A carrier delivers records out of order, twice over, and loses 4 and 7.
    for r in records.iter().rev().chain(records.iter()) {
        if r.value.seq != 4 && r.value.seq != 7 {
            hq.ingest_record(&r.bytes, "relay").unwrap();
        }
    }
    // The checkpoint arrives by another path (say, one SMS).
    hq.ingest_checkpoint(&checkpoint.bytes, "sms").unwrap();

    let report = hq.report(&device.id());
    println!("received {} of {:?}", report.received, report.head);
    for gap in &report.missing {
        println!("missing {}..={} (committed by the device: {})", gap.from, gap.to, gap.committed);
    }
    assert_eq!(report.missing_seqs(), vec![4, 7]);

    // The lost records turn up later, on a USB stick: the chain now verifies.
    hq.ingest_record(&records[3].bytes, "usb").unwrap();
    hq.ingest_record(&records[6].bytes, "usb").unwrap();
    let report = hq.report(&device.id());
    assert!(report.missing.is_empty() && report.head_verified);
    println!("all {} records held, chain verified up to the checkpoint", report.verified_to);
}
