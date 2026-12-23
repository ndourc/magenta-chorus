//! Baseline: a MODEL of RFC 5848 (Signed Syslog Messages) signature blocks,
//! not a full implementation, compared with Chorus on the same log.
//!
//! RFC 5848 model: each record becomes an RFC 5424 syslog message; its
//! SHA-256 hash, base64-encoded, goes into a signature block (`ssign`
//! structured data: VER, RSID, SG, SPRI, GBC, FMN, CNT, HB, SIGN). A block
//! holds up to 99 hashes and must fit in 2048 bytes; blocks are filled
//! greedily and measured as actually built and signed. A record is
//! verifiable only if the block holding its hash arrives. Not modelled:
//! certificate (payload) blocks, block redundancy, signature groups beyond
//! one, and the RFC's OpenPGP DSA signatures (Ed25519 is used for the SIGN
//! value here, from the same key as Chorus).
//!
//! Chorus: the production code. Every record is signed by itself and a
//! checkpoint goes every `checkpoint_every` records; the checkpoints are
//! the slow-path proofs.
//!
//! baseline.csv: records all arrive; only proofs are lost.
//! baseline_loss.csv: records and proofs are both lost at the same rate,
//! and the RFC model is also run with every block sent twice.

use std::collections::BTreeSet;
use std::path::Path;

use base64::Engine as _;
use magenta_chorus::{Ledger, Origin, SigningKey};
use magenta_chorus::{Checkpoint, Record, Signed};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use sha2::{Digest, Sha256};

use crate::common::{class_for, key_for, keys_of, seeds_text, CLASS_MIX, T0};
use crate::out::{opt, Csv, Meta};
use crate::row;

pub struct Params {
    pub sizes: Vec<u64>,
    pub proof_losses: Vec<f64>,
    pub seeds: Vec<u64>,
    pub checkpoint_every: u64,
    pub record_every_ms: u64,
    pub max_hashes: usize,
    pub max_block_bytes: usize,
    pub hostname: &'static str,
    pub app_name: &'static str,
    /// baseline_loss.csv: records and proofs both lost at each rate.
    pub losses_together: Vec<f64>,
    /// baseline_loss.csv: copies of each RFC signature block.
    pub block_copies: Vec<usize>,
}

/// Salt for the proof-loss draws in baseline_loss.csv, so they are
/// independent of the record-loss draws from the same seed.
const PROOF_SALT: u64 = 0x7072_6f6f_6673;

fn rfc3339_ms(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z", rem / 3600, rem % 3600 / 60, rem % 60, ms % 1000)
}

struct Block {
    bytes: usize,
    /// Index of the first message whose hash it holds (FMN - 1).
    first: usize,
    count: usize,
}

/// Fills signature blocks greedily over the messages' hashes.
fn blocks(p: &Params, key: &SigningKey, hashes: &[String], times: &[u64]) -> Vec<Block> {
    let build = |gbc: usize, fmn: usize, hs: &[String], t: u64| -> String {
        let head = format!("<110>1 {} {} {} - - ", rfc3339_ms(t), p.hostname, p.app_name);
        let sd = |sig: &str| format!("[ssign VER=\"0121\" RSID=\"1\" SG=\"0\" SPRI=\"0\" GBC=\"{gbc}\" FMN=\"{fmn}\" CNT=\"{}\" HB=\"{}\" SIGN=\"{sig}\"]", hs.len(), hs.join(" "));
        let unsigned = format!("{head}{}", sd(""));
        format!("{head}{}", sd(&sign_b64(key, unsigned.as_bytes())))
    };
    let mut out = vec![];
    let mut start = 0usize;
    while start < hashes.len() {
        let gbc = out.len() + 1;
        let mut count = 1usize;
        let mut best = build(gbc, start + 1, &hashes[start..start + 1], times[start]);
        while count < p.max_hashes && start + count < hashes.len() {
            let next = build(gbc, start + 1, &hashes[start..start + count + 1], times[start + count]);
            if next.len() > p.max_block_bytes {
                break;
            }
            best = next;
            count += 1;
        }
        out.push(Block { bytes: best.len(), first: start, count });
        start += count;
    }
    out
}

fn sign_b64(key: &SigningKey, msg: &[u8]) -> String {
    use ed25519_dalek::Signer as _;
    base64::engine::general_purpose::STANDARD.encode(key.sign(msg).to_bytes())
}

/// One log, as both schemes send it.
struct Log {
    key: SigningKey,
    origin: Origin,
    records: Vec<Signed<Record>>,
    cps: Vec<Signed<Checkpoint>>,
    /// Chorus: bytes added to the bodies on the main path.
    added: u64,
    /// RFC model: the syslog messages and their base64 SHA-256 hashes.
    msgs: Vec<String>,
    hashes: Vec<String>,
    blocks: Vec<Block>,
}

fn build(p: &Params, n: u64, seed: u64) -> Log {
    let b64 = base64::engine::general_purpose::STANDARD;
    let key = key_for(seed);
    let mut origin = Origin::new(key.clone());
    let mut records = vec![];
    let mut cps = vec![];
    let mut added = 0u64;
    let mut msgs = vec![];
    let mut hashes = vec![];
    let mut times = vec![];
    for i in 1..=n {
        let t = T0 + i * p.record_every_ms;
        let body = format!("reading {i}");
        let r = origin.append(class_for(i), "telemetry", body.clone().into_bytes(), t);
        added += (r.bytes.len() - body.len()) as u64;
        records.push(r);
        if i % p.checkpoint_every == 0 || i == n {
            cps.push(origin.checkpoint(t));
        }
        let msg = format!("<14>1 {} {} {} - - - {body}", rfc3339_ms(t), p.hostname, p.app_name);
        hashes.push(b64.encode(Sha256::digest(msg.as_bytes())));
        msgs.push(msg);
        times.push(t);
    }
    let blocks = blocks(p, &key, &hashes, &times);
    Log { key, origin, records, cps, added, msgs, hashes, blocks }
}

pub fn run(dir: &Path, meta: &Meta, p: &Params) -> std::io::Result<()> {
    let params = [
        ("label", "RFC 5848 here is a MODEL of signature blocks, not a full implementation".into()),
        ("sizes", format!("{:?}", p.sizes)),
        ("proof_losses", format!("{:?}", p.proof_losses)),
        ("seeds", seeds_text(&p.seeds)),
        ("seed_use", "StdRng::seed_from_u64(seed) draws which proofs are lost (one draw per proof, in order), separately for each scheme; the signing key comes from seed ^ KEY_SALT".into()),
        ("record_every_ms", p.record_every_ms.to_string()),
        ("class_mix", CLASS_MIX.into()),
        ("chorus", format!("production Origin/Ledger; a checkpoint every {} records and at the end; proofs = checkpoints", p.checkpoint_every)),
        ("rfc5848_model", format!(
            "message = \"<14>1 TIMESTAMP {} {} - - - reading i\"; hash = SHA-256, base64; block = \"<110>1 TIMESTAMP {} {} - - [ssign VER=\\\"0121\\\" RSID GBC FMN CNT HB SIGN]\"; at most {} hashes and {} bytes per block; SIGN = Ed25519 (the RFC uses OpenPGP DSA); one copy of each block; certificate blocks not modelled",
            p.hostname, p.app_name, p.hostname, p.app_name, p.max_hashes, p.max_block_bytes
        )),
        ("all_records_arrive", "yes: only proofs (checkpoints / signature blocks) are lost".into()),
        ("records_unverifiable", "chorus: records the ledger rejects; rfc5848_model: records whose only signature block was lost".into()),
        ("main_path_bytes_added", "chorus: sum of (record bytes - body bytes); rfc5848_model: 0 (messages are sent unchanged)".into()),
    ];
    let cols = [
        "seed", "records", "proof_loss", "scheme", "proofs_sent", "slow_path_bytes_sent", "proofs_lost", "records_unverifiable",
        "main_path_bytes_added", "hashes_per_block_min", "hashes_per_block_max", "chorus_head", "chorus_verified_to", "chorus_head_verified",
        "ingest_errors",
    ];
    let mut csv = Csv::create(dir, "baseline.csv", meta, "baseline: Chorus vs a model of RFC 5848 signature blocks", &params, &cols)?;
    for &n in &p.sizes {
        for &seed in &p.seeds {
            let Log { key, origin, records, cps, added, blocks, .. } = build(p, n, seed);
            let cp_bytes: usize = cps.iter().map(|c| c.bytes.len()).sum();
            let block_bytes: usize = blocks.iter().map(|b| b.bytes).sum();
            let (hmin, hmax) = (blocks.iter().map(|b| b.count).min().unwrap_or(0), blocks.iter().map(|b| b.count).max().unwrap_or(0));
            for &loss in &p.proof_losses {
                // Chorus.
                let mut rng = StdRng::seed_from_u64(seed);
                let mut ledger = Ledger::new(keys_of(&key));
                let mut errors = 0u64;
                for r in &records {
                    if ledger.ingest_record(&r.bytes, "records").is_err() {
                        errors += 1;
                    }
                }
                let mut lost = 0u64;
                for c in &cps {
                    if rng.gen_bool(loss) {
                        lost += 1;
                    } else if ledger.ingest_checkpoint(&c.bytes, "proofs").is_err() {
                        errors += 1;
                    }
                }
                let rep = ledger.report(&origin.id());
                csv.row(row![seed, n, loss, "chorus", cps.len(), cp_bytes, lost, n - rep.received, added, "", "", opt(rep.head), rep.verified_to, rep.head_verified, errors])?;
                // RFC 5848 model.
                let mut rng = StdRng::seed_from_u64(seed);
                let mut lost = 0u64;
                let mut unverifiable = 0u64;
                for b in &blocks {
                    if rng.gen_bool(loss) {
                        lost += 1;
                        unverifiable += b.count as u64;
                    }
                }
                csv.row(row![seed, n, loss, "rfc5848_model", blocks.len(), block_bytes, lost, unverifiable, 0, hmin, hmax, "", "", "", ""])?;
            }
        }
        eprintln!("  baseline: {n}-record logs done");
    }
    csv.finish()
}

/// Records and proofs lost together. For each run: which missing records
/// the receiver can name, which it can't, false reports, and bytes sent.
pub fn run_loss(dir: &Path, meta: &Meta, p: &Params) -> std::io::Result<()> {
    let params = [
        ("label", "RFC 5848 here is a MODEL of signature blocks, not a full implementation".into()),
        ("sizes", format!("{:?}", p.sizes)),
        ("losses", format!("{:?} (records and proofs both lost at this rate, drawn independently)", p.losses_together)),
        ("seeds", seeds_text(&p.seeds)),
        ("seed_use", "records lost: StdRng::seed_from_u64(seed), one draw per record in order, the same records for every scheme; proofs lost: StdRng::seed_from_u64(seed ^ PROOF_SALT), one draw per proof copy in order (block 1 copy 1, block 1 copy 2, ...), restarted for each scheme; signing key from seed ^ KEY_SALT".into()),
        ("record_every_ms", p.record_every_ms.to_string()),
        ("class_mix", CLASS_MIX.into()),
        ("chorus", format!("production Origin/Ledger; a checkpoint every {} records and at the end; records then checkpoints delivered to Ledger; named = GapReport::missing_seqs()", p.checkpoint_every)),
        ("rfc5848_model", format!(
            "as baseline.csv (at most {} hashes and {} bytes per block, Ed25519 for SIGN, no certificate blocks); block copies {:?}; a missing message is named only when a received block lists its hash and no received message has that hash (a lost block's GBC gap shows that hashes were lost, not which messages)",
            p.max_hashes, p.max_block_bytes, p.block_copies
        )),
        ("bytes", "sent, not received: main path = every record (chorus) or syslog message (model) as sent; slow path = every checkpoint or block copy as sent; total = main + slow".into()),
        ("received_unverifiable", "chorus: records the ledger rejected; rfc5848_model: received messages whose hash is in no received block".into()),
    ];
    let cols = [
        "seed", "records", "loss", "scheme", "block_copies", "truly_dropped", "named_missing", "missing_not_named", "false_reports",
        "proofs_sent", "proof_copies_lost", "proofs_with_no_copy_arriving", "slow_path_bytes", "main_path_bytes", "total_bytes",
        "received_unverifiable", "conflicts", "disputed", "ingest_errors",
    ];
    let mut csv = Csv::create(dir, "baseline_loss.csv", meta, "baseline: records and proofs lost together, Chorus vs a model of RFC 5848", &params, &cols)?;
    let b64 = base64::engine::general_purpose::STANDARD;
    for &n in &p.sizes {
        for &seed in &p.seeds {
            let log = build(p, n, seed);
            let chorus_main: u64 = log.records.iter().map(|r| r.bytes.len() as u64).sum();
            let chorus_slow: u64 = log.cps.iter().map(|c| c.bytes.len() as u64).sum();
            let model_main: u64 = log.msgs.iter().map(|m| m.len() as u64).sum();
            for &loss in &p.losses_together {
                let mut rng = StdRng::seed_from_u64(seed);
                let dropped: Vec<bool> = (0..n).map(|_| rng.gen_bool(loss)).collect();
                let truly: BTreeSet<u64> = (1..=n).filter(|i| dropped[(*i - 1) as usize]).collect();
                // Chorus.
                let mut prng = StdRng::seed_from_u64(seed ^ PROOF_SALT);
                let mut ledger = Ledger::new(keys_of(&log.key));
                let mut errors = 0u64;
                for (r, d) in log.records.iter().zip(&dropped) {
                    if !d && ledger.ingest_record(&r.bytes, "records").is_err() {
                        errors += 1;
                    }
                }
                let mut lost = 0u64;
                for c in &log.cps {
                    if prng.gen_bool(loss) {
                        lost += 1;
                    } else if ledger.ingest_checkpoint(&c.bytes, "proofs").is_err() {
                        errors += 1;
                    }
                }
                let rep = ledger.report(&log.origin.id());
                let named: BTreeSet<u64> = rep.missing_seqs().into_iter().collect();
                csv.row(row![
                    seed, n, loss, "chorus", 1, truly.len(), named.intersection(&truly).count(), truly.difference(&named).count(),
                    named.difference(&truly).count(), log.cps.len(), lost, lost, chorus_slow, chorus_main, chorus_main + chorus_slow, errors,
                    rep.conflicts.len(), rep.disputed_count(), errors,
                ])?;
                // RFC 5848 model, with each block sent `copies` times.
                let received: BTreeSet<String> = log.msgs.iter().zip(&dropped).filter(|(_, d)| !**d).map(|(m, _)| b64.encode(Sha256::digest(m.as_bytes()))).collect();
                for &copies in &p.block_copies {
                    let mut prng = StdRng::seed_from_u64(seed ^ PROOF_SALT);
                    let mut copies_lost = 0u64;
                    let mut none_arrived = 0u64;
                    let mut named: BTreeSet<u64> = BTreeSet::new();
                    let mut covered: BTreeSet<&str> = BTreeSet::new();
                    for b in &log.blocks {
                        let mut arrived = false;
                        for _ in 0..copies {
                            if prng.gen_bool(loss) {
                                copies_lost += 1;
                            } else {
                                arrived = true;
                            }
                        }
                        if !arrived {
                            none_arrived += 1;
                            continue;
                        }
                        for k in b.first..b.first + b.count {
                            let h = log.hashes[k].as_str();
                            covered.insert(h);
                            if !received.contains(h) {
                                named.insert(k as u64 + 1);
                            }
                        }
                    }
                    let block_bytes: u64 = log.blocks.iter().map(|b| b.bytes as u64).sum::<u64>() * copies as u64;
                    let unverifiable = received.iter().filter(|h| !covered.contains(h.as_str())).count();
                    csv.row(row![
                        seed, n, loss, "rfc5848_model", copies, truly.len(), named.intersection(&truly).count(), truly.difference(&named).count(),
                        named.difference(&truly).count(), log.blocks.len() * copies, copies_lost, none_arrived, block_bytes, model_main,
                        model_main + block_bytes, unverifiable, "", "", "",
                    ])?;
                }
            }
        }
        eprintln!("  baseline_loss: {n}-record logs done");
    }
    csv.finish()
}
