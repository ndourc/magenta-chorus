//! Test helper: makes signed Magenta Chorus records and checkpoints for end-to-end
//! tests in other languages. Reads commands on stdin, one per line, and
//! writes one line of output per command (hex bytes unless noted).
//!
//!   key                                  -> public key
//!   rec <class> <type> <path> <sha256> <len> <wall_ms>  -> record
//!   cp <wall_ms>                         -> checkpoint
//!   save | restore                       -> "ok" (restore rewinds the log,
//!                                           as a restored backup would)
use std::io::{BufRead, Write};

use magenta_chorus::{Class, Origin};
use ed25519_dalek::SigningKey;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn main() {
    let seed: [u8; 32] = std::env::args()
        .nth(1)
        .map(|s| (0..32).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap())
        .unwrap_or([7; 32]);
    let key = SigningKey::from_bytes(&seed);
    let mut origin = Origin::new(key.clone());
    let mut saved = origin.state().clone();
    let out = std::io::stdout();
    let mut out = out.lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let w: Vec<&str> = line.split_whitespace().collect();
        let reply = match w.as_slice() {
            ["key"] => hex(&key.verifying_key().to_bytes()),
            ["rec", class, typ, path, sha, len, ms] => {
                let class = match *class {
                    "0" => Class::Critical,
                    "1" => Class::Normal,
                    _ => Class::Bulk,
                };
                let body = format!(r#"{{"path":"{path}","sha256":"{sha}","len":{len}}}"#).into_bytes();
                hex(&origin.append(class, typ, body, ms.parse().unwrap()).bytes)
            }
            ["cp", ms] => hex(&origin.checkpoint(ms.parse().unwrap()).bytes),
            ["save"] => {
                saved = origin.state().clone();
                "ok".into()
            }
            ["restore"] => {
                origin = Origin::resume(key.clone(), saved.clone());
                "ok".into()
            }
            _ => "?".into(),
        };
        writeln!(out, "{reply}").unwrap();
    }
}
