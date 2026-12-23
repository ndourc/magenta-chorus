//! Records and checkpoints on the wire (spec §3.2, §3.3, §3.9).
//!
//! Both are COSE_Sign1 (RFC 9052) with EdDSA (Ed25519), carrying a CBOR
//! (RFC 8949) array. No custom serialization: a record is
//!
//! ```text
//! [2, origin, seq, prev, hlc, class, type, body]
//! ```
//!
//! and a checkpoint is
//!
//! ```text
//! [3, origin, hash_head, hlc, [critical, normal, bulk]]
//! ```
//!
//! The first number is version 1 and the kind together (2 × version +
//! kind). A checkpoint's head is the sum of its class counts, so it isn't
//! sent twice. `hlc` is the packed clock (48 bits of milliseconds, 16 of
//! counter). With these, a checkpoint of a log of 100,000 records is at
//! most 140 bytes up to 100,000 records: one SMS (142 at 1,000,000). `origin` is an 8-byte key ID (the first 8 bytes of BLAKE3 of the public
//! key), `prev` and `hash_head` are BLAKE3 hashes of whole signed records,
//! and `prev` is null only for seq 1. A record's identity is the BLAKE3
//! hash of its COSE bytes, so a duplicate is the same 32 bytes.

use std::collections::HashMap;

use ciborium::Value;
use coset::{iana, CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder, RegisteredLabelWithPrivate};
use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::hlc::Hlc;

pub const VERSION: u64 = 1;
const KIND_RECORD: u64 = 2 * VERSION;
const KIND_CHECKPOINT: u64 = 2 * VERSION + 1;
/// Caps on what a receiver will even try to decode.
pub const MAX_RECORD_BYTES: usize = 1 << 20;
pub const MAX_TYPE_LEN: usize = 64;

pub type KeyId = [u8; 8];
pub type Hash = [u8; 32];

pub fn key_id(key: &VerifyingKey) -> KeyId {
    let h = blake3::hash(key.as_bytes());
    h.as_bytes()[..8].try_into().expect("8 bytes")
}

pub fn hash(bytes: &[u8]) -> Hash {
    *blake3::hash(bytes).as_bytes()
}

/// Priority (spec §3.5). Also the order a session sends in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Class {
    Critical = 0,
    Normal = 1,
    Bulk = 2,
}

impl Class {
    pub const ALL: [Class; 3] = [Class::Critical, Class::Normal, Class::Bulk];

    fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Critical),
            1 => Some(Self::Normal),
            2 => Some(Self::Bulk),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("too large")]
    TooLarge,
    #[error("not COSE_Sign1")]
    NotCose,
    #[error("not EdDSA")]
    WrongAlgorithm,
    #[error("malformed: {0}")]
    Malformed(&'static str),
    #[error("signed by a key this receiver doesn't know")]
    UnknownKey,
    #[error("the signature doesn't verify")]
    BadSignature,
    #[error("the signing key doesn't match the origin it claims")]
    WrongKey,
}

/// Who may sign as which origin.
pub trait Keys {
    fn key(&self, origin: &KeyId) -> Option<VerifyingKey>;
}

impl Keys for HashMap<KeyId, VerifyingKey> {
    fn key(&self, origin: &KeyId) -> Option<VerifyingKey> {
        self.get(origin).copied()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub origin: KeyId,
    pub seq: u64,
    pub prev: Option<Hash>,
    pub hlc: Hlc,
    pub class: Class,
    pub typ: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub origin: KeyId,
    pub seq_head: u64,
    pub hash_head: Hash,
    pub hlc: Hlc,
    /// How many of records 1..=seq_head are in each class.
    pub counts: [u64; 3],
}

/// A record or checkpoint as received: its bytes and their hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed<T> {
    pub value: T,
    pub bytes: Vec<u8>,
    pub hash: Hash,
}

fn sign(key: &SigningKey, payload: Vec<u8>) -> Vec<u8> {
    let protected = HeaderBuilder::new().algorithm(iana::Algorithm::EdDSA).build();
    CoseSign1Builder::new()
        .protected(protected)
        .payload(payload)
        .create_signature(b"", |tbs| key.sign(tbs).to_bytes().to_vec())
        .build()
        .to_vec()
        .expect("COSE_Sign1 encodes")
}

fn cbor(v: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).expect("CBOR encodes");
    out
}


impl Record {
    fn payload(&self) -> Vec<u8> {
        cbor(&Value::Array(vec![
            Value::Integer(KIND_RECORD.into()),
            Value::Bytes(self.origin.to_vec()),
            Value::Integer(self.seq.into()),
            self.prev.map(|p| Value::Bytes(p.to_vec())).unwrap_or(Value::Null),
            Value::Integer(self.hlc.pack().into()),
            Value::Integer((self.class as u64).into()),
            Value::Text(self.typ.clone()),
            Value::Bytes(self.body.clone()),
        ]))
    }

    pub fn sign(self, key: &SigningKey) -> Signed<Record> {
        let bytes = sign(key, self.payload());
        Signed { hash: hash(&bytes), value: self, bytes }
    }
}

impl Checkpoint {
    fn payload(&self) -> Vec<u8> {
        cbor(&Value::Array(vec![
            Value::Integer(KIND_CHECKPOINT.into()),
            Value::Bytes(self.origin.to_vec()),
            Value::Bytes(self.hash_head.to_vec()),
            Value::Integer(self.hlc.pack().into()),
            Value::Array(self.counts.iter().map(|n| Value::Integer((*n).into())).collect()),
        ]))
    }

    pub fn sign(self, key: &SigningKey) -> Signed<Checkpoint> {
        let bytes = sign(key, self.payload());
        Signed { hash: hash(&bytes), value: self, bytes }
    }
}

// ---- Decoding and verifying

fn uint(v: &Value, what: &'static str) -> Result<u64, WireError> {
    match v {
        Value::Integer(i) => u64::try_from(*i).map_err(|_| WireError::Malformed(what)),
        _ => Err(WireError::Malformed(what)),
    }
}

fn bytes_n<const N: usize>(v: &Value, what: &'static str) -> Result<[u8; N], WireError> {
    match v {
        Value::Bytes(b) => b.as_slice().try_into().map_err(|_| WireError::Malformed(what)),
        _ => Err(WireError::Malformed(what)),
    }
}

fn hlc_from(v: &Value) -> Result<Hlc, WireError> {
    Ok(Hlc::unpack(uint(v, "hlc")?))
}

/// Checks the COSE envelope and signature; returns the payload's fields.
fn open(bytes: &[u8], kind: u64, keys: &dyn Keys) -> Result<Vec<Value>, WireError> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(WireError::TooLarge);
    }
    let cose = CoseSign1::from_slice(bytes).map_err(|_| WireError::NotCose)?;
    if cose.protected.header.alg != Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::EdDSA)) {
        return Err(WireError::WrongAlgorithm);
    }
    let payload = cose.payload.as_deref().ok_or(WireError::Malformed("no payload"))?;
    let fields = match ciborium::de::from_reader::<Value, _>(payload).map_err(|_| WireError::Malformed("payload"))? {
        Value::Array(a) => a,
        _ => return Err(WireError::Malformed("payload")),
    };
    if fields.len() < 2 || uint(&fields[0], "version and kind")? != kind {
        return Err(WireError::Malformed("version or kind"));
    }
    let origin: KeyId = bytes_n(&fields[1], "origin")?;
    let key = keys.key(&origin).ok_or(WireError::UnknownKey)?;
    if key_id(&key) != origin {
        return Err(WireError::WrongKey);
    }
    cose.verify_signature(b"", |sig, tbs| {
        let sig = Signature::from_slice(sig).map_err(|_| ())?;
        key.verify(tbs, &sig).map_err(|_| ())
    })
    .map_err(|_| WireError::BadSignature)?;
    Ok(fields)
}

pub fn open_record(bytes: &[u8], keys: &dyn Keys) -> Result<Signed<Record>, WireError> {
    let f = open(bytes, KIND_RECORD, keys)?;
    if f.len() != 8 {
        return Err(WireError::Malformed("record fields"));
    }
    let seq = uint(&f[2], "seq")?;
    let prev = match &f[3] {
        Value::Null => None,
        v => Some(bytes_n::<32>(v, "prev")?),
    };
    if seq == 0 || (seq == 1) != prev.is_none() {
        return Err(WireError::Malformed("seq and prev"));
    }
    let typ = match &f[6] {
        Value::Text(t) if t.len() <= MAX_TYPE_LEN => t.clone(),
        _ => return Err(WireError::Malformed("type")),
    };
    let body = match &f[7] {
        Value::Bytes(b) => b.clone(),
        _ => return Err(WireError::Malformed("body")),
    };
    let value = Record {
        origin: bytes_n(&f[1], "origin")?,
        seq,
        prev,
        hlc: hlc_from(&f[4])?,
        class: Class::from_u64(uint(&f[5], "class")?).ok_or(WireError::Malformed("class"))?,
        typ,
        body,
    };
    Ok(Signed { value, hash: hash(bytes), bytes: bytes.to_vec() })
}

pub fn open_checkpoint(bytes: &[u8], keys: &dyn Keys) -> Result<Signed<Checkpoint>, WireError> {
    let f = open(bytes, KIND_CHECKPOINT, keys)?;
    if f.len() != 5 {
        return Err(WireError::Malformed("checkpoint fields"));
    }
    let counts = match &f[4] {
        Value::Array(a) if a.len() == 3 => [uint(&a[0], "counts")?, uint(&a[1], "counts")?, uint(&a[2], "counts")?],
        _ => return Err(WireError::Malformed("counts")),
    };
    let seq_head = counts.iter().try_fold(0u64, |a, n| a.checked_add(*n)).ok_or(WireError::Malformed("counts"))?;
    let value = Checkpoint { origin: bytes_n(&f[1], "origin")?, seq_head, hash_head: bytes_n(&f[2], "hash_head")?, hlc: hlc_from(&f[3])?, counts };
    Ok(Signed { value, hash: hash(bytes), bytes: bytes.to_vec() })
}
