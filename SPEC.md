# Magenta Chorus: Design Spec

Version 0.1 · December 2026
Status: phase 1 (signed logs, checkpoints, loss accounting) is implemented in this repository. Everything else is a proposal.
Author: Henry Ndou

---

## 0. Summary

Chorus is a design for systems that must keep working, and keep an honest record, when the network is **denied, degraded, intermittent or limited** (DDIL). It came out of building Magenta, an endpoint management platform whose devices sit at remote sites, in branches with poor links, and in the field. But nothing in it is specific to endpoint management: any set of devices that produce events and report them over unreliable, untrusted paths can use it.

Message size is rarely the real problem. The real problems are acting without the server, never losing data, sending the right thing first over whatever link exists, and trusting nothing on the path.

This spec defines six building blocks:

1. **Three autonomous tiers:** device, site node, HQ.
2. **Signed append-only logs, synced by set reconciliation:** send only what the other side is missing.
3. **Conclusions first:** priority classes, edge summaries and link budgets.
4. **Self-verifying permissions:** signed capabilities a device checks without the server.
5. **Clock-independent ordering:** hybrid logical clocks and hash chains.
6. **Untrusted carriers and provable gaps:** sealed bundles over any path, and verifiable loss accounting.

No single block is new. What Chorus adds is the combination, and in particular **verifiable loss accounting**: HQ can prove exactly what it has received from each device, exactly what is missing and since when, and that nobody in between silently dropped anything.

---

## 1. Design lessons

| Common assumption | Reality | Design consequence |
|---|---|---|
| Message size is the bottleneck | Waste dominates: duplicates, raw data, round trips that drop halfway | Sync only differences, summarise at the edge, make transfers resumable |
| The network is up or down | Slow, lossy, expensive, brief windows, or a person with a USB stick | Treat every link as a budgeted, unreliable carrier |
| The server is always the authority | It may be unreachable for days | Authority travels with the data (signed capabilities) |
| Clocks can be trusted | Offline machines drift, and wall-clock freshness checks fail them | Order by hybrid logical clocks and hash chains |
| One trusted path | Relays, branch servers, couriers, USB sticks | End-to-end signing and encryption; every hop untrusted |

---

## 2. Requirements

### 2.1 Functional
- **R1. Local autonomy:** a site cut off from HQ keeps monitoring, alerting locally, enforcing policy and executing pre-approved or locally approved actions.
- **R2. No silent loss:** every event a device records either reaches HQ eventually, or HQ can prove it is missing (and since when).
- **R3. Priority:** critical signals reach a human over the best available channel, ahead of everything else.
- **R4. Any carrier:** LAN, WAN, mobile data, satellite, SMS for small critical messages, and offline media (USB) carried by a person.
- **R5. Self-verifying authority:** a device can verify that an action was properly approved without contacting any server.
- **R6. Bounded offline risk:** the time window in which a revoked permission could still be used offline is explicit and configurable.

### 2.2 Security
- **S1.** Every record is signed by its origin (device or person). Nothing unsigned is acted on.
- **S2.** Every bundle in transit is encrypted to its recipient. Carriers can't read or alter it.
- **S3.** Omission by any carrier or relay is detectable at HQ.
- **S4.** Replay of old commands or approvals is rejected, offline included.
- **S5.** A compromised site node can't forge device events or approvals. It can only delay or drop them, and drops are detectable (S3).
- **S6.** All parts run in user mode. No kernel components.

### 2.3 Non-goals (for v1)
- Real-time interactive sessions (such as remote desktop) over DDIL links. They need a usable link; they degrade gracefully, never silently.
- Radio integration (HF, tactical radios) and any formal accreditation.
- Peer-to-peer sync between devices at the same site (devices sync with their site node only).

---

## 3. Architecture

### 3.1 Tiers

```
 [Device agent] --LAN--> [Site node] ==any link==> [HQ server]
        |                    |   \                     ^
        |                    |    \--SMS gateway------>| (critical only)
        |                    |     \--USB export------>| (carried by a person)
   local outbox         local authority,          full picture,
   (e.g. SQLite)        summaries, budgets        evidence, policy
```

- **Device:** an agent that records events into its own signed log, executes allowlisted actions, verifies capabilities, and keeps working offline (store-and-forward).
- **Site node:** a small Linux box or VM at each site. It:
  - stores all device logs for the site;
  - runs local alert rules and notifies on-site staff (local network, SMS);
  - holds policies and capability verification keys;
  - computes summaries and decides what to send upstream, by priority and budget;
  - is untrusted for integrity: it can't forge device records.
- **HQ server:** the full picture, policy authoring, approvals, evidence exports, and gap reports.

### 3.2 Data model: signed append-only logs

Each **origin** (a device, a site node, or a person's approval key) has one append-only log.

Each record:

| Field | Purpose |
|---|---|
| `origin` | Key ID of the signer |
| `seq` | Strictly increasing sequence number per origin, starting at 1 (no gaps allowed at the origin) |
| `prev` | BLAKE3 hash of the previous record (absent for `seq` 1) |
| `hlc` | Hybrid logical clock timestamp |
| `class` | Priority: `critical`, `normal`, `bulk` |
| `type` | Event type (alert, telemetry, action result, approval, policy…) |
| `body` | Payload (opaque bytes; CBOR recommended) |
| `sig` | Ed25519 signature over all of the above (COSE_Sign1) |

Properties:
- **Tamper-evident:** changing or removing any record breaks the chain.
- **Content-addressed:** a record is identified by its hash, so duplicates are free to detect and ignore.
- **Order-independent sync:** records can arrive in any order, through any path. The receiver verifies the signature, then slots each record into place by `seq`.

An origin must persist its log state (sequence number, head hash, class counts, clock) **before** it hands a record to any carrier. An origin that loses its state and starts again reuses sequence numbers; receivers report that as a conflict (§3.11), never resolve it silently.

### 3.3 Checkpoints (the heart of loss accounting)

Every origin periodically emits a **checkpoint**: a tiny signed statement of its current log head.

```
checkpoint = Sign(origin_key, { origin, seq_head, hash_head, hlc, count_by_class })
```

- It fits in a single SMS: the implementation's checkpoint is 135 bytes for a log of 1,000 records and at most 140 bytes at 100,000 (§3.10). Past a few hundred thousand records it grows by a byte or two (142 bytes at 1,000,000, measured by chorus-eval), still inside a 160-character text SMS but over 140 bytes of binary.
- It is sent with **critical** priority over the cheapest available path, separately from the records themselves.
- When HQ holds a checkpoint `(seq_head = n, hash_head = h)` for an origin, it knows:
  - exactly which sequence numbers it has and which it's missing (the **gap set**);
  - that those missing records exist and are signed by the origin (the origin committed to them in the hash chain);
  - how many of each class are missing;
  - when it last heard from the origin, even if no records have arrived.
- Once the missing records arrive, HQ verifies that they hash up to `h`. If any relay altered or dropped them, the chain doesn't match.

This gives **verifiable loss accounting**: a gap report that says "Device 17: events 4,201–4,388 missing since 03:12 HLC, committed by the device's checkpoint at 03:40, carried by SMS". Nobody, including the site node, can make a gap disappear or invent events.

### 3.4 Sync: set reconciliation

When two nodes connect (device and site node, or site node and HQ), they reconcile instead of re-sending:

1. For each origin, compare sequence ranges and checkpoints. Missing ranges are known immediately.
2. For sets without simple sequence structure (e.g. policy documents, indicator lists), use **range-based set reconciliation** (Meyer, 2023): recursively compare fingerprints of key ranges, and send only differing items.
3. Transfers are chunked and resumable. An interrupted transfer continues from the last confirmed record.
4. Within each session, send by priority: critical first, then normal, then bulk.

Candidates to evaluate (Rust): iroh (verified transfers, set reconciliation), a small custom implementation over an existing outbox, or NATS JetStream leaf nodes for store-and-forward between site and HQ. Decision by measurement (§6, phase 3).

### 3.5 Priority classes and link budgets

| Class | Examples | Channels | Typical size |
|---|---|---|---|
| **Critical** | Checkpoints, "device compromised", ransomware sign, site dark, revocations | Any working link, including SMS and satellite short messages | ≤ 160 bytes per message |
| **Normal** | Alerts, action requests and results, summaries, approvals | WAN, mobile, satellite | KB |
| **Bulk** | Raw telemetry, logs, inventories, evidence bundles | When the link is cheap or idle; USB export | MB |

- **Edge summaries:** the site node collapses repeats ("Disk warning on 3 devices, ×200") and sends summaries as normal-class records. Raw records follow as bulk, or stay at the site until requested.
- **Link budgets:** per link, the operator sets a cap (e.g. 50 MB a day over satellite, 20 SMS a day). The scheduler fills the budget by priority and reports what's waiting.

### 3.6 Self-verifying permissions (capabilities)

An approval for an action is a **capability**: a signed, self-contained statement that the device can verify alone.

```
capability = {
  action, parameters_hash,
  scope: { org, device_ids or group, max_devices },
  approvers: [sig_1, sig_2, …]  (meets the org's quorum policy),
  not_before, not_after (HLC),
  nonce, issuer_seq
}
```

- The device checks: signatures valid, quorum met, approver keys not revoked (as far as it knows), within time bounds, nonce unused, scope includes this device, blast-radius cap respected.
- **Offline revocation:** capabilities are short-lived (for example 4 hours for remote-access sessions, 24 hours for routine actions). Revocations are critical-class records and propagate first. The **maximum offline risk window** (R6) equals the capability lifetime plus the revocation propagation delay, and operators can see it per site.
- **Local approval at a cut-off site:** a site can be configured with local approvers whose keys are valid only for that site and a restricted action list. Their approvals are recorded and synced to HQ later.

### 3.7 Time

- Every record carries a **hybrid logical clock** (Kulkarni et al., 2014): physical time plus a logical counter. It never goes backwards on one origin, even when the machine's clock does. Ordering never depends on wall-clock time alone.
- A receiver refuses remote timestamps too far ahead of its own clock (24 hours by default), so one machine with a wild clock can't drag every other clock into the future.
- Any freshness window used for live online requests (for example ±5 minutes) applies only to those requests. Synced records are validated by signature, chain and HLC, not by wall-clock freshness.
- When a link is up, HQ can anchor log heads with an RFC 3161 timestamp (or a transparency log, RFC 9162 style). That bounds when a record existed.

### 3.8 Carriers and sealing

- Every bundle (a batch of records for a recipient) is **signed by its sender and encrypted to its recipient** with HPKE (RFC 9180) inside COSE.
- Carriers are interchangeable: TCP/QUIC, HTTPS, SMS (critical only), satellite messaging, or **USB export/import** (a sealed file a person can carry; importing verifies everything and ignores duplicates).
- Ideas borrowed from the Bundle Protocol v7 (RFC 9171) and BPSec (RFC 9172): bundles with lifetimes, and custody transfer (a carrier confirms when it has taken responsibility for a bundle).

### 3.9 Encoding

- **CBOR** (RFC 8949) for all records, **COSE** (RFC 9052) for signatures and encryption.
- **zstd** with a dictionary trained on representative telemetry for bulk bundles.
- **No custom serialization format.** Size gains come from reconciliation, summaries and compression, not from inventing an encoding.

### 3.10 Wire format, version 1 (implemented)

Records and checkpoints are untagged **COSE_Sign1** structures (RFC 9052). The protected header carries only `alg: EdDSA` (−8); the signature is Ed25519 over the standard `Sig_structure` with empty external AAD. The payload is embedded and is a CBOR array.

**Identifiers**

- **Key ID** (`origin`): the first 8 bytes of BLAKE3 of the 32-byte Ed25519 public key.
- **Record ID**: BLAKE3 of the record's complete COSE_Sign1 bytes, as received. A duplicate is the same 32 bytes. `prev` and `hash_head` are record IDs.
- **HLC**: one unsigned integer, 48 bits of milliseconds since the Unix epoch followed by a 16-bit counter (`ms << 16 | counter`).

**Payloads**

The first element combines version and kind: `2 × version + kind`, where kind is 0 for a record and 1 for a checkpoint. In version 1 a record starts with `2` and a checkpoint with `3`.

```
record     = [2, origin, seq, prev, hlc, class, type, body]
checkpoint = [3, origin, hash_head, hlc, [critical, normal, bulk]]
```

| Field | CBOR type | Rule |
|---|---|---|
| `origin` | bstr, 8 bytes | Key ID of the signer; must match the key that verifies the signature |
| `seq` | uint | ≥ 1 |
| `prev` | bstr (32) or null | null exactly when `seq` = 1 |
| `hlc` | uint | Packed HLC |
| `class` | uint | 0 critical, 1 normal, 2 bulk |
| `type` | tstr | At most 64 bytes |
| `body` | bstr | Opaque to Chorus |
| `hash_head` | bstr, 32 bytes | ID of record `seq_head`; all zeros when the log is empty |
| counts | array of 3 uint | Records 1..=`seq_head` in each class |

A checkpoint does not carry `seq_head`: it is the sum of the three class counts. Receivers refuse items larger than 1 MiB before decoding.

### 3.11 Receiver rules (implemented)

A receiver keeps, per origin, every signed version of every record it holds (by `seq`), every valid checkpoint and how it arrived, and any conflicts. Every incoming item is first verified: COSE structure, algorithm, a known key for the claimed origin, the signature, and the field rules above. Items that fail are rejected and counted against the carrier that brought them. They never enter the ledger.

A verified record is then judged against its neighbours. A record that is not a duplicate is always kept, conflict or not:

| Situation | Outcome |
|---|---|
| Same record already held at this `seq` | Duplicate (ignored) |
| A different record held at this `seq` | Conflict: two histories signed by one origin |
| No version of record `seq − 1` matches `prev` | Conflict: broken link |
| No version of record `seq + 1` has this record as its `prev` | Conflict: broken link |
| Any held checkpoint has its head at this `seq` with a different hash | Conflict: checkpoint mismatch |
| Otherwise | New |

A verified checkpoint is judged against every checkpoint held. A checkpoint that is not a duplicate is always kept, so one with a lower head is still compared with its record when that record arrives:

| Situation | Outcome |
|---|---|
| A held checkpoint has the same head and a different hash | Conflict: checkpoints disagree |
| A held checkpoint has a higher head and an earlier HLC, or a lower head and a later HLC | Conflict: the origin's log rolled back |
| No version of the record at its head matches its hash | Conflict: checkpoint mismatch |
| Its head is lower than the highest held | Stale (kept) |
| Same head, same hash as a held one | Duplicate |
| Otherwise | New |

Conflicts are kept, never resolved silently: each one is evidence that an origin's key misbehaved or that its state was lost and reused.

Once an origin has a conflict, the records held after the fork are **disputed**. A disputed record is held, with all its signed versions, but is not counted as received, and the chain is verified only up to the fork. Neither version wins by arriving first.

Every conflict names two hashes for one sequence number (for a broken link, the two candidates for `seq − 1`; for a rollback, the hash at the lower head on each checkpoint's chain). The receiver walks both chains down through the versions it holds until they meet: hash chaining makes everything below the meeting point identical, so the fork is right above it. If either chain reaches a record that isn't held first, the fork can't be told, and the dispute reaches back to the last **confirmed** checkpoint below the conflict, or to record 1 if there is none. A checkpoint is confirmed when records 1 to its head are held and link, version by version, to its hash. A conflict's lowest point, used for that fallback, is its `seq`; for a broken link, `seq − 1`; for a rollback, the lower head + 1. With several conflicts, the dispute starts at the lowest fork.

**Gap report.** From the held records and the newest checkpoint the receiver reports: the stretches of missing records, each marked *committed* when it lies within the checkpoint (those records provably exist); for each gap, the HLC of the last record before it ("missing since"); the missing records per class; `verified_to`, the highest `n` such that records 1..=n are all held and so form one valid chain; whether the chain is verified up to the checkpoint's head; when the origin was last heard from; and the conflicts. Without a checkpoint, a receiver can see gaps between the records it holds but can't know about records after the last one it received.

---

## 4. Threat model (summary)

| Adversary | Can | Cannot (by design) |
|---|---|---|
| Network attacker / jammer | Deny, delay, drop | Read, alter or forge bundles; hide that something was dropped (checkpoints) |
| Malicious carrier (courier, USB, relay) | Delay, drop, replay old bundles | Alter, forge or read; replays are ignored (seq/nonce) |
| Compromised site node | Delay or drop upstream data; refuse to relay | Forge device records or approvals; hide gaps from HQ if any checkpoint reaches HQ by another path |
| Compromised single approver | Sign approvals within their scope | Meet a quorum alone; act beyond the capability's scope or lifetime |
| Compromised device | Lie about its own state from now on | Rewrite its earlier, already-checkpointed history |

Residual risks, stated openly: a site that is fully denied (no path at all, including SMS and USB) can't report until a path exists; a revoked approver can act within the offline risk window; a compromised device can lie going forward.

---

## 5. Test harness and targets

### 5.1 Harness
- A lab of VMs: 1 HQ, 2 site nodes, 20–50 simulated devices emitting realistic event streams.
- Network emulation with Linux `tc netem` (and/or Toxiproxy): outages, packet loss, latency and bandwidth caps.
- Scenarios:
  1. **Branch DSL:** 2 Mbit/s, 1% loss, two 30-min outages a day.
  2. **Satellite:** 256 kbit/s, 600 ms latency, 3% loss, budget 50 MB/day.
  3. **Remote site:** offline 72 hours, then a 15-minute window, plus SMS throughout.
  4. **Courier:** no network at all; USB export carried every 48 hours.
  5. **Hostile relay:** the site node drops 10% of upstream records at random and replays old bundles.

Scenarios 4 and 5 are covered in-process by this repository's tests (`tests/phase1.rs`).

### 5.2 Targets (to be confirmed by measurement)

| Metric | Target |
|---|---|
| Critical alert to a human, all scenarios with SMS available | ≤ 2 minutes |
| Silent loss | Zero. Every gap appears in the gap report |
| Hostile relay drops detected at HQ | 100% of drops, once any checkpoint arrives |
| Bytes upstream per device per day (scenario 2) | Measured baseline, then ≥ 5× reduction vs. naive forwarding |
| Resume after an interrupted transfer | No record sent twice beyond the last unconfirmed chunk |
| Actions possible at a cut-off site | All pre-approved and locally approved actions; nothing else |
| Offline risk window | Shown per site; default ≤ 4 hours for remote access |

Every design choice must move one of these numbers. If it doesn't, drop it.

---

## 6. Roadmap

| Phase | Work | Exit criteria | Status |
|---|---|---|---|
| **0. Harness** | Build the lab and scenarios; measure a naive baseline | Baseline numbers for every metric | Not started |
| **1. Logs and checkpoints** | Per-origin signed hash-chained logs; checkpoints; gap report | Gap report correct in all scenarios, including the hostile relay | **Done** (this crate) |
| **2. Site node** | Local storage, local alert rules, local notifications, policy cache | A cut-off site keeps alerting locally for 72 hours | Not started |
| **3. Reconciliation sync** | Sequence-range sync plus range-based reconciliation for sets; resumable chunks; library evaluation (iroh vs. custom vs. NATS leaf nodes) | Byte and resume targets met | Not started |
| **4. Priority and channels** | Classes, edge summaries, link budgets, SMS gateway for critical, USB export/import | Critical-alert target met; courier scenario works | Not started |
| **5. Capabilities** | Self-verifying approvals, local site approvers, revocation propagation, offline risk window | Replay and revocation tests pass; window displayed | Not started |

---

## 7. Open questions

1. iroh, NATS leaf nodes, or a custom sync layer? Decide by measurement in phase 3.
2. The SMS path: an Android gateway at the site, a GSM modem, or both? And how is the SMS channel itself authenticated (signed checkpoints solve integrity, not delivery)?
3. How long should a site node keep raw bulk data before discarding it, and how is a discard recorded so it doesn't look like loss?
4. Local approvers at cut-off sites: which actions should ever be allowed without HQ?
5. Key management for site nodes and couriers: rotation, loss, and recovery while offline.

## References

- Kleppmann, Wiggins, van Hardenberg, McGranaghan. *Local-first software: You own your data, in spite of the cloud.* Onward! 2019.
- Meyer. *Range-Based Set Reconciliation.* arXiv:2212.13567, 2023.
- Eppstein, Goodrich, Uyeda, Varghese. *What's the Difference? Efficient Set Reconciliation without Prior Context.* SIGCOMM 2011.
- Fall. *A Delay-Tolerant Network Architecture for Challenged Internets.* SIGCOMM 2003.
- Kulkarni, Demirbas, Madappa, Avva, Leone. *Logical Physical Clocks.* OPODIS 2014.
- Crosby, Wallach. *Efficient Data Structures for Tamper-Evident Logging.* USENIX Security 2009.
- Birgisson, Politz, Erlingsson, Taly, Vrable, Lentczner. *Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud.* NDSS 2014.
- RFC 9171 (Bundle Protocol v7), RFC 9172 (BPSec), RFC 9180 (HPKE), RFC 8949 (CBOR), RFC 9052 (COSE), RFC 3161 (Time-Stamp Protocol), RFC 9162 (Certificate Transparency 2.0).
