//! Hybrid logical clocks (Kulkarni et al., OPODIS 2014), spec §3.7.
//!
//! A timestamp is wall-clock milliseconds plus a counter. It never goes
//! backwards on one origin, even when the PC's clock does, and a receiver
//! that has seen a later timestamp moves past it. Ordering never depends on
//! wall-clock time alone.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Hlc {
    /// Milliseconds since the Unix epoch, as the clock's best physical estimate.
    pub ms: u64,
    /// Orders events within the same millisecond, or while the wall clock
    /// lags. When it would overflow, the clock moves on a millisecond.
    pub c: u16,
}

impl Hlc {
    /// The usual packed form: 48 bits of milliseconds, 16 of counter.
    pub fn pack(self) -> u64 {
        (self.ms << 16) | self.c as u64
    }

    pub fn unpack(v: u64) -> Self {
        Self { ms: v >> 16, c: (v & 0xFFFF) as u16 }
    }
}

/// The next timestamp after `t` in the same millisecond, or the next millisecond.
fn bump(t: Hlc) -> Hlc {
    match t.c.checked_add(1) {
        Some(c) => Hlc { ms: t.ms, c },
        None => Hlc { ms: t.ms + 1, c: 0 },
    }
}

/// A remote timestamp too far ahead of our wall clock to accept.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("timestamp {remote_ms} is {ahead_ms} ms ahead of this clock (limit {limit_ms} ms)")]
pub struct TooFarAhead {
    pub remote_ms: u64,
    pub ahead_ms: u64,
    pub limit_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Clock {
    last: Hlc,
    /// How far ahead of our wall clock a remote timestamp may be before
    /// `observe` refuses it, so one PC with a wild clock can't drag every
    /// other clock into the future.
    pub max_ahead_ms: u64,
}

impl Default for Clock {
    fn default() -> Self {
        Self { last: Hlc::default(), max_ahead_ms: 24 * 3600 * 1000 }
    }
}

impl Clock {
    pub fn resume(last: Hlc) -> Self {
        Self { last, ..Self::default() }
    }

    pub fn last(&self) -> Hlc {
        self.last
    }

    /// A timestamp for a local event, given the wall clock now.
    pub fn now(&mut self, wall_ms: u64) -> Hlc {
        self.last = if wall_ms > self.last.ms { Hlc { ms: wall_ms, c: 0 } } else { bump(self.last) };
        self.last
    }

    /// Takes in a timestamp from elsewhere (a received record), so our next
    /// timestamps come after it.
    pub fn observe(&mut self, remote: Hlc, wall_ms: u64) -> Result<Hlc, TooFarAhead> {
        if remote.ms > wall_ms.saturating_add(self.max_ahead_ms) {
            return Err(TooFarAhead { remote_ms: remote.ms, ahead_ms: remote.ms - wall_ms, limit_ms: self.max_ahead_ms });
        }
        let ms = wall_ms.max(self.last.ms).max(remote.ms);
        self.last = if ms == self.last.ms && ms == remote.ms {
            bump(Hlc { ms, c: self.last.c.max(remote.c) })
        } else if ms == self.last.ms {
            bump(self.last)
        } else if ms == remote.ms {
            bump(remote)
        } else {
            Hlc { ms, c: 0 }
        };
        Ok(self.last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_goes_backwards_when_the_wall_clock_does() {
        let mut c = Clock::default();
        let a = c.now(10_000);
        let b = c.now(9_000); // the PC's clock was set back
        let d = c.now(9_500);
        assert!(a < b && b < d);
        assert_eq!(d, Hlc { ms: 10_000, c: 2 });
        assert_eq!(c.now(11_000), Hlc { ms: 11_000, c: 0 });
    }

    #[test]
    fn a_received_timestamp_pushes_ours_past_it() {
        let mut c = Clock::default();
        c.now(1_000);
        let seen = c.observe(Hlc { ms: 5_000, c: 7 }, 2_000).unwrap();
        assert_eq!(seen, Hlc { ms: 5_000, c: 8 });
        assert!(c.now(2_100) > seen);
    }

    #[test]
    fn packs_into_one_number_and_overflows_into_the_next_millisecond() {
        let t = Hlc { ms: 1_766_000_000_123, c: 9 };
        assert_eq!(Hlc::unpack(t.pack()), t);
        let mut c = Clock::resume(Hlc { ms: 5, c: u16::MAX });
        assert_eq!(c.now(5), Hlc { ms: 6, c: 0 });
    }

    #[test]
    fn a_wild_clock_is_refused() {
        let mut c = Clock::default();
        let far = Hlc { ms: 1_000 + 25 * 3600 * 1000, c: 0 };
        assert!(c.observe(far, 1_000).is_err());
        assert_eq!(c.last(), Hlc::default());
    }
}
