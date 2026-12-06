//! In-memory rate limits. Nothing is persisted or logged; a restart forgets everything.
//!
//! Every limiter checks and counts under one lock (`try_acquire`), so concurrent
//! requests cannot all pass a check before any of them is counted.

use std::{
    collections::HashMap,
    hash::Hash,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
    sync::{Mutex, PoisonError},
    time::{Duration, Instant},
};

/// Hard bound on the keys one limiter tracks. Past it, unknown keys are refused.
const MAX_KEYS: usize = 100_000;
/// Small maps are not worth pruning.
const MIN_PRUNE: usize = 256;
/// A full map is pruned at most this often, so a flood of new keys can't make every request scan it.
const FULL_PRUNE_EVERY: Duration = Duration::from_secs(1);

/// A map that drops dead entries when it has doubled since the last prune
/// (amortised O(1) per insert) and refuses new keys past a hard cap.
struct Table<K, V> {
    map: HashMap<K, V>,
    len_after_prune: usize,
    pruned_at: Option<Instant>,
    cap: usize,
}

impl<K: Hash + Eq, V> Table<K, V> {
    fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            len_after_prune: 0,
            pruned_at: None,
            cap,
        }
    }

    /// The entry for `key`, made with `fresh` if absent. `None` if the table is full.
    /// `live` says whether an entry still matters, or can be dropped.
    fn entry(
        &mut self,
        key: K,
        now: Instant,
        live: impl Fn(&V) -> bool,
        fresh: impl FnOnce() -> V,
    ) -> Option<&mut V> {
        let len = self.map.len();
        let doubled = len >= self.len_after_prune.saturating_mul(2).max(MIN_PRUNE);
        let full = len >= self.cap
            && self
                .pruned_at
                .is_none_or(|t| now.saturating_duration_since(t) >= FULL_PRUNE_EVERY);
        if doubled || full {
            self.map.retain(|_, v| live(v));
            self.len_after_prune = self.map.len();
            self.pruned_at = Some(now);
        }
        if self.map.len() >= self.cap && !self.map.contains_key(&key) {
            return None;
        }
        Some(self.map.entry(key).or_insert_with(fresh))
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// At most `max` events per `window` and key (fixed window).
pub struct Limiter<K> {
    max: u32,
    window: Duration,
    table: Mutex<Table<K, (Instant, u32)>>,
}

impl<K: Hash + Eq> Limiter<K> {
    pub fn new(max: u32, window: Duration) -> Self {
        Self::with_cap(max, window, MAX_KEYS)
    }

    pub fn with_cap(max: u32, window: Duration, cap: usize) -> Self {
        Self {
            max,
            window,
            table: Mutex::new(Table::new(cap)),
        }
    }

    /// Counts one event unless `key` is at its limit or the table is full.
    /// Returns whether the event was allowed.
    pub fn try_acquire(&self, key: K, now: Instant) -> bool {
        let window = self.window;
        let mut t = lock(&self.table);
        let Some(e) = t.entry(key, now, |&(s, _)| now < s + window, || (now, 0)) else {
            return false;
        };
        if now >= e.0 + window {
            *e = (now, 0);
        }
        if e.1 >= self.max {
            return false;
        }
        e.1 += 1;
        true
    }

    /// Gives back one event counted by `try_acquire` in the current window.
    pub fn refund(&self, key: &K, now: Instant) {
        let mut t = lock(&self.table);
        if let Some(e) = t.map.get_mut(key)
            && now < e.0 + self.window
        {
            e.1 = e.1.saturating_sub(1);
        }
    }
}

/// Holds up to `cap` tokens per key and refills one every `every`. A new key starts full.
pub struct Bucket<K> {
    cap: u32,
    every: Duration,
    table: Mutex<Table<K, (u32, Instant)>>,
}

impl<K: Hash + Eq> Bucket<K> {
    pub fn new(cap: u32, every: Duration) -> Self {
        Self {
            cap,
            every,
            table: Mutex::new(Table::new(MAX_KEYS)),
        }
    }

    /// The bucket as of `now`. A full bucket restarts its clock.
    fn refilled(&self, (tokens, last): (u32, Instant), now: Instant) -> (u32, Instant) {
        let n = now.saturating_duration_since(last).as_nanos() / self.every.as_nanos().max(1);
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        let tokens = tokens.saturating_add(n).min(self.cap);
        if tokens == self.cap {
            (tokens, now)
        } else {
            (tokens, last + self.every * n)
        }
    }

    /// Takes a token. False if `key` has none or the table is full.
    pub fn take(&self, key: K, now: Instant) -> bool {
        let mut t = lock(&self.table);
        let live = |&b: &(u32, Instant)| self.refilled(b, now).0 < self.cap;
        let Some(e) = t.entry(key, now, live, || (self.cap, now)) else {
            return false;
        };
        *e = self.refilled(*e, now);
        if e.0 == 0 {
            return false;
        }
        e.0 -= 1;
        true
    }
}

/// Per-client limits. IPv4 is limited per address. IPv6 is limited per /64, /56 and /48
/// at once, with budgets of 1x, 4x and 16x `base`, so a host can't escape by rotating
/// addresses in its prefix and a customer with a wide prefix can't use up the budget of a whole ISP.
pub struct IpLimiter {
    v4: Limiter<Ipv4Addr>,
    v6: [(u32, Limiter<u128>); 3],
}

impl IpLimiter {
    pub fn new(base: u32, window: Duration) -> Self {
        let layer = |bits, times| (bits, Limiter::new(base.saturating_mul(times), window));
        Self {
            v4: Limiter::new(base, window),
            v6: [layer(64, 1), layer(56, 4), layer(48, 16)],
        }
    }

    /// Counts one event for `ip` in every layer, or in none if any layer refuses.
    pub fn try_acquire(&self, ip: IpAddr, now: Instant) -> bool {
        match ip {
            IpAddr::V4(a) => self.v4.try_acquire(a, now),
            IpAddr::V6(a) => {
                for (i, (bits, l)) in self.v6.iter().enumerate() {
                    if !l.try_acquire(prefix(a, *bits), now) {
                        for (bits, l) in &self.v6[..i] {
                            l.refund(&prefix(a, *bits), now);
                        }
                        return false;
                    }
                }
                true
            }
        }
    }

    pub fn refund(&self, ip: IpAddr, now: Instant) {
        match ip {
            IpAddr::V4(a) => self.v4.refund(&a, now),
            IpAddr::V6(a) => {
                for (bits, l) in &self.v6 {
                    l.refund(&prefix(a, *bits), now);
                }
            }
        }
    }
}

pub fn prefix(ip: Ipv6Addr, bits: u32) -> u128 {
    u128::from(ip) & (!0u128 << (128 - bits))
}

/// An address or a CIDR range, e.g. `203.0.113.7` or `2001:db8::/48`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    bits: u32,
}

impl Net {
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (width, a, b) = match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (32, u32::from(a).into(), u32::from(b).into()),
            (IpAddr::V6(a), IpAddr::V6(b)) => (128, u128::from(a), u128::from(b)),
            _ => return false,
        };
        (a ^ b).checked_shr(width - self.bits).unwrap_or(0) == 0
    }
}

impl FromStr for Net {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("not an IP address or CIDR range: {s:?}");
        let (ip, bits) = match s.split_once('/') {
            Some((ip, bits)) => (ip, Some(bits.parse::<u32>().map_err(|_| bad())?)),
            None => (s, None),
        };
        let addr = ip.parse::<IpAddr>().map_err(|_| bad())?.to_canonical();
        let width = if addr.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(width);
        if bits > width {
            return Err(bad());
        }
        Ok(Self { addr, bits })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn limits_then_resets() {
        let l = Limiter::new(3, HOUR);
        let t = Instant::now();
        assert!(l.try_acquire(1, t) && l.try_acquire(1, t) && l.try_acquire(1, t));
        assert!(!l.try_acquire(1, t));
        assert!(l.try_acquire(2, t), "other keys are independent");
        assert!(!l.try_acquire(1, t + HOUR - Duration::from_secs(1)));
        assert!(l.try_acquire(1, t + HOUR));
    }

    #[test]
    fn try_acquire_is_atomic() {
        // Many threads race for 5 slots: exactly 5 win, none sees a stale "not blocked".
        let l = std::sync::Arc::new(Limiter::new(5, HOUR));
        let t = Instant::now();
        let wins: usize = (0..16)
            .map(|_| {
                let l = l.clone();
                std::thread::spawn(move || (0..10).filter(|_| l.try_acquire(1, t)).count())
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|h| h.join().unwrap())
            .sum();
        assert_eq!(wins, 5);
    }

    #[test]
    fn refund_gives_the_slot_back() {
        let l = Limiter::new(2, HOUR);
        let t = Instant::now();
        assert!(l.try_acquire(1, t) && l.try_acquire(1, t));
        assert!(!l.try_acquire(1, t));
        l.refund(&1, t);
        assert!(l.try_acquire(1, t));
        assert!(!l.try_acquire(1, t));
        // Refunds never go below zero, and unknown keys are ignored.
        l.refund(&9, t);
        for _ in 0..5 {
            l.refund(&1, t);
        }
        assert!(l.try_acquire(1, t) && l.try_acquire(1, t) && !l.try_acquire(1, t));
        // A refund after the window rolled over must not eat into the new window.
        l.refund(&1, t + 2 * HOUR);
        assert!(l.try_acquire(1, t + 2 * HOUR) && l.try_acquire(1, t + 2 * HOUR));
        assert!(!l.try_acquire(1, t + 2 * HOUR));
    }

    #[test]
    fn full_table_refuses_new_keys_but_not_known_ones() {
        let l = Limiter::with_cap(5, HOUR, 3);
        let t = Instant::now();
        assert!(l.try_acquire(1, t) && l.try_acquire(2, t) && l.try_acquire(3, t));
        assert!(!l.try_acquire(4, t), "past the cap");
        assert!(l.try_acquire(1, t), "known keys still work");
        // Once windows expire, the table prunes and takes new keys again.
        assert!(l.try_acquire(4, t + HOUR + FULL_PRUNE_EVERY));
    }

    #[test]
    fn pruning_is_amortised() {
        let l = Limiter::new(1, Duration::from_secs(10));
        let t = Instant::now();
        for k in 0..MIN_PRUNE {
            assert!(l.try_acquire(k, t));
        }
        // The next key finds the map at the threshold, and drops the expired entries.
        let later = t + Duration::from_secs(20);
        assert!(l.try_acquire(1000, later));
        let tab = lock(&l.table);
        assert_eq!(tab.map.len(), 1);
        assert_eq!(tab.len_after_prune, 0);
    }

    #[test]
    fn bucket_refills_slowly() {
        let b = Bucket::new(5, 4 * HOUR);
        let t = Instant::now();
        for _ in 0..5 {
            assert!(b.take(1, t));
        }
        assert!(!b.take(1, t));
        assert!(b.take(2, t), "other keys have their own bucket");
        assert!(!b.take(1, t + 4 * HOUR - Duration::from_secs(1)));
        assert!(b.take(1, t + 4 * HOUR));
        assert!(!b.take(1, t + 4 * HOUR));
        // Two tokens after 8 more hours, and never more than the capacity.
        let t2 = t + 12 * HOUR;
        assert!(b.take(1, t2) && b.take(1, t2) && !b.take(1, t2));
        let t3 = t2 + 1000 * HOUR;
        for _ in 0..5 {
            assert!(b.take(1, t3));
        }
        assert!(!b.take(1, t3));
    }

    #[test]
    fn bucket_keeps_partial_progress() {
        let b = Bucket::new(1, 4 * HOUR);
        let t = Instant::now();
        assert!(b.take(1, t));
        // 3 h in: a failed take must not reset the clock.
        assert!(!b.take(1, t + 3 * HOUR));
        assert!(b.take(1, t + 4 * HOUR));
    }

    fn v6(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn ipv6_is_limited_per_64_56_and_48() {
        let l = IpLimiter::new(2, HOUR);
        let t = Instant::now();
        // Same /64: 2 events, whatever the low bits.
        assert!(l.try_acquire(v6("2001:db8:1:2:a::1"), t));
        assert!(l.try_acquire(v6("2001:db8:1:2:b::2"), t));
        assert!(!l.try_acquire(v6("2001:db8:1:2:c::3"), t));
        // Other /64s of the same /56 have their own budget, up to 4 x 2 = 8 in all.
        // (/56 budget is 8: two used above, six more fit.)
        for i in 0..6u16 {
            let a = v6(&format!("2001:db8:1:{:x}::1", 0x10 + i));
            assert!(l.try_acquire(a, t), "{a}");
        }
        assert!(
            !l.try_acquire(v6("2001:db8:1:ff::1"), t),
            "/56 budget is spent"
        );
        // A /56 further along in the same /48 still has room, up to 32 in all.
        let mut n = 0;
        for i in 1..=30u16 {
            if l.try_acquire(v6(&format!("2001:db8:1:{i:x}00::1")), t) {
                n += 1;
            }
        }
        assert_eq!(n, 24, "32 per /48 minus the 8 already used");
        // A different /48 is untouched.
        assert!(l.try_acquire(v6("2001:db8:2::1"), t));
    }

    #[test]
    fn refused_ipv6_event_is_not_counted_in_narrower_layers() {
        let l = IpLimiter::new(1, HOUR);
        let t = Instant::now();
        assert!(l.try_acquire(v6("2001:db8::1"), t));
        // Refused by the /64 layer first; the /56 and /48 layers never saw it.
        for _ in 0..10 {
            assert!(!l.try_acquire(v6("2001:db8::2"), t));
        }
        // Three more /64s fit under the /56 budget of 4 (one used), proving the refusals above left no trace.
        for i in 1..4u16 {
            assert!(l.try_acquire(v6(&format!("2001:db8:0:{i}::1")), t));
        }
        // Refund frees every layer.
        l.refund(v6("2001:db8:0:3::1"), t);
        assert!(l.try_acquire(v6("2001:db8:0:3::2"), t));
    }

    #[test]
    fn ipv4_is_per_address() {
        let l = IpLimiter::new(1, HOUR);
        let t = Instant::now();
        let a: IpAddr = "1.2.3.4".parse().unwrap();
        assert!(l.try_acquire(a, t));
        assert!(!l.try_acquire(a, t));
        assert!(l.try_acquire("1.2.3.5".parse().unwrap(), t));
    }

    #[test]
    fn nets() {
        let n: Net = "203.0.113.0/24".parse().unwrap();
        assert!(n.contains("203.0.113.200".parse().unwrap()));
        assert!(!n.contains("203.0.114.1".parse().unwrap()));
        assert!(!n.contains(v6("::ffff:203.0.113.1")), "families differ");
        let one: Net = "198.51.100.7".parse().unwrap();
        assert!(one.contains("198.51.100.7".parse().unwrap()));
        assert!(!one.contains("198.51.100.8".parse().unwrap()));
        let n6: Net = "2001:db8::/32".parse().unwrap();
        assert!(n6.contains(v6("2001:db8:ffff::1")));
        assert!(!n6.contains(v6("2001:db9::1")));
        let all4: Net = "0.0.0.0/0".parse().unwrap();
        assert!(all4.contains("9.9.9.9".parse().unwrap()));
        let all6: Net = "::/0".parse().unwrap();
        assert!(all6.contains(v6("2001:db8::1")));
        for bad in [
            "",
            "x",
            "1.2.3.4/33",
            "::/129",
            "1.2.3.4/",
            "1.2.3.4/x",
            "/8",
        ] {
            assert!(bad.parse::<Net>().is_err(), "{bad:?}");
        }
    }
}
