//! Per-IP limiter for authenticateClient failures (slows down matching ID guessing).

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Most source addresses tracked at once.
const MAX_TRACKED: usize = 100_000;

pub struct FailureLimiter {
    per_minute: u32,
    window: Duration,
    map: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl FailureLimiter {
    pub fn new(per_minute: u32) -> Self {
        Self::with_window(per_minute, Duration::from_secs(60))
    }

    /// At most `n` per `window` (instead of per minute).
    pub fn with_window(n: u32, window: Duration) -> Self {
        FailureLimiter { per_minute: n, window, map: Mutex::new(HashMap::new()) }
    }

    fn prune(q: &mut VecDeque<Instant>, now: Instant, window: Duration) {
        while q.front().map(|t| now.duration_since(*t) > window).unwrap_or(false) {
            q.pop_front();
        }
    }

    /// IPv6 clients usually own a whole /64: count them per /64.
    pub fn bucket(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) if !v6.is_loopback() => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
            other => other,
        }
    }

    /// Whether this IP has exhausted its failure budget.
    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        let ip = Self::bucket(ip);
        if self.per_minute == 0 {
            return false;
        }
        let now = Instant::now();
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        match m.get_mut(&ip) {
            Some(q) => {
                Self::prune(q, now, self.window);
                q.len() >= self.per_minute as usize
            }
            None => false,
        }
    }

    /// Atomically check the budget and record an attempt; `None` when the
    /// budget is exhausted.  Pass the returned slot to [`refund`](Self::refund)
    /// if the attempt turns out not to count (e.g. it succeeded).
    pub fn try_acquire(&self, ip: IpAddr) -> Option<Instant> {
        let ip = Self::bucket(ip);
        let now = Instant::now();
        if self.per_minute == 0 {
            return Some(now);
        }
        let window = self.window;
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > MAX_TRACKED {
            m.retain(|_, q| {
                Self::prune(q, now, window);
                !q.is_empty()
            });
            if m.len() > MAX_TRACKED {
                // flooded with distinct addresses: bound memory, start over
                tracing::warn!("rate limiter tracking more than {MAX_TRACKED} addresses; resetting");
                m.clear();
            }
        }
        let q = m.entry(ip).or_default();
        Self::prune(q, now, self.window);
        if q.len() >= self.per_minute as usize {
            return None;
        }
        q.push_back(now);
        Some(now)
    }

    /// Give back the attempt recorded as `slot` for `ip` (if still counted).
    pub fn refund(&self, ip: IpAddr, slot: Instant) {
        let ip = Self::bucket(ip);
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(q) = m.get_mut(&ip) {
            if let Some(pos) = q.iter().position(|t| *t == slot) {
                q.remove(pos);
            }
        }
    }

    /// Record a failure.
    pub fn record_failure(&self, ip: IpAddr) {
        let ip = Self::bucket(ip);
        if self.per_minute == 0 {
            return;
        }
        let now = Instant::now();
        let window = self.window;
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > MAX_TRACKED {
            m.retain(|_, q| {
                Self::prune(q, now, window);
                !q.is_empty()
            });
            if m.len() > MAX_TRACKED {
                // flooded with distinct addresses: bound memory, start over
                tracing::warn!("rate limiter tracking more than {MAX_TRACKED} addresses; resetting");
                m.clear();
            }
        }
        let q = m.entry(ip).or_default();
        Self::prune(q, now, self.window);
        q.push_back(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits() {
        let l = FailureLimiter::new(3);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..3 {
            assert!(!l.is_blocked(ip));
            l.record_failure(ip);
        }
        assert!(l.is_blocked(ip));
        assert!(!l.is_blocked("192.0.2.2".parse().unwrap()));
        let ip2: IpAddr = "192.0.2.3".parse().unwrap();
        let first = l.try_acquire(ip2).unwrap();
        assert!(l.try_acquire(ip2).is_some() && l.try_acquire(ip2).is_some());
        assert!(l.try_acquire(ip2).is_none());
        l.refund(ip2, first);
        assert!(l.try_acquire(ip2).is_some());
    }
}
