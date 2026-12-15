//! Thread-safe, bounded token-bucket rate limiter keyed by string.

use crate::error::{codes, CoreError, Result};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: f64,
    seq: u64,
}

#[derive(Debug, Default)]
struct State {
    buckets: HashMap<String, Bucket>,
    /// Recency index: touch sequence -> key (least recently used first).
    lru: BTreeMap<u64, String>,
    next_seq: u64,
}

/// Result of a rate-limit check.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Decision {
    pub allowed: bool,
    /// Seconds until the request could be allowed (0 when allowed; +inf if never).
    pub retry_after_s: f64,
    pub remaining: f64,
}

#[derive(Debug)]
pub struct RateLimiter {
    capacity: f64,
    refill_per_sec: f64,
    max_keys: usize,
    state: Mutex<State>,
}

fn invalid(msg: &str) -> CoreError {
    CoreError::new(codes::INVALID_ARGUMENT, msg)
}

impl RateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64, max_keys: usize) -> Result<Self> {
        if !(capacity.is_finite() && capacity > 0.0) {
            return Err(invalid("capacity must be a positive finite number"));
        }
        if !(refill_per_sec.is_finite() && refill_per_sec >= 0.0) {
            return Err(invalid(
                "refill_per_sec must be a non-negative finite number",
            ));
        }
        if max_keys == 0 {
            return Err(invalid("max_keys must be >= 1"));
        }
        Ok(Self {
            capacity,
            refill_per_sec,
            max_keys,
            state: Mutex::new(State::default()),
        })
    }

    /// Number of tracked keys (for tests/metrics).
    pub fn len(&self) -> usize {
        self.state.lock().buckets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn check(&self, key: &str, now: f64, cost: f64) -> Result<Decision> {
        if !now.is_finite() {
            return Err(invalid("now must be finite"));
        }
        if !(cost.is_finite() && cost >= 0.0) {
            return Err(invalid("cost must be a non-negative finite number"));
        }
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let seq = state.next_seq;
        state.next_seq += 1;
        let previous = state.buckets.get(key).copied();
        let mut bucket = match previous {
            Some(b) => {
                state.lru.remove(&b.seq);
                let elapsed = (now - b.last).max(0.0);
                let tokens = (b.tokens + elapsed * self.refill_per_sec).min(self.capacity);
                Bucket {
                    tokens,
                    last: b.last.max(now),
                    seq,
                }
            }
            None => {
                self.evict_if_full(state);
                Bucket {
                    tokens: self.capacity,
                    last: now,
                    seq,
                }
            }
        };
        let decision = if bucket.tokens >= cost {
            bucket.tokens -= cost;
            Decision {
                allowed: true,
                retry_after_s: 0.0,
                remaining: bucket.tokens,
            }
        } else {
            let retry = if cost > self.capacity || self.refill_per_sec == 0.0 {
                f64::INFINITY
            } else {
                (cost - bucket.tokens) / self.refill_per_sec
            };
            Decision {
                allowed: false,
                retry_after_s: retry,
                remaining: bucket.tokens,
            }
        };
        state.lru.insert(seq, key.to_string());
        state.buckets.insert(key.to_string(), bucket);
        Ok(decision)
    }

    /// Evict the least recently used key when at capacity. An evicted bucket
    /// restarts full, which only matters for keys idle longer than all others.
    fn evict_if_full(&self, state: &mut State) {
        while state.buckets.len() >= self.max_keys {
            match state.lru.pop_first() {
                Some((_, old_key)) => {
                    state.buckets.remove(&old_key);
                }
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumes_and_refills() {
        let rl = RateLimiter::new(2.0, 1.0, 10).unwrap();
        assert!(rl.check("a", 0.0, 1.0).unwrap().allowed);
        let d = rl.check("a", 0.0, 1.0).unwrap();
        assert!(d.allowed);
        assert_eq!(d.remaining, 0.0);
        let d = rl.check("a", 0.0, 1.0).unwrap();
        assert!(!d.allowed);
        assert!((d.retry_after_s - 1.0).abs() < 1e-9);
        let d = rl.check("a", 0.5, 1.0).unwrap();
        assert!(!d.allowed);
        assert!((d.retry_after_s - 0.5).abs() < 1e-9);
        assert!(rl.check("a", 1.0, 1.0).unwrap().allowed);
        // Never exceeds capacity after long idle.
        let d = rl.check("a", 1000.0, 0.0).unwrap();
        assert_eq!(d.remaining, 2.0);
    }

    #[test]
    fn keys_are_independent() {
        let rl = RateLimiter::new(1.0, 0.0, 10).unwrap();
        assert!(rl.check("a", 0.0, 1.0).unwrap().allowed);
        assert!(rl.check("b", 0.0, 1.0).unwrap().allowed);
        let d = rl.check("a", 5.0, 1.0).unwrap();
        assert!(!d.allowed);
        assert!(d.retry_after_s.is_infinite());
    }

    #[test]
    fn cost_above_capacity_never_allowed() {
        let rl = RateLimiter::new(1.0, 1.0, 10).unwrap();
        let d = rl.check("a", 0.0, 5.0).unwrap();
        assert!(!d.allowed && d.retry_after_s.is_infinite());
    }

    #[test]
    fn clock_going_backwards_does_not_mint_tokens() {
        let rl = RateLimiter::new(1.0, 1.0, 10).unwrap();
        assert!(rl.check("a", 10.0, 1.0).unwrap().allowed);
        assert!(!rl.check("a", 5.0, 1.0).unwrap().allowed);
        assert!(!rl.check("a", 10.5, 1.0).unwrap().allowed);
        assert!(rl.check("a", 11.0, 1.0).unwrap().allowed);
    }

    #[test]
    fn bounded_with_lru_eviction() {
        let rl = RateLimiter::new(1.0, 0.0, 2).unwrap();
        rl.check("a", 0.0, 1.0).unwrap();
        rl.check("b", 0.0, 1.0).unwrap();
        rl.check("a", 0.0, 0.0).unwrap(); // touch a -> b is LRU
        rl.check("c", 0.0, 1.0).unwrap(); // evicts b
        assert_eq!(rl.len(), 2);
        assert!(!rl.check("a", 0.0, 1.0).unwrap().allowed); // a retained (still empty)
        assert!(rl.check("b", 0.0, 1.0).unwrap().allowed); // b was evicted -> fresh
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert!(RateLimiter::new(0.0, 1.0, 1).is_err());
        assert!(RateLimiter::new(f64::NAN, 1.0, 1).is_err());
        assert!(RateLimiter::new(1.0, -1.0, 1).is_err());
        assert!(RateLimiter::new(1.0, 1.0, 0).is_err());
        let rl = RateLimiter::new(1.0, 1.0, 1).unwrap();
        assert_eq!(
            rl.check("a", f64::NAN, 1.0).unwrap_err().code,
            codes::INVALID_ARGUMENT
        );
        assert_eq!(
            rl.check("a", 0.0, -1.0).unwrap_err().code,
            codes::INVALID_ARGUMENT
        );
    }

    #[test]
    fn thread_safe_under_contention() {
        use std::sync::Arc;
        let rl = Arc::new(RateLimiter::new(1000.0, 0.0, 100).unwrap());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let rl = Arc::clone(&rl);
                std::thread::spawn(move || {
                    (0..200)
                        .filter(|_| rl.check("k", 0.0, 1.0).unwrap().allowed)
                        .count()
                })
            })
            .collect();
        let allowed: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(allowed, 1000);
    }
}
