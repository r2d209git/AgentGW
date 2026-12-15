//! Thread-safe, bounded replay cache for signature nonces.

use crate::canon::sha256;
use crate::error::{codes, CoreError, Result};
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};

/// Fixed-size digest of a cache key, so memory is bounded per entry
/// regardless of attacker-chosen nonce length.
type KeyHash = [u8; 16];

fn key_hash(key: &str) -> KeyHash {
    let digest = sha256(key.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

#[derive(Debug, Default)]
struct State {
    /// key hash -> (expiry, seq)
    entries: HashMap<KeyHash, (i64, u64)>,
    /// (expiry, seq) -> key hash, ordered by expiry for cheap purging.
    by_expiry: BTreeMap<(i64, u64), KeyHash>,
    next_seq: u64,
}

#[derive(Debug)]
pub struct NonceCache {
    ttl_s: i64,
    max_entries: usize,
    state: Mutex<State>,
}

impl NonceCache {
    pub fn new(ttl_s: i64, max_entries: usize) -> Result<Self> {
        if ttl_s <= 0 {
            return Err(CoreError::new(codes::INVALID_ARGUMENT, "ttl_s must be > 0"));
        }
        if max_entries == 0 {
            return Err(CoreError::new(
                codes::INVALID_ARGUMENT,
                "max_entries must be >= 1",
            ));
        }
        Ok(Self {
            ttl_s,
            max_entries,
            state: Mutex::new(State::default()),
        })
    }

    pub fn len(&self) -> usize {
        self.state.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if `key` is new (accepted and remembered for `ttl_s`),
    /// `false` if it was seen within its TTL (replay) **or** the cache is full
    /// of unexpired entries (fail-closed: evicting live nonces would re-enable
    /// replays). Size `max_entries` for peak nonce rate x TTL, and use
    /// `ttl_s >= 2 * max_age_s` since `created` may be up to `max_age_s` ahead.
    pub fn check_and_insert(&self, key: &str, now: i64) -> bool {
        let hash = key_hash(key);
        let mut guard = self.state.lock();
        let state = &mut *guard;
        purge_expired(state, now);
        if let Some(&(expiry, seq)) = state.entries.get(&hash) {
            if expiry > now {
                return false;
            }
            state.entries.remove(&hash);
            state.by_expiry.remove(&(expiry, seq));
        }
        if state.entries.len() >= self.max_entries {
            return false;
        }
        let expiry = now.saturating_add(self.ttl_s);
        let seq = state.next_seq;
        state.next_seq += 1;
        state.entries.insert(hash, (expiry, seq));
        state.by_expiry.insert((expiry, seq), hash);
        true
    }
}

fn purge_expired(state: &mut State, now: i64) {
    while let Some(entry) = state.by_expiry.first_entry() {
        if entry.key().0 > now {
            break;
        }
        let hash = entry.remove();
        state.entries.remove(&hash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_replay_within_ttl() {
        let cache = NonceCache::new(60, 100).unwrap();
        assert!(cache.check_and_insert("k1:n1", 1000));
        assert!(!cache.check_and_insert("k1:n1", 1030));
        assert!(cache.check_and_insert("k1:n2", 1030));
        assert!(!cache.check_and_insert("k1:n1", 1059));
        // Expired -> accepted again.
        assert!(cache.check_and_insert("k1:n1", 1060));
    }

    #[test]
    fn purges_expired_entries() {
        let cache = NonceCache::new(10, 100).unwrap();
        for i in 0..50 {
            assert!(cache.check_and_insert(&format!("n{i}"), 0));
        }
        assert_eq!(cache.len(), 50);
        assert!(cache.check_and_insert("fresh", 10));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn full_cache_fails_closed_until_entries_expire() {
        let cache = NonceCache::new(100, 3).unwrap();
        assert!(cache.check_and_insert("a", 0));
        assert!(cache.check_and_insert("b", 1));
        assert!(cache.check_and_insert("c", 2));
        assert!(!cache.check_and_insert("d", 3)); // full of live entries -> reject
        assert_eq!(cache.len(), 3);
        assert!(!cache.check_and_insert("a", 3)); // live nonce not evicted: still a replay
        assert!(cache.check_and_insert("d", 100)); // "a" expired -> room again
        assert!(!cache.check_and_insert("d", 101));
    }

    #[test]
    fn long_keys_are_stored_as_fixed_size_hashes() {
        let cache = NonceCache::new(60, 10).unwrap();
        let long = "x".repeat(100_000);
        assert!(cache.check_and_insert(&long, 0));
        assert!(!cache.check_and_insert(&long, 1));
    }

    #[test]
    fn rejects_invalid_arguments() {
        assert!(NonceCache::new(0, 1).is_err());
        assert!(NonceCache::new(1, 0).is_err());
    }

    #[test]
    fn extreme_times_do_not_panic() {
        let cache = NonceCache::new(i64::MAX, 3).unwrap();
        assert!(cache.check_and_insert("a", i64::MAX));
        assert!(cache.check_and_insert("b", i64::MIN));
        assert!(!cache.check_and_insert("b", -2)); // expiry -1 still live at -2
    }

    #[test]
    fn concurrent_inserts_accept_each_key_once() {
        use std::sync::Arc;
        let cache = Arc::new(NonceCache::new(60, 10_000).unwrap());
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let cache = Arc::clone(&cache);
                std::thread::spawn(move || {
                    (0..500)
                        .filter(|i| cache.check_and_insert(&format!("n{i}"), 0))
                        .count()
                })
            })
            .collect();
        let accepted: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(accepted, 500);
    }
}
