//! Thread-safe hot-path state exposed as Python classes.

use crate::IntoPyResult;
use agentgw_core::{nonce, ratelimit};
use pyo3::prelude::*;

/// Token bucket per key (bounded; least recently used keys are evicted).
#[pyclass(frozen, module = "agentgw_core")]
pub struct RateLimiter {
    inner: ratelimit::RateLimiter,
}

#[pymethods]
impl RateLimiter {
    #[new]
    #[pyo3(signature = (capacity, refill_per_sec, max_keys=100_000))]
    fn new(py: Python<'_>, capacity: f64, refill_per_sec: f64, max_keys: usize) -> PyResult<Self> {
        let inner =
            ratelimit::RateLimiter::new(capacity, refill_per_sec, max_keys).py_result(py)?;
        Ok(Self { inner })
    }

    /// Returns (allowed, retry_after_s, remaining_tokens).
    #[pyo3(signature = (key, now, cost=1.0))]
    fn check(&self, py: Python<'_>, key: &str, now: f64, cost: f64) -> PyResult<(bool, f64, f64)> {
        let d = self.inner.check(key, now, cost).py_result(py)?;
        Ok((d.allowed, d.retry_after_s, d.remaining))
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }
}

/// Replay cache: remembers keys for `ttl_s` seconds (bounded).
#[pyclass(frozen, module = "agentgw_core")]
pub struct NonceCache {
    inner: nonce::NonceCache,
}

#[pymethods]
impl NonceCache {
    #[new]
    #[pyo3(signature = (ttl_s, max_entries=1_000_000))]
    fn new(py: Python<'_>, ttl_s: i64, max_entries: usize) -> PyResult<Self> {
        let inner = nonce::NonceCache::new(ttl_s, max_entries).py_result(py)?;
        Ok(Self { inner })
    }

    /// True if `key` is new (accepted), False if it is a replay.
    fn check_and_insert(&self, key: &str, now: i64) -> bool {
        self.inner.check_and_insert(key, now)
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }
}
