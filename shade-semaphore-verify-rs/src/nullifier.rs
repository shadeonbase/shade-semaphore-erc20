//! Per-epoch replay protection. The store holds nullifier hashes that have
//! already been spent in the current epoch; entries expire when their TTL
//! exceeds the epoch length, so the cache can be smaller than the universe
//! of nullifiers.
//!
//! `seen_then_insert` is the sole public entry point and intentionally takes
//! the "test-and-set" shape: anything else risks a TOCTOU window where two
//! concurrent requests with the same nullifier both pass the check.

use std::time::Duration;

use alloy_primitives::B256;
use async_trait::async_trait;
use moka::future::Cache;

#[async_trait]
pub trait NullifierStore: Send + Sync {
    /// Returns true if `hash` was already present (replay), false if this is
    /// the first time it has been seen. In both cases the entry is recorded.
    async fn seen_then_insert(&self, hash: B256) -> bool;
}

pub struct MokaNullifierStore {
    cache: Cache<B256, ()>,
}

impl MokaNullifierStore {
    /// `ttl` should equal at least one epoch window. Sizing for ~10 K
    /// concurrent active subscribers is cheap (≈320 KB at 32 B/key).
    pub fn new(ttl: Duration, max_capacity: u64) -> Self {
        Self {
            cache: Cache::builder()
                .time_to_live(ttl)
                .max_capacity(max_capacity)
                .build(),
        }
    }
}

#[async_trait]
impl NullifierStore for MokaNullifierStore {
    async fn seen_then_insert(&self, hash: B256) -> bool {
        // moka's `entry().or_insert_with` is atomic per key; the closure runs
        // exactly once per first insertion, which is what we need to make
        // the test-and-set safe across concurrent tasks.
        let mut first = false;
        self.cache
            .entry(hash)
            .or_insert_with(async {
                first = true;
            })
            .await;
        !first
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn first_time_is_not_replay() {
        let s = MokaNullifierStore::new(Duration::from_secs(60), 1024);
        let h = B256::from([1u8; 32]);
        assert!(!s.seen_then_insert(h).await);
    }

    #[tokio::test]
    async fn second_time_is_replay() {
        let s = MokaNullifierStore::new(Duration::from_secs(60), 1024);
        let h = B256::from([1u8; 32]);
        let _ = s.seen_then_insert(h).await;
        assert!(s.seen_then_insert(h).await);
    }
}
