//! Subscriber-tree root registry. The middleware accepts a proof only if its
//! `merkleRoot` public signal matches a root the registry currently considers
//! "fresh" — i.e. one that the subscriber-tree manager has published recently.
//!
//! In production this should be backed by whatever publishes the canonical
//! roots (an on-chain event, a postgres view, or a signed feed). The
//! in-memory implementation is for tests and small single-node deployments.

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use alloy_primitives::B256;
use async_trait::async_trait;

#[async_trait]
pub trait RootRegistry: Send + Sync {
    async fn is_recent(&self, root: &B256) -> bool;
}

pub struct InMemoryRootRegistry {
    ttl: Duration,
    inner: RwLock<HashMap<B256, Instant>>,
}

impl InMemoryRootRegistry {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            inner: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert(&self, root: B256) {
        let mut g = self.inner.write().expect("root registry lock poisoned");
        g.insert(root, Instant::now());
    }

    fn evict_expired(&self) {
        let cutoff = Instant::now() - self.ttl;
        let mut g = self.inner.write().expect("root registry lock poisoned");
        g.retain(|_, t| *t >= cutoff);
    }
}

#[async_trait]
impl RootRegistry for InMemoryRootRegistry {
    async fn is_recent(&self, root: &B256) -> bool {
        // Cheap path: read lock + freshness check.
        {
            let g = self.inner.read().expect("root registry lock poisoned");
            if let Some(t) = g.get(root) {
                if t.elapsed() <= self.ttl {
                    return true;
                }
            } else {
                return false;
            }
        }
        // Stale entry observed; sweep and re-check.
        self.evict_expired();
        let g = self.inner.read().expect("root registry lock poisoned");
        g.get(root).is_some_and(|t| t.elapsed() <= self.ttl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepts_fresh_root() {
        let r = InMemoryRootRegistry::new(Duration::from_secs(60));
        let root = B256::from([7u8; 32]);
        r.insert(root);
        assert!(r.is_recent(&root).await);
    }

    #[tokio::test]
    async fn rejects_unknown_root() {
        let r = InMemoryRootRegistry::new(Duration::from_secs(60));
        assert!(!r.is_recent(&B256::from([1u8; 32])).await);
    }
}
