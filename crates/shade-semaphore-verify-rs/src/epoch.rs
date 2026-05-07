//! Epoch oracle. The `externalNullifier` public signal binds a proof to a
//! particular epoch; the oracle decides what counts as "current". A short
//! epoch bounds replay damage; a long epoch maximises anonymity-set size for
//! a given user. Default is 1h, matching the TTL of the nullifier cache.
//!
//! We expose epoch ids as `B256` to leave room for richer scoping (e.g. a
//! domain separator hashed in) without breaking callers.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alloy_primitives::B256;
use async_trait::async_trait;

#[async_trait]
pub trait EpochOracle: Send + Sync {
    async fn current(&self) -> B256;
}

/// `externalNullifier = epoch_index = floor(unix_seconds / window_secs)`,
/// stored as the lower 8 bytes of a 32-byte field-friendly value.
pub struct TimeWindowEpoch {
    window: Duration,
}

impl TimeWindowEpoch {
    pub fn new(window: Duration) -> Self {
        assert!(window.as_secs() >= 1, "epoch window must be >= 1s");
        Self { window }
    }

    pub fn id_for(&self, now: SystemTime) -> B256 {
        let secs = now
            .duration_since(UNIX_EPOCH)
            .expect("system time before unix epoch")
            .as_secs();
        let idx = secs / self.window.as_secs();
        let mut out = [0u8; 32];
        out[24..].copy_from_slice(&idx.to_be_bytes());
        B256::from(out)
    }
}

#[async_trait]
impl EpochOracle for TimeWindowEpoch {
    async fn current(&self) -> B256 {
        self.id_for(SystemTime::now())
    }
}

/// Test/fixture oracle that always reports a fixed epoch.
pub struct FixedEpoch(pub B256);

#[async_trait]
impl EpochOracle for FixedEpoch {
    async fn current(&self) -> B256 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_advances_at_window_boundary() {
        let e = TimeWindowEpoch::new(Duration::from_secs(3600));
        let t0 = UNIX_EPOCH + Duration::from_secs(7200); // exactly epoch 2
        let t1 = UNIX_EPOCH + Duration::from_secs(7200 + 3599);
        let t2 = UNIX_EPOCH + Duration::from_secs(7200 + 3600);
        assert_eq!(e.id_for(t0), e.id_for(t1));
        assert_ne!(e.id_for(t1), e.id_for(t2));
    }
}
