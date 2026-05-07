//! State-root oracle. Trustless balance binding (the user's choice in the
//! design discussion) means the circuit publishes the Base state root it
//! verified against; the middleware's job is to make sure that root really
//! belongs to a recent block we can fetch from a Base RPC.
//!
//! Three policies are enforced:
//!   1. Block must be no older than `max_age_blocks` from the latest head.
//!   2. Block must be at least `min_confirmations` deep — defends against the
//!      narrow reorg window where a block we cached has been replaced by a
//!      different one with a different `stateRoot`. With `min_confirmations`
//!      = 0 (default) we accept the head; production deployments should set
//!      this to whatever finality depth they're comfortable with.
//!   3. `eth_getBlockByNumber(blockNumber).stateRoot` must equal the proof's
//!      `stateRoot` public signal.

use std::time::Duration;

use alloy::eips::BlockNumberOrTag;
use alloy::providers::{Provider, ProviderBuilder, RootProvider};
use alloy::rpc::types::eth::BlockTransactionsKind;
use alloy::transports::http::{reqwest, Client, Http};
use alloy_primitives::B256;
use async_trait::async_trait;
use moka::future::Cache;
use tracing::warn;

use crate::error::VerifyError;

#[async_trait]
pub trait StateRootVerifier: Send + Sync {
    async fn check(&self, block: u64, state_root: B256, latest: u64) -> Result<(), VerifyError>;

    /// Latest block height the verifier has seen. The middleware uses this as
    /// the reference point for the "no older than N blocks" rule. Returning
    /// the value from the same source that backs `check` keeps the two in
    /// sync — a freshness check against a stale `latest` would be useless.
    async fn latest_block(&self) -> Result<u64, VerifyError>;
}

/// Alloy-backed implementation. Caches block-number -> state-root lookups so
/// that bursts of requests on the same block don't fan out to the RPC.
pub struct AlloyStateRootVerifier {
    provider: RootProvider<Http<Client>>,
    max_age_blocks: u64,
    min_confirmations: u64,
    cache: Cache<u64, B256>,
}

impl AlloyStateRootVerifier {
    pub fn new(rpc_url: &str, max_age_blocks: u64) -> Result<Self, VerifyError> {
        let url: reqwest::Url = rpc_url
            .parse()
            .map_err(|e| VerifyError::Rpc(format!("bad rpc url: {e}")))?;
        let provider = ProviderBuilder::new().on_http(url);
        Ok(Self {
            provider,
            max_age_blocks,
            min_confirmations: 0,
            cache: Cache::builder()
                .time_to_live(Duration::from_secs(60))
                .max_capacity(1024)
                .build(),
        })
    }

    /// Reject proofs against blocks within `n` of the head. The cache TTL is
    /// 60s, so without this knob a transient reorg of the head block can
    /// produce up to a minute of soundness-broken decisions.
    pub fn with_min_confirmations(mut self, n: u64) -> Self {
        self.min_confirmations = n;
        self
    }

    async fn fetch_state_root(&self, block: u64) -> Result<B256, VerifyError> {
        if let Some(v) = self.cache.get(&block).await {
            return Ok(v);
        }
        let blk = self
            .provider
            .get_block_by_number(
                BlockNumberOrTag::Number(block),
                BlockTransactionsKind::Hashes,
            )
            .await
            .map_err(|e| VerifyError::Rpc(e.to_string()))?
            .ok_or_else(|| VerifyError::Rpc(format!("block {block} not found")))?;
        let root = blk.header.state_root;
        self.cache.insert(block, root).await;
        Ok(root)
    }
}

#[async_trait]
impl StateRootVerifier for AlloyStateRootVerifier {
    async fn check(&self, block: u64, state_root: B256, latest: u64) -> Result<(), VerifyError> {
        let newest_accepted = latest.saturating_sub(self.min_confirmations);
        if block > newest_accepted {
            // Covers both the literal future (block > latest, e.g. stale
            // `latest`) and the soft-finality buffer (block within
            // min_confirmations of latest).
            warn!(block, latest, newest_accepted, "proof too recent");
            return Err(VerifyError::BlockTooRecent {
                got: block,
                newest: newest_accepted,
            });
        }
        let oldest = latest.saturating_sub(self.max_age_blocks);
        if block < oldest {
            return Err(VerifyError::BlockTooOld { got: block, oldest });
        }
        let want = self.fetch_state_root(block).await?;
        if want != state_root {
            return Err(VerifyError::StateRootMismatch {
                block,
                got: state_root,
                want,
            });
        }
        Ok(())
    }

    async fn latest_block(&self) -> Result<u64, VerifyError> {
        self.provider
            .get_block_number()
            .await
            .map_err(|e| VerifyError::Rpc(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    //! Window-policy tests for `check`. These exercise the cheap branches
    //! that fire before any RPC call, so we can run them with a dummy
    //! localhost provider — `fetch_state_root` is never reached.
    use super::*;

    fn verifier(max_age: u64, min_conf: u64) -> AlloyStateRootVerifier {
        AlloyStateRootVerifier::new("http://127.0.0.1:1", max_age)
            .expect("valid url")
            .with_min_confirmations(min_conf)
    }

    #[tokio::test]
    async fn rejects_block_beyond_head_as_too_recent() {
        let v = verifier(256, 0);
        let err = v
            .check(1500, B256::ZERO, /* latest */ 1000)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            VerifyError::BlockTooRecent {
                got: 1500,
                newest: 1000
            }
        ));
    }

    #[tokio::test]
    async fn rejects_block_within_min_confirmations() {
        let v = verifier(256, 12);
        let err = v
            .check(995, B256::ZERO, /* latest */ 1000)
            .await
            .unwrap_err();
        // newest_accepted = 1000 - 12 = 988; got = 995 > 988
        assert!(matches!(
            err,
            VerifyError::BlockTooRecent {
                got: 995,
                newest: 988
            }
        ));
    }

    #[tokio::test]
    async fn rejects_block_older_than_window() {
        let v = verifier(100, 0);
        let err = v
            .check(800, B256::ZERO, /* latest */ 1000)
            .await
            .unwrap_err();
        // oldest_accepted = 900; got = 800 < 900
        assert!(matches!(
            err,
            VerifyError::BlockTooOld {
                got: 800,
                oldest: 900
            }
        ));
    }

    #[tokio::test]
    async fn min_confirmations_zero_accepts_head() {
        // We can't go all the way to a successful check without the RPC, but
        // we can confirm the window check passes (no early `Err`) and the
        // failure comes from the RPC layer below.
        let v = verifier(256, 0);
        let err = v
            .check(1000, B256::ZERO, /* latest */ 1000)
            .await
            .unwrap_err();
        assert!(matches!(err, VerifyError::Rpc(_)));
    }
}
