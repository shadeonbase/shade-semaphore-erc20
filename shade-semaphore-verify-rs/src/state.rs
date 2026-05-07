use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, U256};
use ark_bn254::Bn254;
use ark_groth16::VerifyingKey;

use crate::epoch::{EpochOracle, TimeWindowEpoch};
use crate::error::VerifyError;
use crate::nullifier::{MokaNullifierStore, NullifierStore};
use crate::roots::{InMemoryRootRegistry, RootRegistry};
use crate::state_root::{AlloyStateRootVerifier, StateRootVerifier};
use crate::verifier::ShadeVerifier;

/// Everything the middleware needs at request time. Cheap to clone — all
/// expensive members live behind `Arc`.
#[derive(Clone)]
pub struct VerifierState {
    pub verifier: ShadeVerifier,
    pub roots: Arc<dyn RootRegistry>,
    pub nullifiers: Arc<dyn NullifierStore>,
    pub epoch: Arc<dyn EpochOracle>,
    pub state_root: Arc<dyn StateRootVerifier>,
    pub token: Address,
    pub min_balance: U256,
}

pub struct VerifierStateBuilder {
    vk: VerifyingKey<Bn254>,
    token: Option<Address>,
    min_balance: Option<U256>,
    epoch: Option<Arc<dyn EpochOracle>>,
    epoch_window: Duration,
    roots: Option<Arc<dyn RootRegistry>>,
    root_ttl: Duration,
    nullifiers: Option<Arc<dyn NullifierStore>>,
    nullifier_capacity: u64,
    state_root: Option<Arc<dyn StateRootVerifier>>,
    rpc_url: Option<String>,
    max_age_blocks: u64,
    min_confirmations: u64,
}

impl VerifierStateBuilder {
    pub fn new(vk: VerifyingKey<Bn254>) -> Self {
        Self {
            vk,
            token: None,
            min_balance: None,
            epoch: None,
            epoch_window: Duration::from_secs(3600),
            roots: None,
            root_ttl: Duration::from_secs(3600),
            nullifiers: None,
            nullifier_capacity: 1 << 16,
            state_root: None,
            rpc_url: None,
            max_age_blocks: 256, // Base ~2s blocks → ~8.5 min window
            min_confirmations: 0,
        }
    }

    pub fn token(mut self, token: Address) -> Self {
        self.token = Some(token);
        self
    }

    pub fn min_balance(mut self, min_balance: impl Into<U256>) -> Self {
        self.min_balance = Some(min_balance.into());
        self
    }

    pub fn epoch_window(mut self, window: Duration) -> Self {
        self.epoch_window = window;
        self
    }

    pub fn root_ttl(mut self, ttl: Duration) -> Self {
        self.root_ttl = ttl;
        self
    }

    pub fn rpc_url(mut self, url: impl Into<String>) -> Self {
        self.rpc_url = Some(url.into());
        self
    }

    pub fn max_age_blocks(mut self, n: u64) -> Self {
        self.max_age_blocks = n;
        self
    }

    /// Forwarded to [`AlloyStateRootVerifier::with_min_confirmations`] when
    /// the builder constructs a default state-root verifier. Ignored if
    /// `with_state_root_verifier(..)` is also called — in that case wire the
    /// confirmation depth on the verifier you pass in.
    pub fn min_confirmations(mut self, n: u64) -> Self {
        self.min_confirmations = n;
        self
    }

    pub fn nullifier_capacity(mut self, cap: u64) -> Self {
        self.nullifier_capacity = cap;
        self
    }

    pub fn with_epoch(mut self, e: Arc<dyn EpochOracle>) -> Self {
        self.epoch = Some(e);
        self
    }

    pub fn with_roots(mut self, r: Arc<dyn RootRegistry>) -> Self {
        self.roots = Some(r);
        self
    }

    pub fn with_nullifiers(mut self, n: Arc<dyn NullifierStore>) -> Self {
        self.nullifiers = Some(n);
        self
    }

    pub fn with_state_root_verifier(mut self, s: Arc<dyn StateRootVerifier>) -> Self {
        self.state_root = Some(s);
        self
    }

    pub async fn build(self) -> Result<VerifierState, VerifyError> {
        let token = self
            .token
            .ok_or_else(|| VerifyError::Internal("token not configured".into()))?;
        let min_balance = self
            .min_balance
            .ok_or_else(|| VerifyError::Internal("min_balance not configured".into()))?;

        let nullifiers: Arc<dyn NullifierStore> = self.nullifiers.unwrap_or_else(|| {
            // Nullifier TTL == one epoch: a stale entry past its epoch can't
            // be replayed because the epoch check rejects the proof first.
            Arc::new(MokaNullifierStore::new(
                self.epoch_window,
                self.nullifier_capacity,
            ))
        });

        let epoch: Arc<dyn EpochOracle> = self
            .epoch
            .unwrap_or_else(|| Arc::new(TimeWindowEpoch::new(self.epoch_window)));

        let roots: Arc<dyn RootRegistry> = self
            .roots
            .unwrap_or_else(|| Arc::new(InMemoryRootRegistry::new(self.root_ttl)));

        let state_root: Arc<dyn StateRootVerifier> = match self.state_root {
            Some(s) => s,
            None => {
                let url = self.rpc_url.ok_or_else(|| {
                    VerifyError::Internal(
                        "either with_state_root_verifier(..) or rpc_url(..) must be set".into(),
                    )
                })?;
                Arc::new(
                    AlloyStateRootVerifier::new(&url, self.max_age_blocks)?
                        .with_min_confirmations(self.min_confirmations),
                )
            }
        };

        Ok(VerifierState {
            verifier: ShadeVerifier::new(self.vk),
            roots,
            nullifiers,
            epoch,
            state_root,
            token,
            min_balance,
        })
    }
}
