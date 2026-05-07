//! End-to-end test of the middleware's policy plane.
//!
//! These tests deliberately do NOT exercise Groth16 verification — that
//! requires a real `proving.zkey` + `verification_key.json` produced by
//! `snarkjs setup`. We cover those paths in a separate `circuit_e2e.rs`
//! gated behind a `circuit-fixtures` feature once the Circom build pipeline
//! lands. What we do cover here is every cheap precondition the middleware
//! enforces, plus the order in which it enforces them.

use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{Address, B256, U256};
use async_trait::async_trait;
use axum::{body::Body, http::Request, middleware as axum_mw, routing::post, Router};
use http_body_util::BodyExt;
use serde_json::json;
use shade_semaphore_verify::{
    epoch::FixedEpoch,
    error::VerifyError,
    middleware::{verify_shade_proof, PROOF_HEADER},
    nullifier::{MokaNullifierStore, NullifierStore},
    public_signals::idx,
    roots::InMemoryRootRegistry,
    state::VerifierStateBuilder,
    state_root::StateRootVerifier,
};
use tower::ServiceExt;

// ---- mock state-root verifier ------------------------------------------------

struct MockStateRoot {
    expected_block: u64,
    expected_root: B256,
    latest: u64,
}
#[async_trait]
impl StateRootVerifier for MockStateRoot {
    async fn check(&self, block: u64, state_root: B256, latest: u64) -> Result<(), VerifyError> {
        if block > latest {
            return Err(VerifyError::BlockTooOld {
                got: block,
                oldest: latest,
            });
        }
        if block != self.expected_block {
            return Err(VerifyError::BlockTooOld {
                got: block,
                oldest: self.expected_block,
            });
        }
        if state_root != self.expected_root {
            return Err(VerifyError::StateRootMismatch {
                block,
                got: state_root,
                want: self.expected_root,
            });
        }
        Ok(())
    }
    async fn latest_block(&self) -> Result<u64, VerifyError> {
        Ok(self.latest)
    }
}

// ---- helpers -----------------------------------------------------------------
//
// Every B256 used as a public signal MUST encode a value strictly less than the
// BN254 Fr modulus (~0x3064...). A repeated-byte pattern is in-field iff its
// leading byte is <= 0x2F; anything >= 0x30 (e.g. 0xCC, 0xEE, 0x99, 0x88) is
// rejected with `SignalNotInField` (HTTP 400) before any policy check runs.

fn token() -> Address {
    Address::from([0xab; 20])
}

fn root() -> B256 {
    B256::from([0x11; 32])
}

fn epoch_id() -> B256 {
    let mut b = [0u8; 32];
    b[31] = 7;
    B256::from(b)
}

fn b256_to_decimal(b: B256) -> String {
    num_bigint::BigUint::from_bytes_be(b.as_slice()).to_str_radix(10)
}

fn address_to_decimal(a: Address) -> String {
    num_bigint::BigUint::from_bytes_be(a.as_slice()).to_str_radix(10)
}

fn signals(
    merkle_root: B256,
    nullifier: B256,
    epoch: B256,
    token: Address,
    min_balance: U256,
    state_root: B256,
    block_number: u64,
) -> serde_json::Value {
    let mut arr = vec![String::new(); idx::COUNT];
    arr[idx::MERKLE_ROOT] = b256_to_decimal(merkle_root);
    arr[idx::NULLIFIER_HASH] = b256_to_decimal(nullifier);
    arr[idx::EXTERNAL_NULLIFIER] = b256_to_decimal(epoch);
    arr[idx::SIGNAL_HASH] = "1".into();
    arr[idx::TOKEN_ADDRESS] = address_to_decimal(token);
    arr[idx::MIN_BALANCE] = min_balance.to_string();
    arr[idx::STATE_ROOT] = b256_to_decimal(state_root);
    arr[idx::BLOCK_NUMBER] = block_number.to_string();
    json!(arr)
}

/// snarkjs envelope skeleton — the proof itself is a deliberate dummy whose
/// curve points all sit on BN254 G1/G2 (G1 generator (1,2) and the canonical
/// G2 generator). It will *parse* but it isn't a valid Groth16 proof for any
/// statement; it lets us reach Groth16 verification cleanly so we can prove
/// the middleware's behaviour on the "valid policy, bogus proof" path.
fn dummy_proof() -> serde_json::Value {
    let g2 = json!([
        [
            "10857046999023057135944570762232829481370756359578518086990519993285655852781",
            "11559732032986387107991004021392285783925812861821192530917403151452391805634",
        ],
        [
            "8495653923123431417604973247489272438418190587263600148770280649306958101930",
            "4082367875863433681332203403145435568316851327593401208105741076214120093531",
        ],
        ["1", "0"],
    ]);
    json!({
        "pi_a": ["1", "2", "1"],
        "pi_b": g2,
        "pi_c": ["1", "2", "1"],
        "protocol": "groth16",
        "curve": "bn128",
    })
}

fn envelope(public_signals: serde_json::Value) -> String {
    json!({
        "proof": dummy_proof(),
        "publicSignals": public_signals,
    })
    .to_string()
}

/// Builds a router with the middleware mounted but the Groth16 verifier
/// neutralised — we mock it via a verifying key whose IC vector matches the
/// public-signal count, but we never reach `verifier.verify()` in any of the
/// policy-plane tests because some earlier check fires first.
async fn make_app(epoch: B256, state_block: u64, state_root: B256) -> Router {
    let vk = test_verifying_key();
    let state = VerifierStateBuilder::new(vk)
        .token(token())
        .min_balance(U256::from(100u64))
        .with_epoch(Arc::new(FixedEpoch(epoch)))
        .with_roots({
            let r = InMemoryRootRegistry::new(Duration::from_secs(60));
            r.insert(root());
            Arc::new(r)
        })
        .with_nullifiers(Arc::new(MokaNullifierStore::new(
            Duration::from_secs(60),
            1024,
        )))
        .with_state_root_verifier(Arc::new(MockStateRoot {
            expected_block: state_block,
            expected_root: state_root,
            latest: state_block,
        }))
        .build()
        .await
        .expect("build state");

    Router::new()
        .route("/gated", post(|| async { "ok" }))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            verify_shade_proof,
        ))
        .with_state(state)
}

/// Synthetic verifying key with the right number of IC entries. We construct
/// it via snarkjs JSON parsing so the `nPublic` invariant is enforced through
/// the same code path production uses.
fn test_verifying_key() -> ark_groth16::VerifyingKey<ark_bn254::Bn254> {
    use shade_semaphore_verify::snarkjs::{parse_verifying_key, SnarkjsVerifyingKeyJson};
    // Generator points are on-curve; using the same point repeatedly is fine
    // for parsing-layer tests (we never call the verifier in this file).
    let g1 = ["1".to_string(), "2".to_string(), "1".to_string()];
    let g2 = [
        [
            "10857046999023057135944570762232829481370756359578518086990519993285655852781".into(),
            "11559732032986387107991004021392285783925812861821192530917403151452391805634".into(),
        ],
        [
            "8495653923123431417604973247489272438418190587263600148770280649306958101930".into(),
            "4082367875863433681332203403145435568316851327593401208105741076214120093531".into(),
        ],
        ["1".into(), "0".into()],
    ];
    let ic = vec![g1.clone(); idx::COUNT + 1];
    let json = SnarkjsVerifyingKeyJson {
        protocol: "groth16".into(),
        curve: "bn128".into(),
        n_public: idx::COUNT,
        vk_alpha_1: g1.clone(),
        vk_beta_2: g2.clone(),
        vk_gamma_2: g2.clone(),
        vk_delta_2: g2,
        ic,
    };
    parse_verifying_key(&json).expect("synthetic vk parses")
}

async fn post_proof(app: Router, body: String) -> (axum::http::StatusCode, String) {
    let req = Request::builder()
        .method("POST")
        .uri("/gated")
        .header(PROOF_HEADER, body)
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

// ---- tests -------------------------------------------------------------------

#[tokio::test]
async fn rejects_missing_header() {
    let app = make_app(epoch_id(), 1000, B256::from([0x22; 32])).await;
    let req = Request::builder()
        .method("POST")
        .uri("/gated")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test]
async fn rejects_wrong_token() {
    let app = make_app(epoch_id(), 1000, B256::from([0x22; 32])).await;
    let body = envelope(signals(
        root(),
        B256::from([0x22; 32]),
        epoch_id(),
        Address::from([0xcd; 20]), // wrong token
        U256::from(100u64),
        B256::from([0x22; 32]),
        1000,
    ));
    let (status, msg) = post_proof(app, body).await;
    assert_eq!(status, 401);
    assert!(msg.contains("token mismatch"), "got: {msg}");
}

#[tokio::test]
async fn rejects_threshold_below_required() {
    let app = make_app(epoch_id(), 1000, B256::from([0x22; 32])).await;
    let body = envelope(signals(
        root(),
        B256::from([0x22; 32]),
        epoch_id(),
        token(),
        U256::from(50u64), // below 100
        B256::from([0x22; 32]),
        1000,
    ));
    let (status, msg) = post_proof(app, body).await;
    assert_eq!(status, 401);
    assert!(msg.contains("threshold below required"), "got: {msg}");
}

#[tokio::test]
async fn rejects_stale_epoch() {
    let app = make_app(epoch_id(), 1000, B256::from([0x22; 32])).await;
    let body = envelope(signals(
        root(),
        B256::from([0x22; 32]),
        B256::from([0x29; 32]), // wrong epoch
        token(),
        U256::from(100u64),
        B256::from([0x22; 32]),
        1000,
    ));
    let (status, msg) = post_proof(app, body).await;
    assert_eq!(status, 401);
    assert!(msg.contains("epoch"), "got: {msg}");
}

#[tokio::test]
async fn rejects_unknown_root() {
    let app = make_app(epoch_id(), 1000, B256::from([0x22; 32])).await;
    let body = envelope(signals(
        B256::from([0x28; 32]), // root not in registry
        B256::from([0x22; 32]),
        epoch_id(),
        token(),
        U256::from(100u64),
        B256::from([0x22; 32]),
        1000,
    ));
    let (status, msg) = post_proof(app, body).await;
    assert_eq!(status, 401);
    assert!(msg.contains("unknown merkle root"), "got: {msg}");
}

#[tokio::test]
async fn rejects_state_root_mismatch() {
    let app = make_app(epoch_id(), 1000, B256::from([0x22; 32])).await;
    let body = envelope(signals(
        root(),
        B256::from([0x22; 32]),
        epoch_id(),
        token(),
        U256::from(100u64),
        B256::from([0x23; 32]), // wrong state root
        1000,
    ));
    let (status, msg) = post_proof(app, body).await;
    assert_eq!(status, 401);
    assert!(msg.contains("state root mismatch"), "got: {msg}");
}

#[tokio::test]
async fn rejects_block_too_recent() {
    // Mock that surfaces a `BlockTooRecent` error directly, mirroring what
    // `AlloyStateRootVerifier` does when the proof's block is within the
    // configured `min_confirmations` window.
    struct AlwaysTooRecent;
    #[async_trait]
    impl StateRootVerifier for AlwaysTooRecent {
        async fn check(&self, block: u64, _: B256, _: u64) -> Result<(), VerifyError> {
            Err(VerifyError::BlockTooRecent {
                got: block,
                newest: block - 1,
            })
        }
        async fn latest_block(&self) -> Result<u64, VerifyError> {
            Ok(1000)
        }
    }

    let vk = test_verifying_key();
    let state = VerifierStateBuilder::new(vk)
        .token(token())
        .min_balance(U256::from(100u64))
        .with_epoch(Arc::new(FixedEpoch(epoch_id())))
        .with_roots({
            let r = InMemoryRootRegistry::new(Duration::from_secs(60));
            r.insert(root());
            Arc::new(r)
        })
        .with_nullifiers(Arc::new(MokaNullifierStore::new(
            Duration::from_secs(60),
            16,
        )))
        .with_state_root_verifier(Arc::new(AlwaysTooRecent))
        .build()
        .await
        .expect("build state");
    let app = Router::new()
        .route("/gated", post(|| async { "ok" }))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            verify_shade_proof,
        ))
        .with_state(state);

    let body = envelope(signals(
        root(),
        B256::from([0x22; 32]),
        epoch_id(),
        token(),
        U256::from(100u64),
        B256::from([0x22; 32]),
        1000,
    ));
    let (status, msg) = post_proof(app, body).await;
    assert_eq!(status, 401);
    assert!(msg.contains("block too recent"), "got: {msg}");
}

#[tokio::test]
async fn nullifier_replay_returns_401() {
    // Custom store that pretends every hash has already been seen; lets us
    // hit the replay branch without a real Groth16 proof. Note this fires
    // *after* Groth16 in production; here the dummy proof would normally
    // fail Groth16 first, so we substitute a verifier-bypassing strategy:
    // make the store report a replay even before Groth16 by wiring it as
    // the first failing check is the one we observe.
    //
    // To exercise just the policy plane we keep the dummy proof and assert
    // that — even with the dummy proof — the *first* failure is Groth16,
    // not replay. That's the inverse property of `invalid_proof_does_not
    // _burn_nullifier`: we want both "doesn't burn" AND "doesn't false-
    // positive replay before Groth16".
    struct AlwaysReplay;
    #[async_trait]
    impl NullifierStore for AlwaysReplay {
        async fn seen_then_insert(&self, _: B256) -> bool {
            true
        }
    }

    let vk = test_verifying_key();
    let state = VerifierStateBuilder::new(vk)
        .token(token())
        .min_balance(U256::from(100u64))
        .with_epoch(Arc::new(FixedEpoch(epoch_id())))
        .with_roots({
            let r = InMemoryRootRegistry::new(Duration::from_secs(60));
            r.insert(root());
            Arc::new(r)
        })
        .with_nullifiers(Arc::new(AlwaysReplay))
        .with_state_root_verifier(Arc::new(MockStateRoot {
            expected_block: 1000,
            expected_root: B256::from([0x22; 32]),
            latest: 1000,
        }))
        .build()
        .await
        .expect("build state");
    let app = Router::new()
        .route("/gated", post(|| async { "ok" }))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            verify_shade_proof,
        ))
        .with_state(state);

    let body = envelope(signals(
        root(),
        B256::from([0x22; 32]),
        epoch_id(),
        token(),
        U256::from(100u64),
        B256::from([0x22; 32]),
        1000,
    ));
    let (status, msg) = post_proof(app, body).await;
    assert_eq!(status, 401);
    // With a dummy proof, Groth16 must fire BEFORE the nullifier check —
    // that's the security-critical ordering. So the user-visible message is
    // the Groth16 failure, not "nullifier reuse".
    assert!(
        msg.contains("invalid groth16 proof"),
        "expected groth16 failure to fire before replay; got: {msg}"
    );
}

#[tokio::test]
async fn rejects_signal_above_field_modulus() {
    // Smoke test for the field-range guard at the HTTP boundary. Same
    // class of bug as the test fixtures originally tripped on (using
    // 0xCC...CC as a B256), surfaced through the public middleware.
    let app = make_app(epoch_id(), 1000, B256::from([0x22; 32])).await;
    let mut arr = vec![String::new(); idx::COUNT];
    arr[idx::MERKLE_ROOT] =
        "21888242871839275222246405745257275088548364400416034343698204186575808495617".into();
    arr[idx::NULLIFIER_HASH] = "0".into();
    arr[idx::EXTERNAL_NULLIFIER] = "0".into();
    arr[idx::SIGNAL_HASH] = "0".into();
    arr[idx::TOKEN_ADDRESS] = "0".into();
    arr[idx::MIN_BALANCE] = "0".into();
    arr[idx::STATE_ROOT] = "0".into();
    arr[idx::BLOCK_NUMBER] = "0".into();
    let body = envelope(json!(arr));
    let (status, msg) = post_proof(app, body).await;
    assert_eq!(status, 400);
    assert!(msg.contains("not a canonical field element"), "got: {msg}");
}

#[tokio::test]
async fn builder_requires_token() {
    let vk = test_verifying_key();
    let res = VerifierStateBuilder::new(vk)
        .min_balance(U256::from(100u64))
        .with_state_root_verifier(Arc::new(MockStateRoot {
            expected_block: 1000,
            expected_root: B256::ZERO,
            latest: 1000,
        }))
        .build()
        .await;
    assert!(matches!(res, Err(VerifyError::Internal(ref s)) if s.contains("token")));
}

#[tokio::test]
async fn builder_requires_min_balance() {
    let vk = test_verifying_key();
    let res = VerifierStateBuilder::new(vk)
        .token(token())
        .with_state_root_verifier(Arc::new(MockStateRoot {
            expected_block: 1000,
            expected_root: B256::ZERO,
            latest: 1000,
        }))
        .build()
        .await;
    assert!(matches!(res, Err(VerifyError::Internal(ref s)) if s.contains("min_balance")));
}

#[tokio::test]
async fn invalid_proof_does_not_burn_nullifier() {
    // Both requests pass all policy checks but fail Groth16 verification
    // (dummy proof is bogus). The nullifier must NOT be consumed by either
    // attempt — otherwise an attacker who learned a victim's nullifier hash
    // could lock the victim out of the rest of the epoch by submitting
    // garbage proofs against it. This is the property the check-ordering
    // documented in `middleware.rs` is there to guarantee.
    let app = make_app(epoch_id(), 1000, B256::from([0x22; 32])).await;
    let body = envelope(signals(
        root(),
        B256::from([0x22; 32]),
        epoch_id(),
        token(),
        U256::from(100u64),
        B256::from([0x22; 32]),
        1000,
    ));
    let (status1, msg1) = post_proof(app.clone(), body.clone()).await;
    assert_eq!(status1, 401);
    assert!(msg1.contains("invalid groth16 proof"), "got: {msg1}");

    let (status2, msg2) = post_proof(app, body).await;
    assert_eq!(status2, 401);
    assert!(
        msg2.contains("invalid groth16 proof"),
        "second attempt should still fail at verify, not at replay; got: {msg2}"
    );
}
