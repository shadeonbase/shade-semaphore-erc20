//! The single Axum middleware function. Order of checks is deliberate:
//!   1. Cheapest first (header presence, JSON parse, length).
//!   2. Policy fields the proof commits to (token, threshold, epoch).
//!   3. Merkle root lookup.
//!   4. State-root oracle (one cached RPC round trip).
//!   5. Groth16 verification — the only step with non-trivial CPU cost.
//!   6. Atomic nullifier test-and-set, AFTER Groth16 succeeds.
//!
//! Step 6 must run last. If it ran before Groth16, anyone who learned a
//! nullifier hash (e.g. by sniffing a previous request) could spend it with
//! a junk proof and lock the legitimate user out for the rest of the epoch.
//! Running test-and-set last means an invalid proof costs us a Groth16
//! pairing but never permanently consumes the user's epoch slot.

use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::Response;
use tracing::debug;

use crate::error::VerifyError;
use crate::public_signals::PublicSignals;
use crate::snarkjs::SignedProofEnvelope;
use crate::state::VerifierState;

pub const PROOF_HEADER: &str = "x-shade-proof";

pub async fn verify_shade_proof(
    State(state): State<VerifierState>,
    req: Request,
    next: Next,
) -> Result<Response, VerifyError> {
    let envelope = extract_envelope(req.headers())?;
    let signals = envelope.public_signals.parse()?;
    enforce(&state, &envelope, &signals).await?;
    Ok(next.run(req).await)
}

fn extract_envelope(headers: &HeaderMap) -> Result<SignedProofEnvelope, VerifyError> {
    let raw = headers
        .get(PROOF_HEADER)
        .ok_or(VerifyError::MissingHeader)?
        .to_str()
        .map_err(|e| VerifyError::MalformedHeader(format!("non-ascii header: {e}")))?;
    serde_json::from_str(raw).map_err(|e| VerifyError::MalformedHeader(e.to_string()))
}

async fn enforce(
    state: &VerifierState,
    envelope: &SignedProofEnvelope,
    signals: &PublicSignals,
) -> Result<(), VerifyError> {
    // 1. Token binding — case-insensitive equality on the 20-byte address.
    if signals.token_address != state.token {
        return Err(VerifyError::TokenMismatch {
            got: signals.token_address,
            want: state.token,
        });
    }

    // 2. Threshold — server may require at-or-above what the proof attests.
    if signals.min_balance < state.min_balance {
        return Err(VerifyError::ThresholdBelow {
            got: signals.min_balance,
            want: state.min_balance,
        });
    }

    // 3. Epoch freshness.
    let current_epoch = state.epoch.current().await;
    if signals.external_nullifier != current_epoch {
        return Err(VerifyError::StaleEpoch {
            got: signals.external_nullifier,
            want: current_epoch,
        });
    }

    // 4. Merkle root must be one we currently consider canonical.
    if !state.roots.is_recent(&signals.merkle_root).await {
        return Err(VerifyError::UnknownRoot {
            root: signals.merkle_root,
        });
    }

    // 5. State-root binding (one RPC round trip; cached). Also bounds the
    //    block window — proofs older than `max_age_blocks` are rejected.
    let latest = state.state_root.latest_block().await?;
    state
        .state_root
        .check(signals.block_number, signals.state_root, latest)
        .await?;

    // 6. Groth16 verification. Comes before the nullifier write so an
    //    invalid proof can't burn the nullifier (see module docstring).
    state
        .verifier
        .verify(&envelope.proof, &envelope.public_signals)?;

    // 7. Atomic nullifier test-and-set. If we lose the race against another
    //    concurrent task with the same nullifier, treat it as replay — only
    //    one of N concurrent identical-nullifier proofs is allowed through,
    //    even if all of them are individually valid.
    if state
        .nullifiers
        .seen_then_insert(signals.nullifier_hash)
        .await
    {
        return Err(VerifyError::NullifierReuse {
            hash: signals.nullifier_hash,
        });
    }

    debug!(block = signals.block_number, "proof accepted");
    Ok(())
}
