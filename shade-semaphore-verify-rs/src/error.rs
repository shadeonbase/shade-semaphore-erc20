use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum VerifyError {
    // ---- input parsing ----
    #[error("missing x-shade-proof header")]
    MissingHeader,
    #[error("malformed x-shade-proof header: {0}")]
    MalformedHeader(String),
    #[error("public signals length mismatch: got {got}, want {want}")]
    SignalsLength { got: usize, want: usize },
    #[error("public signal parse failure: {0}")]
    ParseSignal(String),
    #[error("public signal {idx} is not a canonical field element (>= BN254 Fr modulus)")]
    SignalNotInField { idx: usize },
    #[error("verifying key public-input count mismatch: got {got}, want {want}")]
    VkPublicCount { got: usize, want: usize },
    #[error("verifying key IC length mismatch: got {got}, want {want}")]
    VkIcLength { got: usize, want: usize },
    #[error("unsupported protocol: {0} (only groth16 is supported)")]
    UnsupportedProtocol(String),
    #[error("invalid curve point: {0}")]
    CurvePoint(String),

    // ---- policy ----
    #[error("token mismatch: proof bound to {got:#x}, server expects {want:#x}")]
    TokenMismatch {
        got: alloy_primitives::Address,
        want: alloy_primitives::Address,
    },
    #[error("threshold below required: proof attests {got}, server requires {want}")]
    ThresholdBelow {
        got: alloy_primitives::U256,
        want: alloy_primitives::U256,
    },
    #[error("epoch mismatch: proof carries {got:#x}, current epoch is {want:#x}")]
    StaleEpoch {
        got: alloy_primitives::B256,
        want: alloy_primitives::B256,
    },
    #[error("unknown merkle root {root:#x}")]
    UnknownRoot { root: alloy_primitives::B256 },
    #[error("nullifier reuse: {hash:#x}")]
    NullifierReuse { hash: alloy_primitives::B256 },
    #[error("block too old: proof at #{got}, oldest accepted #{oldest}")]
    BlockTooOld { got: u64, oldest: u64 },
    #[error("block too recent: proof at #{got}, newest accepted #{newest} (waiting for {} more confirmations)", got - newest)]
    BlockTooRecent { got: u64, newest: u64 },
    #[error("state root mismatch at #{block}: proof has {got:#x}, chain has {want:#x}")]
    StateRootMismatch {
        block: u64,
        got: alloy_primitives::B256,
        want: alloy_primitives::B256,
    },

    // ---- verification ----
    #[error("invalid groth16 proof")]
    InvalidProof,

    // ---- infra ----
    #[error("rpc error: {0}")]
    Rpc(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("internal: {0}")]
    Internal(String),
}

impl VerifyError {
    pub fn status(&self) -> StatusCode {
        use VerifyError::*;
        match self {
            MissingHeader
            | MalformedHeader(_)
            | SignalsLength { .. }
            | ParseSignal(_)
            | SignalNotInField { .. }
            | UnsupportedProtocol(_)
            | CurvePoint(_) => StatusCode::BAD_REQUEST,
            TokenMismatch { .. }
            | ThresholdBelow { .. }
            | StaleEpoch { .. }
            | UnknownRoot { .. }
            | NullifierReuse { .. }
            | BlockTooOld { .. }
            | BlockTooRecent { .. }
            | StateRootMismatch { .. }
            | InvalidProof => StatusCode::UNAUTHORIZED,
            VkPublicCount { .. } | VkIcLength { .. } | Internal(_) | Rpc(_) | Io(_) | Json(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}

impl IntoResponse for VerifyError {
    fn into_response(self) -> Response {
        // Don't leak internals to clients; log at the call site.
        let status = self.status();
        let body = if status == StatusCode::INTERNAL_SERVER_ERROR {
            "internal error".to_string()
        } else {
            self.to_string()
        };
        (status, body).into_response()
    }
}
