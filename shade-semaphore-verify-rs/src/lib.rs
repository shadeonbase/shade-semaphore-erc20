//! Verifier middleware for the SHADE Semaphore-ERC20 subscription proof
//! system. See `README.md` for the public-signal layout and the order in
//! which middleware checks fire.

pub mod epoch;
pub mod error;
pub mod middleware;
pub mod nullifier;
pub mod public_signals;
pub mod roots;
pub mod snarkjs;
pub mod state;
pub mod state_root;
pub mod verifier;

pub use error::VerifyError;
pub use middleware::{verify_shade_proof, PROOF_HEADER};
pub use public_signals::{PublicSignals, PublicSignalsWire};
pub use state::{VerifierState, VerifierStateBuilder};
pub use verifier::ShadeVerifier;
