use std::sync::Arc;

use ark_bn254::Bn254;
use ark_groth16::{prepare_verifying_key, Groth16, PreparedVerifyingKey, VerifyingKey};

use crate::error::VerifyError;
use crate::public_signals::{to_field_inputs, PublicSignalsWire};
use crate::snarkjs::{parse_proof, SnarkjsProofJson};

/// Pre-processed Groth16 verifier. Cheap to clone (`Arc` inside).
#[derive(Clone)]
pub struct ShadeVerifier {
    pvk: Arc<PreparedVerifyingKey<Bn254>>,
}

impl ShadeVerifier {
    pub fn new(vk: VerifyingKey<Bn254>) -> Self {
        Self {
            pvk: Arc::new(prepare_verifying_key(&vk)),
        }
    }

    pub fn pvk(&self) -> &PreparedVerifyingKey<Bn254> {
        &self.pvk
    }

    /// Verify a parsed snarkjs proof against the supplied public signals.
    /// Returns `Ok(())` on success, `Err(VerifyError::InvalidProof)` on a
    /// soundness failure, or another error for malformed inputs.
    pub fn verify(
        &self,
        proof: &SnarkjsProofJson,
        wire: &PublicSignalsWire,
    ) -> Result<(), VerifyError> {
        let proof = parse_proof(proof)?;
        let inputs = to_field_inputs(wire)?;

        let ok = Groth16::<Bn254>::verify_proof(&self.pvk, &proof, &inputs)
            .map_err(|e| VerifyError::Internal(format!("groth16: {e}")))?;
        if ok {
            Ok(())
        } else {
            Err(VerifyError::InvalidProof)
        }
    }
}
