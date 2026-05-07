//! Parsers for the JSON formats emitted by `snarkjs`:
//!   - `proof.json`              -> [`ark_groth16::Proof<Bn254>`]
//!   - `verification_key.json`   -> [`ark_groth16::VerifyingKey<Bn254>`]
//!
//! snarkjs writes G1 points as `[x, y, z]` and G2 points as
//! `[[x.c0, x.c1], [y.c0, y.c1], [z.c0, z.c1]]`, with field elements as
//! decimal strings. We reject points that aren't on the curve or aren't in
//! the prime-order subgroup.

use std::path::Path;
use std::str::FromStr;

use ark_bn254::{Bn254, Fq, Fq2, G1Affine, G2Affine};
use ark_ff::PrimeField;
use ark_groth16::{Proof, VerifyingKey};
use num_bigint::BigUint;
use serde_json::Value;

use crate::error::VerifyError;
use crate::public_signals::{idx, PublicSignalsWire};

/// snarkjs `proof.json` envelope.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SnarkjsProofJson {
    pub pi_a: [String; 3],
    pub pi_b: [[String; 2]; 3],
    pub pi_c: [String; 3],
    pub protocol: String,
    #[serde(default)]
    pub curve: String,
}

/// snarkjs `verification_key.json` envelope (Groth16 / BN254).
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SnarkjsVerifyingKeyJson {
    pub protocol: String,
    #[serde(default)]
    pub curve: String,
    #[serde(rename = "nPublic")]
    pub n_public: usize,

    pub vk_alpha_1: [String; 3],
    pub vk_beta_2: [[String; 2]; 3],
    pub vk_gamma_2: [[String; 2]; 3],
    pub vk_delta_2: [[String; 2]; 3],

    #[serde(rename = "IC")]
    pub ic: Vec<[String; 3]>,
}

/// The on-wire envelope a client posts in `x-shade-proof`. Owns both the
/// proof itself and the public signals it commits to.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct SignedProofEnvelope {
    pub proof: SnarkjsProofJson,
    #[serde(rename = "publicSignals")]
    pub public_signals: PublicSignalsWire,
}

pub fn parse_proof(p: &SnarkjsProofJson) -> Result<Proof<Bn254>, VerifyError> {
    if !p.protocol.eq_ignore_ascii_case("groth16") {
        return Err(VerifyError::UnsupportedProtocol(p.protocol.clone()));
    }
    Ok(Proof {
        a: g1_from_strs(&p.pi_a)?,
        b: g2_from_strs(&p.pi_b)?,
        c: g1_from_strs(&p.pi_c)?,
    })
}

pub fn parse_verifying_key(
    vk: &SnarkjsVerifyingKeyJson,
) -> Result<VerifyingKey<Bn254>, VerifyError> {
    if !vk.protocol.eq_ignore_ascii_case("groth16") {
        return Err(VerifyError::UnsupportedProtocol(vk.protocol.clone()));
    }
    if vk.n_public != idx::COUNT {
        return Err(VerifyError::VkPublicCount {
            got: vk.n_public,
            want: idx::COUNT,
        });
    }
    if vk.ic.len() != vk.n_public + 1 {
        return Err(VerifyError::VkIcLength {
            got: vk.ic.len(),
            want: vk.n_public + 1,
        });
    }

    let gamma_abc_g1 = vk
        .ic
        .iter()
        .map(g1_from_strs)
        .collect::<Result<Vec<_>, _>>()?;

    Ok(VerifyingKey {
        alpha_g1: g1_from_strs(&vk.vk_alpha_1)?,
        beta_g2: g2_from_strs(&vk.vk_beta_2)?,
        gamma_g2: g2_from_strs(&vk.vk_gamma_2)?,
        delta_g2: g2_from_strs(&vk.vk_delta_2)?,
        gamma_abc_g1,
    })
}

pub fn load_verifying_key_from_file(
    path: impl AsRef<Path>,
) -> Result<VerifyingKey<Bn254>, VerifyError> {
    let bytes = std::fs::read(path.as_ref()).map_err(VerifyError::Io)?;
    let json: SnarkjsVerifyingKeyJson =
        serde_json::from_slice(&bytes).map_err(VerifyError::Json)?;
    parse_verifying_key(&json)
}

pub fn load_verifying_key_from_value(v: &Value) -> Result<VerifyingKey<Bn254>, VerifyError> {
    let json: SnarkjsVerifyingKeyJson =
        serde_json::from_value(v.clone()).map_err(VerifyError::Json)?;
    parse_verifying_key(&json)
}

// ---- field/curve helpers ----

fn fq_from_str(s: &str) -> Result<Fq, VerifyError> {
    let big =
        BigUint::from_str(s).map_err(|e| VerifyError::ParseSignal(format!("Fq decimal: {e}")))?;
    Ok(Fq::from_le_bytes_mod_order(&big.to_bytes_le()))
}

fn fq2_from_strs(arr: &[String; 2]) -> Result<Fq2, VerifyError> {
    Ok(Fq2::new(fq_from_str(&arr[0])?, fq_from_str(&arr[1])?))
}

fn g1_from_strs(arr: &[String; 3]) -> Result<G1Affine, VerifyError> {
    // snarkjs serialises in projective form; the third coordinate is "0"
    // for the identity and "1" for any other affine point.
    let z = arr[2].as_str();
    if z == "0" {
        return Ok(G1Affine::identity());
    }
    if z != "1" {
        return Err(VerifyError::CurvePoint(format!("non-affine G1 (z = {z})")));
    }
    let p = G1Affine::new_unchecked(fq_from_str(&arr[0])?, fq_from_str(&arr[1])?);
    if !p.is_on_curve() {
        return Err(VerifyError::CurvePoint("G1 point not on curve".into()));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(VerifyError::CurvePoint(
            "G1 not in prime-order subgroup".into(),
        ));
    }
    Ok(p)
}

fn g2_from_strs(arr: &[[String; 2]; 3]) -> Result<G2Affine, VerifyError> {
    let z = &arr[2];
    if z[0] == "0" && z[1] == "0" {
        return Ok(G2Affine::identity());
    }
    if !(z[0] == "1" && z[1] == "0") {
        return Err(VerifyError::CurvePoint(format!(
            "non-affine G2 (z = [{}, {}])",
            z[0], z[1]
        )));
    }
    let p = G2Affine::new_unchecked(fq2_from_strs(&arr[0])?, fq2_from_strs(&arr[1])?);
    if !p.is_on_curve() {
        return Err(VerifyError::CurvePoint("G2 point not on curve".into()));
    }
    if !p.is_in_correct_subgroup_assuming_on_curve() {
        return Err(VerifyError::CurvePoint(
            "G2 not in prime-order subgroup".into(),
        ));
    }
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_groth16_protocol() {
        let p = SnarkjsProofJson {
            pi_a: ["1".into(), "2".into(), "1".into()],
            pi_b: [
                ["1".into(), "0".into()],
                ["1".into(), "0".into()],
                ["1".into(), "0".into()],
            ],
            pi_c: ["1".into(), "2".into(), "1".into()],
            protocol: "plonk".into(),
            curve: "bn128".into(),
        };
        assert!(matches!(
            parse_proof(&p),
            Err(VerifyError::UnsupportedProtocol(_))
        ));
    }

    #[test]
    fn rejects_off_curve_g1() {
        // (1, 2) is not on BN254's G1 curve y^2 = x^3 + 3.
        let p = SnarkjsProofJson {
            pi_a: ["1".into(), "2".into(), "1".into()],
            pi_b: [
                ["1".into(), "0".into()],
                ["1".into(), "0".into()],
                ["1".into(), "0".into()],
            ],
            pi_c: ["1".into(), "2".into(), "1".into()],
            protocol: "groth16".into(),
            curve: "bn128".into(),
        };
        assert!(matches!(parse_proof(&p), Err(VerifyError::CurvePoint(_))));
    }
}
