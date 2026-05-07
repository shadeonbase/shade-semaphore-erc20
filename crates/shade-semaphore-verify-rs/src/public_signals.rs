use std::sync::OnceLock;

use alloy_primitives::{Address, B256, U256};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};

use crate::error::VerifyError;

/// Index of each named signal inside the snarkjs `publicSignals` array.
/// Must match the order declared in `circuits/shade_subscription.circom`.
pub mod idx {
    pub const MERKLE_ROOT: usize = 0;
    pub const NULLIFIER_HASH: usize = 1;
    pub const EXTERNAL_NULLIFIER: usize = 2;
    pub const SIGNAL_HASH: usize = 3;
    pub const TOKEN_ADDRESS: usize = 4;
    pub const MIN_BALANCE: usize = 5;
    pub const STATE_ROOT: usize = 6;
    pub const BLOCK_NUMBER: usize = 7;
    pub const COUNT: usize = 8;
}

/// BN254 scalar field order. Wire signals at or above this value are rejected
/// — a value `x >= r` would be silently reduced to `x mod r` when converted
/// to a field element, but the side-condition checks below would compare
/// against the unreduced `x`. That gap is exploitable: an attacker could
/// submit a wire value whose reduction matches the proof's committed value
/// while its raw form passes (or bypasses) the policy comparisons.
const FR_MODULUS_DECIMAL: &str =
    "21888242871839275222246405745257275088548364400416034343698204186575808495617";

fn fr_modulus() -> &'static BigUint {
    static M: OnceLock<BigUint> = OnceLock::new();
    M.get_or_init(|| {
        FR_MODULUS_DECIMAL
            .parse()
            .expect("FR_MODULUS_DECIMAL is a valid decimal literal")
    })
}

/// Strongly-typed view of the 8 public signals emitted by the SHADE
/// subscription circuit. Each value is stored in its natural domain
/// (address, U256, etc.) so downstream policy checks don't re-parse strings.
#[derive(Debug, Clone)]
pub struct PublicSignals {
    pub merkle_root: B256,
    pub nullifier_hash: B256,
    pub external_nullifier: B256,
    pub signal_hash: B256,
    pub token_address: Address,
    pub min_balance: U256,
    pub state_root: B256,
    pub block_number: u64,
}

/// Wire format coming in via `x-shade-proof` header. snarkjs gives us decimal
/// strings; we keep them in that form on the wire and parse on entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicSignalsWire(pub Vec<String>);

impl PublicSignalsWire {
    pub fn parse(&self) -> Result<PublicSignals, VerifyError> {
        if self.0.len() != idx::COUNT {
            return Err(VerifyError::SignalsLength {
                got: self.0.len(),
                want: idx::COUNT,
            });
        }
        // Range-check every signal up front so the typed view and the field
        // view can never disagree (see `FR_MODULUS_DECIMAL` rationale).
        let big: Vec<BigUint> = self
            .0
            .iter()
            .enumerate()
            .map(|(i, s)| canonical_field_biguint(s, i))
            .collect::<Result<_, _>>()?;

        Ok(PublicSignals {
            merkle_root: biguint_to_b256(&big[idx::MERKLE_ROOT], idx::MERKLE_ROOT)?,
            nullifier_hash: biguint_to_b256(&big[idx::NULLIFIER_HASH], idx::NULLIFIER_HASH)?,
            external_nullifier: biguint_to_b256(
                &big[idx::EXTERNAL_NULLIFIER],
                idx::EXTERNAL_NULLIFIER,
            )?,
            signal_hash: biguint_to_b256(&big[idx::SIGNAL_HASH], idx::SIGNAL_HASH)?,
            token_address: biguint_to_address(&big[idx::TOKEN_ADDRESS])?,
            min_balance: biguint_to_u256(&big[idx::MIN_BALANCE])?,
            state_root: biguint_to_b256(&big[idx::STATE_ROOT], idx::STATE_ROOT)?,
            block_number: biguint_to_u64(&big[idx::BLOCK_NUMBER])?,
        })
    }
}

/// Convert the wire-format strings into BN254 scalar-field elements, in the
/// exact order the proving system expects them. Same range checks as
/// `parse()` so callers can rely on both views agreeing.
pub fn to_field_inputs(wire: &PublicSignalsWire) -> Result<Vec<Fr>, VerifyError> {
    if wire.0.len() != idx::COUNT {
        return Err(VerifyError::SignalsLength {
            got: wire.0.len(),
            want: idx::COUNT,
        });
    }
    wire.0
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let big = canonical_field_biguint(s, i)?;
            Ok(Fr::from_le_bytes_mod_order(&big.to_bytes_le()))
        })
        .collect()
}

// ---- helpers ----

fn decimal_to_biguint(s: &str) -> Result<BigUint, VerifyError> {
    s.parse::<BigUint>()
        .map_err(|e| VerifyError::ParseSignal(format!("not a decimal integer: {e}")))
}

/// Parse a wire signal and confirm it is strictly less than the BN254 Fr
/// modulus. This is the only path through which decimal strings should
/// become anything else.
fn canonical_field_biguint(s: &str, i: usize) -> Result<BigUint, VerifyError> {
    let big = decimal_to_biguint(s)?;
    if &big >= fr_modulus() {
        return Err(VerifyError::SignalNotInField { idx: i });
    }
    Ok(big)
}

fn biguint_to_b256(big: &BigUint, i: usize) -> Result<B256, VerifyError> {
    let be = big.to_bytes_be();
    if be.len() > 32 {
        // Unreachable: `canonical_field_biguint` already bounds < r < 2^254.
        // The check is here for defence-in-depth in case someone wires this
        // helper into a fresh code path without the front-door range check.
        return Err(VerifyError::SignalNotInField { idx: i });
    }
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    Ok(B256::from(out))
}

fn biguint_to_address(big: &BigUint) -> Result<Address, VerifyError> {
    let be = big.to_bytes_be();
    if be.len() > 20 {
        return Err(VerifyError::ParseSignal(format!(
            "address exceeds 20 bytes: {} bytes",
            be.len()
        )));
    }
    let mut out = [0u8; 20];
    out[20 - be.len()..].copy_from_slice(&be);
    Ok(Address::from(out))
}

fn biguint_to_u256(big: &BigUint) -> Result<U256, VerifyError> {
    let be = big.to_bytes_be();
    if be.len() > 32 {
        return Err(VerifyError::ParseSignal(format!(
            "min_balance exceeds 32 bytes: {} bytes",
            be.len()
        )));
    }
    Ok(U256::from_be_slice(&be))
}

fn biguint_to_u64(big: &BigUint) -> Result<u64, VerifyError> {
    use num_traits::ToPrimitive;
    big.to_u64()
        .ok_or_else(|| VerifyError::ParseSignal(format!("block number > u64: {big}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_wire() -> PublicSignalsWire {
        PublicSignalsWire(vec![
            "1".into(),
            "2".into(),
            "3".into(),
            "4".into(),
            // 0xff..ff (20 bytes) as decimal
            "1461501637330902918203684832716283019655932542975".into(),
            "100000000000000000000".into(),
            "5".into(),
            "12345".into(),
        ])
    }

    #[test]
    fn parse_round_trip() {
        let w = sample_wire();
        let p = w.parse().expect("parse");
        assert_eq!(p.block_number, 12345);
        assert_eq!(
            p.min_balance,
            U256::from_str_radix("100000000000000000000", 10).unwrap()
        );
        assert_eq!(p.token_address, Address::from([0xffu8; 20]));
    }

    #[test]
    fn rejects_wrong_length() {
        let mut w = sample_wire();
        w.0.pop();
        assert!(w.parse().is_err());
    }

    #[test]
    fn rejects_non_decimal() {
        let mut w = sample_wire();
        w.0[0] = "0xdead".into();
        assert!(w.parse().is_err());
    }

    #[test]
    fn rejects_oversized_address() {
        let mut w = sample_wire();
        // 21-byte value, still < r so it passes the field check but fails
        // the address-width check.
        w.0[idx::TOKEN_ADDRESS] = "374144419156711147060143317175368453031918731001856".into();
        assert!(w.parse().is_err());
    }

    #[test]
    fn rejects_signal_at_modulus() {
        let mut w = sample_wire();
        w.0[idx::MERKLE_ROOT] = FR_MODULUS_DECIMAL.into();
        match w.parse() {
            Err(VerifyError::SignalNotInField { idx }) => assert_eq!(idx, idx::MERKLE_ROOT),
            other => panic!("expected SignalNotInField, got {other:?}"),
        }
    }

    #[test]
    fn rejects_signal_above_modulus() {
        let mut w = sample_wire();
        // r + 1
        let mut over = fr_modulus().clone();
        over += 1u32;
        w.0[idx::MIN_BALANCE] = over.to_str_radix(10);
        assert!(matches!(
            w.parse(),
            Err(VerifyError::SignalNotInField { .. })
        ));
    }

    #[test]
    fn to_field_inputs_also_rejects_above_modulus() {
        let mut w = sample_wire();
        let mut over = fr_modulus().clone();
        over += 1u32;
        w.0[idx::SIGNAL_HASH] = over.to_str_radix(10);
        assert!(matches!(
            to_field_inputs(&w),
            Err(VerifyError::SignalNotInField { .. })
        ));
    }

    #[test]
    fn field_inputs_count_matches_signals() {
        let w = sample_wire();
        let frs = to_field_inputs(&w).expect("to_field_inputs");
        assert_eq!(frs.len(), idx::COUNT);
    }
}
