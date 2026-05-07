# shade-semaphore-verify

Axum middleware for verifying SHADE Semaphore-ERC20 subscription proofs.

Proofs are Groth16 over BN254, snarkjs-compatible. The middleware enforces:

1. Cheap public-input policy checks (token, threshold, epoch, merkle root).
2. Nullifier replay protection (per-epoch).
3. Trustless balance binding via state-root anchoring against a recent Base block.
4. Groth16 verification (run last; most expensive).

## Public signal layout

The circuit publishes 8 signals, in this fixed order:

| idx | name              | meaning                                                  |
|-----|-------------------|----------------------------------------------------------|
|  0  | merkleRoot        | Subscriber commitment tree root                          |
|  1  | nullifierHash     | `Poseidon(identityNullifier, externalNullifier)`         |
|  2  | externalNullifier | Epoch id (rate-limit scope)                              |
|  3  | signalHash        | `Poseidon(session payload)`                              |
|  4  | tokenAddress      | ERC-20 (lower 160 bits of a field element)               |
|  5  | minBalance        | Threshold T (wei)                                        |
|  6  | stateRoot         | Base state root committed to inside the proof            |
|  7  | blockNumber       | Base block number whose stateRoot is bound               |

`stateRoot` and `blockNumber` are present because the circuit verifies an MPT
inclusion proof for `balanceOf(walletAddress)` in trustless mode.

## Usage

```rust
use axum::{Router, routing::post, middleware as axum_mw};
use shade_semaphore_verify::{
    VerifierState, VerifierStateBuilder, middleware::verify_shade_proof,
    snarkjs::load_verifying_key_from_file,
};

let vk = load_verifying_key_from_file("vk.json")?;
let state = VerifierStateBuilder::new(vk)
    .token("0x...$SHADE".parse()?)
    .min_balance(100_000_000_000_000_000_000)        // 100 $SHADE
    .build()
    .await?;

let app = Router::new()
    .route("/gated", post(handler))
    .layer(axum_mw::from_fn_with_state(state.clone(), verify_shade_proof))
    .with_state(state);
```
