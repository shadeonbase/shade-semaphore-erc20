# shade-semaphore-erc20

ERC-20 holder–gated, zero-knowledge subscription proofs for the
[SHADE](https://shadeonbase.com/) protocol on Base.

A user proves, in one Groth16 (BN254) proof:

1. **Membership** in a Semaphore subscriber tree (an `identityCommitment`
   the operator has previously enrolled).
2. **Holding ≥ T tokens** of a specified ERC-20 at a recent Base block,
   via an MPT inclusion proof for the `balanceOf(walletAddress)` slot.
3. **A per-epoch nullifier** so each identity can act at most once per
   `externalNullifier`.

Server-side, [`shade-semaphore-verify`](crates/shade-semaphore-verify-rs)
is an Axum middleware that validates these proofs and enforces the
policy plane (token, threshold, epoch, merkle-root freshness, state-root
binding, replay protection) before forwarding the request.

The pattern is intentionally generic — anything that wants
"holders-only" gating with rate-limited, unlinkable participation can
plug it in.

---

## Status

| Component                                | Status            |
|------------------------------------------|-------------------|
| `crates/shade-semaphore-verify-rs` (Rust verifier middleware) | **implemented** |
| `circuits/` (Circom: subscription + balance MPT)              | planned ([whitepaper §4.2.1](https://shadeonbase.com/whitepaper.pdf)) |
| `packages/client` (`@shade/semaphore-client`, TS)             | planned          |
| `packages/verifier` (`@shade/semaphore-verifier`, TS)         | planned          |
| `packages/circuits` (`@shade/semaphore-circuits`, TS)         | planned          |
| `cli/` (`shade-semaphore` CLI)                                | planned          |

The Rust verifier is independent: it consumes proofs in the snarkjs JSON
format and verifies them against a `verification_key.json` you supply.
You can use it today against a Semaphore tree managed by any tooling
that produces snarkjs-compatible Groth16 BN254 output.

---

## Quickstart (verifier middleware)

```toml
[dependencies]
shade-semaphore-verify = { git = "https://github.com/shadeonbase/shade-semaphore-erc20" }
axum = "0.7"
```

```rust
use axum::{middleware as axum_mw, routing::post, Router};
use shade_semaphore_verify::{
    snarkjs::load_verifying_key_from_file,
    verify_shade_proof, VerifierStateBuilder,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let vk = load_verifying_key_from_file("verification_key.json")?;
    let state = VerifierStateBuilder::new(vk)
        .token("0x...$SHADE".parse()?)
        .min_balance(100_000_000_000_000_000_000u128)  // 100 $SHADE
        .rpc_url("https://mainnet.base.org")
        .min_confirmations(12)                          // soft finality
        .build()
        .await?;

    let app = Router::new()
        .route("/gated", post(|| async { "ok" }))
        .layer(axum_mw::from_fn_with_state(state.clone(), verify_shade_proof))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
```

Clients post the proof as a JSON envelope in the `x-shade-proof` header:

```json
{
  "proof": { "pi_a": [...], "pi_b": [...], "pi_c": [...], "protocol": "groth16" },
  "publicSignals": ["...", "...", "...", "...", "...", "...", "...", "..."]
}
```

The 8 public signals are described in
[`crates/shade-semaphore-verify-rs/README.md`](crates/shade-semaphore-verify-rs/README.md#public-signal-layout).

---

## Why this exists

The whitepaper requires that anonymity and integrity claims be
independently verifiable (Property 3, §6). That implies the verifier —
the component that decides "this user qualifies, this proof has not
been replayed, this balance assertion is bound to a real chain state" —
must be open and auditable. A closed verifier reduces the privacy claim
to "trust us."

The same code is what we run in production.

## Security

See [SECURITY.md](SECURITY.md) for disclosure policy and threat model.

## Links

- Website: <https://shadeonbase.com/>
- dApp: <https://dapp.shadeonbase.com/>
- Docs: <https://docs.shadeonbase.com/>
- Whitepaper: <https://shadeonbase.com/whitepaper.pdf>
- GitHub: <https://github.com/shadeonbase>
- X (Twitter): <https://x.com/shadeonbase>
- Telegram: <https://t.me/shadeonbase>

## License

MIT. See [`crates/shade-semaphore-verify-rs/Cargo.toml`](crates/shade-semaphore-verify-rs/Cargo.toml).
