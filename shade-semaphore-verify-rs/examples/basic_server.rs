//! Minimal axum server demonstrating how to wire the verifier middleware.
//!
//! Run with:
//!   SHADE_VK=path/to/verification_key.json \
//!   SHADE_TOKEN=0x... \
//!   SHADE_MIN_BALANCE=100000000000000000000 \
//!   SHADE_RPC=https://mainnet.base.org \
//!   cargo run -p shade-semaphore-verify --example basic_server

use std::env;

use axum::{middleware as axum_mw, response::IntoResponse, routing::post, Router};
use shade_semaphore_verify::{
    snarkjs::load_verifying_key_from_file, verify_shade_proof, VerifierStateBuilder,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let vk_path = env::var("SHADE_VK").expect("SHADE_VK not set");
    let token: alloy_primitives::Address = env::var("SHADE_TOKEN")
        .expect("SHADE_TOKEN not set")
        .parse()?;
    let min_balance: alloy_primitives::U256 = env::var("SHADE_MIN_BALANCE")
        .expect("SHADE_MIN_BALANCE not set")
        .parse()?;
    let rpc_url = env::var("SHADE_RPC").expect("SHADE_RPC not set");

    let vk = load_verifying_key_from_file(vk_path)?;
    let state = VerifierStateBuilder::new(vk)
        .token(token)
        .min_balance(min_balance)
        .rpc_url(rpc_url)
        .build()
        .await?;

    let app = Router::new()
        .route("/gated", post(gated_handler))
        .layer(axum_mw::from_fn_with_state(
            state.clone(),
            verify_shade_proof,
        ))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn gated_handler() -> impl IntoResponse {
    "ok"
}
