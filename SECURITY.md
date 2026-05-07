# Security Policy

## Reporting

Email **security@shadeonbase.com** with a description and reproducer.
Please **do not** open public GitHub issues for suspected
vulnerabilities. We aim to acknowledge within 72 hours and ship a fix
or mitigation within 14 days for confirmed issues, faster for anything
allowing forged subscription proofs or nullifier bypass.

For non-sensitive questions, the project channels are:

- Docs: <https://docs.shadeonbase.com/>
- GitHub: <https://github.com/shadeonbase>
- Telegram: <https://t.me/shadeonbase>
- X (Twitter): <https://x.com/shadeonbase>

## Scope

In scope:

- The Rust verifier crate (`crates/shade-semaphore-verify-rs`).
- The Circom circuits and trusted-setup artefacts (once published under
  `circuits/`).
- The TypeScript packages under `packages/` (once published).

Out of scope:

- Operator misconfiguration (e.g. publishing the wrong `verification_key.json`).
- RPC providers used to fetch state roots — those are operator-chosen
  trust assumptions.
- Issues in upstream dependencies (`ark-groth16`, `alloy`, `moka`,
  `snarkjs`, `circomlib`); please report those upstream first and copy
  us so we can pin/patch.

## Threat model — verifier middleware

What the verifier guarantees, given a correct circuit and a correct
verifying key:

1. **Soundness of qualification.** A request that passes the middleware
   carries a Groth16 proof for the expected statement under the supplied
   verifying key, with public signals matching server policy (token,
   threshold, epoch, merkle root). An attacker cannot forge a proof
   without breaking BN254/Groth16.
2. **Per-epoch unforgeability.** A given `nullifierHash` is honoured at
   most once per process lifetime within its TTL. Test-and-set is
   atomic; concurrent identical-nullifier requests are reduced to one
   acceptance.
3. **State-root binding.** Trustless mode requires the proof's
   `stateRoot` to match `eth_getBlockByNumber(blockNumber).stateRoot`
   from the configured Base RPC. Reorg risk is bounded by
   `min_confirmations`.
4. **No nullifier burning on invalid proofs.** Groth16 verification runs
   *before* the nullifier test-and-set. A Groth16 failure leaves the
   nullifier unconsumed, so an attacker who learned a victim's
   `nullifierHash` cannot lock the victim out by submitting junk proofs.

What the verifier does **not** guarantee:

- **Cross-instance replay.** Nullifiers are tracked in-process. Two
  independent verifier instances each accept the same nullifier once.
  Operators serving multi-instance deployments must back the nullifier
  store with a shared store (Redis, Postgres) by implementing the
  `NullifierStore` trait.
- **Cross-application replay.** The default
  `externalNullifier = epoch_index` is not domain-separated. If two
  apps both verify against the same circuit and accept the same epoch
  format, a proof generated for app A is also valid for app B. Use a
  custom `EpochOracle` that mixes in an application domain.
- **Post-acceptance behaviour.** Whatever the protected handler does
  with the request is your problem; the middleware only decides
  whether to forward.
- **Reorg invalidation of in-flight successes.** A proof accepted at
  `block = H` against a state root that subsequently reorgs out is not
  retroactively invalidated. Use `min_confirmations` to bound this
  window.

## Operational guidance

- **Set `min_confirmations` ≥ 6** for mainnet Base. The cache TTL is 60
  s; without confirmations, a head-block reorg could produce up to one
  minute of soundness-broken decisions.
- **Set the merkle-root TTL** (`root_ttl`) to match how often your
  subscriber-tree manager publishes new roots, plus a margin for clock
  skew and propagation. The default is 1 h.
- **Rotate the trusted setup** (`.zkey` + `verification_key.json`)
  whenever you change the circuit. Mismatched VK + circuit yields
  silent verification failures.
- **Pin the verifying key by hash** at build time (e.g. embed
  `sha256(verification_key.json)` and assert at startup). The
  middleware does not check VK provenance.
- **Bound request size** at the reverse-proxy layer. The verifier reads
  the proof from a header; an unbounded header is an obvious DoS
  vector.

## Cryptographic dependencies

- BN254 / Groth16 via [`ark-groth16`](https://docs.rs/ark-groth16)
  ≥ 0.5. Both curve points and proof points are subgroup-checked on
  parse.
- [snarkjs](https://github.com/iden3/snarkjs) wire format. We accept
  `proof.json` and `verification_key.json` produced by `snarkjs setup`
  + `snarkjs groth16 prove` for `bn128` only; other curves and other
  proving systems are rejected.
