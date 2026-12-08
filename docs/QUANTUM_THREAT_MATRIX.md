# Quantum Threat Matrix & Hybrid `veritas/bundle-sig/v2` (`CC-BY-4.0`)

`veritas-lite` treats cryptographic agility as a conservative engineering boundary rather than speculative complexity.

---

## 1. Quantum Threat Matrix

| Protocol Component | Underlying Primitive | Threat under Large CRQC (Shor / Grover) | Status in `v1` | Mitigation in `v2` (`veritas/bundle-sig/v2`) |
| --- | --- | --- | --- | --- |
| Content digests, Seal IDs, Flight Recorder chain | `SHA-256` & `BLAKE2b-256` (256-bit) | Grover halves preimage/search work only (128-bit quantum security remains above practical bounds); collision resistance holds | **Already PQ-safe** | Unchanged (`256-bit` dual-hash retained) |
| Epoch Merkle Trees (`veritas_epoch_batch_v1`) | RFC 6962 `SHA-256(0x00 \|\| leaf)` / `0x01` | Hash-only commitment | **Already PQ-safe** | Unchanged |
| Historical OpenTimestamps & `VRT1` `OP_RETURN` anchors | Confirmed Bitcoin block headers + Merkle inclusion paths | Bitcoin PoW headers & past commitments cannot be secretly rewritten post-facto without re-mining chain work; pre-CRQC timestamps preserve existence order | **Already PQ-safe (time ordering)** | Pre-quantum anchors retain temporal proof value |
| Live Bundle Envelope Signatures (`veritas/bundle-sig/v1`) | `BIP-340` Schnorr over `secp256k1` | **Vulnerable to Shor's algorithm** once CRQC breaks ECDLP (allows forging live signatures or impersonating identities after CRQC) | **PQ-vulnerable (live auth)** | Hybrid `veritas/bundle-sig/v2`: requires **BOTH** `BIP-340` **AND** NIST **FIPS 205 `SLH-DSA-SHA2-128s`** |
| External Verifiability Attestations (`SETTLED_*`, `CHALLENGED`) | `BIP-340` Schnorr (`veritas/settle/v1`, `veritas/challenge/v1`) | **Vulnerable to Shor's algorithm** for live attestations after CRQC | **PQ-vulnerable (live attestations)** | Hybrid `veritas/settle/v2` & `veritas/challenge/v2`: requires **BOTH** `BIP-340` and `SLH-DSA-SHA2-128s`, with **Dual Anti-Self-Certification (OR)** |
| Physical / Safety-Critical Actuators | Layer 0 Safety PLC / Hardware E-Stop | Latency / software compromise / kinetic hazard | **Out of software scope** | Hardware interlocks (physical E-Stop, Watchdog, RTOS/PLC `< 10 ms` cutoff) MUST remain independent of Layer 1 cryptography |

---

## 2. Wire Format & Provider Independence (`veritas/bundle-sig/v2`)

### 2.1 Hybrid Author Envelope (`veritas/bundle-sig/v2`)
- `identity` commits `pqc_alg = "SLH-DSA-SHA2-128s"` and `pqc_pubkey` (strictly `64` lowercase hex chars = `32` raw FIPS 205 public key bytes) inside `AUTHOR_COMMITMENT_FIELDS`, binding the author's PQC key into `bundle_digest`.
- Preimage signed by **BOTH** `BIP-340` and `SLH-DSA-SHA2-128s`:
  ```text
  b"veritas/bundle-sig/v2" || bytes.fromhex(bundle_digest)   # exact 53 bytes
  ```
- FIPS 205 signing mode: **pure `SLH-DSA-SHA2-128s`** with empty context string `ctx = b""` (domain prefix `0x00 0x00` per NIST FIPS 205 external interface, never `slh_sign_internal`).
- `signatures` fields for `v2`:
  - `scheme`: `"veritas/bundle-sig/v2"`
  - `bundle_digest`: 64 lowercase hex
  - `pubkey`: 64-hex `bip340-untweaked-xonly`
  - `schnorr_hex`: 128-hex `BIP-340` signature over the 53-byte preimage
  - `pqc_alg`: strictly `"SLH-DSA-SHA2-128s"`
  - `pqc_pubkey`: strictly 64 lowercase hex (`32` bytes)
  - `pqc_sig`: strictly canonical whitespace-free ASCII `base64` decoding to exactly `7,856` bytes (`10,476` characters; ~33% smaller JSON than hex)

### 2.2 Hybrid External Attestations & Dual Anti-Self-Certification (OR)
- Domains: `veritas/settle/v2` (canonical JSON preceded by `"veritas/settle/v2\n"`) and `veritas/challenge/v2` (preceded by `"veritas/challenge/v2\n"`). Both `BIP-340` and `SLH-DSA-SHA2-128s` signatures in `v2` attestations sign the domain-separated `v2` preimage (`msg_v2`), so stripping PQC fields or `attestation_scheme` to forge a `v1` downgrade invalidates the classical `BIP-340` signature as well — even when `require_pqc=False`.
- **Dual Anti-Self-Certification (`OR`, never `AND`):** If ANY verifier/quorum/challenger `BIP-340` key matches a claimant `BIP-340` key **OR** ANY verifier/quorum/challenger `SLH-DSA` key matches a claimant `pqc_pubkey`, verification MUST fail closed with `SELF_CERTIFIED`. Swapping only one key of the hybrid pair cannot bypass the rule.

### 2.3 Fail-Closed Policy & Zero Downgrade
- Verifiers preserve 100% backward compatibility with `veritas/bundle-sig/v1` under default policy (`require_pqc=False`).
- Under `--require-pqc` (`require_pqc=True`), any unsigned or `v1` bundle/attestation fails closed with `PQC_REQUIRED_DOWNGRADE_REJECTED`.
- Verifying any `v2` bundle or `v2` attestation when no `[pqc]` backend is installed fails closed with `PQC_BACKEND_UNAVAILABLE` — verifiers NEVER silently fall back to `BIP-340` alone.
- Base `pip install veritas-lite` keeps `embit` as the **sole** runtime dependency; `[pqc]` (`pqcrypto>=1.0.0`, Apache-2.0) and `[pqc-pycryptodome]` (`pycryptodome>=4.6.0`, minimum version with FIPS 205 `Crypto.PublicKey.SLHDSA` / `Crypto.Signature.slhdsa`) are loaded lazily only on `v2` / explicit PQC calls behind the provider-neutral `PqcBackend` protocol (allowing zero-byte-change migration to OpenSSL 3.5+ or Rust `crates/veritas_core`). Both backends operate in pure FIPS 205 mode (`ctx = b""`) over identical raw wire bytes (`32 B` public key, `64 B` secret key, `7,856 B` signature), with live bidirectional wire interoperability enforced in CI.

---

## 3. Why Off-Chain `SLH-DSA` Beats Bitcoin-Script Workarounds in Layer 1

1. **Blockspace & Script Limits:** Bitcoin consensus does not have native opcodes for `SLH-DSA` (`7,856 B` signatures exceed standard `OP_RETURN` by ~100x) or lattice `ML-DSA`. Pushing large PQC blobs into Bitcoin witness/script workarounds inflates fees, invites policy friction, and fragments chain neutrality.
2. **Clean Separation of Responsibilities:** Bitcoin Layer 0 anchors a `32 B` `SHA-256` Merkle root (`37 B` `VRT1` `OP_RETURN` or zero-footprint OpenTimestamps `.ots`), while Layer 1 verifies `SLH-DSA-SHA2-128s` signatures off-chain over the committed `bundle_digest` — preserving tiny L1 footprints, zero spam, and conservative hash-only quantum resistance.

---

## 4. Physical / Safety-Critical Boundary

For cyber-physical systems (robotics, drones, industrial control — see `veritas_lite/extensions/robot_mesh`), cryptographic verification (including PQC hybrid checks) governs **auditability, arming authorization, and post-incident accountability** only. Hard real-time actuation limits, Safety PLCs, watchdog timers, and physical E-Stop relays MUST remain isolated hardware interlocks independent of Python verification latency.
