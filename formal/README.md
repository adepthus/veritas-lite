# Veritas Formal (`VeritasFormal`)

Machine-checked **Lean 4** state-machine proofs for the core invariants of `veritas-lite` (`CHECK-V1`, orthogonal Epistemic Mass, Anti-Self-Certification, Anti-Transplant & Cross-Domain Anti-Replay, `VeritasToolGate`, and Hybrid `veritas/bundle-sig/v2` anti-downgrade policy).

Built purely on Lean 4 core (`leanprover/lean4:v4.16.0` in `lean-toolchain`) with **zero `Mathlib` dependency**, zero proof placeholders, and **zero global `axiom` declarations** — cryptographic assumptions (`collisionResistant`, `eufCmaBip340`, `eufCmaPqc`) are passed explicitly via the `CryptoAssumptions` structure parameter.

---

## Honest Scope & Verification Boundary

These proofs establish mathematical invariants of the **abstract protocol state machine**. They do **not** verify:
- the CPython interpreter, C extensions, or `embit` / `secp256k1` bindings,
- JSON parsing and OS filesystem durability (`fsync` hardware guarantees),
- side-channel resistance in concrete key/signing implementations.

Concrete boundary equivalence is enforced separately via deterministic golden test vectors (`test_vectors/check_v1/`), adversarial red-team suites (`tests/test_redteam_*.py`), and contract tests (`tests/test_public_api_contract.py`).

---

## Theorem-to-Code Mapping

| Theorem(s) | Module | What It Proves | Mirrored Python Implementation |
| --- | --- | --- | --- |
| `scalar_truth_always_rejected`, `root_scalar_key_rejected`, `extra_scalar_key_rejected`, `scalar_mass_field_rejected` | `VeritasFormal/CheckV1.lean` | Any forbidden scalar truth key (`mass`, `truth`, `truth_score`, `truth_value`, `truth_mass`, `epistemic_score`, `epistemic_truth`, `m_e`) or scalar `epistemic_mass` deterministically fails with `.scalarTruth`. | `veritas_lite/veritas_check.py` (`_SCALAR_KEYS`, `_scalar_truth`), `veritas_lite/veritas_ai_verify.py` |
| `epistemic_orthogonality` | `VeritasFormal/CheckV1.lean` | Varying `M_irreversibility` (`confirmations_btc`, `fee_sats`, `fidelity_bond_sats`) never alters `M_verifiability` resolution or acceptance ($\partial M_{\text{verifiability}} / \partial M_{\text{irreversibility}} = 0$). | `veritas_lite/_engine/verifiability.py`, `veritas_lite/_engine/mass.py` |
| `anti_self_certification_oracle`, `anti_self_certification_consensus`, `anti_self_certification_under_euf_cma`, `duplicate_single_key_fails_oracle_quorum`, `duplicate_single_key_fails_consensus_quorum`, `consensus_requires_min_window` | `VeritasFormal/CheckV1.lean` | Under EUF-CMA, claimant keys alone cannot settle a bundle; duplicating one independent key `[pk1, pk1]` fails `MIN_QUORUM_INDEPENDENT_SIGNERS = 2`; `voice_power_kuhnian_window` requires `window_blocks >= 144`. | `veritas_lite/_engine/constants.py`, `veritas_lite/_engine/verifiability.py`, `veritas_lite/veritas_check.py` |
| `anti_transplant_binding`, `anti_transplant_under_euf_cma`, `cross_domain_anti_replay` | `VeritasFormal/CheckV1.lean` | Under collision resistance + EUF-CMA, a verdict bound to `bundleDigest A` fails on any `B != A`, and signatures issued under `veritas/bundle-sig/v1` or `veritas/challenge/v1` cannot verify under `veritas/settle/v1`. | `veritas_lite/veritas_ai_bundle.py`, `veritas_lite/_engine/attestation.py`, `veritas_lite/_engine/verifiability.py` |
| `tool_gate_no_direct_jump`, `tool_gate_no_exec_without_precommit` | `VeritasFormal/ToolGate.lean` | `VeritasToolGate` cannot reach `executed` without a prior `precommittedFsync` transition with non-empty `toolName`, `hypothesis`, `falsifier`, `inputDigest`, and `policyOk = true`. | `veritas_lite/agent_gate.py` (`VeritasToolGate`) |
| `hybrid_accept_iff`, `hybrid_rejects_v1_downgrade`, `v2_never_falls_back_without_pqc_backend`, `hybrid_rejects_either_sig_failure` | `VeritasFormal/ToolGate.lean` | Under `requireHybrid`, acceptance holds iff `scheme = .v2`, PQC backend is available, and both BIP-340 and PQC signatures verify; `v1` bundles and missing PQC backends fail closed. | Abstract specification for Milestone 2 (`veritas/bundle-sig/v2`) |
| `non_vacuity_checkV1_oracle_accepted`, `non_vacuity_checkV1_consensus_accepted`, `non_vacuity_tool_gate_executes`, `non_vacuity_hybrid_v2_accepts` | `CheckV1.lean`, `ToolGate.lean` | Concrete witness proofs confirming the verifier and gate accept valid oracle/consensus bundles, valid pre-commits, and valid `v2` hybrid signatures (model is non-vacuous). | Concrete regression parity in `tests/test_*.py` |

---

## Local Verification

```bash
cd formal
lake clean
lake build
```

`VeritasFormal/AxiomCheck.lean` runs `#print axioms` on every theorem during `lake build` so CI verifies that every proof relies strictly on Lean kernel axioms (`propext`, `Quot.sound`, or none).
