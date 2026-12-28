# Veritas Formal (`VeritasFormal`)

Machine-checked **Lean 4** state-machine proofs for the core invariants of `veritas-lite` (`CHECK-V1`, orthogonal Epistemic Mass, Anti-Self-Certification, Anti-Transplant & Cross-Domain Anti-Replay, `VeritasToolGate`, Hybrid `veritas/bundle-sig/v2` anti-downgrade policy, `VERITAS-STREAM-V1` + `EQUIVOCATION_PROOF`, and `v1.2.2` `veritas/challenge/v2` / `veritas/settle/v2` key-set binding, caller verifier allowlists, and fail-closed manifest symlink/`--strict-tree` bytecode guards).

Built purely on Lean 4 core (`leanprover/lean4:v4.16.0` in `lean-toolchain`) with **zero `Mathlib` dependency**, zero proof placeholders, and **zero global `axiom` declarations** — cryptographic assumptions (`collisionResistant`, `eufCmaBip340`, `eufCmaPqc`) are passed explicitly via the `CryptoAssumptions` structure parameter.

---

## Honest Scope & Verification Boundary

These proofs establish mathematical invariants of the **abstract protocol state machine** (`Primitives.lean`, `CheckV1.lean`, `ToolGate.lean`, `StreamV1.lean`, `AuditV122.lean`, `AxiomCheck.lean` — 45 constructive theorems, `0 sorry`, `0 Classical.choice`). `.github/workflows/lean.yml` runs `lake build` + `#print axioms` verification on every `push` to `main` and `v*` tag (and on pull requests touching `formal/**`, `veritas_lite/**`, or `lean.yml`). They do **not** formalize or verify:
- **Concrete wire-level JSON & cardinality parsing:** `16 MiB` size bounds, nesting depth `<= 64`, rejection of non-finite floats / `-0.0` / lone UTF-16 surrogates / duplicate keys, float avoidance in signed preimages, nor fail-closed cardinality/length caps (`MAX_BUNDLE_SIGNATURES`, `MAX_VERIFIER_PUBKEYS`, `MAX_STREAM_CHECKPOINTS`, `MAX_COUNTER_SEAL_ID_LEN`);
- **CLI argument parsing & OS secret-file permissions:** argparse parsing of repeatable/comma-separated flags and POSIX `0o600` key/seed file permission enforcement;
- **Runtime TOCTOU & OS filesystem durability:** in-memory deep-copy snapshotting in `VeritasToolGate`, OS-level `lstat`/`O_NOFOLLOW` symlink checks, sidecar `.lock` exclusion, `BaseException` / `asyncio.shield` outcome commits, and `fsync` / POSIX parent-directory `fsync` guarantees;
- **Runtime & native cryptographic bindings:** the CPython interpreter (including lack of deterministic RAM zeroization for immutable `bytes`), `embit` / prebuilt `libsecp256k1` (`ctypes_secp256k1` enforcement, `0 < x < p`, `aux_rand=None`), `pqcrypto` / `pycryptodome` FFI, or side-channel resistance in concrete key/signing implementations.

Concrete boundary equivalence for all runtime, CLI, JSON, and `v2` hybrid behaviors is enforced separately via deterministic golden test vectors (`test_vectors/check_v1/`, `test_vectors/check_v1_pqc/`, `test_vectors/stream_v1/`), adversarial regression suites (`tests/test_redteam_*.py`, `tests/test_*.py`), and contract tests (`tests/test_public_api_contract.py`).

---

## Theorem-to-Code Mapping

| Theorem(s) | Module | What It Proves | Mirrored Python Implementation |
| --- | --- | --- | --- |
| `scalar_truth_always_rejected`, `root_scalar_key_rejected`, `extra_scalar_key_rejected`, `scalar_mass_field_rejected` | `VeritasFormal/CheckV1.lean` | Any forbidden scalar truth key (`mass`, `truth`, `truth_score`, `truth_value`, `truth_mass`, `epistemic_score`, `epistemic_truth`, `m_e`) or scalar `epistemic_mass` deterministically fails with `.scalarTruth`. | `veritas_lite/veritas_check.py` (`_SCALAR_KEYS`, `_scalar_truth`), `veritas_lite/veritas_ai_verify.py` |
| `epistemic_orthogonality` | `VeritasFormal/CheckV1.lean` | Varying `M_irreversibility` (`confirmations_btc`, `fee_sats`, `fidelity_bond_sats`) never alters `M_verifiability` resolution or acceptance ($\partial M_{\text{verifiability}} / \partial M_{\text{irreversibility}} = 0$). | `veritas_lite/_engine/verifiability.py`, `veritas_lite/_engine/mass.py` |
| `anti_self_certification_oracle`, `anti_self_certification_consensus`, `anti_self_certification_under_euf_cma`, `duplicate_single_key_fails_oracle_quorum`, `duplicate_single_key_fails_consensus_quorum`, `consensus_requires_min_window` | `VeritasFormal/CheckV1.lean` | Under EUF-CMA, claimant keys alone cannot settle a bundle; duplicating one independent key `[pk1, pk1]` fails `MIN_QUORUM_INDEPENDENT_SIGNERS = 2`; `voice_power_kuhnian_window` requires `window_blocks >= 144`. | `veritas_lite/_engine/constants.py`, `veritas_lite/_engine/verifiability.py`, `veritas_lite/veritas_check.py` |
| `anti_transplant_binding`, `anti_transplant_under_euf_cma`, `cross_domain_anti_replay` | `VeritasFormal/CheckV1.lean` | Under collision resistance + EUF-CMA, a verdict bound to `bundleDigest A` fails on any `B != A`, and signatures issued under `veritas/bundle-sig/v1` or `veritas/challenge/v1` cannot verify under `veritas/settle/v1`. | `veritas_lite/veritas_ai_bundle.py`, `veritas_lite/_engine/attestation.py`, `veritas_lite/_engine/verifiability.py` |
| `tool_gate_no_direct_jump`, `tool_gate_no_exec_without_precommit` | `VeritasFormal/ToolGate.lean` | `VeritasToolGate` cannot reach `executed` without a prior `precommittedFsync` transition with non-empty `toolName`, `hypothesis`, `falsifier`, `inputDigest`, and `policyOk = true`. | `veritas_lite/agent_gate.py` (`VeritasToolGate`) |
| `hybrid_accept_iff`, `hybrid_rejects_v1_downgrade`, `v2_never_falls_back_without_pqc_backend`, `hybrid_rejects_either_sig_failure` | `VeritasFormal/ToolGate.lean` | Under `requireHybrid`, acceptance holds iff `scheme = .v2`, PQC backend is available, and both BIP-340 and PQC signatures verify; `v1` bundles and missing PQC backends fail closed. | `veritas_lite/pqc_core.py`, `veritas_lite/veritas_ai_bundle.py`, `veritas_lite/veritas_ai_verify.py`, `veritas_lite/veritas_check.py` |
| `non_vacuity_checkV1_oracle_accepted`, `non_vacuity_checkV1_consensus_accepted`, `non_vacuity_tool_gate_executes`, `non_vacuity_hybrid_v2_accepts` | `CheckV1.lean`, `ToolGate.lean` | Concrete witness proofs confirming the verifier and gate accept valid oracle/consensus bundles, valid pre-commits, and valid `v2` hybrid signatures (model is non-vacuous). | Concrete regression parity in `tests/test_*.py` |
| `stream_single_scheme_immutability`, `stream_require_pqc_enforces_hybrid_v2`, `stream_tip_coverage_and_eos` | `VeritasFormal/StreamV1.lean` | Single immutable scheme (`v1` or `v2` only across all checkpoints), `--require-pqc` enforcing hybrid `v2` + available backend (BIP-340 + SLH-DSA), and tip checkpoint coverage (`lastCp.seq + 1 = chunks.length`) even with `require_eos = false` plus strict `EOS` completeness. | `veritas_lite/stream.py` (`verify_checkpoint`, `verify_stream`) |
| `stream_honest_close_not_equivocation`, `stream_equivocation_anti_framing`, `stream_epistemic_orthogonality` | `VeritasFormal/StreamV1.lean` | Honest close (`is_eos: false -> true` at identical `seq`, `tree_root`, `last_chunk_hash`) never convicts as equivocation; EUF-CMA anti-framing + `v1` PQC-field exclusion + compact `O(log N)` RFC 6962 `consistencyProof`/`actualPrefixRoot` verification for `EQUIVOCATION_PROOF`; stream validity invariance under chunk truth labels. | `veritas_lite/stream.py` (`detect_equivocation`, `verify_equivocation_proof`, `verify_stream`) |
| `non_vacuity_stream_v1_accepted`, `non_vacuity_stream_v2_accepted`, `non_vacuity_stream_honest_close`, `non_vacuity_stream_equivocation_accepted` | `VeritasFormal/StreamV1.lean` | Concrete witness proofs confirming valid `v1` and `v2` streams, valid honest close transitions, and valid conflicting-root `EQUIVOCATION_PROOF` records, plus accepted/rejected `O(log N)` inconsistent-history, downgrade/upgrade, and uncheckpointed-tail `example`s. | `tests/test_stream_v1.py`, `tests/test_redteam_swarm_v1_2.py` |
| `v2_dual_anti_self_certification`, `v2_allowlist_overlap_rejected`, `v2_pqc_pin_promotes_and_rejects_v1_downgrade`, `v2_settle_key_binding_anti_substitution_under_euf_cma` | `VeritasFormal/AuditV122.lean` | Dual-OR Anti-Self-Certification across BIP-340 + PQC keys, allowlist-vs-claimant overlap rejection, PQC pin promotion rejecting `v1` downgrades, and EUF-CMA anti-substitution over `veritas/challenge/v2` / `veritas/settle/v2` signer key sets & `pqc_alg`. | `veritas_lite/pqc_core.py`, `veritas_lite/veritas_ai_verify.py`, `veritas_lite/veritas_check.py` |
| `v2_sybil_key_blocked_by_allowlist`, `v2_pqc_sybil_key_blocked_by_allowlist` | `VeritasFormal/AuditV122.lean` | Caller-supplied classical/PQC verifier allowlist pinning blocking single-actor Sybil keys even under valid EUF-CMA signatures. | `veritas_lite/veritas_ai_verify.py`, `veritas_lite/veritas_check.py`, `veritas_lite/veritas_integrity_gate.py` |
| `manifest_default_rejects_any_symlink_regardless_of_name`, `manifest_strict_tree_rejects_any_bytecode` | `VeritasFormal/AuditV122.lean` | `v1.2.2` directory manifest policy checking symlinks before skip-name filters by default (rejecting even `*.pyc`/`__pycache__`/`.git` symlinks) and failing closed on bytecode under `--strict-tree`. | `veritas_lite/veritas_manifest.py` (`iter_manifest_files`, `build_manifest`) |
| `non_vacuity_v2_pinned_oracle_accepted`, `non_vacuity_clean_model_manifest_accepted` | `VeritasFormal/AuditV122.lean` | Concrete non-vacuity witnesses confirming valid allowlisted `v2` oracle settlement and clean regular-file open-weight model directory manifests under `--strict-tree`. | `tests/test_audit_fixes_v1_2_2.py` |

---

## Local Verification

```bash
cd formal
lake clean
lake build
```

`VeritasFormal/AxiomCheck.lean` runs `#print axioms` on every theorem during `lake build` so CI verifies that every proof relies strictly on Lean kernel axioms (`propext`, `Quot.sound`, or none).
