# Changelog

All notable engineering changes to `veritas-lite` are documented in this file.

## [1.2.2] - 2026-12-08

Post-quantum backend hardening release fixing the `PyCryptodomeBackend` FIPS 205 integration, eliminating silent `TypeError` masking in PQC verification, and enforcing live cross-backend interoperability in CI.

### Pre-Launch Code Soak Audit Hardening (`hardening/v1-2-2-audit-fixes`)
- **Breaking Change to `v2` Attestation Preimages (Pre-PyPI):** Updated `canonical_challenge_message_v2` (`veritas/challenge/v2`) and `canonical_settlement_message_v2` (`veritas/settle/v2`) in-place during pre-launch Code Soak (prior to the first `veritas-lite` PyPI release) to canonically bind all classical + PQC signer pubkeys and `pqc_alg`, closing hybrid key-substitution and quorum-recombination attacks. Pre-fix `v2` signatures are intentionally rejected.
- **Verifier Allowlist Pinning & Strict PQC Validation (`veritas_ai_verify.py`, `veritas_check.py`, `veritas_integrity_gate.py`, `cli.py`, `pqc_core.py`, `_engine/`):** Added opt-in `expected_verifier_pubkeys` / `expected_verifier_pqc_pubkeys` (`--expected-verifier-pubkey` / `--expected-verifier-pqc-pubkey`), fixed `resolve_verifiability_state` / `compute_epistemic_mass` to validate `v2` PQC evidence fail-closed, enforced empty-claimant checks in standalone `validate_verifiability_evidence`, promoted `expected_pqc_pubkey` to `require_pqc=True` in `verify_bundle_key_pins`, rejected malformed/non-string fields and garbage entries in `raw_bip_pks` fail-closed, enforced `O(1)` base64 length pre-check and cardinality/length caps, and aligned `stream.py` with `PQC_REQUIRED_DOWNGRADE_REJECTED`.
- **Strict JSON, TOCTOU, Native `libsecp256k1` & `seal_id` Hardening (`_json_strict.py`, `agent_gate.py`, `_file_lock.py`, `crypto_core.py`, `SECURITY.md`):** Added non-finite float / `-0.0` / lone UTF-16 surrogate / `MAX_JSON_BYTES = 16 MiB` / `MAX_JSON_DEPTH = 64` / `MAX_JSON_INT_DIGITS = 4300` / regular-file (`S_ISREG`) guards; added `allow_nan=False` to canonical JSON serializers; added deep-copy isolation, stateful stdlib container serialization, `BaseException` + shielded `done_callback` outcome commits, symlink rejection (`islink`/`O_NOFOLLOW`), and POSIX `fsync_parent_dir`; made empty/unreconstructible `seal_id` fail closed in `verify_bundle_dict`; bounded `embit>=0.6.0,<0.9.0`; added explicit `0 < x < SECP256K1_P` checks and runtime `embit.util.secp256k1` binding verification (failing closed on `py_secp256k1` fallback unless `VERITAS_ALLOW_PY_SECP256K1=1`); and added `SECURITY.md`.
- **History Hygiene Note (`13ef669`):** Prior to the first public `v1.2.2` PyPI release, the public repository history was reset cleanly at commit `13ef669` to remove pre-release development artifacts and lock a minimal auditable release lineage.
- **`XTB -> XBT` Canonical Ticker & `XBT-P2C-v1` BIP-341 Taproot Silent Commitment (`_engine/mass.py`, `extensions/dual_rail.py`):** Renamed the optional `datacarrier=0` L1-A rail identifier from `XTB` to ISO 4217 `XBT` (`confirmations_xbt`, `xbt_protect`) while preserving fail-closed legacy read aliases (`confirmations_xtb`, `xtb_protect`) for existing signed bundles; added `compute_xbt_p2c_commitment`, `compute_xbt_p2c_output`, `verify_xbt_p2c_output`, and `tweak_xbt_p2c_privkey*` implementing `0 B` on-chain BIP-341 Taproot Pay-to-Contract commitments (`PSBT_IN_TAP_MERKLE_ROOT = 0x18`, zero `OP_RETURN`, zero witness bloat, preserving `dM_verifiability / dM_irreversibility = 0`).
- **Pre-Launch Soak Backport — Manifest Symlink Guards, Safe CLI Key/Seed Loading & `v1.2.2` Lean 4 Proofs (`veritas_manifest.py`, `cli.py`, `formal/`, `.github/workflows/lean.yml`):** Made `iter_manifest_files()` / `build_manifest()` fail closed by default on symlinks and Windows reparse points (checked before skip-name filters so `*.pyc`/`__pycache__`/`.git` symlinks cannot bypass detection), added `--strict-tree` / `strict_no_bytecode=True` (used in `README.md` open-weight LLM workflows) and `reject_symlink_path()` on `write_manifest()` & `keygen --out`; added `--privkey-file`/`--privkey-env`, `--pqc-privkey-file`/`--pqc-privkey-env`, and `--derive-from-seed-file`/`--derive-from-seed-env` (0600 file, `-` stdin, or env var) with deprecation warnings on `--*-hex` argv flags; extended Lean 4 (`VeritasFormal/AuditV122.lean`) from 35 to 45 constructive theorems (`0 sorry`, `0 Classical.choice`, zero Mathlib) covering `v1.2.2` `v2` attestations, caller verifier allowlists, and manifest symlink/`--strict-tree` policies; and removed the `paths:` filter on `push` in `.github/workflows/lean.yml` so every `main` / `v*` push runs `lake build`.

### PQC Hardening & CI Fixes
- **`PyCryptodomeBackend` FIPS 205 API Fix (`veritas_lite/pqc_core.py`):** Replaced broken `SLHDSA.ParamSet.SLH_DSA_SHA2_128s`, `export_key(format="raw")`, and `SLHDSA.import_key(...)` calls with the verified `pycryptodome>=4.6.0` API (`SLHDSA.SLH_DSA_SHA2_128s`, `SLHDSA.generate(..., threads=...)` with `.pk`/`.sk` raw byte access, `SLHDSA.construct(...)`, and `slhdsa.new(..., context=b"")`), added `threads` validation (`__init__`), and hardened `_probe_pycryptodome()` fail-closed for older `pycryptodome` releases.
- **Zero Silent `TypeError` Swallowing (`veritas_lite/pqc_core.py`):** Moved `SLHDSA.construct(...)` and `slhdsa.new(...)` outside `try/except` in `PyCryptodomeBackend.verify()` and narrowed both `PyCryptodomeBackend.verify()` and `PqCryptoBackend.verify()` to catch only `ValueError` (`pqcrypto.InvalidSignatureError` subclasses `ValueError`) so API or type mismatches propagate loudly.
- **Packaging, Docs & Live Interop CI (`pyproject.toml`, `docs/QUANTUM_THREAT_MATRIX.md`, `tests/test_pqc_hybrid_v2.py`, `.github/workflows/ci.yml`):** Added `pqc-pycryptodome = ["pycryptodome>=4.6.0"]` extra, hardened `scripts/verify_release.py` import-isolation check to cover `pqc_core`/`stream`/`pqcrypto`/`Crypto`, added live NIST KAT, corrupted-`PK.root`, `CHECK-V1`/`VERITAS-STREAM-V1` `v2`, `TypeError` propagation, and bidirectional `pqcrypto` <-> `pycryptodome` wire-interoperability tests, and added `test-pqc-pycryptodome` and `test-pqc-interop` GitHub Actions jobs.

## [1.2.1] - 2026-12-07

Cross-platform CI compatibility and deterministic LF manifest patch release (zero cryptographic or public API changes relative to `v1.2.0`).

### CI & Release Hygiene Fixes
- **Python 3.10 Enum Contract Compatibility (`tests/test_public_api_contract.py`):** Replaced CPython version-dependent `inspect.signature(VerifiabilityState)` (`EnumMeta.__call__` changed between Python 3.10 and 3.11+) with deterministic member-list freezing (`ENUM:UNVERIFIED,CHALLENGED,SETTLED_BY_ORACLE,SETTLED_BY_CONSENSUS`), restoring 100% green matrix parity across Python 3.10, 3.12, and 3.13 on Linux and Windows.
- **LF Line-Ending Enforcement in `SHA256SUMS` (`scripts/verify_release.py`, `test_vectors/`):** Re-generated `SHA256SUMS` against `.gitattributes`-normalized LF blobs for all 5 `test_vectors/check_v1_pqc/` & `test_vectors/stream_v1/` JSON files and added a fail-closed CRLF guard in `write_sha256sums` so Windows checkouts can never write CRLF digests into `SHA256SUMS`.

## [1.2.0] - 2026-12-07

Major feature and verification release preserving the pure Layer 1 core (`dependencies = ["embit>=0.6.0"]`, zero GUI, zero network requirement for offline verification) and the frozen `veritas/bundle-sig/v1` / `CHECK-V1` contracts.

### Formal Verification (`formal/`)
- **Machine-Checked Lean 4 Proofs (`leanprover/lean4:v4.16.0`, zero Mathlib):** Modeled `CHECK-V1`, `VeritasToolGate`, Anti-Self-Certification, Cross-Domain Anti-Replay, Hybrid v2 Fail-Closed policy, and `VERITAS-STREAM-V1` + $O(\log N)$ `EQUIVOCATION_PROOF` (`VeritasFormal/StreamV1.lean`) across 35 constructive theorems (27 security theorems + 8 non-vacuity witnesses) with `0` `sorry`, `0` `admit`, `0` global `axiom`, and `0` `Classical.choice` (`lake build` + `.github/workflows/lean.yml`).

### Security Hardening (`v1.2.0` Pre-Release Audit)
- **Stream & Verifier Parity Hardening (`stream.py`, `pqc_core.py`, `veritas_ai_verify.py`, `veritas_check.py`):** Closed honest `close()` equivocation false positive at identical `(seq, tree_root, last_chunk_hash)` while preserving `EQUIVOCATION_POST_EOS`, upgraded `EQUIVOCATION_INCONSISTENT_HISTORY` from $O(N)$ leaf lists to $O(\log N)$ `actual_prefix_root` + RFC 6962 `consistency_proof`, rejected uncheckpointed trailing chunks even when `require_eos=False`, locked each stream to a single immutable scheme (`v1` or `v2`), bound `BIP-340` in `v2` settlement/challenge attestations directly to `veritas/settle/v2` / `veritas/challenge/v2` (preventing PQC stripping even when `require_pqc=False`), enforced `UNVERIFIED` PQC-field rejection (`claimant_pqc_pubkey` included), and preserved `v1`/legacy envelope PQC-smuggling parity across `verify_bundle_dict` and `check_document`.
- **Attestation, Type Strictness & Extension Fail-Closed Guards (`_engine/`, `extensions/`):** Enforced strict `BIP-340` signature-map key checks (no unlisted, claimant, or case-colliding keys), strict `int` checks in `m_irreversibility` / `dual_rail.py` / `verify_chain`, strict `claimant_pubkey` / `attestation_scheme` validation, caller PQC pubkey verification in v2 signing helpers, `"__type__"` collision escaping in `agent_gate._normalize_for_json`, non-bricking persisted-history loading after peer revocation plus immediate equivocation quorum isolation in `RobotNodeSupervisor`, and `sign_pqc_privkey` / `claimant_pqc_pubkeys` API parity across `agent_gate.py` / `veritas_ai_bundle.py`.

### Post-Quantum Hybrid Envelopes (`[pqc]`, `veritas/bundle-sig/v2`)
- **Hybrid `BIP-340` + NIST FIPS 205 `SLH-DSA-SHA2-128s`:** Added optional `pqc = ["pqcrypto>=1.0.0"]` extra with lazy `veritas_lite/pqc_core.py` backend abstraction (zero PQC imports in base runtime) verified against official NIST ACVP KAT `tcId=159`.
- **Fail-Closed Policy & Threat Clarity:** Enforced Dual-OR `Anti-Self-Certification`, explicit `require_pqc` anti-downgrade rejection (`PQC_REQUIRED_DOWNGRADE_REJECTED`), `PQC_BACKEND_UNAVAILABLE` handling, `--require-pqc` CLI support, `docs/QUANTUM_THREAT_MATRIX.md`, and 7 test vectors under `test_vectors/check_v1_pqc/`.

### Verifiable Streaming, Equivocation & CLI Entry Points (`VERITAS-STREAM-V1`)
- **Append-Only Stream Protocol (`veritas_lite/stream.py`, `veritas_lite/_stream_merkle.py`):** Reuses RFC 6962 `0x00`/`0x01` Merkle hashing with Section 2.1.2 consistency proofs, domain-separated chunks (`veritas/stream-chunk/v1`) and checkpoints (`veritas/stream-checkpoint/v1` and `v2`), explicit `EOS` (`TRUNCATED_STREAM` protection), `Time-Sandwich` anchoring (`anchor_after_block_hash` / `anchor_before_ots`), and offline anti-framing `EQUIVOCATION_PROOF` verification (`docs/STREAMING_V1.md`, `test_vectors/stream_v1/`).
- **CLI & Zero-Mock Demos:** Added `veritas-lite stream ...` and console entry points (`veritas-verify`, `veritas-check`, `veritas-stream`) alongside runnable zero-mock demos (`examples/mcp_tool_gate_demo.py`, `examples/stream_equivocation_demo.py`).

## [1.1.3] - 2026-12-04

Consolidation and fail-closed edge-case hardening patch (`veritas-lite>=1.1.0,<2.0.0` public API contract unchanged).

### Security & Consistency Hardening
- **Unified Strict JSON Loader (`veritas_lite/_json_strict.py`):** Extracted one internal `strict_json_loads` / `strict_json_load_file` helper (rejecting `NaN`/`Infinity` constants and duplicate JSON object keys) and applied it across all entry points: `veritas_ai_verify.py`, `veritas_check.py`, `veritas_manifest.py`, `veritas_ai_receipt.py`, `cli.py` (`_cmd_verify_batch`), `timestamp_engine.py` (`build_epoch_batch`), `veritas_iteration_loop.py` (`_parse_jsonl_bytes`), `audit_trail.py` (`_last_from_bytes` & `verify_audit_chain`), and `extensions/robot_mesh` (`robot_supervisor.py` & `bundle_exporter.py`).
- **In-Memory Non-Finite Dict Guard:** Wrapped `compute_bundle_digest` and `canonical_bundle_signing_bytes` calls inside `veritas_ai_verify.verify_bundle_dict` and `veritas_check.check_document` (`_mass` & `_signature`) in fail-closed `try/except (ValueError, TypeError)` handlers so programmatic callers passing in-memory `float("nan")` / `float("inf")` inside `seal` or `identity` receive structured errors / `(False, "SCHEMA")` instead of uncaught `ValueError`.
- **CLI `keygen --out` `OSError` Handling:** Caught `OSError` across directory creation and atomic temp-file write/replace in `cli._cmd_keygen`, cleaning up any temporary file and exiting cleanly with `FAIL keygen: ...` (`exit 1`) without a raw traceback.

## [1.1.2] - 2026-12-04

Deep-audit fail-closed security hardening patch. Package version `1.1.2` preserves the frozen `veritas-lite>=1.1.0,<2.0.0` public API contract.

### Security & Fail-Closed Hardening
- **`expected_pubkey` Pinning Fail-Closed (P0):** `verify_chain` / `verify_chain_jsonl` (`veritas_iteration_loop.py`) and `VeritasAuditTrail.verify_audit_chain` (`audit_trail.py`) now fail closed whenever `expected_pubkey` is supplied and any step/entry lacks a valid BIP-340 signature — eliminating unsigned/stripped-chain bypass when `require_signatures=False`.
- **Strict JSON & Finite-Float Enforcement:** Rejected `NaN` / `Infinity` and duplicate JSON object keys in CLI/file loaders (`veritas_ai_verify.py`, `veritas_check.py`, `veritas_manifest.py`), added `allow_nan=False` to `canonical_bundle_signing_bytes` for strict Rust `serde_json` parity, and enforced finite JSON-number `m_irreversibility.score` even for unknown `params_version`.
- **Bundle, Manifest, Crypto & ASN.1 Hardening:**
  - Enforced `seal.hash_a == content_sha256` on content-bound seals (`height_a == 0`, no `hash_b`) in `veritas_ai_verify.py` (preserving block-anchored notary seals).
  - Rejected non-object `identity` in `veritas_check.check_document` (`SCHEMA`) and non-string signature fields in `IterationStep.from_record`.
  - Verified `stored["file_count"] == built["file_count"]` in `compare_manifests` and rejected backslash / Windows drive-letter relative paths (`C:foo`) in `_validate_rel_path`.
  - Required valid compressed SEC prefix (`0x02`/`0x03`) for 33-byte pubkeys in `crypto_core._raw_xonly`.
  - Enforced non-empty `signerInfos` SET in RFC 3161 `SignedData` parsing and bounded `verify_epoch_batch` Merkle proof depth to `<= 64`.
- **CLI Hardening:** Upgraded `veritas-lite keygen --out` to true atomic temp-file write (`O_CREAT|O_EXCL`, `0o600`, `fsync`, `os.replace`) and added mutually exclusive `--hex` / `--utf8` flags to `veritas-lite op-return` for unambiguous encoding.
- **Robot Mesh Hardening (`extensions/robot_mesh`):**
  - Persisted and rehydrated cryptographically verified peer `TipGossip` (`observed_tips.jsonl`) and `QuarantineVote` quorum state across process restarts; validated and deduplicated quarantine votes before RAM storage.
  - Migrated `verify_and_arm` and `_extract_bundle_author_pubkeys` to `resolve_identity_pubkey` (supports canonical `pubkey_xonly` and rejects alias mismatch).
  - Bound mission security metadata (`mission_meta.json`) inside `artifacts/` before `build_manifest` so it is covered by `content_sha256` and Layer 1 signatures.
  - Enforced `equivocation_proof.target_pubkey` matches bundle author in `attach_equivocation_challenge`, upgraded `anchor_fleet_epoch_merkle` to full `verify_bundle_dict(..., require_signature=True, require_envelope_signature=True, require_canonical_mass=True)`, and deduplicated RFC 6962 Merkle helpers from `timestamp_engine`.

## [1.1.1] - 2026-12-04

Package version `1.1.1` (not `1.2.0`). Desktop pin `veritas-lite>=1.1.0,<2.0.0` still matches.

### Architecture & Release Hardening
- **Modular Engine Decomposition (`_engine/`):** Split `veritas_lite/veritas_engine.py` into focused internal `_engine/` submodules while keeping `veritas_lite.veritas_engine` and `veritas_lite/__init__.py` as stable facades with frozen public exports and callable parameter shapes.
- **Core / Extensions Separation:** Enforced AST and `sys.modules` runtime isolation so importing `veritas_lite`, `veritas_lite.veritas_engine`, or `veritas_lite.cli` never loads `veritas_lite.extensions`.
- **Deterministic Release Verification (`scripts/verify_release.py`):** Added cross-platform fail-closed release check verifying version consistency (`pyproject.toml`, package, CLI, docs, demo, tests, `CHANGELOG.md`), clean-subprocess extension import isolation, `PYTHONPATH`-pinned `pytest`, `examples/demo_30s.py`, and deterministic LF `SHA256SUMS` generation/verification (`--output`, `--check-only`).
- **CI/CD Hardening (GitHub Actions & GitLab CI):** Updated `.github/workflows/ci.yml` (tag triggers `v*`, explicit core/red-team/vector test suites, and `verify_release.py --check-only` against committed `SHA256SUMS`), added `.gitlab-ci.yml` (Python 3.10–3.13 matrix, release verification, and supply-chain tamper gate), and hardened `.github/workflows/veritas-integrity-gate.yml` (script/workflow path triggers, `v*` tags, and negative fail-closed smoke test on 1-byte tampered `manifest.json`).

### Cryptographic Hardening, Epoch Batching & Contracts
- **Epoch Merkle Batching & `37 B` `VRT1` `OP_RETURN`:** Added RFC 6962 SHA-256 Merkle batching (`build_epoch_batch`, `verify_epoch_batch`) and canonical `37 B` `VRT1` `OP_RETURN` script construction (`build_epoch_op_return_script`, supporting `0x01` SHA-256 Merkle root and `0x02` `32 B` dual-hash combiner), exposed via `veritas-lite batch` (including `--require-signatures`, `--require-envelope-signature`, `--require-canonical-mass`), `veritas-lite verify-batch`, and `veritas-lite op-return --epoch-root`. `verify_epoch_batch` strictly enforces `merkle_spec == "rfc6962-sha256-0x00-0x01"` and `VRT1` flag `0x01` for full Rust parity.
- **Fail-Closed Bundle & CLI Hardening:** `build_ai_bundle` now raises `FileNotFoundError` when `content_path` does not exist instead of writing an unsigned empty-hash bundle; `validate_ai_bundle_structure` and `verify_bundle_dict` fail closed on non-object `identity`, `seal`, or `l1` fields; CLI subcommands (`step`, `bundle`, `op-return`, `keygen`) handle invalid hex/missing files cleanly without tracebacks and write `keygen --out` files with `0o600` permissions on POSIX; Human Receipts (`veritas_ai_receipt.py`) include canonical `pubkey_xonly` and `key_type`.
- **Key Domain Separation (`m/8374'` vs `m/86'`):** Added `veritas-lite keygen` (`generate_signing_keypair`, `derive_veritas_signing_key` at `m/8374'/0'/<account>'/<role>/<index>`, `key_type="bip340-untweaked-xonly"`), keeping `m/86'` Taproot tweaked keys strictly separated for on-chain fidelity bond UTXOs.
- **Identity Alias Guard:** Enforced fail-closed validation in `resolve_identity_pubkey` when legacy `taproot_xonly` and `pubkey_xonly` conflict or when `key_type` is not `bip340-untweaked-xonly`.
- **Contract & Regression Coverage:** Added `tests/test_public_api_contract.py` (freezing `__all__`, parameter shapes, and desktop bridge imports) and `tests/test_redteam_crypto_and_epoch.py`.

## [1.1.0] - 2026-11-30

### Initial Public Release
- **Two-Layer Envelope Binding (`veritas/bundle-sig/v1`):** Separated immutable author commitments (`bundle_digest`) from mutable post-signing `l1`, `l2`, and `epistemic_mass` state.
- **Orthogonal Epistemic Mass & Anti-Self-Certification:** Implemented $M_E = (M_{\text{irreversibility}}, M_{\text{verifiability}})$ with deterministic `score` recomputation, `SCALAR_TRUTH` rejection, and BIP-340 Schnorr external settlement/challenge verification bound to `bundle_digest`.
- **Pre-Execution Tool Gate & Flight Recorder:** Implemented `VeritasToolGate` and `veritas_flight_recorder_v1` (`fsync`'d JSONL hash chain with sidecar file locking).
- **Supply-Chain Gate & Offline Auditor:** Implemented `veritas_manifest_v1`, `veritas_integrity_gate`, `veritas_ai_receipt`, offline `CHECK-V1` (`veritas_check.py`), and AST purity guards (`tests/test_purity_guards.py`).
