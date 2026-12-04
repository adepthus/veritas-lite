# Changelog

All notable engineering changes to `veritas-lite` are documented in this file.

## [1.1.1] - 2026-12-04

Beta. Package version stays `1.1.1` (not `1.2.0`). Desktop pin `veritas-lite>=1.1.0,<2.0.0` still matches.

### Architecture & Release Hardening
- **Modular Engine Decomposition (`_engine/`):** Split `veritas_lite/veritas_engine.py` into focused internal `_engine/` submodules while keeping `veritas_lite.veritas_engine` and `veritas_lite/__init__.py` as stable facades with frozen public exports and callable parameter shapes.
- **Core / Extensions Separation:** Enforced AST and `sys.modules` runtime isolation so importing `veritas_lite`, `veritas_lite.veritas_engine`, or `veritas_lite.cli` never loads `veritas_lite.extensions`.
- **Deterministic Release Verification (`scripts/verify_release.py`):** Added cross-platform fail-closed release check verifying version consistency (`pyproject.toml`, package, CLI, docs, demo, tests, `CHANGELOG.md`), clean-subprocess extension import isolation, `PYTHONPATH`-pinned `pytest`, `examples/demo_30s.py`, and deterministic LF `SHA256SUMS` generation/verification (`--output`, `--check-only`).
- **CI/CD Hardening (GitHub Actions & GitLab CI):** Updated `.github/workflows/ci.yml` (tag triggers `v*`, explicit core/red-team/vector test suites, and `verify_release.py --check-only` against committed `SHA256SUMS`), added `.gitlab-ci.yml` (Python 3.10–3.13 matrix, release verification, and supply-chain tamper gate), and hardened `.github/workflows/veritas-integrity-gate.yml` (script/workflow path triggers, `v*` tags, and negative fail-closed smoke test on 1-byte tampered `manifest.json`).

### Cryptographic Hardening, Epoch Batching & Contracts
- **Epoch Merkle Batching & `37 B` `VRT1` `OP_RETURN`:** Added RFC 6962 SHA-256 Merkle batching (`build_epoch_batch`, `verify_epoch_batch`) and canonical `37 B` `VRT1` `OP_RETURN` script construction (`build_epoch_op_return_script`, supporting `0x01` SHA-256 Merkle root and `0x02` `32 B` dual-hash combiner), exposed via `veritas-lite batch` (including `--require-signatures`, `--require-envelope-signature`, `--require-canonical-mass`), `veritas-lite verify-batch`, and `veritas-lite op-return --epoch-root`. `verify_epoch_batch` strictly enforces `merkle_spec == "rfc6962-sha256-v1"` and `VRT1` flag `0x01` for full Rust parity.
- **Fail-Closed Bundle & CLI Hardening:** `build_ai_bundle` now raises `FileNotFoundError` when `content_path` does not exist instead of writing an unsigned empty-hash bundle; `validate_ai_bundle_structure` and `verify_bundle_dict` fail closed on non-object `identity`, `seal`, or `l1` fields; CLI subcommands (`step`, `bundle`, `op-return`, `keygen`) handle invalid hex/missing files cleanly without tracebacks and write `keygen --out` files atomically with `0o600` permissions on POSIX; Human Receipts (`veritas_ai_receipt.py`) include canonical `pubkey_xonly` and `key_type`.
- **Key Domain Separation (`m/8374'` vs `m/86'`):** Added `veritas-lite keygen` (`generate_signing_keypair`, `derive_veritas_signing_key` at `m/8374'/0'/<account>'/<role>/<index>`, `key_type="bip340-untweaked-xonly"`), keeping `m/86'` Taproot tweaked keys strictly separated for on-chain fidelity bond UTXOs.
- **Identity Alias Guard:** Enforced fail-closed validation in `resolve_identity_pubkey` when legacy `taproot_xonly` and `pubkey_xonly` conflict or when `key_type` is not `bip340-untweaked-xonly`.
- **Contract & Regression Coverage:** Added `tests/test_public_api_contract.py` (freezing `__all__`, parameter shapes, and desktop bridge imports) and `tests/test_redteam_crypto_and_epoch.py`.

## [1.1.0] - 2026-11-30

### Initial Public Release
- **Two-Layer Envelope Binding (`veritas/bundle-sig/v1`):** Separated immutable author commitments (`bundle_digest`) from mutable post-signing `l1`, `l2`, and `epistemic_mass` state.
- **Orthogonal Epistemic Mass & Anti-Self-Certification:** Implemented $M_E = (M_{\text{irreversibility}}, M_{\text{verifiability}})$ with deterministic `score` recomputation, `SCALAR_TRUTH` rejection, and BIP-340 Schnorr external settlement/challenge verification bound to `bundle_digest`.
- **Pre-Execution Tool Gate & Flight Recorder:** Implemented `VeritasToolGate` and `veritas_flight_recorder_v1` (`fsync`'d JSONL hash chain with sidecar file locking).
- **Supply-Chain Gate & Offline Auditor:** Implemented `veritas_manifest_v1`, `veritas_integrity_gate`, `veritas_ai_receipt`, offline `CHECK-V1` (`veritas_check.py`), and AST purity guards (`tests/test_purity_guards.py`).
