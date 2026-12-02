# Veritas Lite Specification v1.1 (`CC-BY-4.0`)

**License:** Creative Commons Attribution 4.0 International (`CC-BY-4.0`)  
**Implementation:** `veritas-lite` v1.1.0 (Apache-2.0)

---

## 1. Orthogonal Epistemic Mass: $\mathcal{M}_E = (M_{\text{irreversibility}}, M_{\text{verifiability}})$

### 1.1 Fundamental Axioms
1. **Sequence Only:** Proof-of-Work (Bitcoin Mainnet / OpenTimestamps) and RFC 3161 timestamps establish commitment ordering and revision cost only. They never determine semantic truth.
2. **Strict Orthogonality:** Increasing confirmations, fees, or economic bonds increases $M_{\text{irreversibility}}$ only:
   $$\frac{\partial M_{\text{verifiability}}}{\partial M_{\text{irreversibility}}} = 0$$
3. **No Scalar Truth:** Any payload containing a scalar `epistemic_mass` or top-level scalar truth keys (`truth`, `truth_score`, `truth_value`, `truth_mass`, `mass`, `epistemic_score`, `epistemic_truth`, `m_e`) MUST fail closed (`SCALAR_TRUTH`).

### 1.2 Component 1 — `m_irreversibility` (`irreversibility_params_v1`)
An explicit, parameterized ordering index in $[0, \infty)$ (not a physical unit):
- Depth convention: $\Delta h = \max(0, h_{\text{tip}} - h_{\text{anchor}})$.
- Formula (`params_version = "irreversibility_params_v1"`):
  $$M_{\text{irreversibility}} = \gamma \left( \ln(1 + \Delta h_{\text{btc}}) + 0.25 \ln\!\left(1 + \frac{\text{fee\_sats}}{1000}\right) + 1.50 \ln\!\left(1 + \frac{\text{bond\_sats}}{100000}\right) \right)$$
  with $\gamma = 1.00$ for canonical single-rail Bitcoin Mainnet anchoring.
- **Deterministic Score Verification (`v1.1`):** For any known `params_version`, verifiers MUST recompute `score` from `(confirmations_btc, fee_sats, fidelity_bond_sats)` and reject mismatches beyond $10^{-5}$ (`SCORE_MISMATCH`).

### 1.3 Component 2 — `m_verifiability` and Cryptographic Anti-Self-Certification
Discrete state space $V = \{\text{UNVERIFIED}, \text{CHALLENGED}, \text{SETTLED\_BY\_ORACLE}, \text{SETTLED\_BY\_CONSENSUS}\}$:
- **Default:** Every new commitment starts strictly at `UNVERIFIED` with mandatory explicit notice:
  `"UNVERIFIED CONTENT: PoW anchor proves commitment irreversibility only, not semantic truth."`
- **Anti-Self-Certification Rule:** The commitment's claimant set (`{identity.taproot_xonly} ∪ {signatures[].pubkey}`) MUST NEVER unilaterally transition its own commitment into `SETTLED_BY_ORACLE` or `SETTLED_BY_CONSENSUS` (nor challenge itself as `challenger_pubkey`). Anonymous unsigned bundles (no claimant identity/signature pubkey) claiming `SETTLED_*` or `CHALLENGED` MUST fail closed (`SELF_CERTIFIED`), even if an untrusted `claimant_pubkey` is injected into Layer 2 `m_verifiability`. Mismatched `identity.taproot_xonly` vs `signatures.pubkey` MUST fail closed.
- **No Passenger Pubkeys:** EVERY pubkey listed in `verifier_pubkeys` or `quorum_pubkeys` MUST carry a valid 128-hex BIP-340 Schnorr signature in `verifier_sigs` / `quorum_sigs` (unsigned passenger pubkeys fail closed).
- **Cryptographic Attestation Enforcement (`v1.1` — Canonical JSON & Anti-Transplant):** Non-`UNVERIFIED` states MUST carry valid BIP-340 Schnorr signatures from independent keys ($\notin \text{claimant\_pubkeys}$) bound strictly to the bundle's canonical `bundle_digest` (falling back to `content_sha256` only in standalone non-bundle calls), using domain-separated canonical sorted compact UTF-8 JSON (`ensure_ascii=False, separators=(",", ":"), sort_keys=True`), with ASCII control characters (`< 0x20`, `0x7F`) forbidden in `evidence_ref` / `challenge_txid` / `counter_seal_id`:
  - `CHALLENGED`: valid `challenger_sig` over `veritas/challenge/v1\n` + canonical JSON `{"challenge_ref": ..., "target_digest": ...}`.
  - `SETTLED_BY_ORACLE`: valid signatures in `verifier_sigs` for ALL `verifier_pubkeys` ($\ge 1$, or $\ge 2$ for `multiparty_witness_quorum`) over `veritas/settle/v1\n` + canonical JSON `{"evidence_ref": ..., "mechanism": ..., "resolution_hash": ..., "state": ..., "target_digest": ..., "window_blocks": null}`.
  - `SETTLED_BY_CONSENSUS`: valid signatures in `quorum_sigs` for ALL `quorum_pubkeys` ($\ge 2$) over `veritas/settle/v1\n` + canonical JSON including signed integer `window_blocks` ($\ge 144$).
  Binding external verdicts to `bundle_digest` prevents transplanting a verifier's approval of Alice's `ai_claim` onto Bob's `ai_claim` over the same file bytes, and signing `window_blocks` prevents post-hoc window inflation.
- **Non-Derivability:** Any attempt to set `mechanism` or `evidence_ref` to PoW/block-height/confirmations/OP_RETURN/OTS MUST fail closed.
- **External Trust Boundary:** `veritas-lite` verifies signature authenticity and anti-self-certification; verifier governance and collusion resistance belong to the external protocol referenced in `evidence_ref`.

---

## 2. Agent Flight Recorder (`veritas_flight_recorder_v1`) & Pre-Execution Gate (`VeritasToolGate`)

An append-only causal chain of agent steps (`IterationStep`) persisted as file-locked, `fsync`'d JSONL:
- Genesis parent hash: `0` repeated 64 times.
- Step $k$ binds: `index`, `parent_rolling_hash`, non-empty `hypothesis`, non-empty `falsifier`, `input_sha256`, `procedure_sha256`, `output_sha256`, `kdf_note = "not-a-stream-key"` (explicit domain-separation tag), and `verifiability = "UNVERIFIED"` in the sealed canonical JSON preimage (sorted keys, UTF-8, compact separators).
- `rolling_hash = SHA-256(canonical_seal_bytes)`.
- Optional BIP-340 Schnorr signature uses domain-separated `sig_scheme = "veritas/flight-step/v1"` over `"veritas/flight-step/v1\n" + rolling_hash` (legacy raw-32B-digest fallback is permitted only when `sig_scheme` is absent; unknown schemes and stripped signatures fail closed). Similarly, `VeritasAuditTrail` signs `"veritas/audit-entry/v1\n" + entry_hash` and commits `signer_pubkey` + `scheme` into `entry_hash` so stripping signature fields triggers `HASH_MISMATCH`.
- **Concurrent-Reader Sidecar Locking:** Both `veritas_iteration_loop` and `audit_trail` acquire an exclusive lock on a sidecar `<path>.lock` file rather than locking the JSONL data file directly, preventing Windows `PermissionError` for concurrent readers.
- Post-hoc `CHALLENGED` annotations attach an external `challenge_ref` ($\neq$ step's own `rolling_hash`) beside the record without mutating `rolling_hash`, preserving downstream chain integrity.
- **Fail-closed append:** `append_step_jsonl()` verifies the entire existing chain (including required signatures and `expected_pubkey` when configured) before appending; any tampering, signature stripping, rollback, or skipped index refuses further writes.
- **Pre-Execution Gating (`VeritasToolGate`):** Wraps sync and `async` tool callables (offloading blocking I/O via `asyncio.to_thread`) so a `PRE_EXECUTION` commitment (`hypothesis`, `falsifier`, deterministic `_normalize_for_json` tool-input digest without `repr()`/memory addresses, sentinel output hash) is verified and `fsync`-persisted *before* tool side effects run, followed by a causally linked `POST_EXECUTION` step recording return values, raised exceptions, or `asyncio.CancelledError` (`[POST:<tool>:CANCELLED]`). Missing hypothesis/falsifier, policy denial, tampered/stripped chain, or post-execution audit commit failures raise `PreExecutionGateError`.

---

## 3. Directory Manifest (`veritas_manifest_v1`) & Bundle (`veritas_ai_bundle_v1`)

- **`veritas_manifest_v1`:** Walks regular non-symlink files (excluding `.git`, `.venv`, `__pycache__`, `node_modules`, `.pytest_cache`, `*.pyc`; note that `dist/` **is included** so release/model artifacts in `dist/` are covered), rejects ASCII control characters (`\t`, `\n`, `\r`, `\x00`, `< 0x20`, `0x7F`) and root escapes with `ValueError`, sorts relative POSIX paths lexicographically, hashes each file with SHA-256, and computes `root_sha256 = SHA-256("path\tsha256\n"...)` independently of JSON formatting.
- **`veritas_ai_bundle_v1`:** Seals `content_sha256`, `content_blake2b`, `identity`, `seal`, `l1`, `l2`, canonical `epistemic_mass`, `signatures`, and optional `ai_claim`.
  - **Two-Layer Envelope Binding (`veritas/bundle-sig/v1`, default in `v1.1`):**
    1. **Layer 1 (Author Commitment):** BIP-340 Schnorr signs `"veritas/bundle-sig/v1\n"` + canonical compact sorted UTF-8 JSON of the immutable author fields `{schema, created_at, content_sha256, content_blake2b, content_name, identity, seal, ai_claim}` and defines `bundle_digest = SHA-256(...)`.
    2. **Layer 2 (Post-Signing External State):** `l1`, `l2`, and `epistemic_mass` evolve independently alongside the author's signature (confirmation depth growth and later external settlements never break the author's signature), while external settlements bind to `bundle_digest` and `m_irreversibility.score` is deterministically recomputed.
    Legacy unsigned-scheme signatures over `content_sha256` emit an explicit warning and fail closed under `--require-envelope-signature`.
- **`CHECK-V1` Profile (`veritas_check.py`):** Offline zero-network auditor outputting `OK\n` (exit 0) or `FAIL\n` (exit 1) plus one machine-readable stderr reason token (`SCHEMA`, `SCALAR_TRUTH`, `LEGACY_NONCANONICAL`, `SELF_CERTIFIED`, `SCORE_MISMATCH`, `HASH_MISMATCH`, `SEAL`, `SIGNATURE`, `USAGE`). Legacy `--legacy-pl-check` outputs `zgodne\n` / `niezgodne\n`.

---

## 4. Canonical Bitcoin Mainnet `OP_RETURN` & Timestamp Primitives

- **OP_RETURN:**
  - Payload length $0 \le L \le 75$: `0x6a || L || payload`
  - Payload length $76 \le L \le 80$: `0x6a || 0x4c || L || payload`
  - Payload length $L > 80$: hard error (`ValueError`); silent truncation is forbidden.
- **Domain-Separated Merkle (`merkle_sha256`, RFC 6962):** Leaves are hashed with `0x00` prefix (`SHA256(0x00 || leaf)`) and internal nodes with `0x01` prefix (`SHA256(0x01 || left || right)`) to prevent leaf-vs-internal second-preimage confusion.
- **Offline RFC 3161 & OTS (`timestamp_engine.py`):** `extract_rfc3161_sha256` uses a strict fail-closed ASN.1 DER TLV parser (rejecting raw OID substring decoys and trailing bytes); `verify_ots_file` verifies each `BitcoinBlockHeaderAttestation` independently against its own height-bound block header (`block_headers` / `block_header_fn`), failing closed on multi-height proofs when only a single header is supplied.
- **BIP-86 Taproot Key Derivation (`crypto_core.py`):** `derive_bip86_receive` exposes both the untweaked internal x-only key `internal_xonly` ($P$, aliased as `xonly`) and the BIP-341 tweaked output key `output_xonly` ($Q$) matching the `bc1p` witness program.
