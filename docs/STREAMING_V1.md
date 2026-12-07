# `VERITAS-STREAM-V1` & `EQUIVOCATION_PROOF` (`CC-BY-4.0`)

`veritas_lite/stream.py` provides an offline, zero-network verifiable streaming log with amortized checkpoints, `EOS` completeness checks, Time-Sandwich bounds, cross-witnessing, and self-verifying corrupt-curator detection.

---

## 1. Epistemic Boundary (Neutrality Invariant)

$$\frac{\partial M_{\text{verifiability}}}{\partial M_{\text{irreversibility}}} = 0$$

`VERITAS-STREAM-V1` proves **stream continuity, chunk ordering, terminal completeness (`EOS`), and curator non-equivocation** only. It **never** evaluates semantic truth, legality, or ethics of the streamed bytes (`STREAM_EPISTEMIC_NOTICE`).

---

## 2. Cryptographic Domains & Data Structures

1. **Chunk Commitment (`veritas/stream-chunk/v1`):**
   - Each chunk binds `{stream_id, seq, prev_chunk_hash, chunk_sha256, chunk_blake2b, witness_roots}` under domain separator `"veritas/stream-chunk/v1\n"` (`seq = 0` uses `prev_chunk_hash = "0" * 64`).
   - Leaves in the incremental **RFC 6962** Merkle tree (`0x00 || leaf_32B` and `0x01 || left || right`, reused directly from `timestamp_engine.py`) commit to `bytes.fromhex(chunk_hash)`.
2. **Amortized Checkpoints (`veritas/stream-checkpoint/v1` and `v2`):**
   - Signed every $K$ chunks (`checkpoint_interval`) and at terminal `EOS` (`is_eos=True`).
   - **Single-Version Lock & Tip Coverage:** Every stream commits to a single immutable scheme (`v1` OR `v2`) at `checkpoints[0]` (both mid-stream `v2 -> v1` downgrades and `v1 -> v2` upgrades fail closed), and the last checkpoint MUST cover the final chunk (`last_cp.seq == final_seq`) even when verifying with `--allow-open` / `require_eos=False`.
   - `v1`: `BIP-340` Schnorr over `"veritas/stream-checkpoint/v1\n" + canonical_json(...)`.
   - `v2`: Hybrid `BIP-340` + NIST FIPS 205 `SLH-DSA-SHA2-128s` (`pqc_core.py`, pure `ctx = b""`) over the fixed 58-byte preimage `b"veritas/stream-checkpoint/v2" + sha256(canonical_json(...))`, obeying `--require-pqc` (`PQC_REQUIRED_DOWNGRADE_REJECTED`) and fail-closed `PQC_BACKEND_UNAVAILABLE`.
3. **Truncation Protection (`EOS`):**
   - Closing a stream emits a signed `is_eos = True` checkpoint. Verifying a stream with `require_eos=True` without a terminal `EOS` fails closed with `TRUNCATED_STREAM`. Appending chunks or signing checkpoints after `EOS` fails with `EQUIVOCATION_POST_EOS`.
4. **Time-Sandwich & Cross-Witnessing:**
   - `anchor_after_block_hash` (64 lowercase hex) binds creation *after* a known Bitcoin block `B_start`.
   - `anchor_before_ots` carries an optional asynchronous OpenTimestamps commitment proving existence *before* a later block `B_end`.
   - `witness_roots` embeds external stream Merkle roots so independent streams mutually witness one another, raising collusion cost.

---

## 3. Corrupt-Curator `EQUIVOCATION_PROOF` (`veritas_equivocation_proof_v1`)

A pure offline verifier `verify_equivocation_proof(proof)` rejects false accusations (`anti-framing`: both embedded checkpoint signatures MUST verify cryptographically!) and convicts a curator whose signer (`pubkey` OR `pqc_pubkey`) issued:
- **`EQUIVOCATION_SAME_SEQ`:** two valid checkpoints at `seq_a == seq_b` with differing `tree_root` or `last_chunk_hash` (an honest `close()` transitioning `is_eos: False -> True` at identical `(seq, tree_root, last_chunk_hash)` is a valid lifecycle closure, not equivocation).
- **`EQUIVOCATION_POST_EOS`:** two valid checkpoints with `seq_a < seq_b` where `cp_a.is_eos == True`.
- **`EQUIVOCATION_INCONSISTENT_HISTORY`:** two valid checkpoints with `seq_a < seq_b` together with compact $O(\log N)$ `actual_prefix_root` (`!= cp_a.tree_root`) and an RFC 6962 `consistency_proof` proving that `(cp_a.tree_size, actual_prefix_root)` is the unique committed prefix of `(cp_b.tree_size, cp_b.tree_root)`.

---

## 4. CLI Usage

```bash
veritas-stream verify stream.json [--allow-open] [--require-pqc] [--expected-pubkey <64hex>] [--expected-pqc-pubkey <64hex>]
veritas-stream detect-equivocation cp_a.json cp_b.json [--stream-b stream_b.json] [-o equivocation.json]
veritas-stream verify-equivocation equivocation.json [--require-pqc]

# Equivalent via unified CLI:
veritas-lite stream verify stream.json
```

**Exit codes (`veritas-stream`):**

| Code | Meaning |
|---|---|
| `0` | Verification passed / no equivocation detected |
| `1` | Verification failure, missing backend, or I/O parse error |
| `2` | CLI usage / missing subcommand error |
| `3` | `EQUIVOCATION_PROOF` detected and emitted by `detect-equivocation` |
