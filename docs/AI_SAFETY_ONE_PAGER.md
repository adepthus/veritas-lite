# Veritas Lite — External Cryptographic Audit Rails for Autonomous AI (`CC-BY-4.0`)

**One-Page Brief for AI Safety Researchers, ML Infrastructure Teams, and Auditors**

---

## The Unaddressed Safety Gap: Zero-Cost History Rewrites

Most AI safety work focuses *inside* the model or training loop (RLHF, Constitutional AI, interpretability, red-teaming). Yet as AI shifts toward long-horizon autonomous agents, multi-agent swarms, and automated R&D pipelines, a distinct systems-level failure mode emerges: **temporal solipsism**.

Inside mutable local memory or centralized telemetry logs, an autonomous system (or a compromised operator) can silently roll back prior states, edit reasoning traces, alter evaluation benchmarks, or rationalize actions after the fact at near-zero cost. Without an external, tamper-evident commitment rail, post-hoc safety audits cannot distinguish genuine historical intent from rewritten logs.

---

## What `veritas-lite` Contributes

`veritas-lite` is a minimal, Apache-2.0, zero-GUI Python toolkit (`embit` sole dependency) providing three concrete safety primitives:

1. **Anti-Branching Agent Flight Recorder (`veritas_iteration_loop.py`):**
   - Every critical agent step commits `(hypothesis, falsifier, input_sha256, procedure_sha256, output_sha256)` into an append-only, file-locked, `fsync`'d JSONL hash chain (`rolling_hash`, `< 1–15 ms` local hot path) signed with raw untweaked BIP-340 Schnorr keys (`veritas-lite keygen` / `m/8374'`, distinct from `m/86'` Taproot Fidelity Bond UTXO custody).
   - Any 1-byte modification, omitted step, or rollback causes immediate fail-closed verification failure and refuses further appends.
   - Asynchronous 3-tier externalization never blocks the hot path: **Tier 1 (Default)** folds N steps/bundles via RFC 6962 SHA-256 Merkle (`veritas-lite batch`) into one OpenTimestamps proof; **Tier 2 (Optional Sovereign)** anchors a single `37 B` `VRT1` epoch root (`<= 80 B / 83 B` prunable `OP_RETURN`, with stdlib BLAKE2b-256 defense-in-depth and an optional `32 B` dual-hash combiner); **Tier 3 (Optional Compliance Bridge)** connects to an external RFC 3161 X.509/PKI TSA outside the zero-CA core TCB.

2. **Orthogonal Epistemic Decomposition & Anti-Self-Certification (`veritas_engine.py`, `veritas_ai_verify.py`):**
   - Formally separates commitment revision cost (`M_irreversibility`) from verification state (`M_verifiability` in `{UNVERIFIED, CHALLENGED, SETTLED_BY_ORACLE, SETTLED_BY_CONSENSUS}`).
   - Rejects any scalar "truth score" (`SCALAR_TRUTH`) fail-closed.
   - Cryptographically forbids a proposing agent (`claimant_pubkey`) from settling its own commitment — enforcing an auditable separation of powers between proposing agents and external human or multi-party verifiers.

3. **Fail-Closed AI Data & Eval Supply-Chain Gate (`veritas_manifest.py`, `veritas_integrity_gate.py`):**
   - Freezes training datasets, RAG corpora, or evaluation benchmarks into a deterministic `root_sha256` manifest + signed `veritas_ai_bundle_v1` + GitHub Actions CI gate (`OK` / `FAIL`) + one-page Markdown Human Receipt.

---

## Honest Scope & Boundaries

- **Complementary, not a silver bullet:** External commitment rails strengthen auditability, provenance, and accountability for deployed AI agents and institutional ML pipelines. They do *not* solve inner alignment, value loading, or containment of an unbonded adversarial superintelligence.
- **No magic truth claims:** Anchoring proves *which bytes existed and when*, never that a claim is semantically true.
- **Human sovereignty first:** Human rights and oversight are an axiomatic boundary — never conditioned on instrumental utility — reinforced by local offline verification and non-custodial human key control.

---

## Try It in 30 Seconds

```bash
pip install -e .
python examples/demo_30s.py
pytest -v
```
