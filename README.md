# Veritas Lite (`veritas-lite` v1.1.0)

> **Truth for AI, not AI as truth.**  
> **Think `age` or `minisign` for AI provenance:** a small, auditable Trusted Computing Base (TCB) with zero CA, zero OIDC, and zero cloud dependency — paired with a **Pre-Execution Tool Gate (`VeritasToolGate`)**, append-only **Agent Flight Recorder**, and cryptographic **Anti-Self-Certification**.

`veritas-lite` is a minimal, zero-GUI cryptographic provenance toolkit and fail-closed integrity verifier (`embit` is the sole runtime dependency).  
License: **Apache-2.0** (code; see [LICENSE](LICENSE) and [NOTICE](NOTICE)) · **CC-BY-4.0** (specifications under `docs/`).

---

## Why `veritas-lite` (vs. Sigstore / C2PA / `git tag -s`)?

- **Small TCB, zero institutional CA / OIDC:** Sigstore and C2PA are built around Fulcio/Rekor transparency servers, OIDC identity providers, and X.509 certificate chains. Like `age` and `minisign`, `veritas-lite` runs completely offline with raw BIP-340 Schnorr keys, deterministic manifests, and optional permissionless Bitcoin / OpenTimestamps / RFC 3161 anchoring.
- **Pre-Execution Tool Gating (`VeritasToolGate`):** `git tag -s` and `ots stamp` seal artifacts *after* the fact. `VeritasToolGate` sits in front of tool execution (Python, MCP, LangGraph) and blocks any tool side effect unless a `hypothesis`, `falsifier`, and canonical input digest are `fsync`-committed *before* the tool runs.
- **Two-Layer Envelope & Cryptographic Anti-Self-Certification:** Author declarations (`bundle_digest`) stay immutable while confirmations (`M_irreversibility`) and independent verifier verdicts (`M_verifiability`) evolve independently — bound cryptographically to `bundle_digest` so verdicts can never be self-certified or transplanted across claims.

---

## Why This Exists

Autonomous AI agents and ML evaluation pipelines operate in environments where rewriting local logs, silently running unrecorded simulations, or modifying an evaluation file costs **zero energy** and leaves no external trace. Behavioral alignment (RLHF, Constitutional AI) operates inside the model; `veritas-lite` provides an **independent, external cryptographic audit layer** outside mutable agent state — and via `VeritasToolGate`, blocks tool execution unless a pre-execution commitment (`hypothesis` + `falsifier` + canonical input hash) is sealed and `fsync`-committed *before* the tool runs.

Equally important is **epistemic accountability**: as AI accelerates the production of complex proofs, analyses, and autonomous actions faster than humans can inspect them, four distinct axes must never be collapsed into a single score — **non-rewritable provenance** (what was actually committed before outcomes were known), **formal provability** (what follows from rules), **semantic truth**, and **human understanding**. `veritas-lite` anchors the first axis cleanly and fail-closed, so human verification and explanatory grasp always have an unalterable reference point.

---

## 5-Line Pre-Execution Tool Gate (MCP / LangGraph / Python Agents)

```python
from veritas_lite import VeritasToolGate

gate = VeritasToolGate("agent_flight.jsonl", privkey=agent_privkey, require_signed_precommit=True)

@gate.guard("sql_query", default_falsifier="read-only query returning <= 100 rows")
def sql_query(query: str):
    ...  # Will NOT execute if hypothesis/falsifier is missing or flight log was tampered

rows = sql_query("SELECT id FROM orders LIMIT 5", _veritas_hypothesis="Fetch 5 latest order IDs")
gate.export_bundle("agent_flight.bundle.json")  # Full-envelope BIP-340 signed bundle
```

Works with both synchronous functions and `async def` MCP / LangGraph tool handlers.

---

## 30-Second Proof (Run Locally, Zero Network Required)

```bash
pip install -e .
python examples/demo_30s.py
```

Or run the CLI directly:

```bash
# 1. Agent Flight Recorder — append-only causal chain (anti-branching)
veritas-lite step --chain agent_log.jsonl \
  --hypothesis "Deploy policy v2 only if eval accuracy >= 0.95" \
  --falsifier "Any benchmark regression below 0.95 aborts release" \
  --input-text "eval_suite_v2" --procedure-text "harness_r1" --output-text "acc=0.97"

veritas-lite verify-chain agent_log.jsonl
# -> OK: 1 step(s) verified, tip=<rolling_hash>

# 2. AI Dataset & Eval Integrity Gate — freeze directory, sign full envelope, verify
veritas-lite manifest examples/sample_dataset -o manifest.json --print-root
veritas-lite bundle --content manifest.json --out manifest.bundle.json \
  --claim "Frozen evaluation corpus v1"
veritas-lite gate --bundle manifest.bundle.json --content manifest.json --require-canonical-mass
# -> Integrity Gate: PASS (exit 0)
# Flip 1 byte in manifest.json -> re-run gate -> FAIL (exit 1)
```

---

## Core Architectural Invariants (`v1.1.0`)

1. **Two-Layer Envelope Binding (`veritas/bundle-sig/v1` + `bundle_digest`)**
   - **Layer 1 (Author's Immutable Commitment):** BIP-340 Schnorr signs the canonical JSON of `{schema, created_at, content_sha256, content_blake2b, content_name, identity, seal, ai_claim}` and defines `bundle_digest = SHA-256(...)`. Mutating `ai_claim`, `created_at`, `content_name`, `seal`, or `identity` invalidates the signature fail-closed.
   - **Layer 2 (Post-Signing External State):** `l1`, `l2`, and `epistemic_mass` evolve independently alongside the author's signature — so Bitcoin confirmation growth (0 → 6+ blocks) and later external oracle/consensus verdicts never break the author's signature.
   - Use `--require-envelope-signature` to reject legacy content-hash-only signatures.
2. **Orthogonal Epistemic Mass `M_E = (M_irreversibility, M_verifiability)`**
   - `M_irreversibility` is a parameterized ordering index of public commitment revision cost (confirmations, fees, bond). Its `score` is **deterministically recomputed** during verification (`SCORE_MISMATCH` on tampering). It is **not** a physical unit and carries strictly zero information about semantic truth (`dM_verifiability / dM_irreversibility = 0`).
   - `M_verifiability` is a discrete state: `UNVERIFIED`, `CHALLENGED`, `SETTLED_BY_ORACLE`, or `SETTLED_BY_CONSENSUS`.
   - Any single scalar presented as truth (`truth`, `truth_score`, `mass`, `m_e`, etc.) **fails closed (`SCALAR_TRUTH`)**.
3. **Cryptographic Anti-Self-Certification & Anti-Transplant Rule**
   - Every new commitment and agent step starts strictly at `UNVERIFIED`.
   - A claimant (`claimant_pubkey`) is cryptographically forbidden from unilaterally promoting its own commitment to `SETTLED_BY_ORACLE` or `SETTLED_BY_CONSENSUS`.
   - Settled and challenged states require **verified BIP-340 Schnorr signatures** (`verifier_sigs`, `quorum_sigs`, `challenger_sig`) from independent keys (`!= claimant_pubkey`) bound strictly to **`bundle_digest`** (`veritas/settle/v1`, `veritas/challenge/v1`), preventing a verdict for Alice's `ai_claim` from being transplanted onto Bob's `ai_claim` for the same file.
4. **Pre-Execution Gating (`VeritasToolGate`) & Chain-Neutral Core**
   - Closes the post-hoc selective-logging gap for tool-calling agents by committing `PRE_EXECUTION` state before side effects execute.
   - Default anchoring standard: **Bitcoin Mainnet (`OP_RETURN <= 80 B` + OpenTimestamps) + RFC 3161 + BIP-340 Schnorr (`m/86'/0'/0'/0/0`)**.
   - Zero GUI imports, zero token, zero cloud dependency, zero telemetry.

---

## Explicit Boundaries (What `veritas-lite` Is NOT)

- **Not a semantic truth oracle:** Byte integrity and external time anchoring prove *what bytes existed when and who signed them* — never that the content is factually true.
- **Not a regulatory compliance certificate:** Bundles and Human Receipts provide verifiable audit evidence (useful alongside EU AI Act / GPAI documentation), not legal certification.
- **Not a substitute for ML alignment:** External commitment rails complement interpretability, red-teaming, and human oversight; they bind auditable systems and capital-gated workflows, not unbonded adversarial optimizers.

---

## CLI Reference

| Command | Purpose |
|---|---|
| `veritas-lite step` | Seal a causal agent step (stateless or append+fsync to `--chain` JSONL, optional BIP-340 signature) |
| `veritas-lite verify-chain` | Fail-closed audit of an Agent Flight Recorder JSONL chain (detects 1-byte tamper, rollback, skipped step, self-certification) |
| `veritas-lite manifest` | Freeze or verify a directory tree into deterministic `veritas_manifest_v1` (`root_sha256`) |
| `veritas-lite bundle` | Build a `veritas_ai_bundle_v1` JSON with two-component `epistemic_mass` and optional BIP-340 signature |
| `veritas-lite verify` | Fail-closed verification of bundle structure, live content bytes, `seal_id`, Schnorr signature, and canonical `M_E` |
| `veritas-lite check` | Offline `CHECK-V1` auditor (`OK` / `FAIL`, single machine-readable stderr token; `--legacy-pl-check` for archived Polish scripts) |
| `veritas-lite receipt` | Generate a one-page Markdown Human Receipt for auditors |
| `veritas-lite gate` | CI Integrity Gate wrapper (exit `0` iff bundle matches live content bytes) |
| `veritas-lite op-return` | Build canonical Bitcoin Mainnet `OP_RETURN` scriptPubKey (`<= 80 B` data / `<= 83 B` script) |

---

## Documentation & Verification

- **Specification (CC-BY-4.0):** [docs/SPECIFICATION.md](docs/SPECIFICATION.md)
- **AI Safety 1-Pager:** [docs/AI_SAFETY_ONE_PAGER.md](docs/AI_SAFETY_ONE_PAGER.md)
- **Project Origin:** [ORIGIN.md](ORIGIN.md)
- **Test Suite:** `pytest -v` (enforces zero-GUI AST isolation, fail-closed invariants, Anti-Self-Certification, persistent flight recorder, `CHECK-V1` golden vectors, and end-to-end CLI/demo execution)
