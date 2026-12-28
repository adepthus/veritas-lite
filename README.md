# Veritas Lite (`veritas-lite` v1.2.2)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Release: v1.2.2](https://img.shields.io/badge/Release-v1.2.2-brightgreen.svg)](CHANGELOG.md)
[![Runtime Deps: embit only](https://img.shields.io/badge/Dependencies-embit%20only-informational.svg)](pyproject.toml)

**Minimal, serverless, CA-free cryptographic provenance engine and fail-closed integrity verifier for AI agents, datasets, and autonomous pipelines.**  
Built from proven primitives (`SHA-256`, `BLAKE2b-256`, `BIP-340` Schnorr, `RFC 6962` Merkle, OpenTimestamps) to mitigate silent log tampering, post-hoc backdating, and X.509/OIDC cloud TSA lock-in — with **zero GUI, zero network requirement for verification, and zero telemetry**.

> **Think `age` or `minisign` for AI & artifact provenance:** a small, auditable Trusted Computing Base (`embit` is the sole runtime dependency) combining a **Pre-Execution Tool Gate (`VeritasToolGate`)**, append-only **Agent Flight Recorder**, and cryptographic **Anti-Self-Certification** (*"Truth for AI, not AI as truth"*).  
> License: **Apache-2.0** (code; [LICENSE](LICENSE), [NOTICE](NOTICE)) · **CC-BY-4.0** (specifications under `docs/`).  
> Looking for the human-operated Desktop Notary GUI (Hardware Wallet / Air-Gap PSBT)? See [`veritas-notary-desktop`](https://github.com/adepthus/VeritasTimechainApp) ([GitLab](https://gitlab.com/adepthus/veritas-notary-desktop)).

The installable core is `veritas_lite` without `extensions/`. `veritas_lite/extensions/robot_mesh` is an optional mission harness — never imported by the core, and not a Safety PLC.

---

## 30-Second Quickstart & Fail-Closed Proof (Offline)

```bash
pip install -e .
python examples/demo_30s.py   # Runs flight recorder, signed bundle, and 1-byte tamper rejection
```

Or run the CLI directly (zero network required):

```bash
# 1. Agent Flight Recorder — append-only causal chain (anti-branching, fsync)
veritas-lite step --chain agent_log.jsonl \
  --hypothesis "Deploy policy v2 only if eval accuracy >= 0.95" \
  --falsifier "Any benchmark regression below 0.95 aborts release" \
  --input-text "eval_suite_v2" --procedure-text "harness_r1" --output-text "acc=0.97"

veritas-lite verify-chain agent_log.jsonl
# -> OK: 1 step(s) verified, tip=<rolling_hash>
# Flip 1 byte in agent_log.jsonl -> re-run -> non-zero exit (refused fail-closed)

# 2. Dataset & Eval Integrity Gate — freeze directory, seal bundle, verify
veritas-lite manifest examples/sample_dataset -o manifest.json --print-root
veritas-lite bundle --content manifest.json --out manifest.bundle.json \
  --claim "Frozen evaluation corpus v1"
veritas-lite gate --bundle manifest.bundle.json --content manifest.json --require-canonical-mass
# -> Integrity Gate: PASS (exit 0); flip 1 byte in manifest.json -> FAIL (exit 1)
```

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

## Open-Weight LLM Provenance & Pre-Inference Gating

`veritas-lite` works out of the box as a zero-network, offline cryptographic provenance layer for local and on-premise open-weight models (`.safetensors`, `.gguf`, LoRA adapters, `config.json`, `tokenizer.json`, `chat_template`):

- **Streaming Weight & Config Integrity (`veritas_manifest_v1`):** Hashes multi-gigabyte model directories in `1 MiB` streaming chunks into a single canonical `root_sha256` covering weights, tokenizer files, and chat templates.
- **Post-Quantum Publisher Binding (`veritas_ai_bundle_v1`, `v2`):** Binds the model manifest and model-card claim (`ai_claim`) with a hybrid `BIP-340 + NIST FIPS 205 SLH-DSA-SHA2-128s` signature—verifiable completely offline without trusting a model hub or SaaS gateway.
- **Anti-Transplant Third-Party Safety Audits (`Anti-Self-Certification`):** Independent evaluators can attach `SETTLED_BY_ORACLE` or `SETTLED_BY_CONSENSUS` attestations cryptographically bound to the exact `bundle_digest` of a specific model release. Modifying a single weight byte or `chat_template` invalidates the audit binding.
- **Fail-Closed Pre-Inference Gate:** Run manifest + bundle verification at download time and startup (`verify_and_arm`) before loading weights into `vLLM`, `llama.cpp`, or `Ollama`. Fine-tuning and quantization lineage (`base -> LoRA -> GGUF`) can be tracked across steps in `VERITAS-STREAM-V1` or `AnteriorIterationLoop`.

### Minimal Offline Workflow (CLI)

```bash
# 1. Generate a hybrid BIP-340 + NIST FIPS 205 (SLH-DSA-SHA2-128s) publisher keypair
#    (requires optional extra: pip install "veritas-lite[pqc]")
veritas-lite keygen --pqc --out publisher_key.json

# 2. Freeze the model directory (safetensors/GGUF + tokenizer + config) into a manifest
#    (rejects symlinks & reparse points by default; --strict-tree also rejects .pyc/.pyo/__pycache__)
veritas-lite manifest ./my-open-weight-model --strict-tree -o model_manifest.json --print-root

# 3. Sign a two-layer v2 provenance bundle over the manifest (reads 0600 keyfile; zero secrets in argv)
veritas-lite bundle \
  --content model_manifest.json \
  --out model_bundle.json \
  --claim "Open-weight release v1.0 (weights + tokenizer + chat_template)" \
  --privkey-file publisher_key.json \
  --pqc-privkey-file publisher_key.json

# 4. Pre-inference fail-closed verification on the deployment host (zero network calls)
#    (for SETTLED_* / CHALLENGED third-party audits, also pin --expected-verifier-pubkey
#     and --expected-verifier-pqc-pubkey to prevent single-actor Sybil verifier keys)
veritas-lite manifest ./my-open-weight-model --strict-tree --check model_manifest.json
veritas-lite gate \
  --bundle model_bundle.json \
  --content model_manifest.json \
  --require-signature \
  --require-canonical-mass \
  --require-pqc \
  --expected-pubkey "<64_HEX_BIP340_PUBKEY>" \
  --expected-pqc-pubkey "<64_LOWER_HEX_SLH_DSA_PUBKEY>"

# 5. Optional: generate a human-readable audit receipt
veritas-lite receipt model_bundle.json --content model_manifest.json -o MODEL_RECEIPT.md
```

**Scope & Explicit Limits (`dM_verifiability / dM_irreversibility = 0`):**
- Proves **byte integrity, publisher provenance, and audit-to-weight binding** only.
- Does **not** detect backdoors or data poisoning trained into the original weights by the publisher, and does **not** guarantee bitwise-identical floating-point outputs across different GPUs or CUDA versions.
- Intended for download-time and service-startup verification (single-threaded streaming SHA-256 runs at ~1–2 GB/s on SHA-NI hardware), not per-prompt hashing.

---

## Core Architectural Invariants (`v1.2.2`)

1. **Two-Layer Envelope Binding (`veritas/bundle-sig/v1` + `bundle_digest`)**
   - **Layer 1 (Author's Immutable Commitment):** BIP-340 Schnorr signs the canonical JSON of `{schema, created_at, content_sha256, content_blake2b, content_name, identity, seal, ai_claim}` and defines `bundle_digest = SHA-256(...)`. Mutating `ai_claim`, `created_at`, `content_name`, `seal`, or `identity` invalidates the signature fail-closed.
   - **Layer 2 (Post-Signing External State):** `l1`, `l2`, and `epistemic_mass` evolve independently alongside the author's signature — so Bitcoin confirmation growth (0 → 6+ blocks) and later external oracle/consensus verdicts never break the author's signature.
   - Use `--require-envelope-signature` to reject legacy content-hash-only signatures.
   - **Default `v1` vs Optional Hybrid `v2` (`[pqc]`):** Default `veritas/bundle-sig/v1` signs with `BIP-340` Schnorr only and is **not** resistant to Shor's algorithm; optional `[pqc]` hybrid `veritas/bundle-sig/v2` (`BIP-340` + NIST FIPS 205 `SLH-DSA-SHA2-128s`, `7,856 B` signatures) is enforced fail-closed only under `--require-pqc` (`require_pqc=True`), and can be created via `veritas-lite keygen --pqc --out key.json` / `bundle --privkey-file key.json --pqc-privkey-file key.json`. See [docs/QUANTUM_THREAT_MATRIX.md](docs/QUANTUM_THREAT_MATRIX.md).
2. **Orthogonal Epistemic Mass `M_E = (M_irreversibility, M_verifiability)`**
   - `M_irreversibility` is a parameterized ordering index of public commitment revision cost (confirmations, fees, bond). Its `score` is **deterministically recomputed** during verification (`SCORE_MISMATCH` on tampering). It is **not** a physical unit and carries strictly zero information about semantic truth (`dM_verifiability / dM_irreversibility = 0`).
   - `M_verifiability` is a discrete state: `UNVERIFIED`, `CHALLENGED`, `SETTLED_BY_ORACLE`, or `SETTLED_BY_CONSENSUS`.
   - Any single scalar presented as truth (`truth`, `truth_score`, `mass`, `m_e`, etc.) **fails closed (`SCALAR_TRUTH`)**.
3. **Cryptographic Anti-Self-Certification & Anti-Transplant Rule**
   - Every new commitment and agent step starts strictly at `UNVERIFIED`.
   - A claimant (`claimant_pubkey`) is cryptographically forbidden from unilaterally promoting its own commitment to `SETTLED_BY_ORACLE` or `SETTLED_BY_CONSENSUS`.
   - Settled and challenged states require **verified BIP-340 Schnorr signatures** (`verifier_sigs`, `quorum_sigs`, `challenger_sig`) from independent keys (`!= claimant_pubkey`) bound strictly to **`bundle_digest`** (`veritas/settle/v1`, `veritas/challenge/v1`), preventing a verdict for Alice's `ai_claim` from being transplanted onto Bob's `ai_claim` for the same file.
4. **Pre-Execution Gating (`VeritasToolGate`), Key Domain Separation & 3-Tier Anchoring**
   - Closes the post-hoc selective-logging gap for tool-calling agents by committing `PRE_EXECUTION` state (`fsync`, `<1–15 ms` local hot path) before side effects execute.
   - **Key Domain Separation (`m/8374'` vs `m/86'`):** AI logs, manifests, and bundles sign strictly with raw untweaked BIP-340 x-only keys (`P`, `key_type="bip340-untweaked-xonly"`) via `veritas-lite keygen` (CSPRNG or `m/8374'/0'/<account>'/<role>/<index>`). Legacy `taproot_xonly` aliases must match `pubkey_xonly` fail-closed. `m/86'/0'/0'/0/0` (`derive_bip86_receive`) is strictly reserved for on-chain Taproot Fidelity Bond UTXOs (`bc1p...`, tweaked `Q`).
   - **3-Tier Asynchronous Anchoring + BLAKE2b Combiner:** Local `fsync` never waits on external anchoring; N steps/bundles fold via RFC 6962 SHA-256 Merkle (`0x00`/`0x01`) into Bitcoin Layer 0 (Tier 1 OTS default, Tier 2 periodic `37 B` `VRT1` `OP_RETURN <= 80 B / 83 B`) or Tier 3 optional RFC 3161 X.509/PKI compliance bridge (outside zero-CA core TCB). Stdlib `BLAKE2b-256` and the optional `32 B` dual-hash combiner (`veritas/dual-hash/v1`, flag `VRT1 0x02`) harden against single-hash collision failure (NOT against Shor's algorithm); the secondary `XBT` (`datacarrier=0`) protection rail with `XBT-P2C-v1` BIP-341 Taproot Silent Commitment (`0 B` on-chain data) in `veritas_lite/extensions/dual_rail.py` is strictly opt-in (the core time rail is Bitcoin).
   - Zero GUI imports, zero token, zero cloud dependency, zero telemetry.

---

## Anchoring Tiers & Cryptographic Separation

| Layer / Tier | Mechanism | Latency / Footprint | Trust Boundary |
|---|---|---|---|
| **Hot Path (Sync)** | `VeritasToolGate` + `veritas_flight_recorder_v1` (`fsync`) | `< 1–15 ms` local disk | Local anti-branching hash chain + BIP-340 sigs (`m/8374'` / CSPRNG `P`) |
| **Tier 1 (Default Async)** | Merkle-batched OpenTimestamps (`veritas-lite batch` -> `ots_target_digest_sha256`) | Zero on-chain spam (1 root / epoch) | Permissionless Bitcoin block-header commitment (offline verify) |
| **Tier 2 (Optional Sovereign)** | Periodic `37 B` `VRT1` epoch `OP_RETURN` (`VRT1 \|\| flag \|\| 32B_root`, `39 B` script) | `<= 80 B` payload / `<= 83 B` script | Self-contained prunable L1 commitment; `m/86'` reserved for bond UTXOs (`Q`) |
| **Tier 3 (Optional Compliance)** | RFC 3161 TSA (`build_rfc3161_timestamp_req` / strict DER parser) | Asynchronous HTTP/DER | **External X.509/PKI bridge** for enterprise/eIDAS (outside zero-CA core TCB) |

- **BLAKE2b-256 & 32 B Dual-Hash Combiner:** `content_blake2b` and `blake2b_` Seal IDs provide stdlib local algorithmic agility alongside SHA-256. When dual-hash L1 commitment is desired, `extensions/dual_rail.py` computes `SHA256(b"veritas/dual-hash/v1\x00" || sha256_root || blake2b_root)` (flag `0x02`) so the `VRT1` `OP_RETURN` remains `37 B` (`39 B` script).

---

## Explicit Boundaries (What `veritas-lite` Is NOT)

- **Not a semantic truth oracle:** Byte integrity and external time anchoring prove *what bytes existed when and who signed them* — never that the content is factually true.
- **Not a regulatory compliance certificate:** Bundles and Human Receipts provide verifiable audit evidence (useful alongside EU AI Act / GPAI documentation), not legal certification.
- **Not a substitute for ML alignment:** External commitment rails complement interpretability, red-teaming, and human oversight; they bind auditable systems and capital-gated workflows, not unbonded adversarial optimizers.

---

## CLI Reference

| Command | Purpose |
|---|---|
| `veritas-lite keygen` | Generate CSPRNG or derive (`m/8374'/0'/<account>'/<role>/<index>` via `--derive-from-seed-file`/`--derive-from-seed-env`) raw untweaked BIP-340 signing keypair (`bip340-untweaked-xonly`; `chmod 0600` with `--out`; optional `--pqc` adds `[pqc]` FIPS 205 `SLH-DSA-SHA2-128s`) |
| `veritas-lite step` | Seal a causal agent step (stateless or append+fsync to `--chain` JSONL, optional BIP-340 signature via `--privkey-file`/`--privkey-env`) |
| `veritas-lite verify-chain` | Fail-closed audit of an Agent Flight Recorder JSONL chain (detects 1-byte tamper, rollback, skipped step, self-certification) |
| `veritas-lite manifest` | Freeze or verify a directory tree into deterministic `veritas_manifest_v1` (`root_sha256`; fails closed by default on symlinks/reparse points; `--strict-tree` also rejects `.pyc`/`.pyo` and `__pycache__`) |
| `veritas-lite bundle` | Build a `veritas_ai_bundle_v1` JSON with two-component `epistemic_mass` and optional BIP-340 (`--privkey-file`/`--privkey-env`) or hybrid v2 (`--pqc-privkey-file`/`--pqc-privkey-env`) signature |
| `veritas-lite verify` | Fail-closed verification of bundle structure, live content bytes, `seal_id`, Schnorr signature, identity alias/key_type, canonical `M_E`, `--require-pqc`, `--expected-pubkey`/`--expected-pqc-pubkey`, and `--expected-verifier-pubkey`/`--expected-verifier-pqc-pubkey` |
| `veritas-lite check` | Offline `CHECK-V1` auditor (`OK` / `FAIL`, single machine-readable stderr token; `--require-pqc`; `--expected-pubkey`/`--expected-pqc-pubkey`; `--expected-verifier-pubkey`/`--expected-verifier-pqc-pubkey`; `--legacy-pl-check` for archived Polish scripts) |
| `veritas-lite receipt` | Generate a one-page Markdown Human Receipt for auditors |
| `veritas-lite gate` | CI Integrity Gate wrapper (exit `0` iff bundle matches live content bytes; `--require-pqc`; `--expected-pubkey`/`--expected-pqc-pubkey`; `--expected-verifier-pubkey`/`--expected-verifier-pqc-pubkey`) |
| `veritas-lite batch` | Batch verified flight-recorder steps, bundles, or SHA-256 digests into one RFC 6962 `veritas_epoch_batch_v1` Merkle epoch (optional `--require-pqc`) |
| `veritas-lite verify-batch` | Fail-closed verification of a `veritas_epoch_batch_v1` JSON file (and optional `--leaf` inclusion check) |
| `veritas-lite op-return` | Build canonical Bitcoin Mainnet `OP_RETURN` scriptPubKey (`<= 80 B` payload or `--epoch-root <64hex>` for `37 B` `VRT1` epoch script) |
| `veritas-lite stream` | Audit `VERITAS-STREAM-V1` streams (`EOS`, Time-Sandwich, RFC 6962, `--require-pqc`, `--expected-pqc-pubkey`) & detect/verify `EQUIVOCATION_PROOF` (direct aliases: `veritas-stream`, `veritas-verify`, `veritas-check`) |

---

## Documentation & Verification

- **Copy-Paste CI Gate Workflow:** [examples/github-action-artifact-gate.yml](examples/github-action-artifact-gate.yml)
- **Copy-Paste MCP / LangGraph Gate Demo:** [examples/mcp_tool_gate_demo.py](examples/mcp_tool_gate_demo.py)
- **Specification (CC-BY-4.0):** [docs/SPECIFICATION.md](docs/SPECIFICATION.md)
- **Quantum Threat Matrix & Hybrid `v2`:** [docs/QUANTUM_THREAT_MATRIX.md](docs/QUANTUM_THREAT_MATRIX.md)
- **Verifiable Streaming & Equivocation Proofs:** [docs/STREAMING_V1.md](docs/STREAMING_V1.md)
- **Formal Verification (Lean 4):** [formal/README.md](formal/README.md) (45 constructive state-machine theorems covering `v1` + `v1.2.2` invariants, `0 sorry`, `0 Classical.choice`, `zero Mathlib`)
- **AI Safety 1-Pager:** [docs/AI_SAFETY_ONE_PAGER.md](docs/AI_SAFETY_ONE_PAGER.md)
- **Project Origin:** [ORIGIN.md](ORIGIN.md)
- **Test Suite:** `pytest -v` (enforces zero-GUI AST isolation, fail-closed invariants, Anti-Self-Certification, persistent flight recorder, `CHECK-V1` golden vectors, and end-to-end CLI/demo execution)
