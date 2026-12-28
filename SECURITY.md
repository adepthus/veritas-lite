# Security Policy & Cryptographic Trust Boundaries (`veritas-lite`)

**Applies to:** `veritas-lite` v1.2.2+ (Apache-2.0)

`veritas-lite` is an offline, serverless cryptographic provenance core and fail-closed integrity verifier. It makes explicit, narrow guarantees: it proves **what bytes existed, which keys signed them, and in what local/anchored order**, and it enforces `dM_verifiability / dM_irreversibility = 0`. It is **not** a semantic truth oracle, a hardware safety PLC, or a legal certification.

---

## 1. Reporting a Vulnerability

If you discover a cryptographic flaw, bypass of fail-closed verification, TOCTOU/locking issue, or parser vulnerability in `veritas-lite`:

- **Do not** disclose exploit details publicly before a fix is coordinated.
- Report privately via the repository maintainer's security contact / private advisory channel with:
  - affected version/commit and Python/OS environment,
  - minimal offline reproduction input or bundle/stream vector, and
  - expected fail-closed behavior vs. observed outcome.

---

## 2. Elliptic-Curve & Dependency Trust Boundaries (`embit` / `libsecp256k1`)

Core `pip install veritas-lite` intentionally pins a single runtime dependency: `embit>=0.6.0,<0.9.0`. Optional PQC support (`[pqc]` / `[pqc-pycryptodome]`) adds `pqcrypto>=1.0.0` or `pycryptodome>=4.6.0` loaded lazily only on `v2` / explicit PQC calls.

### 2.1 Prebuilt `libsecp256k1` Binary Trust Boundary
- Unless optional Rust `veritas_core` is installed and active, `veritas_lite.crypto_core` delegates `secp256k1` key operations and BIP-340 Schnorr signing/verification to `embit`.
- `embit` wheels ship prebuilt native `libsecp256k1` shared libraries loaded via `ctypes` (`embit.util.ctypes_secp256k1`).
- **Trust implication:** Operators rely on the integrity and build provenance of the `embit` wheel's prebuilt `libsecp256k1` binary (or the host's `libsecp256k1` shared library). High-assurance deployments should pin/verify package hashes (e.g., `pip install --require-hashes` / wheel checksum verification) or build `libsecp256k1` / `veritas_core` from audited source.

### 2.2 Fail-Closed Native `ctypes_secp256k1` Enforcement (No Silent `py_secp256k1` Fallback)
- On `embit` platforms or broken builds where `libsecp256k1` fails to load, `embit` may silently fall back to `embit.util.py_secp256k1` (pure Python, **non-constant-time**).
- `veritas_lite.crypto_core` inspects the active runtime bindings on `embit.util.secp256k1` (`ec_pubkey_parse`, `schnorrsig_sign`, `schnorrsig_verify`) whenever `embit` cryptographic primitives are invoked: if any binding's `__module__` is not `"embit.util.ctypes_secp256k1"`, `veritas-lite` **fails closed** with `RuntimeError` rather than executing non-constant-time ECC in production.
- For isolated test environments only, the pure-Python fallback can be opted into explicitly by setting `VERITAS_ALLOW_PY_SECP256K1=1`. **Threat note (environment-variable injection):** because this flag disables the native constant-time guard at runtime, untrusted callers or CI environments must not be allowed to inject `VERITAS_ALLOW_PY_SECP256K1=1` into production signing processes. Never set this variable in production.

### 2.3 Explicit BIP-340 x-only Field Range Guard (`0 < x < p`)
- In addition to `libsecp256k1` validation, `veritas_lite.crypto_core` independently enforces `0 < int.from_bytes(x, "big") < SECP256K1_P` (where `SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F`) on 32-byte BIP-340 x-only public keys before verification and after key derivation.

### 2.4 Deterministic Signing Nonces (`aux_rand=None`)
- `embit`'s `schnorr_sign(digest)` signs with deterministic nonce generation (`aux_rand=None`, RFC 6979 / BIP-340 without fresh per-signature auxiliary randomness).
- Deterministic nonces eliminate nonce-reuse failures caused by weak or broken runtime PRNGs, **but** they do not provide BIP-340 `aux_rand` hedging against physical power-analysis, electromagnetic, or fault-injection side-channel attacks on embedded/hardware devices. Keys exposed to physical side-channel adversaries should sign inside isolated hardware signers / air-gapped environments (such as `veritas-notary-desktop`).

### 2.5 CPython `bytes` Private-Key Zeroization Limitation
- `veritas-lite` is stateless and never persists private keys unless explicitly requested (`veritas-lite keygen --out ...`, written `0o600` on POSIX).
- However, private keys passed as CPython `bytes` or `str` hex values are **immutable** and managed by CPython reference counting and garbage collection. Pure Python **cannot guarantee deterministic in-place zeroization** of private-key material in RAM; copies may persist in process heap or OS swap until reclaimed and overwritten.

---

## 3. Protocol & Runtime Security Boundaries

| Surface | Enforced Guarantee | Explicit Boundary / Caller Responsibility |
| --- | --- | --- |
| **Anti-Self-Certification vs. Sybil Attack** | `verifier != claimant` (and Dual `OR` across BIP-340 + `pqc_pubkey` for `v2`) blocks same-key self-certification and rejects unsigned/anonymous settled bundles. | Without pinning, local verification cannot distinguish a legitimate third-party verifier from a fresh Sybil keypair generated by the claimant. Production verifiers **must** supply explicit verifier allowlists (`expected_verifier_pubkeys` / `expected_verifier_pqc_pubkeys`, CLI `--expected-verifier-pubkey` / `--expected-verifier-pqc-pubkey`). |
| **Hybrid PQC Downgrade Policy** | `v2` attestations (`veritas/challenge/v2`, `veritas/settle/v2`) bind all classical + PQC signer pubkeys and `pqc_alg` in canonical JSON signed by both BIP-340 and `SLH-DSA-SHA2-128s`. Setting `require_pqc=True`, `expected_pqc_pubkey`, or `expected_verifier_pqc_pubkeys` rejects `v1` bundles/checkpoints with `PQC_REQUIRED_DOWNGRADE_REJECTED`. | Default `require_pqc=False` preserves `v1` backward compatibility (`veritas/bundle-sig/v1` is vulnerable to a future CRQC). Missing `[pqc]` backends on `v2` inputs fail closed with `PQC_BACKEND_UNAVAILABLE`. |
| **Strict JSON Parsing** | Rejects non-finite floats (`NaN`, `Infinity`, Overflow), `-0.0`, lone UTF-16 surrogates, duplicate keys, nesting depth `> 64`, and payloads `> 16 MiB` with `ValueError`. | Callers feeding unparsed objects directly to Python APIs must still respect type contracts; signed preimages avoid floating-point values altogether. |
| **TOCTOU & Crash Durability (`VeritasToolGate`)** | Rejects symlinks (`islink` / `O_NOFOLLOW`) on chain and `.lock` files; serializes cooperating processes via `<path>.lock`; POSIX `fsync` on file & parent directory; deep-copy snapshots of `args`/`kwargs`/`result`; `BaseException` + `asyncio.shield` outcome commit. | In-memory snapshotting does **not** confine OS/disk/network side effects performed *inside* a wrapped tool callable `fn`, and sidecar file locks do not prevent out-of-band privileged OS processes from modifying files on disk between separate runs. |
| **Formal Verification (`formal/`)** | 45 Lean 4 theorems (`0 sorry`, `0 Classical.choice`, `zero Mathlib`) prove abstract state-machine invariants across `CheckV1`, `ToolGate`, `StreamV1`, and `AuditV122` (`v2` attestations, caller verifier allowlists, and manifest symlink/`--strict-tree` guards). | Does not cover wire-level JSON limits, cardinality caps, CLI argparse / POSIX file perms, OS filesystem durability, CPython, or `embit`/PQC native C libraries. |

For full protocol details, see [docs/SPECIFICATION.md](docs/SPECIFICATION.md), [docs/QUANTUM_THREAT_MATRIX.md](docs/QUANTUM_THREAT_MATRIX.md), and [formal/README.md](formal/README.md).
