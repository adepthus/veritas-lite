# -*- coding: utf-8 -*-
"""Post-Quantum Hash-Based Signature Layer (`SLH-DSA-SHA2-128s`, NIST FIPS 205).

License: Apache-2.0 (see LICENSE and NOTICE).

Design invariants:
  - Strict lazy loading: importing `veritas_lite` or `pqc_core` MUST NOT import
    optional third-party PQC libraries (`pqcrypto`, `Crypto`) at module import time.
  - Pure FIPS 205 mode (`ctx = b""`, domain separator 0x00 0x00) for future wire
    interoperability across `pqcrypto`, `pycryptodome`, OpenSSL 3.5+, and Rust.
  - Strict fail-closed input validation BEFORE calling any backend.
  - Dual Anti-Self-Certification (OR, never AND) across both BIP-340 and PQC keys.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, Dict, List, Optional, Protocol, Sequence, Set, Tuple

PQC_ALG_SLH_DSA_SHA2_128S = "SLH-DSA-SHA2-128s"
PQC_PUBKEY_BYTES = 32
PQC_PRIVKEY_BYTES = 64
PQC_SIG_BYTES = 7856
PQC_SIG_B64_LEN = 10476  # len(base64.b64encode(b"\x00" * 7856))

BUNDLE_SIG_SCHEME_V2 = "veritas/bundle-sig/v2"
SETTLEMENT_ATTESTATION_SCHEME_V2 = "veritas/settle/v2"
CHALLENGE_ATTESTATION_SCHEME_V2 = "veritas/challenge/v2"

PQC_REQUIRED_DOWNGRADE_REJECTED = "PQC_REQUIRED_DOWNGRADE_REJECTED"
PQC_BACKEND_UNAVAILABLE = "PQC_BACKEND_UNAVAILABLE"
MAX_VERIFIER_PUBKEYS = 64
MAX_COUNTER_SEAL_ID_LEN = 256

# Strictly lowercase 64-hex (no uppercase, no leading/trailing whitespace).
_LOWER_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


class PqcBackendUnavailableError(RuntimeError):
    """Raised fail-closed when a PQC operation or v2 signature lacks a PQC backend."""


class PqcBackend(Protocol):
    """Provider-neutral NIST FIPS 205 SLH-DSA-SHA2-128s backend interface."""

    name: str
    algorithm: str

    def keygen(self) -> Tuple[bytes, bytes]:
        """Return (public_key_32B, secret_key_64B)."""
        ...

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Sign message in pure FIPS 205 mode with ctx = b''. Returns 7856-byte signature."""
        ...

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        """Verify pure FIPS 205 signature (ctx = b''). Never raises on bad signatures."""
        ...


class PqCryptoBackend:
    """Preferred lightweight FIPS 205 backend via `pqcrypto` (Apache-2.0)."""

    name = "pqcrypto"
    algorithm = PQC_ALG_SLH_DSA_SHA2_128S

    @staticmethod
    def _mod():
        from pqcrypto.sign import slh_dsa_sha2_128s

        return slh_dsa_sha2_128s

    def keygen(self) -> Tuple[bytes, bytes]:
        mod = self._mod()
        pk, sk = mod.keygen()
        pk_b, sk_b = bytes(pk), bytes(sk)
        if len(pk_b) != PQC_PUBKEY_BYTES or len(sk_b) != PQC_PRIVKEY_BYTES:
            raise ValueError("pqcrypto returned unexpected SLH-DSA-SHA2-128s key lengths")
        return pk_b, sk_b

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        _check_raw_sk(secret_key)
        _check_message_bytes(message)
        mod = self._mod()
        sig = bytes(mod.sign(bytes(secret_key), bytes(message), b""))
        if len(sig) != PQC_SIG_BYTES:
            raise ValueError(f"pqcrypto returned {len(sig)} signature bytes, expected {PQC_SIG_BYTES}")
        return sig

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        pk_b = _check_raw_pk(public_key)
        msg_b = _check_message_bytes(message)
        if not isinstance(signature, (bytes, bytearray, memoryview)) or len(signature) != PQC_SIG_BYTES:
            return False
        sig_b = bytes(signature)
        mod = self._mod()
        # pqcrypto.InvalidSignatureError subclasses ValueError; never swallow TypeError / API mismatch.
        try:
            mod.verify(pk_b, msg_b, sig_b, b"")
            return True
        except ValueError:
            return False


class PyCryptodomeBackend:
    """Fallback FIPS 205 backend via `pycryptodome>=4.6.0` (`Crypto.Signature.slhdsa`)."""

    name = "pycryptodome"
    algorithm = PQC_ALG_SLH_DSA_SHA2_128S

    def __init__(self, *, threads: int = 1) -> None:
        if isinstance(threads, bool) or not isinstance(threads, int):
            raise TypeError(f"threads must be an int, got {type(threads).__name__}")
        if threads < 0:
            raise ValueError(f"threads must be >= 0, got {threads}")
        self._threads = threads

    @staticmethod
    def _mods():
        from Crypto.PublicKey import SLHDSA
        from Crypto.Signature import slhdsa

        return SLHDSA, slhdsa

    def keygen(self) -> Tuple[bytes, bytes]:
        SLHDSA, _ = self._mods()
        sk_obj = SLHDSA.generate(param_set=SLHDSA.SLH_DSA_SHA2_128s, threads=self._threads)
        pk_raw = bytes(sk_obj.pk)
        sk_raw = bytes(sk_obj.sk)
        if len(pk_raw) != PQC_PUBKEY_BYTES or len(sk_raw) != PQC_PRIVKEY_BYTES:
            raise ValueError("pycryptodome returned unexpected SLH-DSA-SHA2-128s key lengths")
        if sk_raw[PQC_PUBKEY_BYTES:] != pk_raw:
            raise ValueError("pycryptodome returned inconsistent SLH-DSA-SHA2-128s pk/sk bytes")
        return pk_raw, sk_raw

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        sk = _check_raw_sk(secret_key)
        msg = _check_message_bytes(message)
        SLHDSA, slhdsa = self._mods()
        sk_obj = SLHDSA.construct(
            param_set=SLHDSA.SLH_DSA_SHA2_128s,
            sk=sk,
            threads=self._threads,
        )
        sig = bytes(slhdsa.new(sk_obj, context=b"", threads=self._threads).sign(msg))
        if len(sig) != PQC_SIG_BYTES:
            raise ValueError(f"pycryptodome returned {len(sig)} signature bytes, expected {PQC_SIG_BYTES}")
        return sig

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        pk = _check_raw_pk(public_key)
        msg = _check_message_bytes(message)
        if not isinstance(signature, (bytes, bytearray, memoryview)) or len(signature) != PQC_SIG_BYTES:
            return False
        sig = bytes(signature)
        SLHDSA, slhdsa = self._mods()
        pk_obj = SLHDSA.construct(param_set=SLHDSA.SLH_DSA_SHA2_128s, pk=pk)
        verifier = slhdsa.new(pk_obj, context=b"")
        # Catch ONLY ValueError around signature verification; API/type errors must fail loudly.
        try:
            verifier.verify(msg, sig)
            return True
        except ValueError:
            return False


def _check_raw_pk(public_key: Any) -> bytes:
    if not isinstance(public_key, (bytes, bytearray, memoryview)):
        raise TypeError(f"PQC public_key must be bytes, got {type(public_key).__name__}")
    raw = bytes(public_key)
    if len(raw) != PQC_PUBKEY_BYTES:
        raise ValueError(f"Expected {PQC_PUBKEY_BYTES}-byte SLH-DSA-SHA2-128s public key, got {len(raw)}")
    return raw


def _check_raw_sk(secret_key: Any) -> bytes:
    if not isinstance(secret_key, (bytes, bytearray, memoryview)):
        raise TypeError(f"PQC secret_key must be bytes, got {type(secret_key).__name__}")
    raw = bytes(secret_key)
    if len(raw) != PQC_PRIVKEY_BYTES:
        raise ValueError(f"Expected {PQC_PRIVKEY_BYTES}-byte SLH-DSA-SHA2-128s secret key, got {len(raw)}")
    return raw


def _check_message_bytes(message: Any) -> bytes:
    if not isinstance(message, (bytes, bytearray, memoryview)):
        raise TypeError(f"message must be bytes, got {type(message).__name__}")
    return bytes(message)


def _probe_pqcrypto() -> Optional[PqcBackend]:
    try:
        from pqcrypto.sign import slh_dsa_sha2_128s  # noqa: F401
        return PqCryptoBackend()
    except ImportError:
        return None


def _probe_pycryptodome() -> Optional[PqcBackend]:
    try:
        from Crypto.PublicKey import SLHDSA
        from Crypto.Signature import slhdsa

        if (
            not hasattr(SLHDSA, "SLH_DSA_SHA2_128s")
            or not callable(getattr(SLHDSA, "generate", None))
            or not callable(getattr(SLHDSA, "construct", None))
            or not callable(getattr(slhdsa, "new", None))
        ):
            return None
        return PyCryptodomeBackend()
    except ImportError:
        return None


def get_pqc_backend(preferred: Optional[str] = None) -> Optional[PqcBackend]:
    """Return an available NIST FIPS 205 PQC backend (`pqcrypto` or `pycryptodome`), or `None`.

    All imports are performed lazily here and NEVER at module import time.
    """
    if preferred is not None:
        choice = str(preferred).strip().lower()
        if choice == "pqcrypto":
            return _probe_pqcrypto()
        if choice == "pycryptodome":
            return _probe_pycryptodome()
        raise ValueError(f"Unknown PQC backend preference: {preferred!r}")

    backend = _probe_pqcrypto()
    if backend is not None:
        return backend
    return _probe_pycryptodome()


def require_pqc_backend(preferred: Optional[str] = None) -> PqcBackend:
    """Return an active PqcBackend or fail closed with PqcBackendUnavailableError."""
    backend = get_pqc_backend(preferred=preferred)
    if backend is None:
        raise PqcBackendUnavailableError(
            f"{PQC_BACKEND_UNAVAILABLE}: NIST FIPS 205 backend is not installed "
            "(install optional extra: pip install \"veritas-lite[pqc]\")"
        )
    return backend


# ─── Strict Fail-Closed Input Validators (Run BEFORE Backend Calls) ──
def validate_pqc_alg(alg: Any) -> Optional[str]:
    """Return an error string if `alg` is not exactly `'SLH-DSA-SHA2-128s'`."""
    if not isinstance(alg, str) or alg != PQC_ALG_SLH_DSA_SHA2_128S:
        return f"pqc_alg must be exactly {PQC_ALG_SLH_DSA_SHA2_128S!r} (got {alg!r})"
    return None


def validate_pqc_pubkey_hex(val: Any) -> Tuple[Optional[bytes], Optional[str]]:
    """Require strictly 64 lowercase hex chars (32 bytes, zero whitespace)."""
    if not isinstance(val, str) or not _LOWER_HEX64_RE.fullmatch(val):
        return None, "pqc_pubkey must be strictly 64 lowercase hex characters (32 bytes)"
    return bytes.fromhex(val), None


def validate_pqc_sig_b64(val: Any) -> Tuple[Optional[bytes], Optional[str]]:
    """Require strictly canonical whitespace-free base64 decoding to 7,856 bytes."""
    if not isinstance(val, str) or not val:
        return None, "pqc_sig must be a non-empty canonical ASCII base64 string"
    if len(val) != PQC_SIG_B64_LEN:
        return None, f"pqc_sig base64 length must be {PQC_SIG_B64_LEN} chars (got {len(val)})"
    if not val.isascii():
        return None, "pqc_sig must be a non-empty canonical ASCII base64 string"
    if any(ch.isspace() for ch in val):
        return None, "pqc_sig must not contain whitespace"
    try:
        raw = base64.b64decode(val.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        return None, f"pqc_sig is not valid canonical base64 ({exc})"
    if len(raw) != PQC_SIG_BYTES:
        return None, f"pqc_sig must decode to {PQC_SIG_BYTES} bytes (got {len(raw)})"
    if base64.b64encode(raw).decode("ascii") != val:
        return None, "pqc_sig failed canonical base64 round-trip (non-canonical padding bits)"
    return raw, None


def encode_pqc_sig_b64(signature: bytes) -> str:
    """Encode a 7,856-byte SLH-DSA-SHA2-128s signature as canonical base64."""
    if not isinstance(signature, (bytes, bytearray, memoryview)) or len(signature) != PQC_SIG_BYTES:
        raise ValueError(f"Expected {PQC_SIG_BYTES}-byte SLH-DSA-SHA2-128s signature")
    return base64.b64encode(bytes(signature)).decode("ascii")


# ─── High-Level Lazy Keygen / Sign / Verify ───────────────────────────
def generate_pqc_keypair() -> Dict[str, str]:
    """Generate a NIST FIPS 205 SLH-DSA-SHA2-128s keypair (stateless, returns hex)."""
    backend = require_pqc_backend()
    pk, sk = backend.keygen()
    return {
        "pqc_alg": PQC_ALG_SLH_DSA_SHA2_128S,
        "pqc_pubkey": pk.hex(),
        "pqc_privkey_hex": sk.hex(),
        "backend": backend.name,
    }


def sign_slh_dsa(secret_key: bytes, message: bytes) -> bytes:
    """Sign `message` using SLH-DSA-SHA2-128s (pure FIPS 205, ctx=b'')."""
    sk = _check_raw_sk(secret_key)
    msg = _check_message_bytes(message)
    backend = require_pqc_backend()
    return backend.sign(sk, msg)


def verify_slh_dsa(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify SLH-DSA-SHA2-128s signature (pure FIPS 205, ctx=b''). Fail closed if no backend."""
    pk = _check_raw_pk(public_key)
    msg = _check_message_bytes(message)
    if not isinstance(signature, (bytes, bytearray, memoryview)) or len(signature) != PQC_SIG_BYTES:
        return False
    backend = require_pqc_backend()
    try:
        return bool(backend.verify(pk, msg, bytes(signature)))
    except (ValueError, TypeError):
        return False


# ─── Canonical Domain-Separated v2 Preimages ──────────────────────────
def canonical_bundle_signing_bytes_v2_from_digest(bundle_digest: str) -> bytes:
    """Return exact 53-byte preimage: `b'veritas/bundle-sig/v2' + bytes.fromhex(bundle_digest)`."""
    pk_bytes, err = validate_pqc_pubkey_hex(bundle_digest)
    if err or pk_bytes is None:
        raise ValueError(f"bundle_digest must be strictly 64 lowercase hex characters: {err}")
    return BUNDLE_SIG_SCHEME_V2.encode("ascii") + pk_bytes


def _require_str(val: Any, name: str, *, allow_none: bool = False) -> str:
    if val is None:
        if allow_none:
            return ""
        raise TypeError(f"{name} must be a str, got NoneType")
    if not isinstance(val, str):
        raise TypeError(f"{name} must be a str, got {type(val).__name__}")
    return val


def canonical_challenge_message_v2(
    target_digest: str,
    challenge_ref: str,
    *,
    challenger_pubkey: str = "",
    challenger_pqc_pubkey: str = "",
    pqc_alg: str = PQC_ALG_SLH_DSA_SHA2_128S,
) -> bytes:
    """Domain-separated canonical message for hybrid v2 CHALLENGED attestations."""
    payload = {
        "challenge_ref": _require_str(challenge_ref, "challenge_ref", allow_none=True).strip(),
        "challenger_pqc_pubkey": _require_str(challenger_pqc_pubkey, "challenger_pqc_pubkey", allow_none=True).strip(),
        "challenger_pubkey": _require_str(challenger_pubkey, "challenger_pubkey", allow_none=True).strip().lower(),
        "pqc_alg": _require_str(pqc_alg, "pqc_alg", allow_none=True).strip(),
        "target_digest": _require_str(target_digest, "target_digest", allow_none=True).strip().lower(),
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return f"{CHALLENGE_ATTESTATION_SCHEME_V2}\n{body}".encode("utf-8")


def canonical_settlement_message_v2(
    state: str,
    target_digest: str,
    mechanism: str,
    evidence_ref: str,
    resolution_hash: str = "",
    window_blocks: Optional[int] = None,
    *,
    signer_pubkeys: Sequence[str] = (),
    pqc_signer_pubkeys: Sequence[str] = (),
    pqc_alg: str = PQC_ALG_SLH_DSA_SHA2_128S,
) -> bytes:
    """Domain-separated canonical message for hybrid v2 SETTLED_* attestations."""
    eff_window: Optional[int]
    if window_blocks is not None and not isinstance(window_blocks, bool):
        eff_window = int(window_blocks)
    else:
        eff_window = None
    norm_signers = sorted(
        {
            _require_str(pk, "signer_pubkeys[]", allow_none=True).strip().lower()
            for pk in signer_pubkeys
            if _require_str(pk, "signer_pubkeys[]", allow_none=True).strip()
        }
    )
    norm_pqc_signers = sorted(
        {
            _require_str(pk, "pqc_signer_pubkeys[]", allow_none=True).strip()
            for pk in pqc_signer_pubkeys
            if _require_str(pk, "pqc_signer_pubkeys[]", allow_none=True).strip()
        }
    )
    payload: Dict[str, Any] = {
        "evidence_ref": _require_str(evidence_ref, "evidence_ref", allow_none=True).strip(),
        "mechanism": _require_str(mechanism, "mechanism", allow_none=True).strip(),
        "pqc_alg": _require_str(pqc_alg, "pqc_alg", allow_none=True).strip(),
        "pqc_signer_pubkeys": norm_pqc_signers,
        "resolution_hash": _require_str(resolution_hash, "resolution_hash", allow_none=True).strip().lower(),
        "signer_pubkeys": norm_signers,
        "state": _require_str(state, "state", allow_none=True).strip().upper(),
        "target_digest": _require_str(target_digest, "target_digest", allow_none=True).strip().lower(),
        "window_blocks": eff_window,
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
    return f"{SETTLEMENT_ATTESTATION_SCHEME_V2}\n{body}".encode("utf-8")


# ─── Hybrid v2 Attestation Signing & Verification ─────────────────────
def evidence_has_pqc_fields(ev: Dict[str, Any]) -> bool:
    """Return True if verifiability evidence declares v2 scheme or any PQC attestation field."""
    scheme = str(ev.get("attestation_scheme") or "").strip()
    if scheme in (SETTLEMENT_ATTESTATION_SCHEME_V2, CHALLENGE_ATTESTATION_SCHEME_V2):
        return True
    pqc_keys = (
        "pqc_alg",
        "verifier_pqc_pubkeys",
        "verifier_pqc_sigs",
        "quorum_pqc_pubkeys",
        "quorum_pqc_sigs",
        "claimant_pqc_pubkey",
        "challenger_pqc_pubkey",
        "challenger_pqc_sig",
    )
    return any(k in ev and ev.get(k) is not None for k in pqc_keys)


def sign_challenge_evidence_v2(
    challenger_privkey: bytes,
    challenger_pqc_privkey: bytes,
    *,
    challenger_pqc_pubkey: Optional[str] = None,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
    challenge_txid: str = "",
    counter_seal_id: str = "",
    challenge_bond_sats: int = 0,
) -> Dict[str, Any]:
    """Create a hybrid BIP-340 + SLH-DSA-SHA2-128s CHALLENGED evidence payload."""
    from .crypto_core import sign_schnorr, xonly_pubkey_from_privkey
    from ._engine.constants import _has_control_chars, _is_hex64

    if _has_control_chars(challenge_txid) or _has_control_chars(counter_seal_id):
        raise ValueError("challenge_txid and counter_seal_id must not contain control characters")
    ref = str(challenge_txid or counter_seal_id or "").strip()
    if not ref:
        raise ValueError("challenge_txid or counter_seal_id is required")
    if len(ref) > MAX_COUNTER_SEAL_ID_LEN or len(str(counter_seal_id or "").strip()) > MAX_COUNTER_SEAL_ID_LEN:
        raise ValueError(f"challenge_txid/counter_seal_id exceeds maximum length {MAX_COUNTER_SEAL_ID_LEN}")
    target = str(bundle_digest or content_sha256 or "").strip().lower()
    if not _is_hex64(target):
        raise ValueError("bundle_digest (or standalone content_sha256) must be a 64-char hex digest")

    sk_pqc = _check_raw_sk(challenger_pqc_privkey)
    derived_pub_hex = sk_pqc[32:].hex()
    if challenger_pqc_pubkey is not None:
        _, pk_err = validate_pqc_pubkey_hex(challenger_pqc_pubkey)
        if pk_err:
            raise ValueError(f"Invalid challenger_pqc_pubkey: {pk_err}")
        if challenger_pqc_pubkey != derived_pub_hex:
            raise ValueError("challenger_pqc_pubkey does not match challenger_pqc_privkey")
        pqc_pub_hex = challenger_pqc_pubkey
    else:
        pqc_pub_hex = derived_pub_hex

    pub_hex = xonly_pubkey_from_privkey(challenger_privkey).hex()
    msg_v2 = canonical_challenge_message_v2(
        target,
        ref,
        challenger_pubkey=pub_hex,
        challenger_pqc_pubkey=pqc_pub_hex,
        pqc_alg=PQC_ALG_SLH_DSA_SHA2_128S,
    )

    sig_bip = sign_schnorr(challenger_privkey, msg_v2).hex()
    sig_pqc = encode_pqc_sig_b64(sign_slh_dsa(sk_pqc, msg_v2))

    out: Dict[str, Any] = {
        "attestation_scheme": CHALLENGE_ATTESTATION_SCHEME_V2,
        "pqc_alg": PQC_ALG_SLH_DSA_SHA2_128S,
        "challenger_pubkey": pub_hex,
        "challenger_sig": sig_bip,
        "challenger_pqc_pubkey": pqc_pub_hex,
        "challenger_pqc_sig": sig_pqc,
    }
    if bundle_digest:
        out["bundle_digest"] = target
    else:
        out["content_sha256"] = target
    if challenge_txid:
        out["challenge_txid"] = challenge_txid.strip()
    if counter_seal_id:
        out["counter_seal_id"] = counter_seal_id.strip()
    if challenge_bond_sats > 0:
        out["challenge_bond_sats"] = int(challenge_bond_sats)
    return out


def sign_settlement_evidence_v2(
    state: str,
    *,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
    mechanism: str,
    evidence_ref: str,
    signer_privkeys: Sequence[bytes],
    pqc_signer_privkeys: Sequence[bytes],
    pqc_signer_pubkeys: Optional[Sequence[str]] = None,
    resolution_hash: str = "",
    window_blocks: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a hybrid BIP-340 + SLH-DSA-SHA2-128s SETTLED_* evidence payload."""
    from .crypto_core import sign_schnorr, xonly_pubkey_from_privkey
    from ._engine.constants import (
        MIN_CONSENSUS_WINDOW_BLOCKS,
        SETTLED_VERIFIABILITY_STATES,
        VerifiabilityState,
        _has_control_chars,
        _is_hex64,
    )

    st = str(state or "").strip().upper()
    if st not in SETTLED_VERIFIABILITY_STATES:
        raise ValueError(f"Unsupported settlement state: {st!r}")
    if _has_control_chars(evidence_ref):
        raise ValueError("evidence_ref must not contain control characters")
    if len(str(evidence_ref or "").strip()) > MAX_COUNTER_SEAL_ID_LEN:
        raise ValueError(f"evidence_ref exceeds maximum length {MAX_COUNTER_SEAL_ID_LEN}")
    target = str(bundle_digest or content_sha256 or "").strip().lower()
    if not _is_hex64(target):
        raise ValueError("bundle_digest (or standalone content_sha256) must be a 64-char hex digest")
    if not signer_privkeys or len(signer_privkeys) != len(pqc_signer_privkeys):
        raise ValueError("signer_privkeys and pqc_signer_privkeys must be non-empty and have equal length")
    if len(signer_privkeys) > MAX_VERIFIER_PUBKEYS:
        raise ValueError(f"signer_privkeys exceeds maximum cardinality ({MAX_VERIFIER_PUBKEYS})")
    if pqc_signer_pubkeys is not None and len(pqc_signer_pubkeys) != len(pqc_signer_privkeys):
        raise ValueError("pqc_signer_pubkeys must have the same length as pqc_signer_privkeys")

    eff_window: Optional[int] = None
    if st == VerifiabilityState.SETTLED_BY_CONSENSUS.value:
        if isinstance(window_blocks, bool):
            raise ValueError("window_blocks must be an integer, not bool")
        eff_window = int(MIN_CONSENSUS_WINDOW_BLOCKS if window_blocks is None else window_blocks)

    pubkeys: List[str] = [xonly_pubkey_from_privkey(pk_bytes).hex() for pk_bytes in signer_privkeys]

    pqc_sks: List[bytes] = []
    pqc_pubkeys: List[str] = []
    for idx, sk_pqc_raw in enumerate(pqc_signer_privkeys):
        sk_pqc = _check_raw_sk(sk_pqc_raw)
        # FIPS 205 SK layout: SK.seed || SK.prf || PK.seed || PK.root (last 32 B = PK)
        derived_pqc_pub = sk_pqc[32:].hex()
        if pqc_signer_pubkeys is not None:
            pqc_pub = pqc_signer_pubkeys[idx]
            _, pk_err = validate_pqc_pubkey_hex(pqc_pub)
            if pk_err:
                raise ValueError(f"Invalid PQC signer pubkey at index {idx}: {pk_err}")
            if pqc_pub != derived_pqc_pub:
                raise ValueError(f"pqc_signer_pubkeys[{idx}] does not match pqc_signer_privkeys[{idx}]")
        else:
            pqc_pub = derived_pqc_pub
        pqc_sks.append(sk_pqc)
        pqc_pubkeys.append(pqc_pub)

    msg_v2 = canonical_settlement_message_v2(
        st,
        target,
        mechanism,
        evidence_ref,
        resolution_hash,
        window_blocks=eff_window,
        signer_pubkeys=pubkeys,
        pqc_signer_pubkeys=pqc_pubkeys,
        pqc_alg=PQC_ALG_SLH_DSA_SHA2_128S,
    )

    sigs: Dict[str, str] = {
        pub_hex: sign_schnorr(pk_bytes, msg_v2).hex()
        for pk_bytes, pub_hex in zip(signer_privkeys, pubkeys)
    }
    pqc_sigs: Dict[str, str] = {
        pqc_pub: encode_pqc_sig_b64(sign_slh_dsa(sk_pqc, msg_v2))
        for sk_pqc, pqc_pub in zip(pqc_sks, pqc_pubkeys)
    }

    digest_field = {"bundle_digest": target} if bundle_digest else {"content_sha256": target}
    if st == VerifiabilityState.SETTLED_BY_ORACLE.value:
        return {
            **digest_field,
            "attestation_scheme": SETTLEMENT_ATTESTATION_SCHEME_V2,
            "pqc_alg": PQC_ALG_SLH_DSA_SHA2_128S,
            "mechanism": mechanism,
            "evidence_ref": evidence_ref,
            "resolution_hash": resolution_hash,
            "verifier_pubkeys": pubkeys,
            "verifier_sigs": sigs,
            "verifier_pqc_pubkeys": pqc_pubkeys,
            "verifier_pqc_sigs": pqc_sigs,
        }
    return {
        **digest_field,
        "attestation_scheme": SETTLEMENT_ATTESTATION_SCHEME_V2,
        "pqc_alg": PQC_ALG_SLH_DSA_SHA2_128S,
        "mechanism": mechanism,
        "evidence_ref": evidence_ref,
        "window_blocks": eff_window,
        "quorum_pubkeys": pubkeys,
        "quorum_sigs": sigs,
        "quorum_pqc_pubkeys": pqc_pubkeys,
        "quorum_pqc_sigs": pqc_sigs,
    }


def _check_claimant_pqc_overlap(
    raw_pks: Any,
    *,
    field_name: str,
    state: str,
    claimant_pqc_set: Set[str],
    errs: List[str],
) -> List[str]:
    """Validate 64-lowercase-hex PQC pubkeys and fail-closed on claimant overlap."""
    if not isinstance(raw_pks, (list, tuple)) or not raw_pks:
        errs.append(f"epistemic_mass.m_verifiability: {state} v2 requires non-empty '{field_name}'")
        return []
    if len(raw_pks) > MAX_VERIFIER_PUBKEYS:
        errs.append(f"epistemic_mass.m_verifiability: '{field_name}' exceeds maximum cardinality ({MAX_VERIFIER_PUBKEYS})")
        return []
    unique_pks: List[str] = []
    seen: Set[str] = set()
    for item in raw_pks:
        _, pk_err = validate_pqc_pubkey_hex(item)
        if pk_err:
            errs.append(f"epistemic_mass.m_verifiability: invalid {field_name} entry ({pk_err})")
            continue
        if item in claimant_pqc_set:
            errs.append(
                f"epistemic_mass.m_verifiability: Anti-Self-Certification violation — "
                f"claimant PQC pubkey cannot appear in {field_name} for {state}"
            )
            continue
        if item not in seen:
            seen.add(item)
            unique_pks.append(item)
    return unique_pks


def validate_pqc_verifiability_evidence(
    target_state: str,
    ev: Dict[str, Any],
    *,
    claimant_pqc_pubkeys: Sequence[str],
    eff_target_digest: str,
    require_pqc: bool = False,
) -> List[str]:
    """Validate hybrid SLH-DSA attestation fields & Dual Anti-Self-Certification (OR)."""
    errs: List[str] = []
    state = str(target_state or "").strip().upper()
    has_pqc = evidence_has_pqc_fields(ev)
    if not has_pqc:
        if require_pqc and state in ("CHALLENGED", "SETTLED_BY_ORACLE", "SETTLED_BY_CONSENSUS"):
            errs.append(
                f"epistemic_mass.m_verifiability: {PQC_REQUIRED_DOWNGRADE_REJECTED} — "
                f"{state} requires hybrid PQC attestation under require_pqc=True"
            )
        return errs
    if state == "UNVERIFIED":
        errs.append(
            "epistemic_mass.m_verifiability: UNVERIFIED must not contain PQC attestation fields"
        )
        return errs

    claimant_pqc_set = {
        str(pk) for pk in claimant_pqc_pubkeys if validate_pqc_pubkey_hex(pk)[1] is None
    }
    if "claimant_pqc_pubkey" in ev and ev.get("claimant_pqc_pubkey") is not None:
        ev_claimant_pqc = ev.get("claimant_pqc_pubkey")
        _, cpk_err = validate_pqc_pubkey_hex(ev_claimant_pqc)
        if cpk_err:
            errs.append(f"epistemic_mass.m_verifiability: invalid claimant_pqc_pubkey ({cpk_err})")
        else:
            claimant_pqc_set.add(ev_claimant_pqc)

    alg_err = validate_pqc_alg(ev.get("pqc_alg"))
    if alg_err:
        errs.append(f"epistemic_mass.m_verifiability: {alg_err}")

    _ref_fields = ("challenge_txid", "counter_seal_id", "evidence_ref", "resolution_hash")
    for _fname in _ref_fields + ("challenger_pubkey", "mechanism"):
        if _fname in ev and ev[_fname] is not None:
            _fval = ev[_fname]
            if not isinstance(_fval, str):
                errs.append(
                    f"epistemic_mass.m_verifiability: '{_fname}' must be a string (got {type(_fval).__name__})"
                )
            elif _fname in _ref_fields and len(_fval.strip()) > MAX_COUNTER_SEAL_ID_LEN:
                errs.append(
                    f"epistemic_mass.m_verifiability: '{_fname}' exceeds maximum length {MAX_COUNTER_SEAL_ID_LEN}"
                )

    raw_scheme = ev.get("attestation_scheme")
    scheme = raw_scheme.strip() if isinstance(raw_scheme, str) else ""

    if state == "CHALLENGED":
        if scheme != CHALLENGE_ATTESTATION_SCHEME_V2:
            errs.append(
                f"epistemic_mass.m_verifiability: CHALLENGED v2 requires attestation_scheme={CHALLENGE_ATTESTATION_SCHEME_V2!r}"
            )
        cpk = ev.get("challenger_pqc_pubkey")
        csig = ev.get("challenger_pqc_sig")
        pk_bytes, pk_err = validate_pqc_pubkey_hex(cpk)
        if pk_err:
            errs.append(f"epistemic_mass.m_verifiability: challenger_pqc_pubkey invalid ({pk_err})")
        elif cpk in claimant_pqc_set:
            errs.append(
                "epistemic_mass.m_verifiability: Anti-Self-Certification violation — "
                "challenger_pqc_pubkey must differ from claimant PQC pubkey(s)"
            )
        sig_bytes, sig_err = validate_pqc_sig_b64(csig)
        if sig_err:
            errs.append(f"epistemic_mass.m_verifiability: challenger_pqc_sig invalid ({sig_err})")
        ref = ""
        for _rk in ("challenge_txid", "counter_seal_id", "evidence_ref"):
            _rv = ev.get(_rk)
            if isinstance(_rv, str) and _rv.strip():
                ref = _rv.strip()
                break
        if errs or pk_bytes is None or sig_bytes is None:
            return errs
        backend = get_pqc_backend()
        if backend is None:
            errs.append(f"epistemic_mass.m_verifiability: {PQC_BACKEND_UNAVAILABLE}")
            return errs
        raw_bip_cpk = ev.get("challenger_pubkey")
        bip_cpk = raw_bip_cpk.strip().lower() if isinstance(raw_bip_cpk, str) else ""
        msg = canonical_challenge_message_v2(
            eff_target_digest,
            ref,
            challenger_pubkey=bip_cpk,
            challenger_pqc_pubkey=cpk,
            pqc_alg=ev["pqc_alg"].strip(),
        )
        try:
            ok_pqc = backend.verify(pk_bytes, msg, sig_bytes)
        except (ValueError, TypeError) as exc:
            errs.append(f"epistemic_mass.m_verifiability: challenger_pqc_sig SLH-DSA verify error ({exc})")
            return errs
        if not ok_pqc:
            errs.append("epistemic_mass.m_verifiability: challenger_pqc_sig SLH-DSA signature INVALID")
        return errs

    if state in ("SETTLED_BY_ORACLE", "SETTLED_BY_CONSENSUS"):
        from ._engine.constants import _is_hex64

        if scheme != SETTLEMENT_ATTESTATION_SCHEME_V2:
            errs.append(
                f"epistemic_mass.m_verifiability: {state} v2 requires attestation_scheme={SETTLEMENT_ATTESTATION_SCHEME_V2!r}"
            )
        pk_field = "verifier_pqc_pubkeys" if state == "SETTLED_BY_ORACLE" else "quorum_pqc_pubkeys"
        sig_field = "verifier_pqc_sigs" if state == "SETTLED_BY_ORACLE" else "quorum_pqc_sigs"
        bip_pk_field = "verifier_pubkeys" if state == "SETTLED_BY_ORACLE" else "quorum_pubkeys"
        raw_mech = ev.get("mechanism")
        mechanism = raw_mech.strip() if isinstance(raw_mech, str) else ""
        req_count = 2 if (state == "SETTLED_BY_CONSENSUS" or mechanism == "multiparty_witness_quorum") else 1

        independent_pqc = _check_claimant_pqc_overlap(
            ev.get(pk_field),
            field_name=pk_field,
            state=state,
            claimant_pqc_set=claimant_pqc_set,
            errs=errs,
        )
        raw_bip_pks = ev.get(bip_pk_field)
        if not isinstance(raw_bip_pks, (list, tuple)) or not raw_bip_pks:
            errs.append(f"epistemic_mass.m_verifiability: {state} v2 requires non-empty '{bip_pk_field}'")
            unique_bip_pks: List[str] = []
        elif len(raw_bip_pks) > MAX_VERIFIER_PUBKEYS:
            errs.append(f"epistemic_mass.m_verifiability: '{bip_pk_field}' exceeds maximum cardinality ({MAX_VERIFIER_PUBKEYS})")
            unique_bip_pks = []
        else:
            unique_bip_pks = []
            seen_bip: Set[str] = set()
            for idx, pk in enumerate(raw_bip_pks):
                if not isinstance(pk, str) or not _is_hex64(pk):
                    errs.append(
                        f"epistemic_mass.m_verifiability: '{bip_pk_field}[{idx}]' must be a valid 64-hex pubkey"
                    )
                    continue
                norm_pk = pk.strip().lower()
                if norm_pk not in seen_bip:
                    seen_bip.add(norm_pk)
                    unique_bip_pks.append(norm_pk)
        if independent_pqc and len(independent_pqc) != len(unique_bip_pks):
            errs.append(
                f"epistemic_mass.m_verifiability: {state} v2 hybrid quorum cardinality mismatch "
                f"({bip_pk_field}={len(unique_bip_pks)} vs {pk_field}={len(independent_pqc)})"
            )
        raw_sigs = ev.get(sig_field)
        if not isinstance(raw_sigs, dict) or not raw_sigs:
            errs.append(f"epistemic_mass.m_verifiability: {state} v2 requires '{sig_field}' mapping pubkey->base64")
            return errs
        if len(raw_sigs) > MAX_VERIFIER_PUBKEYS:
            errs.append(f"epistemic_mass.m_verifiability: '{sig_field}' exceeds maximum cardinality ({MAX_VERIFIER_PUBKEYS})")
            return errs

        independent_pqc_set = set(independent_pqc)
        for extra_pk in raw_sigs.keys():
            if not isinstance(extra_pk, str) or extra_pk not in independent_pqc_set:
                errs.append(
                    f"epistemic_mass.m_verifiability: unexpected or claimant PQC key "
                    f"in '{sig_field}' ({str(extra_pk)[:16]}...)"
                )

        parsed_entries: List[Tuple[bytes, bytes, str]] = []
        for pk_hex in independent_pqc:
            sig_val = raw_sigs.get(pk_hex)
            if sig_val is None:
                errs.append(
                    f"epistemic_mass.m_verifiability: missing SLH-DSA signature in '{sig_field}' for {pk_hex[:12]}..."
                )
                continue
            pk_b, _ = validate_pqc_pubkey_hex(pk_hex)
            sig_b, sig_err = validate_pqc_sig_b64(sig_val)
            if sig_err or pk_b is None or sig_b is None:
                errs.append(f"epistemic_mass.m_verifiability: '{sig_field}[{pk_hex[:12]}...]' invalid ({sig_err})")
                continue
            parsed_entries.append((pk_b, sig_b, pk_hex))

        if errs:
            return errs
        if len(parsed_entries) < req_count:
            errs.append(
                f"epistemic_mass.m_verifiability: {state} v2 requires at least {req_count} independent SLH-DSA signature(s)"
            )
            return errs

        backend = get_pqc_backend()
        if backend is None:
            errs.append(f"epistemic_mass.m_verifiability: {PQC_BACKEND_UNAVAILABLE}")
            return errs

        raw_ev_ref = ev.get("evidence_ref")
        evidence_ref = raw_ev_ref.strip() if isinstance(raw_ev_ref, str) else ""
        raw_res_hash = ev.get("resolution_hash")
        res_hash = raw_res_hash.strip() if isinstance(raw_res_hash, str) else ""
        raw_window = ev.get("window_blocks")
        eff_win = int(raw_window) if (state == "SETTLED_BY_CONSENSUS" and isinstance(raw_window, int) and not isinstance(raw_window, bool)) else None
        msg = canonical_settlement_message_v2(
            state,
            eff_target_digest,
            mechanism,
            evidence_ref,
            res_hash if state == "SETTLED_BY_ORACLE" else "",
            window_blocks=eff_win,
            signer_pubkeys=unique_bip_pks,
            pqc_signer_pubkeys=independent_pqc,
            pqc_alg=ev["pqc_alg"].strip(),
        )
        verified = 0
        for pk_b, sig_b, pk_hex in parsed_entries:
            try:
                ok_pqc = backend.verify(pk_b, msg, sig_b)
            except (ValueError, TypeError) as exc:
                errs.append(f"epistemic_mass.m_verifiability: '{sig_field}[{pk_hex[:12]}...]' SLH-DSA verify error ({exc})")
                continue
            if not ok_pqc:
                errs.append(f"epistemic_mass.m_verifiability: '{sig_field}[{pk_hex[:12]}...]' SLH-DSA signature INVALID")
            else:
                verified += 1
        if verified < req_count:
            errs.append(
                f"epistemic_mass.m_verifiability: verified only {verified}/{req_count} SLH-DSA signatures in '{sig_field}'"
            )
    return errs
