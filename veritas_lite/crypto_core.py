# -*- coding: utf-8 -*-
"""Stateless BIP-340 Schnorr signing/verification and domain-separated key derivation.

License: Apache-2.0 (see LICENSE and NOTICE).

No seed, mnemonic, or private key is persisted by this module. Callers pass
bytes in; functions return and release them. Uses optional Rust `veritas_core`
if installed, falling back transparently to `embit`.

Key domain separation:
  - AI logs, manifests, and bundles MUST sign with raw untweaked BIP-340 x-only
    keys (`P`, `key_type="bip340-untweaked-xonly"`) via `generate_signing_keypair()`
    or `derive_veritas_signing_key()` (`m/8374'/0'/<account>'/<role>/<index>`).
  - `derive_bip86_receive()` (`m/86'/0'/0'/0/0`) is strictly reserved for
    on-chain Taproot Fidelity Bond UTXOs (`bc1p...`, tweaked `Q = P + t*G`)
    and MUST NEVER be used for AI log or manifest signing.
"""
from __future__ import annotations

import hashlib
import logging
import os

_LOG = logging.getLogger(__name__)

try:
    import veritas_core as _vc
    _RUST_CORE_AVAILABLE = True
except ImportError as _exc:
    _LOG.debug("Optional Rust veritas_core not installed; using embit backend (%s)", _exc)
    _vc = None
    _RUST_CORE_AVAILABLE = False

SCHNORR_SIGNATURE_LENGTH = 64
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
VERITAS_SIGNING_PURPOSE = 8374
VERITAS_DEFAULT_SIGNING_PATH = "m/8374'/0'/0'/0/0"
KEY_TYPE_BIP340_UNTWEAKED = "bip340-untweaked-xonly"
BIP86_RECEIVE_PATH = "m/86'/0'/0'/0/0"
BIP86_EMBIT_PATH = "m/86h/0h/0h/0/0"


def assert_schnorr_signature(signature: bytes, context: str = "") -> bytes:
    """Enforce exact 64-byte raw BIP-340 Schnorr encoding (rejects DER/ECDSA)."""
    if not isinstance(signature, (bytes, bytearray)):
        raise TypeError(f"signature must be bytes, got {type(signature).__name__}")
    sig = bytes(signature)
    if len(sig) != SCHNORR_SIGNATURE_LENGTH:
        ctx = f" ({context})" if context else ""
        raise ValueError(
            f"Expected 64-byte BIP-340 Schnorr signature{ctx}, got {len(sig)} bytes"
        )
    return sig


def _raw_priv(privkey):
    if isinstance(privkey, (bytes, bytearray)) and len(privkey) == 32:
        return bytes(privkey)
    if hasattr(privkey, "secret"):
        return bytes(privkey.secret)
    return None


def _ensure_native_embit_secp256k1() -> None:
    """Fail closed if embit silently fell back to non-constant-time py_secp256k1."""
    if os.environ.get("VERITAS_ALLOW_PY_SECP256K1") == "1":
        return
    from embit.util import secp256k1 as _embit_secp

    for _fn_name in ("ec_pubkey_parse", "schnorrsig_sign", "schnorrsig_verify"):
        _fn = getattr(_embit_secp, _fn_name, None)
        if getattr(_fn, "__module__", "") != "embit.util.ctypes_secp256k1":
            raise RuntimeError(
                "Native libsecp256k1 required; embit fell back to non-constant-time py_secp256k1 "
                "(set VERITAS_ALLOW_PY_SECP256K1=1 only for testing)"
            )


def xonly_pubkey_from_privkey(privkey) -> bytes:
    """Return the 32-byte x-only Taproot/BIP-340 public key for a 32-byte secret."""
    raw = _raw_priv(privkey)
    if raw is None:
        raise TypeError("privkey must be 32-byte secret or expose .secret")
    from embit import ec

    _ensure_native_embit_secp256k1()
    pub = ec.PrivateKey(raw).get_public_key()
    xonly = bytes(pub.sec()[1:])
    if not (0 < int.from_bytes(xonly, "big") < SECP256K1_P):
        raise ValueError("Derived x-only public key outside valid secp256k1 field range")
    return xonly


def _sign_digest32(privkey, digest: bytes, context: str) -> bytes:
    raw_priv = _raw_priv(privkey)
    if _RUST_CORE_AVAILABLE and _vc is not None and hasattr(_vc, "py_sign_schnorr") and raw_priv is not None:
        try:
            sig = _vc.py_sign_schnorr(raw_priv, digest)
        except (ImportError, NotImplementedError) as exc:
            _LOG.debug("Optional veritas_core.py_sign_schnorr unavailable, falling back to embit: %s", exc)
        else:
            return assert_schnorr_signature(sig, context=context)
    if hasattr(privkey, "schnorr_sign"):
        from embit import ec  # noqa: F401
        _ensure_native_embit_secp256k1()
        key_obj = privkey
    elif raw_priv is not None:
        from embit import ec
        _ensure_native_embit_secp256k1()
        key_obj = ec.PrivateKey(raw_priv)
    else:
        raise TypeError("privkey must be a 32-byte secret or expose schnorr_sign")
    sig = key_obj.schnorr_sign(digest)
    serialized = sig.serialize() if hasattr(sig, "serialize") else bytes(sig)
    return assert_schnorr_signature(serialized, context=context)


def sign_schnorr(privkey, message: bytes) -> bytes:
    """BIP-340 Schnorr signature over SHA-256(message). Returns 64 raw bytes."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    digest = hashlib.sha256(bytes(message)).digest()
    return _sign_digest32(privkey, digest, "sign_schnorr")


def sign_schnorr_digest(privkey, digest: bytes) -> bytes:
    """BIP-340 Schnorr signature over a raw 32-byte digest (no second SHA-256)."""
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("sign_schnorr_digest requires a raw 32-byte digest")
    return _sign_digest32(privkey, bytes(digest), "sign_schnorr_digest")


def _raw_xonly(pubkey):
    if isinstance(pubkey, (bytes, bytearray)):
        if len(pubkey) == 32:
            return bytes(pubkey)
        if len(pubkey) == 33 and pubkey[0] in (0x02, 0x03):
            return bytes(pubkey[1:])
        return None
    elif hasattr(pubkey, "xonly"):
        return bytes(pubkey.xonly())
    elif hasattr(pubkey, "sec"):
        sec = pubkey.sec()
        if len(sec) == 33 and sec[0] in (0x02, 0x03):
            return bytes(sec[1:])
    return None


def _verify_digest32(pubkey, digest: bytes, signature: bytes, context: str) -> bool:
    signature = assert_schnorr_signature(signature, context=context)
    raw_pub = _raw_xonly(pubkey)
    if raw_pub is None:
        return False
    x_int = int.from_bytes(raw_pub, "big")
    if not (0 < x_int < SECP256K1_P):
        return False
    if _RUST_CORE_AVAILABLE and _vc is not None and hasattr(_vc, "py_verify_schnorr"):
        try:
            return bool(_vc.py_verify_schnorr(raw_pub, digest, signature))
        except (ImportError, NotImplementedError) as exc:
            _LOG.debug("Optional veritas_core.py_verify_schnorr unavailable, falling back to embit: %s", exc)
    from embit import ec

    _ensure_native_embit_secp256k1()
    try:
        pub = pubkey if isinstance(pubkey, ec.PublicKey) else ec.PublicKey.from_xonly(raw_pub)
        sig_obj = ec.SchnorrSig.parse(signature)
        return bool(pub.schnorr_verify(sig_obj, digest))
    except Exception:
        return False


def verify_schnorr(pubkey, message: bytes, signature: bytes) -> bool:
    """Verify BIP-340 Schnorr signature over SHA-256(message)."""
    if not isinstance(message, (bytes, bytearray)):
        raise TypeError("message must be bytes")
    digest = hashlib.sha256(bytes(message)).digest()
    return _verify_digest32(pubkey, digest, signature, "verify_schnorr")


def verify_schnorr_digest(pubkey, digest: bytes, signature: bytes) -> bool:
    """Verify BIP-340 Schnorr signature over a raw 32-byte digest."""
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("verify_schnorr_digest requires a raw 32-byte digest")
    return _verify_digest32(pubkey, bytes(digest), signature, "verify_schnorr_digest")


def generate_signing_keypair() -> dict:
    """Generate a fresh CSPRNG raw untweaked BIP-340 Schnorr signing keypair.

    Uses 32 bytes from ``os.urandom`` validated against secp256k1 order via
    ``embit.ec.PrivateKey``. Never applies TapTweak.
    """
    from embit import ec

    _ensure_native_embit_secp256k1()
    for _ in range(64):
        raw = os.urandom(32)
        try:
            priv = ec.PrivateKey(raw)
            break
        except ec.ECError:
            continue
    else:
        raise RuntimeError("Failed to generate valid secp256k1 private key after 64 attempts")
    pub = priv.get_public_key()
    return {
        "schema": "veritas_signing_key_v1",
        "key_type": KEY_TYPE_BIP340_UNTWEAKED,
        "pubkey_xonly": bytes(pub.sec()[1:]).hex(),
        "privkey_hex": bytes(priv.secret).hex(),
        "origin": "csprng-32b",
    }


def derive_veritas_signing_key(
    seed: bytes,
    *,
    account: int = 0,
    role: int = 0,
    index: int = 0,
    include_secret: bool = False,
) -> dict:
    """Derive a domain-separated raw untweaked BIP-340 signing key at ``m/8374'/0'/<account>'/<role>/<index>``.

    ``role`` must be in ``(0, 1, 2)`` (0=agent/author, 1=verifier, 2=challenger) and
    ``0 <= account, index < 2**31``. Returns raw untweaked x-only pubkey ``P``
    (TapTweak is NEVER applied).
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 16:
        raise ValueError("seed must be bytes of at least 16 bytes")
    if isinstance(account, bool) or not isinstance(account, int) or not (0 <= account < (1 << 31)):
        raise ValueError(f"account must be an int in [0, 2**31), got {account!r}")
    if isinstance(role, bool) or not isinstance(role, int) or role not in (0, 1, 2):
        raise ValueError(f"role must be 0, 1, or 2, got {role!r}")
    if isinstance(index, bool) or not isinstance(index, int) or not (0 <= index < (1 << 31)):
        raise ValueError(f"index must be an int in [0, 2**31), got {index!r}")

    from embit import bip32

    _ensure_native_embit_secp256k1()

    path_str = f"m/{VERITAS_SIGNING_PURPOSE}'/0'/{account}'/{role}/{index}"
    embit_path = f"m/{VERITAS_SIGNING_PURPOSE}h/0h/{account}h/{role}/{index}"

    root = bip32.HDKey.from_seed(bytes(seed))
    child = root.derive(embit_path)
    pub = child.key.get_public_key()
    pubkey_xonly = bytes(pub.sec()[1:]).hex()

    out = {
        "schema": "veritas_signing_key_v1",
        "key_type": KEY_TYPE_BIP340_UNTWEAKED,
        "path": path_str,
        "account": account,
        "role": role,
        "index": index,
        "pubkey_xonly": pubkey_xonly,
        "origin": "bip32-m8374",
    }
    if include_secret:
        out["privkey_hex"] = bytes(child.key.secret).hex()
    return out


def derive_bip86_receive(seed: bytes) -> dict:
    """Derive m/86'/0'/0'/0/0 from a BIP-39 seed. Seed is never written to disk.

    STRICTLY RESERVED for on-chain Taproot Fidelity Bonds / L1 UTXO custody
    (P2TR ``bc1p...`` addresses). NEVER use m/86' for AI log, manifest, or
    bundle signing; use ``generate_signing_keypair()`` or
    ``derive_veritas_signing_key()`` (m/8374') instead.

    Exposes both Taproot untweaked `internal_xonly` (P) and BIP-341 tweaked
    `output_xonly` (Q) alongside the backward-compatible `xonly` (= `internal_xonly`)
    and `address` keys.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 16:
        raise ValueError("seed must be bytes of at least 16 bytes")
    from embit import bip32
    from embit.script import p2tr

    _ensure_native_embit_secp256k1()

    root = bip32.HDKey.from_seed(bytes(seed))
    child = root.derive(BIP86_EMBIT_PATH)
    pub = child.key.get_public_key()
    internal_xonly = bytes(pub.sec()[1:])
    script = p2tr(pub)
    if len(script.data) != 34 or script.data[:2] != b"\x51\x20":
        raise RuntimeError("Unexpected P2TR scriptPubKey format from embit.script.p2tr")
    output_xonly = bytes(script.data[2:])
    return {
        "path": BIP86_RECEIVE_PATH,
        "xonly": internal_xonly.hex(),
        "internal_xonly": internal_xonly.hex(),
        "output_xonly": output_xonly.hex(),
        "address": script.address(),
    }
