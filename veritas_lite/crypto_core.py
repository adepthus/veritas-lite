# -*- coding: utf-8 -*-
"""Stateless BIP-86 derivation and BIP-340 Schnorr signing/verification.

License: Apache-2.0 (see LICENSE and NOTICE).

No seed, mnemonic, or private key is persisted by this module. Callers pass
bytes in; functions return and release them. Uses optional Rust `veritas_core`
if installed, falling back transparently to `embit`.
"""
from __future__ import annotations

import hashlib
import logging

_LOG = logging.getLogger(__name__)

try:
    import veritas_core as _vc
    _RUST_CORE_AVAILABLE = True
except ImportError as _exc:
    _LOG.debug("Optional Rust veritas_core not installed; using embit backend (%s)", _exc)
    _vc = None
    _RUST_CORE_AVAILABLE = False

SCHNORR_SIGNATURE_LENGTH = 64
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


def xonly_pubkey_from_privkey(privkey) -> bytes:
    """Return the 32-byte x-only Taproot/BIP-340 public key for a 32-byte secret."""
    raw = _raw_priv(privkey)
    if raw is None:
        raise TypeError("privkey must be 32-byte secret or expose .secret")
    from embit import ec

    pub = ec.PrivateKey(raw).get_public_key()
    return bytes(pub.sec()[1:])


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
        key_obj = privkey
    elif raw_priv is not None:
        from embit import ec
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
        if len(pubkey) == 33:
            return bytes(pubkey[1:])
    elif hasattr(pubkey, "xonly"):
        return bytes(pubkey.xonly())
    elif hasattr(pubkey, "sec"):
        sec = pubkey.sec()
        if len(sec) == 33:
            return bytes(sec[1:])
    return None


def _verify_digest32(pubkey, digest: bytes, signature: bytes, context: str) -> bool:
    signature = assert_schnorr_signature(signature, context=context)
    raw_pub = _raw_xonly(pubkey)
    if _RUST_CORE_AVAILABLE and _vc is not None and hasattr(_vc, "py_verify_schnorr") and raw_pub is not None:
        try:
            return bool(_vc.py_verify_schnorr(raw_pub, digest, signature))
        except (ImportError, NotImplementedError) as exc:
            _LOG.debug("Optional veritas_core.py_verify_schnorr unavailable, falling back to embit: %s", exc)
    from embit import ec

    if isinstance(pubkey, ec.PublicKey):
        pub = pubkey
    elif isinstance(pubkey, (bytes, bytearray)):
        pub = ec.PublicKey.from_xonly(bytes(pubkey) if len(pubkey) == 32 else bytes(pubkey)[1:])
    else:
        pub = pubkey
    try:
        xonly = pub.xonly() if hasattr(pub, "xonly") else bytes(pub)
        pub_obj = pub if hasattr(pub, "schnorr_verify") else ec.PublicKey.from_xonly(xonly)
        sig_obj = ec.SchnorrSig.parse(signature)
        return bool(pub_obj.schnorr_verify(sig_obj, digest))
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


def derive_bip86_receive(seed: bytes) -> dict:
    """Derive m/86'/0'/0'/0/0 from a BIP-39 seed. Seed is never written to disk.

    Exposes both Taproot untweaked `internal_xonly` (P) and BIP-341 tweaked
    `output_xonly` (Q) alongside the backward-compatible `xonly` (= `internal_xonly`)
    and `address` keys.
    """
    if not isinstance(seed, (bytes, bytearray)) or len(seed) < 16:
        raise ValueError("seed must be bytes of at least 16 bytes")
    from embit import bip32
    from embit.script import p2tr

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
