# -*- coding: utf-8 -*-
"""Cryptographic signer abstraction for Veritas Robot Mesh.

License: Apache-2.0 (see LICENSE and NOTICE).

Provides a minimal `SignerBackend` Protocol using domain-separated canonical JSON
signing (`<domain>\\n<canonical-json>`), with a default `BIP340SoftwareSigner`
backed by `veritas_lite.crypto_core` and a clean seam for future hardware
TPM 2.0 / Secure Element / HSM implementations.
"""
from __future__ import annotations

import json
import re
from typing import Any, Mapping, Protocol, Union, runtime_checkable

from ...crypto_core import sign_schnorr, verify_schnorr, xonly_pubkey_from_privkey

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX128 = re.compile(r"^[0-9a-fA-F]{128}$")


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def normalize_hex64(value: Any, field_name: str = "hex64") -> str:
    """Validate and return a lowercase 64-character hexadecimal string."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a 64-char hex string")
    text = value.strip().lower()
    if not _HEX64.match(text):
        raise ValueError(f"{field_name} must be a 64-char hex string")
    return text


def normalize_hex128(value: Any, field_name: str = "hex128") -> str:
    """Validate and return a lowercase 128-character hexadecimal string."""
    if not isinstance(value, str):
        raise ValueError(f"{field_name} must be a 128-char hex string")
    text = value.strip().lower()
    if not _HEX128.match(text):
        raise ValueError(f"{field_name} must be a 128-char hex string")
    return text


def canonical_domain_bytes(domain: str, payload: Mapping[str, Any]) -> bytes:
    """Encode a domain-separated canonical UTF-8 JSON signing preimage.

    Format: `<domain>\\n` + compact sorted-key UTF-8 JSON (`allow_nan=False`).
    """
    if not isinstance(domain, str) or not domain.strip() or _has_control_chars(domain):
        raise ValueError("domain must be a non-empty string without control characters")
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a mapping")
    body = json.dumps(
        dict(payload),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")
    return f"{domain.strip()}\n".encode("utf-8") + body


def verify_bip340_domain(
    pubkey_hex: str,
    domain: str,
    payload: Mapping[str, Any],
    sig_hex: str,
) -> bool:
    """Verify a BIP-340 Schnorr signature over `canonical_domain_bytes(domain, payload)`."""
    try:
        pk = normalize_hex64(pubkey_hex, "pubkey_hex")
        sig = normalize_hex128(sig_hex, "sig_hex")
        msg = canonical_domain_bytes(domain, payload)
        return bool(verify_schnorr(bytes.fromhex(pk), msg, bytes.fromhex(sig)))
    except Exception:
        return False


@runtime_checkable
class SignerBackend(Protocol):
    """Abstract signing interface isolating mesh logic from key storage (SW / TPM / HSM)."""

    @property
    def algorithm(self) -> str:
        """Signature algorithm identifier (e.g. 'bip340-secp256k1')."""
        ...

    def pubkey_hex(self) -> str:
        """Return the signer's lowercase 64-hex x-only public key."""
        ...

    def sign_domain(self, domain: str, payload: Mapping[str, Any]) -> str:
        """Sign `canonical_domain_bytes(domain, payload)` and return lowercase 128-hex sig."""
        ...

    def verify_domain(
        self,
        pubkey_hex: str,
        domain: str,
        payload: Mapping[str, Any],
        sig_hex: str,
    ) -> bool:
        """Verify a domain-separated signature for an arbitrary public key."""
        ...


class BIP340SoftwareSigner:
    """Default software BIP-340 secp256k1 signer backed by `veritas_lite.crypto_core`."""

    algorithm: str = "bip340-secp256k1"

    def __init__(self, privkey: bytes) -> None:
        if not isinstance(privkey, (bytes, bytearray)) or len(privkey) != 32:
            raise ValueError("BIP340SoftwareSigner requires a 32-byte private key")
        self._privkey = bytes(privkey)
        self._pubkey_hex = xonly_pubkey_from_privkey(self._privkey).hex()

    @classmethod
    def from_hex(cls, privkey_hex: str) -> "BIP340SoftwareSigner":
        return cls(bytes.fromhex(normalize_hex64(privkey_hex, "privkey_hex")))

    def pubkey_hex(self) -> str:
        return self._pubkey_hex

    def raw_privkey_bytes(self) -> bytes:
        """Return raw 32-byte secret for core Veritas bundle/gate signing APIs."""
        return self._privkey

    def sign_domain(self, domain: str, payload: Mapping[str, Any]) -> str:
        msg = canonical_domain_bytes(domain, payload)
        return sign_schnorr(self._privkey, msg).hex()

    def verify_domain(
        self,
        pubkey_hex: str,
        domain: str,
        payload: Mapping[str, Any],
        sig_hex: str,
    ) -> bool:
        return verify_bip340_domain(pubkey_hex, domain, payload, sig_hex)


class HardwareSignerStub:
    """Abstract placeholder for hardware TPM 2.0 / Secure Element / HSM backends."""

    algorithm: str = "bip340-secp256k1-hw"

    def pubkey_hex(self) -> str:
        raise NotImplementedError("Bind a hardware TPM 2.0 / HSM provider to use HardwareSignerStub")

    def sign_domain(self, domain: str, payload: Mapping[str, Any]) -> str:
        raise NotImplementedError("Bind a hardware TPM 2.0 / HSM provider to use HardwareSignerStub")

    def verify_domain(
        self,
        pubkey_hex: str,
        domain: str,
        payload: Mapping[str, Any],
        sig_hex: str,
    ) -> bool:
        return verify_bip340_domain(pubkey_hex, domain, payload, sig_hex)


def coerce_signer(signer_or_privkey: Union[SignerBackend, bytes, bytearray]) -> SignerBackend:
    """Accept either a `SignerBackend` instance or raw 32-byte secret key."""
    if isinstance(signer_or_privkey, (bytes, bytearray)):
        return BIP340SoftwareSigner(bytes(signer_or_privkey))
    if isinstance(signer_or_privkey, SignerBackend):
        return signer_or_privkey
    raise TypeError("Expected a SignerBackend or 32-byte private key")
