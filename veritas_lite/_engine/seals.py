# -*- coding: utf-8 -*-
"""Deterministic Seal ID preimage and digest generators."""
from __future__ import annotations

import hashlib
from typing import Any

from .constants import (
    SEAL_ID_BLAKE2B_PREFIX,
    SEAL_ID_HEX_LENGTH,
    SEAL_ID_SHA256_PREFIX,
)


# ─── Deterministic Seal IDs ───────────────────────────────────────────
def _seal_preimage(blockheight: Any, hash_full: str, glyph: str = "", epistemic_tag: str = "") -> bytes:
    return f"{blockheight}:{hash_full}:{glyph}:{epistemic_tag}".encode("utf-8")


def _dual_seal_preimage(
    h_a: Any, hash_a: str, h_b: Any, hash_b: str, glyph: str = "", epistemic_tag: str = ""
) -> bytes:
    return f"{h_a}:{hash_a}:{h_b}:{hash_b}:{glyph}:{epistemic_tag}".encode("utf-8")


def _blake2b256_hex(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=32).hexdigest()


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def generate_deterministic_seal_id(
    blockheight: Any, hash_full: str, glyph: str = "", epistemic_tag: str = ""
) -> str:
    """Short 16-hex deterministic fingerprint ("0x" + SHA256(preimage)[:16])."""
    digest = _sha256_hex(_seal_preimage(blockheight, hash_full, glyph, epistemic_tag))
    return f"0x{digest[:SEAL_ID_HEX_LENGTH]}"


def generate_dual_seal_id(
    h_a: Any, hash_a: str, h_b: Any, hash_b: str, glyph: str = "", epistemic_tag: str = ""
) -> str:
    digest = _sha256_hex(_dual_seal_preimage(h_a, hash_a, h_b, hash_b, glyph, epistemic_tag))
    return f"0x{digest[:SEAL_ID_HEX_LENGTH]}"


def generate_blake2b_seal_id(
    blockheight: Any, hash_full: str, glyph: str = "", epistemic_tag: str = ""
) -> str:
    """Canonical 256-bit BLAKE2b Seal ID ("blake2b_" + 64 hex)."""
    digest = _blake2b256_hex(_seal_preimage(blockheight, hash_full, glyph, epistemic_tag))
    return f"{SEAL_ID_BLAKE2B_PREFIX}{digest}"


def generate_dual_blake2b_seal_id(
    h_a: Any, hash_a: str, h_b: Any, hash_b: str, glyph: str = "", epistemic_tag: str = ""
) -> str:
    digest = _blake2b256_hex(_dual_seal_preimage(h_a, hash_a, h_b, hash_b, glyph, epistemic_tag))
    return f"{SEAL_ID_BLAKE2B_PREFIX}{digest}"


def generate_sha256_seal_id(
    blockheight: Any, hash_full: str, glyph: str = "", epistemic_tag: str = ""
) -> str:
    """256-bit SHA-256 Seal ID ("sha256_" + 64 hex)."""
    digest = _sha256_hex(_seal_preimage(blockheight, hash_full, glyph, epistemic_tag))
    return f"{SEAL_ID_SHA256_PREFIX}{digest}"


def generate_dual_sha256_seal_id(
    h_a: Any, hash_a: str, h_b: Any, hash_b: str, glyph: str = "", epistemic_tag: str = ""
) -> str:
    digest = _sha256_hex(_dual_seal_preimage(h_a, hash_a, h_b, hash_b, glyph, epistemic_tag))
    return f"{SEAL_ID_SHA256_PREFIX}{digest}"
