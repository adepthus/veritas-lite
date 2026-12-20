# -*- coding: utf-8 -*-
"""Canonical Bitcoin Mainnet OP_RETURN and VRT1 Epoch OP_RETURN builders/parsers."""
from __future__ import annotations

from typing import Any, Dict, Union

from .constants import (
    EPOCH_FLAG_DUAL_COMBINER,
    EPOCH_FLAG_SHA256_MERKLE,
    EPOCH_OPRETURN_MAGIC,
    EPOCH_OPRETURN_PAYLOAD_LEN,
    OPRETURN_HARD_LIMIT,
    OPRETURN_MAX_SCRIPT_BYTES,
    _HEX64_RE,
    _MAX_DIRECT_PUSH,
    _OP_PUSHDATA1,
    _OP_RETURN,
)


# ─── Canonical Bitcoin Mainnet OP_RETURN Builder ──────────────────────
def build_op_return_script(payload_bytes: bytes) -> bytes:
    """Build a canonical Bitcoin OP_RETURN scriptPubKey (1..80 B data, 3..83 B script).

    - 1 <= len <= 75: OP_RETURN || len || data (direct push)
    - 76 <= len <= 80: OP_RETURN || OP_PUSHDATA1 (0x4c) || len || data
    - len == 0 or len > 80: raises ValueError (never emits empty 6a00 or truncates)
    """
    if not isinstance(payload_bytes, (bytes, bytearray)):
        raise TypeError(f"OP_RETURN payload must be bytes, got {type(payload_bytes).__name__}")
    payload = bytes(payload_bytes)
    length = len(payload)
    if length == 0:
        raise ValueError(
            "OP_RETURN payload cannot be empty (requires 1..80 bytes)."
        )
    if length > OPRETURN_HARD_LIMIT:
        raise ValueError(
            f"OP_RETURN payload too large: {length} bytes (max {OPRETURN_HARD_LIMIT}). "
            f"Standard OP_RETURN scriptPubKey is limited to {OPRETURN_MAX_SCRIPT_BYTES} bytes."
        )
    if length <= _MAX_DIRECT_PUSH:
        script = bytes([_OP_RETURN, length]) + payload
    else:
        script = bytes([_OP_RETURN, _OP_PUSHDATA1, length]) + payload
    if len(script) > OPRETURN_MAX_SCRIPT_BYTES:
        raise ValueError(
            f"OP_RETURN scriptPubKey too large: {len(script)} bytes (max {OPRETURN_MAX_SCRIPT_BYTES})."
        )
    return script


def _coerce_root32(merkle_root: Union[bytes, bytearray, str]) -> bytes:
    if isinstance(merkle_root, (bytes, bytearray)):
        raw = bytes(merkle_root)
        if len(raw) != 32:
            raise ValueError(f"merkle_root must be 32 bytes, got {len(raw)}")
        return raw
    if isinstance(merkle_root, str):
        s = merkle_root.strip().lower()
        if s.startswith("0x"):
            s = s[2:]
        if not _HEX64_RE.match(s):
            raise ValueError("merkle_root hex must be 64 hexadecimal characters")
        return bytes.fromhex(s)
    raise TypeError(f"merkle_root must be bytes or 64-hex str, got {type(merkle_root).__name__}")


def build_epoch_op_return_payload(
    merkle_root: Union[bytes, bytearray, str],
    *,
    dual_combiner: bool = False,
) -> bytes:
    """Build a 37-byte VRT1 sovereign epoch OP_RETURN payload: ``VRT1 || flag || 32B_root``."""
    root_bytes = _coerce_root32(merkle_root)
    flag = EPOCH_FLAG_DUAL_COMBINER if dual_combiner else EPOCH_FLAG_SHA256_MERKLE
    return EPOCH_OPRETURN_MAGIC + bytes([flag]) + root_bytes


def build_epoch_op_return_script(
    merkle_root: Union[bytes, bytearray, str],
    *,
    dual_combiner: bool = False,
) -> bytes:
    """Build a canonical 39-byte VRT1 epoch OP_RETURN scriptPubKey (``6a2556525431...``)."""
    payload = build_epoch_op_return_payload(merkle_root, dual_combiner=dual_combiner)
    return build_op_return_script(payload)


def parse_epoch_op_return_hex(opr_hex: str) -> Dict[str, Any]:
    """Parse and validate a 39-byte VRT1 epoch OP_RETURN script hex (fail-closed)."""
    if not isinstance(opr_hex, str):
        raise ValueError("epoch op_return_hex must be a string")
    h = opr_hex.strip().lower()
    if len(h) != 78:
        raise ValueError(
            f"expected 39-byte (78-hex) VRT1 epoch OP_RETURN script, got {len(h)} hex chars"
        )
    try:
        script = bytes.fromhex(h)
    except ValueError as exc:
        raise ValueError(f"invalid hex in epoch op_return_hex: {exc}") from exc
    if script[0] != _OP_RETURN or script[1] != EPOCH_OPRETURN_PAYLOAD_LEN:
        raise ValueError(
            f"invalid VRT1 OP_RETURN prefix (expected 6a{EPOCH_OPRETURN_PAYLOAD_LEN:02x}, got {script[:2].hex()})"
        )
    payload = script[2:]
    if payload[:4] != EPOCH_OPRETURN_MAGIC:
        raise ValueError(f"invalid VRT1 magic: {payload[:4]!r}")
    flag = payload[4]
    if flag not in (EPOCH_FLAG_SHA256_MERKLE, EPOCH_FLAG_DUAL_COMBINER):
        raise ValueError(f"unsupported VRT1 epoch flag: 0x{flag:02x}")
    root = payload[5:]
    return {
        "magic": "VRT1",
        "flags": flag,
        "dual_combiner": flag == EPOCH_FLAG_DUAL_COMBINER,
        "mode": "dual_combiner" if flag == EPOCH_FLAG_DUAL_COMBINER else "sha256_merkle",
        "merkle_root_sha256": root.hex(),
        "payload_hex": payload.hex(),
        "script_hex": script.hex(),
    }
