# -*- coding: utf-8 -*-
"""Optional multi-rail anchoring extension (BTC + secondary PoW rail).

License: Apache-2.0 (see LICENSE and NOTICE).

This module is strictly opt-in and isolated from the chain-neutral core.
Core `veritas-lite` verification uses standard Bitcoin Mainnet (OP_RETURN /
OpenTimestamps) + RFC 3161 and never requires or imports this module.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Dict, List, Tuple, Union

from ..veritas_ai_verify import validate_op_return_hex
from ..veritas_engine import build_epoch_op_return_script, build_op_return_script

FINAL_DUAL_RAIL_INTENT = "final_version_dual_rail"
FINAL_DUAL_RAIL_TARGET = "both_independent_utxo"
DUAL_HASH_COMBINER_DOMAIN = b"veritas/dual-hash/v1\x00"
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def _coerce_32b(val: Union[bytes, bytearray, str], label: str) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val)
        if len(raw) != 32:
            raise ValueError(f"{label} must be 32 bytes, got {len(raw)}")
        return raw
    if isinstance(val, str):
        s = val.strip().lower()
        if s.startswith("0x"):
            s = s[2:]
        if not _HEX64.match(s):
            raise ValueError(f"{label} must be a 64-char hex digest")
        return bytes.fromhex(s)
    raise TypeError(f"{label} must be bytes or 64-hex str, got {type(val).__name__}")


def compute_dual_hash_commitment(
    sha256_v: Union[bytes, bytearray, str],
    blake2b_v: Union[bytes, bytearray, str],
) -> str:
    """Domain-separated 32 B combiner: ``SHA256(b"veritas/dual-hash/v1\\x00" || sha256_32b || blake2b_32b)``."""
    sha_32 = _coerce_32b(sha256_v, "sha256_v")
    blake_32 = _coerce_32b(blake2b_v, "blake2b_v")
    return hashlib.sha256(DUAL_HASH_COMBINER_DOMAIN + sha_32 + blake_32).hexdigest()


def build_dual_hash_epoch_op_return_hex(
    sha256_root: Union[bytes, bytearray, str],
    blake2b_root: Union[bytes, bytearray, str],
) -> str:
    """Build a 39-byte VRT1 (flag 0x02) OP_RETURN script hex over the 32 B dual-hash commitment."""
    combined_hex = compute_dual_hash_commitment(sha256_root, blake2b_root)
    return build_epoch_op_return_script(combined_hex, dual_combiner=True).hex()


def build_dual_rail_final_l1(
    *,
    btc_txid: str,
    xtb_txid: str,
    op_return_hex: str = "",
    op_return_payload: Union[str, bytes] = "",
    btc_fee_sats: int = 2121,
    xtb_fee_sats: int = 2121,
    btc_sighash: str = "0x00",
    xtb_sighash: str = "0x21",
    xtb_datacarrier: int = 0,
) -> Dict[str, Any]:
    opr_hex = (op_return_hex or "").strip().lower()
    if not opr_hex and op_return_payload:
        raw = (
            op_return_payload
            if isinstance(op_return_payload, bytes)
            else str(op_return_payload).encode("utf-8")
        )
        opr_hex = build_op_return_script(raw).hex()
    return {
        "intent": FINAL_DUAL_RAIL_INTENT,
        "rail": FINAL_DUAL_RAIL_TARGET,
        "btc_notary": {
            "txid": str(btc_txid or "").strip(),
            "sighash": str(btc_sighash or "0x00").strip().lower(),
            "op_return_hex": opr_hex,
            "fee_sats": int(btc_fee_sats),
        },
        "xtb_protect": {
            "txid": str(xtb_txid or "").strip(),
            "sighash": str(xtb_sighash or "0x21").strip().lower(),
            "datacarrier": int(xtb_datacarrier),
            "fee_sats": int(xtb_fee_sats),
        },
    }


def validate_dual_rail_final_l1(l1: Any) -> Tuple[List[str], List[str]]:
    errs: List[str] = []
    notes: List[str] = []
    if not isinstance(l1, dict):
        return ["l1: expected JSON object for final_version_dual_rail"], notes
    if l1.get("intent") != FINAL_DUAL_RAIL_INTENT:
        errs.append(f"l1.intent != {FINAL_DUAL_RAIL_INTENT}")
    if l1.get("rail") != FINAL_DUAL_RAIL_TARGET:
        errs.append(f"l1.rail != {FINAL_DUAL_RAIL_TARGET}")
    btc = l1.get("btc_notary")
    xtb = l1.get("xtb_protect")
    if not isinstance(btc, dict) or not isinstance(xtb, dict):
        errs.append("l1 requires both btc_notary and xtb_protect objects")
        return errs, notes

    btc_txid = str(btc.get("txid") or "").strip()
    xtb_txid = str(xtb.get("txid") or "").strip()
    if not _HEX64.match(btc_txid):
        errs.append("l1.btc_notary.txid is not 64-char hex")
    if not _HEX64.match(xtb_txid):
        errs.append("l1.xtb_protect.txid is not 64-char hex")
    if _HEX64.match(btc_txid) and _HEX64.match(xtb_txid) and btc_txid.lower() == xtb_txid.lower():
        errs.append("l1.btc_notary.txid == l1.xtb_protect.txid (distinct transactions required)")
    if str(btc.get("sighash") or "").strip().lower() != "0x00":
        errs.append("l1.btc_notary.sighash != '0x00'")
    errs.extend(validate_op_return_hex(str(btc.get("op_return_hex") or "")))
    btc_fee = btc.get("fee_sats")
    if type(btc_fee) is not int or btc_fee <= 0:
        errs.append("l1.btc_notary.fee_sats must be an integer > 0")

    if str(xtb.get("sighash") or "").strip().lower() != "0x21":
        errs.append("l1.xtb_protect.sighash != '0x21'")
    dc = xtb.get("datacarrier")
    if type(dc) is not int or dc != 0:
        errs.append("l1.xtb_protect.datacarrier != 0")
    if xtb.get("op_return_hex") or xtb.get("op_return"):
        errs.append("l1.xtb_protect must not carry op_return (datacarrier=0)")
    xtb_fee = xtb.get("fee_sats")
    if type(xtb_fee) is not int or xtb_fee <= 0:
        errs.append("l1.xtb_protect.fee_sats must be an integer > 0")

    if not errs:
        notes.append(f"optional dual-rail OK (BTC {btc_txid[:12]}... + XTB {xtb_txid[:12]}...)")
    return errs, notes
