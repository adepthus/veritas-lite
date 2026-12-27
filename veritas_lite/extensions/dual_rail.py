# -*- coding: utf-8 -*-
"""Optional multi-rail anchoring extension (BTC + XBT `datacarrier=0` rail with BIP-341 Silent Taproot P2C).

License: Apache-2.0 (see LICENSE and NOTICE).

This module is strictly opt-in and isolated from the chain-neutral core.
Core `veritas-lite` verification uses standard Bitcoin Mainnet (OP_RETURN /
OpenTimestamps) + RFC 3161 and never requires or imports this module.

XBT-P2C-v1 (BIP-341 Taproot Silent Commitment):
  Commits a 32-byte digest (`bundle_digest` + optional blinding `salt`) into a
  standard P2TR output key `Q = P + tagged_hash("TapTweak", P_x || c) * G` with
  ZERO arbitrary data bytes on L1 (`datacarrier=0`, zero `OP_RETURN`, zero witness
  bloat, spendable via standard BIP-340 key-path spend using BIP-371
  `PSBT_IN_TAP_MERKLE_ROOT = 0x18`). Preserves `dM_verifiability / dM_irreversibility = 0`.
"""
from __future__ import annotations

import hashlib
import re
import struct
from typing import Any, Dict, List, Optional, Tuple, Union

from embit import ec, hashes, script
from embit.networks import NETWORKS

from ..crypto_core import SECP256K1_P
from ..veritas_ai_verify import validate_op_return_hex
from ..veritas_engine import build_epoch_op_return_script, build_op_return_script

FINAL_DUAL_RAIL_INTENT = "final_version_dual_rail"
FINAL_DUAL_RAIL_TARGET = "both_independent_utxo"
DUAL_HASH_COMBINER_DOMAIN = b"veritas/dual-hash/v1\x00"

XBT_P2C_SCHEMA = "veritas_xbt_p2c_v1"
XBT_P2C_COMMIT_DOMAIN = b"veritas/xbt-p2c/v1\n"
PSBT_IN_TAP_MERKLE_ROOT_TYPE = 0x18
_P2TR_SCRIPT_PREFIX = "5120"
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX68_P2TR = re.compile(r"^5120[0-9a-f]{64}$")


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


def _coerce_salt(salt: Union[bytes, bytearray, str, None]) -> bytes:
    if salt is None or salt == b"" or salt == "":
        return b""
    if isinstance(salt, (bytes, bytearray)):
        raw = bytes(salt)
        if len(raw) > 64:
            raise ValueError(f"salt length {len(raw)} exceeds maximum 64 bytes")
        return raw
    if isinstance(salt, str):
        s = salt.strip().lower()
        if not s:
            return b""
        if len(s) % 2 != 0 or not re.fullmatch(r"[0-9a-f]+", s):
            raise ValueError("salt string must be even-length hex")
        raw = bytes.fromhex(s)
        if len(raw) > 64:
            raise ValueError(f"salt length {len(raw)} exceeds maximum 64 bytes")
        return raw
    raise TypeError(f"salt must be bytes or hex str, got {type(salt).__name__}")


def _lift_xonly_pubkey(internal_pubkey_xonly: Union[bytes, bytearray, str]) -> Tuple[bytes, ec.PublicKey]:
    xonly = _coerce_32b(internal_pubkey_xonly, "internal_pubkey_xonly")
    x_int = int.from_bytes(xonly, "big")
    if x_int <= 0 or x_int >= SECP256K1_P:
        raise ValueError("internal_pubkey_xonly out of secp256k1 field range (0 < x < P)")
    pk = ec.PublicKey.from_xonly(xonly)
    return xonly, pk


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


def compute_xbt_p2c_commitment(
    bundle_digest: Union[bytes, bytearray, str],
    *,
    salt: Union[bytes, bytearray, str, None] = b"",
) -> str:
    """Compute domain-separated 32 B silent commitment for XBT-P2C-v1 (zero data on L1).

    Formula:
      ``SHA256(b"veritas/xbt-p2c/v1\\n" || bundle_digest_32B || uint32_be(len(salt)) || salt)``
    """
    digest_32 = _coerce_32b(bundle_digest, "bundle_digest")
    salt_b = _coerce_salt(salt)
    return hashlib.sha256(
        XBT_P2C_COMMIT_DOMAIN + digest_32 + struct.pack(">I", len(salt_b)) + salt_b
    ).hexdigest()


def compute_xbt_p2c_output(
    *,
    internal_pubkey_xonly: Union[bytes, bytearray, str],
    bundle_digest: Union[bytes, bytearray, str],
    salt: Union[bytes, bytearray, str, None] = b"",
    network: str = "main",
) -> Dict[str, Any]:
    """Derive a BIP-341 Taproot Silent Commitment output (`OP_1 <32B Q>`, 0 B on-chain data).

    The output is indistinguishable on-chain from a standard Taproot payment (`bc1p...`),
    strictly compliant with `datacarrier=0`, and spendable via standard BIP-340 key-path
    spending (`PSBT_IN_TAP_MERKLE_ROOT = 0x18` carries `commitment_hex`).
    """
    if network not in NETWORKS:
        raise ValueError(f"Unsupported network {network!r}; expected one of {sorted(NETWORKS)}")
    pk_xonly, pk = _lift_xonly_pubkey(internal_pubkey_xonly)
    digest_32 = _coerce_32b(bundle_digest, "bundle_digest")
    salt_b = _coerce_salt(salt)

    commit_hex = compute_xbt_p2c_commitment(digest_32, salt=salt_b)
    commit_32 = bytes.fromhex(commit_hex)
    tweak_32 = hashes.tagged_hash("TapTweak", pk_xonly + commit_32)
    q_pk = pk.taproot_tweak(commit_32)
    q_xonly = q_pk.xonly()
    out_script = script.Script(b"\x51\x20" + q_xonly)
    addr = out_script.address(NETWORKS[network])

    return {
        "schema": XBT_P2C_SCHEMA,
        "network": network,
        "internal_pubkey_xonly": pk_xonly.hex(),
        "bundle_digest": digest_32.hex(),
        "salt_len": len(salt_b),
        "commitment_hex": commit_hex,
        "tap_tweak_hex": tweak_32.hex(),
        "tweaked_pubkey_xonly": q_xonly.hex(),
        "output_script_hex": out_script.data.hex(),
        "bech32m_address": addr,
        "psbt_tap_merkle_root_hex": commit_hex,
        "psbt_in_tap_merkle_root_keytype": "0x18",
        "datacarrier": 0,
        "onchain_data_bytes": 0,
    }


def tweak_xbt_p2c_privkey_from_commitment(
    internal_privkey: Union[bytes, bytearray, str],
    commitment_hex: Union[bytes, bytearray, str],
) -> bytes:
    """Compute spendable BIP-341 tweaked secret key `d'` from opaque 32 B `commitment_hex`.

    Allows spending the commitment UTXO (zero UTXO bloat) even after off-chain `salt`
    and plaintext payload have been erased under GDPR Art. 17 crypto-shredding.
    """
    sk_raw = _coerce_32b(internal_privkey, "internal_privkey")
    commit_32 = _coerce_32b(commitment_hex, "commitment_hex")
    sk = ec.PrivateKey(sk_raw)
    return bytes(sk.taproot_tweak(commit_32).secret)


def tweak_xbt_p2c_privkey(
    internal_privkey: Union[bytes, bytearray, str],
    *,
    bundle_digest: Union[bytes, bytearray, str],
    salt: Union[bytes, bytearray, str, None] = b"",
) -> bytes:
    """Compute spendable BIP-341 tweaked secret key `d'` from `(bundle_digest, salt)`."""
    commit_hex = compute_xbt_p2c_commitment(bundle_digest, salt=salt)
    return tweak_xbt_p2c_privkey_from_commitment(internal_privkey, commit_hex)


def verify_xbt_p2c_output(
    *,
    internal_pubkey_xonly: Union[bytes, bytearray, str],
    bundle_digest: Union[bytes, bytearray, str],
    output_script_hex: Optional[str] = None,
    tweaked_pubkey_xonly: Optional[str] = None,
    bech32m_address: Optional[str] = None,
    salt: Union[bytes, bytearray, str, None] = b"",
    expected_commitment_hex: Optional[str] = None,
    network: str = "main",
) -> Tuple[bool, List[str]]:
    """Fail-closed offline verifier for XBT-P2C-v1 Taproot Silent Commitment outputs."""
    errs: List[str] = []
    if output_script_hex is None and tweaked_pubkey_xonly is None and bech32m_address is None:
        return False, ["xbt_p2c: must supply at least one of output_script_hex, tweaked_pubkey_xonly, or bech32m_address"]
    try:
        derived = compute_xbt_p2c_output(
            internal_pubkey_xonly=internal_pubkey_xonly,
            bundle_digest=bundle_digest,
            salt=salt,
            network=network,
        )
    except (ValueError, TypeError) as exc:
        return False, [f"xbt_p2c: invalid commitment inputs ({exc})"]

    if expected_commitment_hex is not None:
        exp_c = str(expected_commitment_hex).strip().lower()
        if not _HEX64.match(exp_c):
            errs.append("xbt_p2c: expected_commitment_hex is not 64-char hex")
        elif exp_c != derived["commitment_hex"]:
            errs.append("xbt_p2c: commitment_hex mismatch")

    if output_script_hex is not None:
        raw_scr = str(output_script_hex).strip().lower()
        if not _HEX68_P2TR.match(raw_scr):
            errs.append("xbt_p2c: output_script_hex must be canonical 34-byte P2TR script (5120 + 64 lower hex)")
        elif raw_scr != derived["output_script_hex"]:
            errs.append("xbt_p2c: output_script_hex does not match BIP-341 Taproot Silent Commitment")

    if tweaked_pubkey_xonly is not None:
        raw_q = str(tweaked_pubkey_xonly).strip().lower()
        if not _HEX64.match(raw_q):
            errs.append("xbt_p2c: tweaked_pubkey_xonly is not 64-char hex")
        elif raw_q != derived["tweaked_pubkey_xonly"]:
            errs.append("xbt_p2c: tweaked_pubkey_xonly mismatch")

    if bech32m_address is not None:
        raw_addr = str(bech32m_address).strip().lower()
        if raw_addr != derived["bech32m_address"]:
            errs.append("xbt_p2c: bech32m_address mismatch")

    return (len(errs) == 0), errs


def _resolve_kw(xbt_val: Any, xtb_val: Any, *, default: Any, label: str) -> Any:
    if xtb_val is None:
        return xbt_val
    if xbt_val is not None and xbt_val != default and xbt_val != xtb_val:
        raise ValueError(f"Conflicting xbt_{label}={xbt_val!r} and legacy xtb_{label}={xtb_val!r}")
    return xtb_val


def build_dual_rail_final_l1(
    *,
    btc_txid: str,
    xbt_txid: Optional[str] = None,
    op_return_hex: str = "",
    op_return_payload: Union[str, bytes] = "",
    btc_fee_sats: int = 2121,
    xbt_fee_sats: int = 2121,
    btc_sighash: str = "0x00",
    xbt_sighash: str = "0x21",
    xbt_datacarrier: int = 0,
    xbt_p2c: Optional[Dict[str, Any]] = None,
    xtb_txid: Optional[str] = None,
    xtb_fee_sats: Optional[int] = None,
    xtb_sighash: Optional[str] = None,
    xtb_datacarrier: Optional[int] = None,
) -> Dict[str, Any]:
    eff_txid = _resolve_kw(xbt_txid, xtb_txid, default=None, label="txid")
    if eff_txid is None:
        raise TypeError("build_dual_rail_final_l1() requires keyword argument 'xbt_txid'")
    eff_fee = _resolve_kw(xbt_fee_sats, xtb_fee_sats, default=2121, label="fee_sats")
    eff_sighash = _resolve_kw(xbt_sighash, xtb_sighash, default="0x21", label="sighash")
    eff_dc = _resolve_kw(xbt_datacarrier, xtb_datacarrier, default=0, label="datacarrier")

    opr_hex = (op_return_hex or "").strip().lower()
    if not opr_hex and op_return_payload:
        raw = (
            op_return_payload
            if isinstance(op_return_payload, bytes)
            else str(op_return_payload).encode("utf-8")
        )
        opr_hex = build_op_return_script(raw).hex()

    xbt_obj: Dict[str, Any] = {
        "txid": str(eff_txid or "").strip(),
        "sighash": str(eff_sighash or "0x21").strip().lower(),
        "datacarrier": int(eff_dc),
        "fee_sats": int(eff_fee),
    }
    if xbt_p2c is not None:
        xbt_obj["p2c"] = dict(xbt_p2c)

    return {
        "intent": FINAL_DUAL_RAIL_INTENT,
        "rail": FINAL_DUAL_RAIL_TARGET,
        "btc_notary": {
            "txid": str(btc_txid or "").strip(),
            "sighash": str(btc_sighash or "0x00").strip().lower(),
            "op_return_hex": opr_hex,
            "fee_sats": int(btc_fee_sats),
        },
        "xbt_protect": xbt_obj,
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
    has_xbt = "xbt_protect" in l1
    has_xtb = "xtb_protect" in l1
    if has_xbt and has_xtb:
        errs.append("l1 cannot contain both canonical xbt_protect and legacy xtb_protect")
        return errs, notes
    rail_key = "xbt_protect" if has_xbt else "xtb_protect"
    xbt = l1.get(rail_key)
    if not isinstance(btc, dict) or not isinstance(xbt, dict):
        errs.append("l1 requires both btc_notary and xbt_protect objects")
        return errs, notes

    btc_txid = str(btc.get("txid") or "").strip()
    xbt_txid = str(xbt.get("txid") or "").strip()
    if not _HEX64.match(btc_txid):
        errs.append("l1.btc_notary.txid is not 64-char hex")
    if not _HEX64.match(xbt_txid):
        errs.append(f"l1.{rail_key}.txid is not 64-char hex")
    if _HEX64.match(btc_txid) and _HEX64.match(xbt_txid) and btc_txid.lower() == xbt_txid.lower():
        errs.append(f"l1.btc_notary.txid == l1.{rail_key}.txid (distinct transactions required)")
    if str(btc.get("sighash") or "").strip().lower() != "0x00":
        errs.append("l1.btc_notary.sighash != '0x00'")
    errs.extend(validate_op_return_hex(str(btc.get("op_return_hex") or "")))
    btc_fee = btc.get("fee_sats")
    if type(btc_fee) is not int or btc_fee <= 0:
        errs.append("l1.btc_notary.fee_sats must be an integer > 0")

    if str(xbt.get("sighash") or "").strip().lower() != "0x21":
        errs.append(f"l1.{rail_key}.sighash != '0x21'")
    dc = xbt.get("datacarrier")
    if type(dc) is not int or dc != 0:
        errs.append(f"l1.{rail_key}.datacarrier != 0")
    if xbt.get("op_return_hex") or xbt.get("op_return"):
        errs.append(f"l1.{rail_key} must not carry op_return (datacarrier=0)")
    xbt_fee = xbt.get("fee_sats")
    if type(xbt_fee) is not int or xbt_fee <= 0:
        errs.append(f"l1.{rail_key}.fee_sats must be an integer > 0")

    p2c = xbt.get("p2c")
    p2c_tag = ""
    if p2c is not None:
        if not isinstance(p2c, dict):
            errs.append(f"l1.{rail_key}.p2c must be a JSON object")
        else:
            if p2c.get("schema") != XBT_P2C_SCHEMA:
                errs.append(f"l1.{rail_key}.p2c.schema != {XBT_P2C_SCHEMA!r}")
            if p2c.get("datacarrier") is not None and (type(p2c.get("datacarrier")) is not int or p2c.get("datacarrier") != 0):
                errs.append(f"l1.{rail_key}.p2c.datacarrier != 0")
            if p2c.get("onchain_data_bytes") is not None and (type(p2c.get("onchain_data_bytes")) is not int or p2c.get("onchain_data_bytes") != 0):
                errs.append(f"l1.{rail_key}.p2c.onchain_data_bytes != 0")
            ok_p2c, p2c_errs = verify_xbt_p2c_output(
                internal_pubkey_xonly=p2c.get("internal_pubkey_xonly", ""),
                bundle_digest=p2c.get("bundle_digest", ""),
                output_script_hex=p2c.get("output_script_hex"),
                tweaked_pubkey_xonly=p2c.get("tweaked_pubkey_xonly"),
                bech32m_address=p2c.get("bech32m_address"),
                salt=p2c.get("salt_hex", b""),
                expected_commitment_hex=p2c.get("commitment_hex"),
                network=str(p2c.get("network") or "main"),
            )
            if not ok_p2c:
                errs.extend(p2c_errs)
            else:
                p2c_tag = " + XBT-P2C-v1 silent Taproot (0B L1 data)"

    if not errs:
        notes.append(f"optional dual-rail OK (BTC {btc_txid[:12]}... + XBT {xbt_txid[:12]}...{p2c_tag})")
    return errs, notes
