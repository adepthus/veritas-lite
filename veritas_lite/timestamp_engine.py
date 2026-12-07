# -*- coding: utf-8 -*-
"""Offline timestamp primitives: RFC 3161 DER, SHA-256 Merkle fold, and fail-closed OTS.

License: Apache-2.0 (see LICENSE and NOTICE).

Nothing in this module opens a network socket, reads a wallet, or treats a
pending calendar promise as a confirmed Bitcoin anchor.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from ._json_strict import strict_json_load_file
from .veritas_engine import (
    EPOCH_FLAG_DUAL_COMBINER,
    EPOCH_FLAG_SHA256_MERKLE,
    EPOCH_OPRETURN_MAGIC,
    EPOCH_OPRETURN_PAYLOAD_LEN,
    build_epoch_op_return_payload,
    build_epoch_op_return_script,
    parse_epoch_op_return_hex,
)

MERKLE_LEAF_PREFIX = b"\x00"
MERKLE_NODE_PREFIX = b"\x01"
EPOCH_BATCH_SCHEMA = "veritas_epoch_batch_v1"
EPOCH_MERKLE_SPEC = "rfc6962-sha256-0x00-0x01"
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

# ASN.1 DER OID value octets (excluding 0x06 tag and length)
_OID_SHA256 = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
_OID_SIGNED_DATA = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02])
_OID_TST_INFO = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04])


class _DERError(ValueError):
    """Raised internally when ASN.1 DER input is malformed or non-canonical."""


@dataclass(frozen=True)
class _DERTLV:
    tag: int
    value: bytes


def _der_read_tlv(buf: bytes, pos: int, end: int) -> Tuple[_DERTLV, int]:
    """Read one strict ASN.1 DER TLV within buf[pos:end]."""
    if pos >= end:
        raise _DERError("truncated TLV")
    first_tag = buf[pos]
    pos += 1
    if (first_tag & 0x1F) == 0x1F:
        # High-tag-number form (allowed only when tag number >= 31, minimal base-128)
        tag = first_tag
        if pos >= end or buf[pos] == 0x80:
            raise _DERError("invalid high-tag-number encoding")
        tag_num = 0
        while True:
            if pos >= end:
                raise _DERError("truncated high-tag-number")
            b = buf[pos]
            pos += 1
            tag = (tag << 8) | b
            tag_num = (tag_num << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
        if tag_num < 31:
            raise _DERError("non-minimal high-tag-number")
    else:
        tag = first_tag

    if pos >= end:
        raise _DERError("truncated length")
    len_byte = buf[pos]
    pos += 1
    if len_byte < 0x80:
        length = len_byte
    elif len_byte == 0x80 or len_byte == 0xFF:
        raise _DERError("indefinite or reserved DER length")
    else:
        num_octets = len_byte & 0x7F
        if pos + num_octets > end:
            raise _DERError("truncated long-form length")
        len_bytes = buf[pos : pos + num_octets]
        if len_bytes[0] == 0x00:
            raise _DERError("non-minimal DER length (leading zero)")
        length = int.from_bytes(len_bytes, "big")
        if length < 0x80:
            raise _DERError("non-minimal DER length (fits in short form)")
        pos += num_octets

    val_end = pos + length
    if val_end > end:
        raise _DERError("TLV value exceeds bounds")
    return _DERTLV(tag=tag, value=buf[pos:val_end]), val_end


def _der_parse_exact(buf: bytes) -> _DERTLV:
    tlv, next_pos = _der_read_tlv(buf, 0, len(buf))
    if next_pos != len(buf):
        raise _DERError("trailing bytes after DER element")
    return tlv


def _der_parse_children(tlv: _DERTLV, expected_tag: int) -> List[_DERTLV]:
    if tlv.tag != expected_tag:
        raise _DERError(f"expected tag 0x{expected_tag:02x}, got 0x{tlv.tag:02x}")
    children: List[_DERTLV] = []
    pos = 0
    end = len(tlv.value)
    while pos < end:
        child, pos = _der_read_tlv(tlv.value, pos, end)
        children.append(child)
    return children


def _der_nonneg_int(tlv: _DERTLV) -> int:
    if tlv.tag != 0x02 or not tlv.value:
        raise _DERError("expected non-empty INTEGER")
    if tlv.value[0] & 0x80:
        raise _DERError("expected non-negative INTEGER")
    if len(tlv.value) > 1 and tlv.value[0] == 0x00 and not (tlv.value[1] & 0x80):
        raise _DERError("non-minimal INTEGER encoding")
    return int.from_bytes(tlv.value, "big")


def _extract_from_message_imprint(tlv: _DERTLV) -> Optional[str]:
    """Validate MessageImprint ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier, hashedMessage OCTET STRING }."""
    items = _der_parse_children(tlv, 0x30)
    if len(items) != 2:
        return None
    alg_items = _der_parse_children(items[0], 0x30)
    if len(alg_items) not in (1, 2):
        return None
    if alg_items[0].tag != 0x06 or alg_items[0].value != _OID_SHA256:
        return None
    if len(alg_items) == 2 and (alg_items[1].tag != 0x05 or alg_items[1].value != b""):
        return None
    hashed_msg = items[1]
    if hashed_msg.tag != 0x04 or len(hashed_msg.value) != 32:
        return None
    return hashed_msg.value.hex()


def _extract_from_tst_info(tlv: _DERTLV) -> Optional[str]:
    """Validate TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, ... }."""
    items = _der_parse_children(tlv, 0x30)
    if len(items) < 5:
        return None
    if _der_nonneg_int(items[0]) != 1:
        return None
    if items[1].tag != 0x06 or not items[1].value:
        return None
    if items[3].tag != 0x02 or not items[3].value:
        return None
    if items[4].tag != 0x18 or not items[4].value:
        return None
    return _extract_from_message_imprint(items[2])


def _extract_from_content_info(tlv: _DERTLV) -> Optional[str]:
    """Navigate ContentInfo(id-signedData) -> SignedData -> EncapsulatedContentInfo(id-ct-TSTInfo) -> TSTInfo."""
    ci_items = _der_parse_children(tlv, 0x30)
    if len(ci_items) != 2:
        return None
    if ci_items[0].tag != 0x06 or ci_items[0].value != _OID_SIGNED_DATA:
        return None
    content_children = _der_parse_children(ci_items[1], 0xA0)
    if len(content_children) != 1:
        return None

    sd_items = _der_parse_children(content_children[0], 0x30)
    if len(sd_items) < 4:
        return None
    _der_nonneg_int(sd_items[0])  # CMSVersion
    if sd_items[1].tag != 0x31:  # digestAlgorithms SET
        return None
    if sd_items[-1].tag != 0x31:  # signerInfos SET
        return None
    if not _der_parse_children(sd_items[-1], 0x31):  # RFC 5652/3161 requires >= 1 SignerInfo
        return None
    # Optional [0] certificates and [1] crls between encapContentInfo and signerInfos
    optional_order = (0xA0, 0xA1)
    opt_idx = 0
    for mid in sd_items[3:-1]:
        while opt_idx < len(optional_order) and mid.tag != optional_order[opt_idx]:
            opt_idx += 1
        if opt_idx >= len(optional_order):
            return None
        opt_idx += 1

    eci_items = _der_parse_children(sd_items[2], 0x30)
    if len(eci_items) != 2:
        return None
    if eci_items[0].tag != 0x06 or eci_items[0].value != _OID_TST_INFO:
        return None
    econtent_children = _der_parse_children(eci_items[1], 0xA0)
    if len(econtent_children) != 1 or econtent_children[0].tag != 0x04:
        return None

    tst_info_tlv = _der_parse_exact(econtent_children[0].value)
    return _extract_from_tst_info(tst_info_tlv)


def _extract_from_timestamp_req(tlv: _DERTLV) -> Optional[str]:
    """Validate TimeStampReq ::= SEQUENCE { version(1), messageImprint, [reqPolicy], [nonce], [certReq], [extensions] }."""
    items = _der_parse_children(tlv, 0x30)
    if len(items) < 2:
        return None
    if _der_nonneg_int(items[0]) != 1:
        return None
    optional_tags = (0x06, 0x02, 0x01, 0xA0)
    opt_idx = 0
    for extra in items[2:]:
        while opt_idx < len(optional_tags) and extra.tag != optional_tags[opt_idx]:
            opt_idx += 1
        if opt_idx >= len(optional_tags):
            return None
        opt_idx += 1
    return _extract_from_message_imprint(items[1])


def compute_file_sha256(file_path: str) -> str:
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _der_length_encode(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    length_bytes = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(length_bytes)]) + length_bytes


def build_rfc3161_timestamp_req(digest: bytes, *, nonce: Optional[int] = None) -> bytes:
    """Build ASN.1 DER RFC 3161 TimeStampReq for a 32-byte SHA-256 digest (certReq=TRUE).

    Optional positive integer ``nonce`` is encoded as DER INTEGER for replay protection.
    """
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise ValueError("TimeStampReq hashedMessage must be a 32-byte SHA-256 digest")
    digest_bytes = bytes(digest)
    sha256_oid = bytes([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
    algo_id = bytes([0x30]) + _der_length_encode(len(sha256_oid) + 2) + sha256_oid + bytes([0x05, 0x00])
    hashed_msg = bytes([0x04]) + _der_length_encode(len(digest_bytes)) + digest_bytes
    msg_imprint_content = algo_id + hashed_msg
    msg_imprint = bytes([0x30]) + _der_length_encode(len(msg_imprint_content)) + msg_imprint_content
    version = bytes([0x02, 0x01, 0x01])
    nonce_der = b""
    if nonce is not None:
        if isinstance(nonce, bool) or not isinstance(nonce, int) or nonce <= 0:
            raise ValueError("TimeStampReq nonce must be a positive integer")
        nonce_raw = nonce.to_bytes((nonce.bit_length() + 8) // 8, "big")
        nonce_der = bytes([0x02]) + _der_length_encode(len(nonce_raw)) + nonce_raw
    cert_req = bytes([0x01, 0x01, 0xFF])
    tsq_content = version + msg_imprint + nonce_der + cert_req
    return bytes([0x30]) + _der_length_encode(len(tsq_content)) + tsq_content


def extract_rfc3161_sha256(tsr: bytes) -> Optional[str]:
    """Extract the 32-byte SHA-256 MessageImprint from a DER RFC 3161 structure.

    Parses ASN.1 DER fail-closed (no substring scanning) and supports:
      - TimeStampResp (status granted/grantedWithMods -> ContentInfo -> SignedData -> TSTInfo)
      - TimeStampToken / ContentInfo (id-signedData -> SignedData -> TSTInfo)
      - TSTInfo directly
      - TimeStampReq directly
    """
    if not isinstance(tsr, (bytes, bytearray)) or not tsr:
        return None
    raw = bytes(tsr)
    try:
        root = _der_parse_exact(raw)
        items = _der_parse_children(root, 0x30)
        if len(items) < 2:
            return None

        t0, t1 = items[0].tag, items[1].tag
        if t0 == 0x30 and t1 == 0x30 and len(items) == 2:
            # TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken ContentInfo }
            status_items = _der_parse_children(items[0], 0x30)
            if not status_items:
                return None
            pki_status = _der_nonneg_int(status_items[0])
            if pki_status not in (0, 1):
                return None
            return _extract_from_content_info(items[1])
        if t0 == 0x06 and t1 == 0xA0 and len(items) == 2:
            # ContentInfo (TimeStampToken)
            return _extract_from_content_info(root)
        if t0 == 0x02 and t1 == 0x06:
            # TSTInfo
            return _extract_from_tst_info(root)
        if t0 == 0x02 and t1 == 0x30:
            # TimeStampReq
            return _extract_from_timestamp_req(root)
        return None
    except _DERError:
        return None


def verify_rfc3161_digest(tsr: bytes, digest: bytes) -> Tuple[bool, str]:
    """Compare an RFC 3161 token's MessageImprint against a 32-byte SHA-256 digest.

    Byte-level imprint check only; does NOT verify the TSA X.509 signature.
    """
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        return False, "digest must be 32 bytes"
    found = extract_rfc3161_sha256(tsr)
    if found is None:
        return False, "MessageImprint SHA-256 not found in token"
    if found.lower() != bytes(digest).hex():
        return False, "MessageImprint does not match the digest"
    return True, "MessageImprint matches the digest. TSA signature was not checked."


def merkle_sha256(leaf: bytes, steps: Sequence[Tuple[str, bytes]]) -> bytes:
    """Fold a domain-separated SHA-256 Merkle path (RFC 6962 0x00 leaf / 0x01 node).

    Hashes the leaf payload with prefix ``0x00`` (``SHA256(0x00 || leaf)``) and
    each internal node with prefix ``0x01`` (``SHA256(0x01 || left || right)``)
    to prevent second-preimage confusion between leaf and internal nodes.
    Each step is ``('left' or 'right', sibling_bytes)``.
    """
    if not isinstance(leaf, (bytes, bytearray)):
        raise TypeError("leaf must be bytes")
    node = hashlib.sha256(MERKLE_LEAF_PREFIX + bytes(leaf)).digest()
    for side, sibling in steps:
        if not isinstance(sibling, (bytes, bytearray)):
            raise TypeError("sibling must be bytes")
        sib = bytes(sibling)
        if side == "left":
            node = hashlib.sha256(MERKLE_NODE_PREFIX + sib + node).digest()
        elif side == "right":
            node = hashlib.sha256(MERKLE_NODE_PREFIX + node + sib).digest()
        else:
            raise ValueError("merkle side must be 'left' or 'right'")
    return node


def _merkle_hash_leaf(leaf: bytes) -> bytes:
    if not isinstance(leaf, (bytes, bytearray)):
        raise TypeError("leaf must be bytes")
    return hashlib.sha256(MERKLE_LEAF_PREFIX + bytes(leaf)).digest()


def _merkle_hash_node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(MERKLE_NODE_PREFIX + left + right).digest()


def compute_merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Compute an RFC 6962 domain-separated SHA-256 Merkle root (``0x00`` leaf / ``0x01`` node).

    Promotes any unpaired odd node upward without duplication (no CVE-2012-2459 malleability).
    """
    if not leaves:
        raise ValueError("Cannot compute Merkle root over empty leaf sequence")
    level: List[bytes] = [_merkle_hash_leaf(leaf) for leaf in leaves]
    while len(level) > 1:
        next_level: List[bytes] = []
        idx = 0
        while idx < len(level):
            if idx + 1 < len(level):
                next_level.append(_merkle_hash_node(level[idx], level[idx + 1]))
            else:
                next_level.append(level[idx])
            idx += 2
        level = next_level
    return level[0]


def merkle_inclusion_proof(leaves: Sequence[bytes], index: int) -> List[Tuple[str, bytes]]:
    """Build an inclusion proof for ``leaves[index]`` verifiable via ``merkle_sha256(leaf, steps)``."""
    if not leaves:
        raise ValueError("Cannot build Merkle proof over empty leaf sequence")
    if isinstance(index, bool) or not isinstance(index, int) or not (0 <= index < len(leaves)):
        raise IndexError(f"Leaf index {index!r} out of range [0, {len(leaves)})")

    level: List[bytes] = [_merkle_hash_leaf(leaf) for leaf in leaves]
    pos = index
    steps: List[Tuple[str, bytes]] = []
    while len(level) > 1:
        next_level: List[bytes] = []
        idx = 0
        while idx < len(level):
            if idx + 1 < len(level):
                left = level[idx]
                right = level[idx + 1]
                if pos == idx:
                    steps.append(("right", right))
                    pos = len(next_level)
                elif pos == idx + 1:
                    steps.append(("left", left))
                    pos = len(next_level)
                next_level.append(_merkle_hash_node(left, right))
            else:
                if pos == idx:
                    pos = len(next_level)
                next_level.append(level[idx])
            idx += 2
        level = next_level
    return steps


def _normalize_hex64(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a 64-char hex string")
    s = value.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if not _HEX64_RE.match(s):
        raise ValueError(f"{label} must be a 64-char hex string")
    return s


def build_epoch_batch(
    *,
    chain_path: Optional[str] = None,
    bundle_paths: Sequence[str] = (),
    leaf_digests: Sequence[str] = (),
    epoch_label: str = "",
    require_signatures: bool = False,
    require_envelope_signature: bool = False,
    require_canonical_mass: bool = False,
    require_pqc: bool = False,
) -> Dict[str, Any]:
    """Batch flight-recorder chain steps, signed bundles, and/or raw SHA-256 digests into one Merkle epoch.

    If ``chain_path`` is supplied, verifies the entire flight-recorder chain fail-closed via
    ``verify_chain_jsonl`` before extracting step ``rolling_hash`` leaves.
    If ``bundle_paths`` are supplied, verifies each bundle fail-closed via ``verify_bundle_dict``
    and includes its canonical Layer-1 ``compute_bundle_digest``.
    """
    entries: List[Tuple[str, str]] = []

    if chain_path:
        from .veritas_iteration_loop import load_chain_jsonl, verify_chain_jsonl

        ok, _count, msg = verify_chain_jsonl(
            chain_path,
            require_signatures=bool(require_signatures or require_envelope_signature),
        )
        if not ok:
            raise ValueError(f"Flight-recorder chain verification failed: {msg}")
        steps = load_chain_jsonl(chain_path)
        chain_name = os.path.basename(chain_path)
        for step in steps:
            entries.append((f"chain:{chain_name}#step-{step.index}", _normalize_hex64(step.rolling_hash, "rolling_hash")))

    if bundle_paths:
        from .veritas_ai_bundle import compute_bundle_digest
        from .veritas_ai_verify import verify_bundle_dict

        for bp in bundle_paths:
            bundle_doc = strict_json_load_file(bp)
            b_errs, _ = verify_bundle_dict(
                bundle_doc,
                require_signature=bool(require_signatures),
                require_envelope_signature=bool(require_envelope_signature),
                require_canonical_mass=bool(require_canonical_mass),
                require_pqc=bool(require_pqc),
            )
            if b_errs:
                raise ValueError(f"Bundle verification failed ({bp}): {'; '.join(b_errs)}")
            b_digest = compute_bundle_digest(bundle_doc)
            entries.append((f"bundle:{os.path.basename(bp)}", _normalize_hex64(b_digest, "bundle_digest")))

    for idx, raw_digest in enumerate(leaf_digests or ()):
        entries.append((f"digest:{idx}", _normalize_hex64(raw_digest, f"leaf_digests[{idx}]")))

    if not entries:
        raise ValueError("Cannot build epoch batch with zero leaves (provide --chain, --bundle, or --digest)")

    leaf_bytes_list = [bytes.fromhex(h) for _, h in entries]
    root_bytes = compute_merkle_root(leaf_bytes_list)
    root_hex = root_bytes.hex()
    opr_hex = build_epoch_op_return_script(root_bytes, dual_combiner=False).hex()

    leaves_out: List[Dict[str, Any]] = []
    for idx, (source_id, leaf_hex) in enumerate(entries):
        proof_steps = merkle_inclusion_proof(leaf_bytes_list, idx)
        leaves_out.append({
            "index": idx,
            "source": source_id,
            "leaf_sha256": leaf_hex,
            "proof": [
                {"side": side, "sibling_sha256": sib.hex()}
                for side, sib in proof_steps
            ],
        })

    return {
        "schema": EPOCH_BATCH_SCHEMA,
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "epoch_label": str(epoch_label or ""),
        "merkle_spec": EPOCH_MERKLE_SPEC,
        "leaf_count": len(leaves_out),
        "merkle_root_sha256": root_hex,
        "ots_target_digest_sha256": root_hex,
        "sovereign_op_return_hex": opr_hex,
        "leaves": leaves_out,
    }


def verify_epoch_batch(
    batch_doc: Any,
    *,
    expected_leaf_sha256: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    """Fail-closed verification of a ``veritas_epoch_batch_v1`` document."""
    errs: List[str] = []
    if not isinstance(batch_doc, dict):
        return False, ["epoch batch is not a JSON object"]
    if batch_doc.get("schema") != EPOCH_BATCH_SCHEMA:
        errs.append(f"schema != {EPOCH_BATCH_SCHEMA!r}")
    if batch_doc.get("merkle_spec") != EPOCH_MERKLE_SPEC:
        errs.append(f"merkle_spec != {EPOCH_MERKLE_SPEC!r}")

    raw_root = batch_doc.get("merkle_root_sha256")
    if not isinstance(raw_root, str) or not _HEX64_RE.match(raw_root.strip()):
        errs.append("merkle_root_sha256 is missing or not a valid 64-hex digest")
        return False, errs
    root_hex = raw_root.strip().lower()
    root_bytes = bytes.fromhex(root_hex)

    ots_target = batch_doc.get("ots_target_digest_sha256")
    if not isinstance(ots_target, str) or not _HEX64_RE.match(ots_target.strip()):
        errs.append("ots_target_digest_sha256 is missing or not a valid 64-hex digest")
    elif ots_target.strip().lower() != root_hex:
        errs.append("ots_target_digest_sha256 != merkle_root_sha256")

    opr_hex = batch_doc.get("sovereign_op_return_hex")
    if not isinstance(opr_hex, str) or not opr_hex.strip():
        errs.append("sovereign_op_return_hex is missing")
    else:
        try:
            parsed_opr = parse_epoch_op_return_hex(opr_hex)
            if parsed_opr["dual_combiner"] or parsed_opr["flags"] != EPOCH_FLAG_SHA256_MERKLE:
                errs.append("sovereign_op_return_hex must use sha256_merkle flag (0x01)")
            if parsed_opr["merkle_root_sha256"] != root_hex:
                errs.append("sovereign_op_return_hex root != merkle_root_sha256")
        except ValueError as exc:
            errs.append(f"sovereign_op_return_hex invalid: {exc}")

    leaves = batch_doc.get("leaves")
    if not isinstance(leaves, list) or not leaves:
        errs.append("leaves must be a non-empty list")
        return False, errs

    leaf_count = batch_doc.get("leaf_count")
    if isinstance(leaf_count, bool) or not isinstance(leaf_count, int) or leaf_count != len(leaves):
        errs.append(f"leaf_count ({leaf_count!r}) does not match len(leaves) ({len(leaves)})")

    leaf_bytes_all: List[bytes] = []
    seen_leaves: set[str] = set()
    for idx, item in enumerate(leaves):
        if not isinstance(item, dict):
            errs.append(f"leaves[{idx}] is not a JSON object")
            continue
        item_idx = item.get("index")
        if isinstance(item_idx, bool) or not isinstance(item_idx, int) or item_idx != idx:
            errs.append(f"leaves[{idx}].index ({item_idx!r}) != {idx}")

        raw_leaf = item.get("leaf_sha256")
        if not isinstance(raw_leaf, str) or not _HEX64_RE.match(raw_leaf.strip()):
            errs.append(f"leaves[{idx}].leaf_sha256 is not a valid 64-hex digest")
            continue
        leaf_hex = raw_leaf.strip().lower()
        leaf_bytes = bytes.fromhex(leaf_hex)
        leaf_bytes_all.append(leaf_bytes)
        seen_leaves.add(leaf_hex)

        raw_proof = item.get("proof")
        if not isinstance(raw_proof, list):
            errs.append(f"leaves[{idx}].proof must be a list")
            continue
        if len(raw_proof) > 64:
            errs.append(f"leaves[{idx}].proof exceeds maximum depth 64 ({len(raw_proof)})")
            continue

        steps: List[Tuple[str, bytes]] = []
        proof_valid_shape = True
        for s_idx, step_obj in enumerate(raw_proof):
            if not isinstance(step_obj, dict):
                errs.append(f"leaves[{idx}].proof[{s_idx}] is not a JSON object")
                proof_valid_shape = False
                break
            side = step_obj.get("side")
            sib_hex = step_obj.get("sibling_sha256")
            if side not in ("left", "right") or not isinstance(sib_hex, str) or not _HEX64_RE.match(sib_hex.strip()):
                errs.append(f"leaves[{idx}].proof[{s_idx}] has invalid side or sibling_sha256")
                proof_valid_shape = False
                break
            steps.append((side, bytes.fromhex(sib_hex.strip())))

        if proof_valid_shape:
            computed = merkle_sha256(leaf_bytes, steps)
            if computed != root_bytes:
                errs.append(
                    f"leaves[{idx}] Merkle proof failed: folded={computed.hex()[:16]}... != root={root_hex[:16]}..."
                )

    if len(leaf_bytes_all) == len(leaves) and leaf_bytes_all:
        recomputed_root = compute_merkle_root(leaf_bytes_all)
        if recomputed_root != root_bytes:
            errs.append(
                f"full-tree root mismatch: recomputed={recomputed_root.hex()[:16]}... != claimed={root_hex[:16]}..."
            )

    if expected_leaf_sha256 is not None:
        try:
            exp_hex = _normalize_hex64(expected_leaf_sha256, "expected_leaf_sha256")
        except ValueError as exc:
            errs.append(str(exc))
        else:
            if exp_hex not in seen_leaves:
                errs.append(f"expected_leaf_sha256 {exp_hex} not found in epoch batch")

    return (len(errs) == 0), errs


@dataclass(frozen=True)
class _BlockHeader:
    """Immutable per-attestation Bitcoin block header bound to a specific height."""

    height: int
    hashMerkleRoot: bytes
    nTime: int


def _coerce_block_header(expected_height: int, raw_hdr: Any) -> _BlockHeader:
    """Validate and wrap a caller-supplied block header for an exact Bitcoin height."""
    if raw_hdr is None:
        raise ValueError(f"missing block header for Bitcoin height {expected_height}")

    if isinstance(raw_hdr, (tuple, list)) and len(raw_hdr) == 2:
        root_raw, time_raw = raw_hdr
        hdr_height = expected_height
    elif isinstance(raw_hdr, Mapping):
        root_raw = raw_hdr.get("hashMerkleRoot", raw_hdr.get("merkle_root"))
        time_raw = raw_hdr.get("nTime", raw_hdr.get("time"))
        hdr_height = raw_hdr.get("height", expected_height)
    else:
        root_raw = getattr(raw_hdr, "hashMerkleRoot", None)
        time_raw = getattr(raw_hdr, "nTime", None)
        hdr_height = getattr(raw_hdr, "height", expected_height)

    if isinstance(hdr_height, bool) or not isinstance(hdr_height, int) or hdr_height != expected_height:
        raise ValueError(
            f"block header height {hdr_height!r} does not match attestation height {expected_height}"
        )
    if not isinstance(root_raw, (bytes, bytearray)) or len(root_raw) != 32:
        raise ValueError(f"block header merkle root at height {expected_height} must be 32 bytes")
    if isinstance(time_raw, bool) or not isinstance(time_raw, int):
        raise ValueError(f"block header time at height {expected_height} must be an integer")

    return _BlockHeader(
        height=expected_height,
        hashMerkleRoot=bytes(root_raw),
        nTime=time_raw,
    )


def verify_ots_file(
    ots_path: str,
    file_path: str,
    header_merkle_root: Optional[bytes] = None,
    header_time: Optional[int] = None,
    header_height: Optional[int] = None,
    block_headers: Optional[Mapping[int, Any]] = None,
    block_header_fn: Optional[Callable[[int], Any]] = None,
) -> Tuple[bool, str]:
    """Fail closed on an OpenTimestamps detached proof (offline, zero network calls).

    Pending calendar attestations are rejected. Each Bitcoin block header
    attestation is verified independently against its own height-bound block
    header supplied via ``block_header_fn(height)``, ``block_headers[height]``,
    or a single ``(header_merkle_root, header_time[, header_height])`` when all
    Bitcoin attestations target a single block height.
    """
    if not os.path.isfile(ots_path) or not os.path.isfile(file_path):
        return False, "OTS proof or file is missing"
    try:
        import opentimestamps
        from opentimestamps.core.notary import BitcoinBlockHeaderAttestation, PendingAttestation
        from opentimestamps.core.op import OpSHA256
        from opentimestamps.core.timestamp import DetachedTimestampFile
    except ImportError:
        return False, "opentimestamps is not installed; proof was not accepted"

    try:
        with open(ots_path, "rb") as handle:
            ctx = opentimestamps.core.serialize.StreamDeserializationContext(handle)
            detached = DetachedTimestampFile.deserialize(ctx)
        with open(file_path, "rb") as handle:
            expected = DetachedTimestampFile.from_fd(OpSHA256(), handle)
        if detached.file_hash_op != expected.file_hash_op or detached.file_digest != expected.file_digest:
            return False, "OTS file digest does not match"

        bitcoin: List[Tuple[bytes, Any]] = []
        pending = 0
        for msg, att in detached.timestamp.all_attestations():
            if isinstance(att, BitcoinBlockHeaderAttestation):
                bitcoin.append((msg, att))
            elif isinstance(att, PendingAttestation):
                pending += 1
        if not bitcoin:
            if pending:
                return False, "OTS proof is pending a calendar; it is not a confirmed Bitcoin anchor"
            return False, "OTS proof has no Bitcoin attestation"

        distinct_heights = sorted({int(att.height) for _, att in bitcoin})
        using_per_height = block_header_fn is not None or block_headers is not None

        if not using_per_height:
            if header_merkle_root is None or header_time is None:
                return False, (
                    "OTS Bitcoin attestation requires block_header_fn, block_headers, "
                    "or header_merkle_root and header_time"
                )
            if not isinstance(header_merkle_root, (bytes, bytearray)) or len(header_merkle_root) != 32:
                return False, "header_merkle_root must be 32 bytes"
            if isinstance(header_time, bool) or not isinstance(header_time, int):
                return False, "header_time must be an integer"
            if len(distinct_heights) > 1:
                return False, (
                    f"OTS proof has multiple distinct Bitcoin heights {distinct_heights}; "
                    "supply block_header_fn or block_headers keyed by height"
                )
            if header_height is not None:
                if isinstance(header_height, bool) or not isinstance(header_height, int):
                    return False, "header_height must be an integer"
                if distinct_heights[0] != header_height:
                    return False, (
                        f"OTS Bitcoin attestation height {distinct_heights[0]} does not match "
                        f"supplied header_height {header_height}"
                    )

        checked: List[int] = []
        for msg, att in bitcoin:
            att_height = att.height
            if isinstance(att_height, bool) or not isinstance(att_height, int) or att_height < 0:
                return False, f"invalid Bitcoin attestation height: {att_height!r}"

            if block_header_fn is not None:
                hdr = _coerce_block_header(att_height, block_header_fn(att_height))
            elif block_headers is not None:
                if att_height not in block_headers:
                    return False, f"missing block header for Bitcoin height {att_height}"
                hdr = _coerce_block_header(att_height, block_headers[att_height])
            else:
                hdr = _BlockHeader(
                    height=att_height,
                    hashMerkleRoot=bytes(header_merkle_root),
                    nTime=header_time,
                )

            att.verify_against_blockheader(msg, hdr)
            checked.append(att_height)
        return True, f"OTS Bitcoin attestation matched supplied header at {checked}"
    except Exception as exc:
        return False, f"OTS verification failed: {exc}"
