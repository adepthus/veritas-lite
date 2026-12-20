# -*- coding: utf-8 -*-
"""Verifiable Streaming (`VERITAS-STREAM-V1`) & Corrupt-Curator `EQUIVOCATION_PROOF`.

License: Apache-2.0 (see LICENSE and NOTICE).

Provides chunked append-only dual-hash streams (`SHA-256 + BLAKE2b-256`),
incremental RFC 6962 Merkle inclusion/consistency proofs, amortized epoch
checkpoints (BIP-340 `v1` and hybrid BIP-340 + FIPS 205 `v2`), explicit EOS
truncation detection, Time-Sandwich + cross-witnessing hooks, and deterministic
self-verifiable equivocation proofs. Zero network calls.

Epistemic boundary:
  Proves stream continuity, chunk ordering, EOS completeness, and curator
  non-equivocation ONLY — never semantic truth (`dM_verifiability / dM_irreversibility = 0`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ._json_strict import strict_json_load_file
from ._stream_merkle import (
    compute_merkle_root,
    merkle_consistency_proof,
    merkle_inclusion_proof,
    verify_merkle_consistency_proof,
    verify_merkle_inclusion_proof,
)
from .crypto_core import sign_schnorr, verify_schnorr, xonly_pubkey_from_privkey

STREAM_SCHEMA = "veritas_stream_v1"
STREAM_CHECKPOINT_SCHEMA = "veritas_stream_checkpoint_v1"
EQUIVOCATION_PROOF_SCHEMA = "veritas_equivocation_proof_v1"

STREAM_CHUNK_DOMAIN = "veritas/stream-chunk/v1"
STREAM_CHECKPOINT_SCHEME_V1 = "veritas/stream-checkpoint/v1"
STREAM_CHECKPOINT_SCHEME_V2 = "veritas/stream-checkpoint/v2"
GENESIS_CHUNK_HASH = "0" * 64

ERR_TRUNCATED_STREAM = "TRUNCATED_STREAM"
ERR_EQUIVOCATION_SAME_SEQ = "EQUIVOCATION_SAME_SEQ"
ERR_EQUIVOCATION_POST_EOS = "EQUIVOCATION_POST_EOS"
ERR_EQUIVOCATION_INCONSISTENT_HISTORY = "EQUIVOCATION_INCONSISTENT_HISTORY"

STREAM_EPISTEMIC_NOTICE = (
    "STREAM CONTINUITY ONLY: VERITAS-STREAM-V1 proves chunk ordering, EOS completeness, "
    "and curator non-equivocation only — never semantic truth (dM_verifiability / dM_irreversibility = 0)."
)

_LOWER_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_LOWER_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
MAX_CONSISTENCY_PROOF_LEN = 128
MAX_STREAM_CHECKPOINTS = 10_000


class StreamError(ValueError):
    """Raised on malformed or fail-closed VERITAS-STREAM-V1 operations."""


def _is_lower_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_LOWER_HEX64_RE.fullmatch(val))


def _is_lower_hex128(val: Any) -> bool:
    return isinstance(val, str) and bool(_LOWER_HEX128_RE.fullmatch(val))


def _has_ctrl(val: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)


def _validate_nonempty_str(val: Any, label: str) -> str:
    if not isinstance(val, str) or not val or val != val.strip() or _has_ctrl(val):
        raise StreamError(f"{label} must be a non-empty trimmed string without control characters")
    return val


def _normalize_witness_roots(witness_roots: Optional[Mapping[str, str]]) -> Dict[str, str]:
    if witness_roots is None:
        return {}
    if not isinstance(witness_roots, Mapping):
        raise StreamError("witness_roots must be a mapping of stream_id -> 64-char lowercase hex root")
    out: Dict[str, str] = {}
    for k in sorted(witness_roots.keys()):
        key_s = _validate_nonempty_str(k, "witness_roots key")
        val_s = witness_roots[k]
        if not _is_lower_hex64(val_s):
            raise StreamError(f"witness_roots[{key_s!r}] must be 64 lowercase hex characters")
        out[key_s] = val_s
    return out


def _validate_anchor_before_ots(val: Any) -> Any:
    if val is None:
        return None
    if isinstance(val, str):
        return _validate_nonempty_str(val, "anchor_before_ots")
    if isinstance(val, dict) and val:
        return val
    raise StreamError("anchor_before_ots must be None, non-empty string, or non-empty JSON object")


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")


def compute_chunk_hash(
    *,
    stream_id: str,
    seq: int,
    prev_chunk_hash: str,
    chunk_sha256: str,
    chunk_blake2b: str,
    witness_roots: Optional[Mapping[str, str]] = None,
) -> str:
    """Compute domain-separated `veritas/stream-chunk/v1` SHA-256 commitment."""
    sid = _validate_nonempty_str(stream_id, "stream_id")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise StreamError("seq must be a non-negative integer")
    for label, hval in (
        ("prev_chunk_hash", prev_chunk_hash),
        ("chunk_sha256", chunk_sha256),
        ("chunk_blake2b", chunk_blake2b),
    ):
        if not _is_lower_hex64(hval):
            raise StreamError(f"{label} must be 64 lowercase hex characters")
    wr = _normalize_witness_roots(witness_roots)
    body = _canonical_json({
        "stream_id": sid,
        "seq": seq,
        "prev_chunk_hash": prev_chunk_hash,
        "chunk_sha256": chunk_sha256,
        "chunk_blake2b": chunk_blake2b,
        "witness_roots": wr,
    })
    return hashlib.sha256(f"{STREAM_CHUNK_DOMAIN}\n".encode("utf-8") + body).hexdigest()


def _checkpoint_core_payload(cp: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "schema": STREAM_CHECKPOINT_SCHEMA,
        "stream_id": cp.get("stream_id"),
        "seq": cp.get("seq"),
        "tree_size": cp.get("tree_size"),
        "tree_root": cp.get("tree_root"),
        "last_chunk_hash": cp.get("last_chunk_hash"),
        "is_eos": bool(cp.get("is_eos")),
        "anchor_after_block_hash": cp.get("anchor_after_block_hash"),
        "anchor_before_ots": cp.get("anchor_before_ots"),
        "witness_roots": cp.get("witness_roots") if cp.get("witness_roots") is not None else {},
        "pubkey": cp.get("pubkey"),
        "pqc_alg": cp.get("pqc_alg"),
        "pqc_pubkey": cp.get("pqc_pubkey"),
    }


def canonical_checkpoint_bytes_v1(cp: Mapping[str, Any]) -> bytes:
    """Domain-separated canonical checkpoint preimage for `veritas/stream-checkpoint/v1`."""
    return f"{STREAM_CHECKPOINT_SCHEME_V1}\n".encode("utf-8") + _canonical_json(_checkpoint_core_payload(cp))


def canonical_checkpoint_bytes_v2(cp: Mapping[str, Any]) -> bytes:
    """Fixed-length 58-byte domain preimage signed in hybrid `veritas/stream-checkpoint/v2`."""
    digest = hashlib.sha256(_canonical_json(_checkpoint_core_payload(cp))).digest()
    return STREAM_CHECKPOINT_SCHEME_V2.encode("ascii") + digest


class VeritasStream:
    """Chunked verifiable append-only stream with RFC 6962 proofs and amortized checkpoints."""

    def __init__(
        self,
        stream_id: str,
        *,
        privkey: bytes,
        pqc_privkey: Optional[bytes] = None,
        pqc_pubkey: Optional[str] = None,
        checkpoint_interval: int = 16,
        anchor_after_block_hash: Optional[str] = None,
    ) -> None:
        self.stream_id = _validate_nonempty_str(stream_id, "stream_id")
        if isinstance(checkpoint_interval, bool) or not isinstance(checkpoint_interval, int) or checkpoint_interval < 1:
            raise StreamError("checkpoint_interval must be an integer >= 1")
        if anchor_after_block_hash is not None and not _is_lower_hex64(anchor_after_block_hash):
            raise StreamError("anchor_after_block_hash must be 64 lowercase hex characters")

        self._privkey = bytes(privkey)
        self.pubkey = xonly_pubkey_from_privkey(self._privkey).hex()
        self._pqc_privkey: Optional[bytes] = None
        self.pqc_alg: Optional[str] = None
        self.pqc_pubkey: Optional[str] = None

        if pqc_privkey is not None:
            from .pqc_core import PQC_ALG_SLH_DSA_SHA2_128S, PQC_PRIVKEY_BYTES, validate_pqc_pubkey_hex

            sk_pqc = bytes(pqc_privkey)
            if len(sk_pqc) != PQC_PRIVKEY_BYTES:
                raise StreamError(f"pqc_privkey must be {PQC_PRIVKEY_BYTES} bytes")
            derived_pub = sk_pqc[32:].hex()
            chosen_pub = pqc_pubkey if pqc_pubkey is not None else derived_pub
            _, err = validate_pqc_pubkey_hex(chosen_pub)
            if err or chosen_pub != derived_pub:
                raise StreamError(f"Invalid or mismatched pqc_pubkey: {err or 'mismatch'}")
            self._pqc_privkey = sk_pqc
            self.pqc_alg = PQC_ALG_SLH_DSA_SHA2_128S
            self.pqc_pubkey = chosen_pub

        self.checkpoint_interval = checkpoint_interval
        self.default_anchor_after = anchor_after_block_hash
        self.chunks: List[Dict[str, Any]] = []
        self._leaves: List[bytes] = []
        self.checkpoints: List[Dict[str, Any]] = []
        self._closed = False

    def append(
        self,
        payload: bytes,
        *,
        witness_roots: Optional[Mapping[str, str]] = None,
        force_checkpoint: bool = False,
    ) -> Dict[str, Any]:
        """Append one chunk to the stream; fails closed after EOS."""
        if self._closed:
            raise StreamError(f"{ERR_EQUIVOCATION_POST_EOS}: cannot append after EOS checkpoint")
        if not isinstance(payload, (bytes, bytearray, memoryview)):
            raise TypeError("payload must be bytes")
        raw = bytes(payload)
        seq = len(self.chunks)
        prev_hash = self.chunks[-1]["chunk_hash"] if self.chunks else GENESIS_CHUNK_HASH
        c_sha = hashlib.sha256(raw).hexdigest()
        c_b2b = hashlib.blake2b(raw, digest_size=32).hexdigest()
        wr = _normalize_witness_roots(witness_roots)
        chunk_hash = compute_chunk_hash(
            stream_id=self.stream_id,
            seq=seq,
            prev_chunk_hash=prev_hash,
            chunk_sha256=c_sha,
            chunk_blake2b=c_b2b,
            witness_roots=wr,
        )
        entry: Dict[str, Any] = {
            "seq": seq,
            "prev_chunk_hash": prev_hash,
            "chunk_sha256": c_sha,
            "chunk_blake2b": c_b2b,
            "witness_roots": wr,
            "chunk_hash": chunk_hash,
        }
        self.chunks.append(entry)
        self._leaves.append(bytes.fromhex(chunk_hash))

        if force_checkpoint or ((seq + 1) % self.checkpoint_interval == 0):
            self.checkpoint(is_eos=False)
        return dict(entry)

    def checkpoint(
        self,
        *,
        is_eos: bool = False,
        anchor_after_block_hash: Optional[str] = None,
        anchor_before_ots: Any = None,
        witness_roots: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """Sign an amortized checkpoint (v1 BIP-340 or v2 hybrid PQC) over the current prefix."""
        if self._closed:
            raise StreamError(f"{ERR_EQUIVOCATION_POST_EOS}: cannot sign checkpoint after EOS")
        if not self.chunks:
            raise StreamError("Cannot create checkpoint on an empty stream")

        eff_after = anchor_after_block_hash if anchor_after_block_hash is not None else self.default_anchor_after
        if eff_after is not None and not _is_lower_hex64(eff_after):
            raise StreamError("anchor_after_block_hash must be 64 lowercase hex characters")
        eff_before = _validate_anchor_before_ots(anchor_before_ots)
        wr = _normalize_witness_roots(witness_roots)

        seq = len(self.chunks) - 1
        if self.checkpoints and self.checkpoints[-1]["seq"] == seq:
            if not is_eos:
                raise StreamError(f"Non-EOS checkpoint already signed at seq={seq}")

        tree_size = len(self._leaves)
        root_hex = compute_merkle_root(self._leaves).hex()
        last_chunk_hash = self.chunks[-1]["chunk_hash"]

        cp: Dict[str, Any] = {
            "schema": STREAM_CHECKPOINT_SCHEMA,
            "stream_id": self.stream_id,
            "seq": seq,
            "tree_size": tree_size,
            "tree_root": root_hex,
            "last_chunk_hash": last_chunk_hash,
            "is_eos": bool(is_eos),
            "anchor_after_block_hash": eff_after,
            "anchor_before_ots": eff_before,
            "witness_roots": wr,
            "pubkey": self.pubkey,
            "pqc_alg": self.pqc_alg,
            "pqc_pubkey": self.pqc_pubkey,
        }

        if self._pqc_privkey is not None:
            from .pqc_core import encode_pqc_sig_b64, sign_slh_dsa

            msg_v2 = canonical_checkpoint_bytes_v2(cp)
            cp["scheme"] = STREAM_CHECKPOINT_SCHEME_V2
            cp["schnorr_hex"] = sign_schnorr(self._privkey, msg_v2).hex()
            cp["pqc_sig"] = encode_pqc_sig_b64(sign_slh_dsa(self._pqc_privkey, msg_v2))
        else:
            msg_v1 = canonical_checkpoint_bytes_v1(cp)
            cp["scheme"] = STREAM_CHECKPOINT_SCHEME_V1
            cp["schnorr_hex"] = sign_schnorr(self._privkey, msg_v1).hex()

        if self.checkpoints and self.checkpoints[-1]["seq"] == seq and is_eos:
            self.checkpoints[-1] = cp
        else:
            self.checkpoints.append(cp)
        if is_eos:
            self._closed = True
        return dict(cp)

    def close(
        self,
        *,
        anchor_after_block_hash: Optional[str] = None,
        anchor_before_ots: Any = None,
        witness_roots: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """Sign the terminal EOS checkpoint (`is_eos=True`) and lock the stream."""
        return self.checkpoint(
            is_eos=True,
            anchor_after_block_hash=anchor_after_block_hash,
            anchor_before_ots=anchor_before_ots,
            witness_roots=witness_roots,
        )

    def inclusion_proof(self, seq: int, *, checkpoint_seq: Optional[int] = None) -> Dict[str, Any]:
        """Return an RFC 6962 inclusion proof for chunk `seq` against a tree prefix."""
        if not self._leaves:
            raise StreamError("Stream has no chunks")
        target_seq = (len(self.chunks) - 1) if checkpoint_seq is None else checkpoint_seq
        if isinstance(seq, bool) or not isinstance(seq, int) or not (0 <= seq <= target_seq < len(self._leaves)):
            raise StreamError(f"Invalid seq={seq!r} for target checkpoint_seq={target_seq!r}")
        subleaves = self._leaves[: target_seq + 1]
        steps = merkle_inclusion_proof(subleaves, seq)
        return {
            "seq": seq,
            "tree_size": len(subleaves),
            "tree_root": compute_merkle_root(subleaves).hex(),
            "leaf_hash": self._leaves[seq].hex(),
            "steps": [[side, sib.hex()] for side, sib in steps],
        }

    def consistency_proof(self, first_seq: int, second_seq: int) -> Dict[str, Any]:
        """Return an RFC 6962 consistency proof proving `0..first_seq` prefixes `0..second_seq`."""
        if any(isinstance(x, bool) or not isinstance(x, int) for x in (first_seq, second_seq)):
            raise StreamError("Sequence indices must be integers")
        if not (0 <= first_seq <= second_seq < len(self._leaves)):
            raise StreamError(f"Invalid consistency range [{first_seq}, {second_seq}]")
        m, n = first_seq + 1, second_seq + 1
        nodes = merkle_consistency_proof(self._leaves, m, n)
        return {
            "first_size": m,
            "second_size": n,
            "first_root": compute_merkle_root(self._leaves[:m]).hex(),
            "second_root": compute_merkle_root(self._leaves[:n]).hex(),
            "proof": [node.hex() for node in nodes],
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema": STREAM_SCHEMA,
            "stream_id": self.stream_id,
            "notice": STREAM_EPISTEMIC_NOTICE,
            "chunks": [dict(c) for c in self.chunks],
            "checkpoints": [dict(cp) for cp in self.checkpoints],
        }


def verify_checkpoint(cp: Any, *, require_pqc: bool = False) -> Tuple[bool, List[str]]:
    """Fail-closed verification of a single `veritas_stream_checkpoint_v1` object."""
    errs: List[str] = []
    if not isinstance(cp, Mapping):
        return False, ["checkpoint must be a JSON object"]
    if cp.get("schema") != STREAM_CHECKPOINT_SCHEMA:
        errs.append(f"checkpoint schema != {STREAM_CHECKPOINT_SCHEMA}")
    try:
        _validate_nonempty_str(cp.get("stream_id"), "stream_id")
    except StreamError as exc:
        errs.append(str(exc))

    seq = cp.get("seq")
    tree_size = cp.get("tree_size")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        errs.append("checkpoint.seq must be an integer >= 0")
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size != (seq + 1 if isinstance(seq, int) else -1):
        errs.append("checkpoint.tree_size must equal seq + 1")

    for label in ("tree_root", "last_chunk_hash", "pubkey"):
        if not _is_lower_hex64(cp.get(label)):
            errs.append(f"checkpoint.{label} must be 64 lowercase hex characters")
    if not _is_lower_hex128(cp.get("schnorr_hex")):
        errs.append("checkpoint.schnorr_hex must be 128 lowercase hex characters")
    if not isinstance(cp.get("is_eos"), bool):
        errs.append("checkpoint.is_eos must be a boolean")

    after_h = cp.get("anchor_after_block_hash")
    if after_h is not None and not _is_lower_hex64(after_h):
        errs.append("checkpoint.anchor_after_block_hash must be 64 lowercase hex or null")
    try:
        _validate_anchor_before_ots(cp.get("anchor_before_ots"))
        _normalize_witness_roots(cp.get("witness_roots"))
    except StreamError as exc:
        errs.append(f"checkpoint metadata invalid: {exc}")

    if errs:
        return False, errs

    scheme = str(cp.get("scheme") or "").strip()
    if scheme == STREAM_CHECKPOINT_SCHEME_V1:
        from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

        if require_pqc:
            return False, [
                f"{PQC_REQUIRED_DOWNGRADE_REJECTED}: {STREAM_CHECKPOINT_SCHEME_V1} rejected under require_pqc=True"
            ]
        for pqc_field in ("pqc_alg", "pqc_pubkey", "pqc_sig"):
            if cp.get(pqc_field) is not None:
                return False, [f"v1 checkpoint must not contain PQC field {pqc_field!r}"]
        try:
            msg = canonical_checkpoint_bytes_v1(cp)
            ok_sig = verify_schnorr(bytes.fromhex(cp["pubkey"]), msg, bytes.fromhex(cp["schnorr_hex"]))
        except (ValueError, TypeError) as exc:
            return False, [f"checkpoint BIP-340 verify error: {exc}"]
        return (True, []) if ok_sig else (False, ["checkpoint BIP-340 Schnorr signature INVALID"])

    if scheme == STREAM_CHECKPOINT_SCHEME_V2:
        from .pqc_core import (
            PQC_BACKEND_UNAVAILABLE,
            get_pqc_backend,
            validate_pqc_alg,
            validate_pqc_pubkey_hex,
            validate_pqc_sig_b64,
        )

        alg_err = validate_pqc_alg(cp.get("pqc_alg"))
        pqc_pk_b, pk_err = validate_pqc_pubkey_hex(cp.get("pqc_pubkey"))
        pqc_sig_b, sig_err = validate_pqc_sig_b64(cp.get("pqc_sig"))
        for sub_err in (alg_err, pk_err, sig_err):
            if sub_err:
                errs.append(f"checkpoint PQC field invalid: {sub_err}")
        if errs or pqc_pk_b is None or pqc_sig_b is None:
            return False, errs

        backend = get_pqc_backend()
        if backend is None:
            return False, [f"{PQC_BACKEND_UNAVAILABLE}: cannot verify {STREAM_CHECKPOINT_SCHEME_V2}"]

        try:
            msg_v2 = canonical_checkpoint_bytes_v2(cp)
        except (ValueError, TypeError) as exc:
            return False, [f"checkpoint canonicalization error: {exc}"]
        try:
            ok_bip = verify_schnorr(bytes.fromhex(cp["pubkey"]), msg_v2, bytes.fromhex(cp["schnorr_hex"]))
        except (ValueError, TypeError) as exc:
            errs.append(f"checkpoint BIP-340 verify error: {exc}")
            ok_bip = False
        else:
            if not ok_bip:
                errs.append("checkpoint BIP-340 Schnorr signature INVALID")
        try:
            ok_pqc = backend.verify(pqc_pk_b, msg_v2, pqc_sig_b)
        except (ValueError, TypeError) as exc:
            errs.append(f"checkpoint SLH-DSA-SHA2-128s verify error: {exc}")
        else:
            if not ok_pqc:
                errs.append("checkpoint SLH-DSA-SHA2-128s signature INVALID")
        return (len(errs) == 0), errs

    return False, [f"checkpoint.scheme unsupported: {scheme!r}"]


def verify_stream(
    stream_doc: Any,
    *,
    payloads: Optional[Sequence[bytes]] = None,
    require_eos: bool = True,
    require_pqc: bool = False,
    expected_pubkey: Optional[str] = None,
    expected_pqc_pubkey: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    """Fail-closed verification of chunk continuity, RFC 6962 roots, signatures, and EOS completeness."""
    errs: List[str] = []
    if not isinstance(stream_doc, Mapping):
        return False, ["stream document must be a JSON object"]
    if stream_doc.get("schema") != STREAM_SCHEMA:
        errs.append(f"stream schema != {STREAM_SCHEMA}")
    try:
        stream_id = _validate_nonempty_str(stream_doc.get("stream_id"), "stream_id")
    except StreamError as exc:
        return False, [str(exc)]

    chunks = stream_doc.get("chunks")
    checkpoints = stream_doc.get("checkpoints")
    if not isinstance(chunks, list) or not chunks:
        return False, ["stream.chunks must be a non-empty list"]
    if not isinstance(checkpoints, list) or not checkpoints:
        return False, ["stream.checkpoints must be a non-empty list"]
    if len(checkpoints) > MAX_STREAM_CHECKPOINTS:
        return False, [f"stream.checkpoints exceeds maximum cardinality ({MAX_STREAM_CHECKPOINTS})"]
    if payloads is not None and len(payloads) != len(chunks):
        errs.append(f"payload count mismatch: expected {len(chunks)}, got {len(payloads)}")

    prev_hash = GENESIS_CHUNK_HASH
    leaves: List[bytes] = []
    for idx, ch in enumerate(chunks):
        if not isinstance(ch, Mapping):
            errs.append(f"chunks[{idx}] must be a JSON object")
            break
        raw_seq = ch.get("seq")
        if isinstance(raw_seq, bool) or type(raw_seq) is not int or raw_seq != idx:
            errs.append(f"chunks[{idx}].seq={raw_seq!r} expected integer {idx} (missing, boolean, or reordered chunk)")
            break
        if ch.get("prev_chunk_hash") != prev_hash:
            errs.append(f"chunks[{idx}].prev_chunk_hash discontinuity")
            break
        if payloads is not None and idx < len(payloads):
            raw = bytes(payloads[idx])
            if hashlib.sha256(raw).hexdigest() != ch.get("chunk_sha256"):
                errs.append(f"chunks[{idx}] payload SHA-256 mismatch")
                break
            if hashlib.blake2b(raw, digest_size=32).hexdigest() != ch.get("chunk_blake2b"):
                errs.append(f"chunks[{idx}] payload BLAKE2b mismatch")
                break
        try:
            expected_ch = compute_chunk_hash(
                stream_id=stream_id,
                seq=idx,
                prev_chunk_hash=prev_hash,
                chunk_sha256=ch.get("chunk_sha256"),
                chunk_blake2b=ch.get("chunk_blake2b"),
                witness_roots=ch.get("witness_roots"),
            )
        except StreamError as exc:
            errs.append(f"chunks[{idx}] invalid: {exc}")
            break
        if ch.get("chunk_hash") != expected_ch:
            errs.append(f"chunks[{idx}].chunk_hash mismatch")
            break
        prev_hash = expected_ch
        leaves.append(bytes.fromhex(expected_ch))

    if errs:
        return False, errs

    seen_eos_seq: Optional[int] = None
    last_cp_seq = -1
    if expected_pubkey is not None:
        if not isinstance(expected_pubkey, str) or not _is_lower_hex64(expected_pubkey.strip().lower()):
            return False, ["expected_pubkey must be a 64-char hex string"]
        stream_pubkey: Optional[str] = expected_pubkey.strip().lower()
    else:
        stream_pubkey = None
    if expected_pqc_pubkey is not None:
        if not isinstance(expected_pqc_pubkey, str) or not _is_lower_hex64(expected_pqc_pubkey):
            return False, ["expected_pqc_pubkey must be a 64-char lowercase hex string"]
        stream_pqc_pubkey: Optional[str] = expected_pqc_pubkey
    else:
        stream_pqc_pubkey = None
    stream_scheme: Optional[str] = None
    eff_require_pqc = bool(require_pqc or expected_pqc_pubkey is not None)
    for cidx, cp in enumerate(checkpoints):
        ok_cp, cp_errs = verify_checkpoint(cp, require_pqc=eff_require_pqc)
        if not ok_cp:
            errs.extend(f"checkpoints[{cidx}]: {e}" for e in cp_errs)
            continue
        if cp["stream_id"] != stream_id:
            errs.append(f"checkpoints[{cidx}].stream_id mismatch")
            continue
        if stream_pubkey is None:
            stream_pubkey = cp["pubkey"]
        elif cp["pubkey"] != stream_pubkey:
            errs.append(
                f"checkpoints[{cidx}].pubkey mismatch (inconsistent curator signer)"
            )

        cp_scheme = str(cp.get("scheme") or "").strip()
        if stream_scheme is None:
            stream_scheme = cp_scheme
        elif cp_scheme != stream_scheme:
            if stream_scheme == STREAM_CHECKPOINT_SCHEME_V2 and cp_scheme == STREAM_CHECKPOINT_SCHEME_V1:
                from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

                errs.append(
                    f"checkpoints[{cidx}]: {PQC_REQUIRED_DOWNGRADE_REJECTED} — "
                    f"mid-stream downgrade from {STREAM_CHECKPOINT_SCHEME_V2} to {cp_scheme}"
                )
            else:
                errs.append(
                    f"checkpoints[{cidx}]: mid-stream scheme switch from {stream_scheme} to {cp_scheme} rejected"
                )

        if cp_scheme == STREAM_CHECKPOINT_SCHEME_V2:
            cp_pqc_pk = cp.get("pqc_pubkey")
            if stream_pqc_pubkey is None:
                stream_pqc_pubkey = cp_pqc_pk
            elif cp_pqc_pk != stream_pqc_pubkey:
                errs.append(f"checkpoints[{cidx}].pqc_pubkey mismatch")
        elif stream_pqc_pubkey is not None and cp_scheme == stream_scheme:
            from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

            errs.append(
                f"checkpoints[{cidx}]: {PQC_REQUIRED_DOWNGRADE_REJECTED} — "
                f"expected PQC checkpoint ({STREAM_CHECKPOINT_SCHEME_V2}), got {cp_scheme}"
            )

        cseq = cp["seq"]
        if cseq <= last_cp_seq:
            errs.append(f"checkpoints[{cidx}].seq={cseq} is not strictly monotonic after {last_cp_seq}")
        last_cp_seq = cseq

        if seen_eos_seq is not None:
            errs.append(f"{ERR_EQUIVOCATION_POST_EOS}: checkpoint at seq={cseq} after EOS at seq={seen_eos_seq}")
        if cp["is_eos"] and seen_eos_seq is None:
            seen_eos_seq = cseq

        if cseq >= len(chunks):
            errs.append(f"checkpoints[{cidx}].seq={cseq} exceeds chunk count {len(chunks)}")
            continue
        if cp["last_chunk_hash"] != chunks[cseq]["chunk_hash"]:
            errs.append(f"checkpoints[{cidx}].last_chunk_hash mismatch at seq={cseq}")
        expected_root = compute_merkle_root(leaves[: cp["tree_size"]]).hex()
        if cp["tree_root"] != expected_root:
            errs.append(f"checkpoints[{cidx}].tree_root Merkle mismatch at seq={cseq}")

    final_seq = len(chunks) - 1
    if seen_eos_seq is not None and seen_eos_seq < final_seq:
        errs.append(f"{ERR_EQUIVOCATION_POST_EOS}: chunks appended after EOS seq={seen_eos_seq}")
    if require_eos and seen_eos_seq != final_seq:
        errs.append(f"{ERR_TRUNCATED_STREAM}: missing terminal EOS checkpoint at final seq={final_seq}")
    elif last_cp_seq != final_seq:
        errs.append(
            f"{ERR_TRUNCATED_STREAM}: uncheckpointed trailing chunks after last checkpoint seq={last_cp_seq} "
            f"(final seq={final_seq})"
        )

    return (len(errs) == 0), errs


def _same_curator_signer(cp_a: Mapping[str, Any], cp_b: Mapping[str, Any]) -> bool:
    if cp_a.get("pubkey") == cp_b.get("pubkey"):
        return True
    if (
        cp_a.get("scheme") != STREAM_CHECKPOINT_SCHEME_V2
        or cp_b.get("scheme") != STREAM_CHECKPOINT_SCHEME_V2
    ):
        return False
    pa, pb = cp_a.get("pqc_pubkey"), cp_b.get("pqc_pubkey")
    return isinstance(pa, str) and isinstance(pb, str) and bool(pa) and pa == pb


def detect_equivocation(
    cp_a: Mapping[str, Any],
    cp_b: Mapping[str, Any],
    *,
    second_leaf_hashes: Optional[Sequence[str]] = None,
    stream_b: Optional[Mapping[str, Any]] = None,
    require_pqc: bool = False,
) -> Optional[Dict[str, Any]]:
    """Detect corrupt-curator equivocation and emit a self-verifying EQUIVOCATION_PROOF, or None."""
    ok_a, errs_a = verify_checkpoint(cp_a, require_pqc=require_pqc)
    if not ok_a:
        raise StreamError(f"cp_a is invalid: {errs_a}")
    ok_b, errs_b = verify_checkpoint(cp_b, require_pqc=require_pqc)
    if not ok_b:
        raise StreamError(f"cp_b is invalid: {errs_b}")

    if cp_a["stream_id"] != cp_b["stream_id"] or not _same_curator_signer(cp_a, cp_b):
        return None

    first, second = (cp_a, cp_b) if cp_a["seq"] <= cp_b["seq"] else (cp_b, cp_a)

    if first["seq"] == second["seq"]:
        if (
            first["tree_root"] != second["tree_root"]
            or first["last_chunk_hash"] != second["last_chunk_hash"]
        ):
            return {
                "schema": EQUIVOCATION_PROOF_SCHEMA,
                "violation": ERR_EQUIVOCATION_SAME_SEQ,
                "stream_id": first["stream_id"],
                "checkpoint_a": dict(first),
                "checkpoint_b": dict(second),
            }
        return None

    if first["is_eos"]:
        return {
            "schema": EQUIVOCATION_PROOF_SCHEMA,
            "violation": ERR_EQUIVOCATION_POST_EOS,
            "stream_id": first["stream_id"],
            "checkpoint_a": dict(first),
            "checkpoint_b": dict(second),
        }

    leaf_hexes: Optional[List[str]] = None
    if second_leaf_hashes is not None:
        leaf_hexes = list(second_leaf_hashes)
    elif stream_b is not None and isinstance(stream_b.get("chunks"), list):
        leaf_hexes = [str(ch.get("chunk_hash") or "") for ch in stream_b["chunks"][: second["tree_size"]]]

    if leaf_hexes is not None:
        if len(leaf_hexes) != second["tree_size"] or not all(_is_lower_hex64(h) for h in leaf_hexes):
            raise StreamError("second_leaf_hashes must match second.tree_size with 64-hex hashes")
        leaf_bytes = [bytes.fromhex(h) for h in leaf_hexes]
        if compute_merkle_root(leaf_bytes).hex() != second["tree_root"]:
            raise StreamError("second_leaf_hashes do not commit to second.tree_root")
        prefix_root = compute_merkle_root(leaf_bytes[: first["tree_size"]]).hex()
        if prefix_root != first["tree_root"]:
            c_proof = merkle_consistency_proof(leaf_bytes, first["tree_size"], second["tree_size"])
            return {
                "schema": EQUIVOCATION_PROOF_SCHEMA,
                "violation": ERR_EQUIVOCATION_INCONSISTENT_HISTORY,
                "stream_id": first["stream_id"],
                "checkpoint_a": dict(first),
                "checkpoint_b": dict(second),
                "actual_prefix_root": prefix_root,
                "consistency_proof": [node.hex() for node in c_proof],
            }

    return None


def verify_equivocation_proof(
    proof_doc: Any,
    *,
    require_pqc: bool = False,
) -> Tuple[bool, List[str]]:
    """Fail-closed offline verification of an `EQUIVOCATION_PROOF` (anti-framing)."""
    if not isinstance(proof_doc, Mapping):
        return False, ["equivocation proof must be a JSON object"]
    if proof_doc.get("schema") != EQUIVOCATION_PROOF_SCHEMA:
        return False, [f"schema != {EQUIVOCATION_PROOF_SCHEMA}"]

    cp_a = proof_doc.get("checkpoint_a")
    cp_b = proof_doc.get("checkpoint_b")
    ok_a, errs_a = verify_checkpoint(cp_a, require_pqc=require_pqc)
    if not ok_a:
        return False, [f"checkpoint_a invalid (anti-framing rejection): {e}" for e in errs_a]
    ok_b, errs_b = verify_checkpoint(cp_b, require_pqc=require_pqc)
    if not ok_b:
        return False, [f"checkpoint_b invalid (anti-framing rejection): {e}" for e in errs_b]

    if cp_a["stream_id"] != cp_b["stream_id"] or cp_a["stream_id"] != proof_doc.get("stream_id"):
        return False, ["equivocation proof stream_id mismatch"]
    if not _same_curator_signer(cp_a, cp_b):
        return False, ["checkpoints were not signed by the same curator pubkey/pqc_pubkey"]

    first, second = (cp_a, cp_b) if cp_a["seq"] <= cp_b["seq"] else (cp_b, cp_a)
    violation = str(proof_doc.get("violation") or "").strip()

    if violation == ERR_EQUIVOCATION_SAME_SEQ:
        if first["seq"] != second["seq"]:
            return False, ["EQUIVOCATION_SAME_SEQ requires checkpoint_a.seq == checkpoint_b.seq"]
        if (
            first["tree_root"] == second["tree_root"]
            and first["last_chunk_hash"] == second["last_chunk_hash"]
        ):
            return False, ["no conflicting state found for EQUIVOCATION_SAME_SEQ"]
        return True, []

    if violation == ERR_EQUIVOCATION_POST_EOS:
        if not (first["seq"] < second["seq"] and first["is_eos"] is True):
            return False, ["EQUIVOCATION_POST_EOS requires earlier checkpoint with is_eos=True"]
        return True, []

    if violation == ERR_EQUIVOCATION_INCONSISTENT_HISTORY:
        if first["seq"] >= second["seq"]:
            return False, ["EQUIVOCATION_INCONSISTENT_HISTORY requires seq_a < seq_b"]
        actual_prefix_root = proof_doc.get("actual_prefix_root")
        if not _is_lower_hex64(actual_prefix_root):
            return False, ["EQUIVOCATION_INCONSISTENT_HISTORY requires 64-char lowercase hex actual_prefix_root"]
        if actual_prefix_root == first["tree_root"]:
            return False, ["histories are consistent — no equivocation proven"]
        raw_cp = proof_doc.get("consistency_proof")
        if (
            not isinstance(raw_cp, list)
            or not (1 <= len(raw_cp) <= MAX_CONSISTENCY_PROOF_LEN)
            or not all(_is_lower_hex64(h) for h in raw_cp)
        ):
            return False, [
                f"consistency_proof must be a non-empty list of <= {MAX_CONSISTENCY_PROOF_LEN} 64-char lowercase hex hashes"
            ]
        proof_bytes = [bytes.fromhex(h) for h in raw_cp]
        actual_prefix_b = bytes.fromhex(actual_prefix_root)
        second_root_b = bytes.fromhex(second["tree_root"])
        if not verify_merkle_consistency_proof(
            first["tree_size"], second["tree_size"], actual_prefix_b, second_root_b, proof_bytes
        ):
            return False, ["consistency_proof does not link actual_prefix_root to second.tree_root (anti-framing rejection)"]
        return True, []

    return False, [f"unsupported violation token: {violation!r}"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="veritas-stream",
        description=(
            "VERITAS-STREAM-V1 offline stream & equivocation auditor "
            "(exit codes: 0=OK/none, 1=verification/IO error, 2=usage error, 3=equivocation detected)."
        ),
    )
    sub = p.add_subparsers(dest="subcmd")

    v = sub.add_parser("verify", help="Verify VERITAS-STREAM-V1 JSON file fail-closed")
    v.add_argument("stream_json")
    v.add_argument("--allow-open", action="store_true", help="Do not require terminal EOS checkpoint")
    v.add_argument("--require-pqc", action="store_true", help="Require veritas/stream-checkpoint/v2 (hybrid SLH-DSA)")
    v.add_argument("--expected-pubkey", default=None)
    v.add_argument(
        "--expected-pqc-pubkey",
        default=None,
        help="Expected 64-char lowercase hex SLH-DSA-SHA2-128s curator pubkey",
    )

    de = sub.add_parser(
        "detect-equivocation",
        help="Compare two checkpoints and emit EQUIVOCATION_PROOF JSON if equivocating (exits 0=none, 3=detected, 1=error)",
    )
    de.add_argument("checkpoint_a")
    de.add_argument("checkpoint_b")
    de.add_argument("--stream-b", default=None, help="Optional stream JSON for checkpoint_b to check prefix history consistency")
    de.add_argument("-o", "--out", default=None)
    de.add_argument("--require-pqc", action="store_true")

    ve = sub.add_parser("verify-equivocation", help="Verify an EQUIVOCATION_PROOF JSON fail-closed")
    ve.add_argument("proof_json")
    ve.add_argument("--require-pqc", action="store_true")

    p.set_defaults(subcmd=None)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcmd is None:
        parser.print_help()
        return 2

    if args.subcmd == "verify":
        try:
            doc = strict_json_load_file(args.stream_json)
        except Exception as exc:
            print(f"FAIL stream verify: {exc}", file=sys.stderr)
            return 1
        ok, errs = verify_stream(
            doc,
            require_eos=not args.allow_open,
            require_pqc=args.require_pqc,
            expected_pubkey=args.expected_pubkey,
            expected_pqc_pubkey=args.expected_pqc_pubkey,
        )
        if ok:
            print(f"OK {STREAM_SCHEMA} stream_id={doc['stream_id']} chunks={len(doc['chunks'])}")
            has_anchors = any(
                isinstance(cp, Mapping)
                and (cp.get("anchor_after_block_hash") is not None or cp.get("anchor_before_ots") is not None)
                for cp in doc.get("checkpoints", [])
            )
            if has_anchors:
                print(" * anchors not cryptographically verified (offline mode — syntactic check only)")
            return 0
        print("FAIL stream verify")
        for e in errs:
            print(" -", e)
        return 1

    if args.subcmd == "detect-equivocation":
        try:
            cp_a = strict_json_load_file(args.checkpoint_a)
            cp_b = strict_json_load_file(args.checkpoint_b)
            stream_b = strict_json_load_file(args.stream_b) if args.stream_b else None
            proof = detect_equivocation(cp_a, cp_b, stream_b=stream_b, require_pqc=args.require_pqc)
        except Exception as exc:
            print(f"FAIL detect-equivocation: {exc}", file=sys.stderr)
            return 1
        if proof is None:
            print("OK no equivocation detected")
            return 0
        if args.out:
            out_dir = os.path.dirname(os.path.abspath(args.out))
            if out_dir:
                os.makedirs(out_dir, exist_ok=True)
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(proof, fh, ensure_ascii=False, indent=2, allow_nan=False)
                fh.write("\n")
            print(f"EQUIVOCATION DETECTED ({proof['violation']}) -> {args.out}")
        else:
            print(json.dumps(proof, ensure_ascii=False, indent=2, allow_nan=False))
        return 3

    if args.subcmd == "verify-equivocation":
        try:
            proof_doc = strict_json_load_file(args.proof_json)
        except Exception as exc:
            print(f"FAIL verify-equivocation: {exc}", file=sys.stderr)
            return 1
        ok, errs = verify_equivocation_proof(proof_doc, require_pqc=args.require_pqc)
        if ok:
            print(f"OK {EQUIVOCATION_PROOF_SCHEMA} violation={proof_doc['violation']} stream_id={proof_doc['stream_id']}")
            return 0
        print("FAIL verify-equivocation")
        for e in errs:
            print(" -", e)
        return 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
