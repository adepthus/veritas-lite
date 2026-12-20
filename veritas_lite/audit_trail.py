# -*- coding: utf-8 -*-
"""Append-only SHA-256 hash-chained audit trail with BIP-340 Schnorr verification.

License: Apache-2.0 (see LICENSE and NOTICE).

File-locked, fsync'd JSONL ledger for recording anchored commitments.
Integrity and provenance trail only — not a regulatory compliance certificate.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from ._file_lock import (
    _sidecar_file_lock,
    open_append_no_symlink,
    open_read_no_symlink,
    reject_symlink_path,
)
from ._json_strict import strict_json_loads

GENESIS_PREV_HASH = "0" * 64
AUDIT_SIG_SCHEME_V1 = "veritas/audit-entry/v1"


class AuditTrailError(ValueError):
    """Raised when an audit trail file is corrupt or fails integrity checks."""


class AuditIntegrityResult(tuple):
    """(is_valid, verified_count, message) with `.entries` per-record status."""

    def __new__(
        cls,
        is_valid: bool,
        verified_count: int,
        message: str,
        entries: Optional[List[Dict[str, Any]]] = None,
    ):
        obj = super().__new__(cls, (bool(is_valid), int(verified_count), str(message)))
        obj.entries = list(entries or [])
        return obj

    @property
    def is_valid(self) -> bool:
        return self[0]

    @property
    def verified_count(self) -> int:
        return self[1]

    @property
    def message(self) -> str:
        return self[2]


class VeritasAuditTrail:
    """Cryptographic append-only audit trail for anchored commitments."""

    DEFAULT_LOG_PATH = os.path.expanduser("~/.veritas_lite/audit_trail.jsonl")
    AUDIT_SIG_SCHEME_V1 = AUDIT_SIG_SCHEME_V1
    AUDIT_SCHEME = AUDIT_SIG_SCHEME_V1

    def __init__(self, path: Optional[str] = None):
        self.path = path or self.DEFAULT_LOG_PATH

    @classmethod
    def _extract_scheme(cls, entry: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        """Extract `scheme`/`sig_scheme`; returns (ok, scheme_or_none)."""
        raw_scheme = entry.get("scheme")
        raw_sig_scheme = entry.get("sig_scheme")
        if raw_scheme is not None and raw_sig_scheme is not None and raw_scheme != raw_sig_scheme:
            return False, None
        scheme = raw_sig_scheme if raw_sig_scheme is not None else raw_scheme
        if scheme is not None and not isinstance(scheme, str):
            return False, None
        return True, scheme

    @classmethod
    def _sign_entry(cls, entry_hash: bytes | str, privkey) -> str:
        if isinstance(entry_hash, str):
            entry_hash_hex = entry_hash.strip().lower()
            try:
                raw_digest = bytes.fromhex(entry_hash_hex)
            except ValueError as exc:
                raise ValueError("entry_hash must be a 64-char hex digest or raw 32-byte digest") from exc
            if len(raw_digest) != 32:
                raise ValueError("entry_hash must be a 64-char hex digest or raw 32-byte digest")
        elif isinstance(entry_hash, (bytes, bytearray)) and len(entry_hash) == 32:
            entry_hash_hex = bytes(entry_hash).hex()
        else:
            raise ValueError("entry_hash must be a 64-char hex digest or raw 32-byte digest")
        from .crypto_core import sign_schnorr

        msg = f"{cls.AUDIT_SIG_SCHEME_V1}\n{entry_hash_hex}".encode("ascii")
        return sign_schnorr(privkey, msg).hex()

    @classmethod
    def _verify_entry(cls, entry: Dict[str, Any], pubkey, *, strict: bool = False) -> bool:
        scheme_ok, scheme = cls._extract_scheme(entry)
        if not scheme_ok:
            return False
        sig_hex = str(entry.get("schnorr_signature") or entry.get("signature") or "").strip()
        if len(sig_hex) != 128:
            return False
        entry_hash_hex = str(entry.get("entry_hash") or "").strip().lower()
        try:
            digest = bytes.fromhex(entry_hash_hex)
            sig = bytes.fromhex(sig_hex)
        except ValueError:
            return False
        if len(digest) != 32 or len(sig) != 64:
            return False

        try:
            if scheme is not None:
                if scheme != cls.AUDIT_SIG_SCHEME_V1:
                    return False
                from .crypto_core import verify_schnorr

                msg = f"{cls.AUDIT_SIG_SCHEME_V1}\n{entry_hash_hex}".encode("ascii")
                return bool(verify_schnorr(pubkey, msg, sig))
            if strict:
                return False
            # Legacy untagged fallback ONLY when scheme is absent and not strict
            from .crypto_core import verify_schnorr_digest

            return bool(verify_schnorr_digest(pubkey, digest, sig))
        except Exception:
            return False

    @classmethod
    def _open_signer(cls, identity_signer):
        if identity_signer is None:
            return None, ""
        pub = ""
        priv = None
        if isinstance(identity_signer, dict):
            priv = identity_signer.get("privkey")
            pub = identity_signer.get("pubkey") or identity_signer.get("xonly") or ""
        elif isinstance(identity_signer, (bytes, bytearray)) and len(identity_signer) == 32:
            priv = bytes(identity_signer)
        else:
            priv = getattr(identity_signer, "privkey", None)
            if priv is None and hasattr(identity_signer, "schnorr_sign"):
                priv = identity_signer
            pub = getattr(identity_signer, "signer_pubkey", None) or getattr(identity_signer, "xonly_hex", None) or ""
        if isinstance(pub, (bytes, bytearray)):
            pub = bytes(pub).hex()
        pub = str(pub or "").strip().lower()
        if priv is not None and len(pub) != 64:
            from .crypto_core import xonly_pubkey_from_privkey

            try:
                pub = xonly_pubkey_from_privkey(priv).hex()
            except Exception:
                pub = ""
        return priv, pub

    @classmethod
    def ensure_dir(cls, log_path: Optional[str] = None) -> str:
        path = log_path or cls.DEFAULT_LOG_PATH
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        return path

    @classmethod
    def _last_from_bytes(
        cls,
        raw: bytes,
        *,
        strict: bool = False,
        require_signatures: bool = False,
        expected_pubkey: Optional[str] = None,
    ) -> Tuple[int, str]:
        """Parse and cryptographically validate existing JSONL bytes fail-closed; return (last_seq, last_hash)."""
        last_seq = 0
        last_hash = GENESIS_PREV_HASH
        if not raw:
            return last_seq, last_hash
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AuditTrailError(f"Audit trail contains invalid UTF-8: {exc}") from exc

        exp_pk = expected_pubkey.strip().lower() if expected_pubkey else None
        expected_seq = 1
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = strict_json_loads(stripped)
            except (json.JSONDecodeError, ValueError) as exc:
                raise AuditTrailError(f"Line {lineno}: corrupt JSON ({exc})") from exc
            if not isinstance(record, dict):
                raise AuditTrailError(f"Line {lineno}: audit trail record must be a JSON object")
            seq = record.get("sequence")
            if type(seq) is not int or seq != expected_seq:
                raise AuditTrailError(
                    f"Line {lineno}: expected sequence {expected_seq}, got {seq!r}"
                )
            if record.get("prev_hash") != last_hash:
                raise AuditTrailError(f"Line {lineno}: prev_hash mismatch (broken chain)")

            scheme_ok, scheme = cls._extract_scheme(record)
            if not scheme_ok:
                raise AuditTrailError(f"Line {lineno}: invalid or conflicting scheme/sig_scheme")
            has_sig = bool(record.get("schnorr_signature") or record.get("signature"))
            has_signer = bool(record.get("signer_pubkey"))

            stored_hash = record.get("entry_hash")
            recomputed = cls._compute_entry_hash(record)
            if stored_hash != recomputed:
                if scheme is None and not strict and has_sig:
                    legacy_recomputed = cls._compute_legacy_entry_hash(record)
                    if stored_hash == legacy_recomputed:
                        recomputed = legacy_recomputed
                    else:
                        raise AuditTrailError(
                            f"Line {lineno}: HASH_MISMATCH (entry_hash mismatch)"
                        )
                else:
                    raise AuditTrailError(
                        f"Line {lineno}: HASH_MISMATCH (entry_hash mismatch)"
                    )

            if scheme is not None and scheme != cls.AUDIT_SIG_SCHEME_V1:
                raise AuditTrailError(f"Line {lineno}: unsupported signature scheme {scheme!r}")
            if (scheme is not None or has_signer) and not has_sig:
                raise AuditTrailError(
                    f"Line {lineno}: signed metadata present without BIP-340 signature"
                )
            if (require_signatures or exp_pk) and not has_sig:
                raise AuditTrailError(
                    f"Line {lineno}: missing required BIP-340 signature"
                )
            if has_sig:
                if scheme is None and strict:
                    raise AuditTrailError(
                        f"Line {lineno}: legacy untagged signature rejected in strict mode"
                    )
                pub_hex = str(record.get("signer_pubkey") or "").strip().lower()
                if exp_pk and pub_hex != exp_pk:
                    raise AuditTrailError(
                        f"Line {lineno}: signer_pubkey does not match expected_pubkey"
                    )
                try:
                    pub_bytes = bytes.fromhex(pub_hex)
                except ValueError as exc:
                    raise AuditTrailError(f"Line {lineno}: invalid signer_pubkey hex") from exc
                if len(pub_bytes) != 32 or not cls._verify_entry(record, pub_bytes, strict=strict):
                    raise AuditTrailError(
                        f"Line {lineno}: invalid BIP-340 Schnorr signature"
                    )

            last_seq = seq
            last_hash = recomputed
            expected_seq += 1
        return last_seq, last_hash

    @classmethod
    def _compute_entry_hash(cls, entry_data: Dict[str, Any]) -> str:
        """Compute canonical SHA-256 over entry fields, binding `signer_pubkey` and `scheme`/`sig_scheme`."""
        payload = {
            k: v
            for k, v in entry_data.items()
            if k not in ("entry_hash", "schnorr_signature", "signature")
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    @classmethod
    def _compute_legacy_entry_hash(cls, entry_data: Dict[str, Any]) -> str:
        """Legacy pre-v1.1 entry_hash excluding signer_pubkey/scheme (only for untagged legacy records)."""
        payload = {
            k: v
            for k, v in entry_data.items()
            if k not in ("entry_hash", "schnorr_signature", "signature", "signer_pubkey", "scheme", "sig_scheme")
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    @classmethod
    def _build_onchain_entry(
        cls,
        txid: str,
        seal_id: str,
        payload_hex: str,
        broadcast_method: str,
        event_type: str,
        identity_signer,
        last_seq: int,
        prev_hash: str,
    ) -> Dict[str, Any]:
        entry_data: Dict[str, Any] = {
            "sequence": last_seq + 1,
            "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "event_type": event_type,
            "txid": str(txid or ""),
            "seal_id": str(seal_id or ""),
            "payload_hex": str(payload_hex or ""),
            "broadcast_method": str(broadcast_method or ""),
            "prev_hash": prev_hash,
        }
        priv, pub = cls._open_signer(identity_signer)
        if priv is not None:
            entry_data["scheme"] = cls.AUDIT_SIG_SCHEME_V1
            entry_data["signer_pubkey"] = pub

        entry_hash = cls._compute_entry_hash(entry_data)
        entry_data["entry_hash"] = entry_hash

        if priv is not None:
            entry_data["schnorr_signature"] = cls._sign_entry(bytes.fromhex(entry_hash), priv)
        return entry_data

    @classmethod
    def append_onchain_record(
        cls,
        txid: str,
        seal_id: str,
        payload_hex: str = "",
        broadcast_method: str = "bitcoin_core_rpc",
        event_type: str = "OP_RETURN_TIMESTAMP",
        identity_signer=None,
        log_path: Optional[str] = None,
        *,
        require_signatures: Optional[bool] = None,
        expected_pubkey: Optional[str] = None,
    ) -> Dict[str, Any]:
        path = cls.ensure_dir(log_path)
        reject_symlink_path(path)
        eff_require_sigs = bool(identity_signer) if require_signatures is None else bool(require_signatures)
        with _sidecar_file_lock(path):
            with open_append_no_symlink(path) as f:
                f.seek(0)
                last_seq, prev_hash = cls._last_from_bytes(
                    f.read(),
                    require_signatures=eff_require_sigs,
                    expected_pubkey=expected_pubkey,
                )
                entry_data = cls._build_onchain_entry(
                    txid, seal_id, payload_hex, broadcast_method, event_type,
                    identity_signer, last_seq, prev_hash,
                )
                line = (json.dumps(entry_data, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
                f.seek(0, os.SEEK_END)
                f.write(line)
                f.flush()
                os.fsync(f.fileno())

        return entry_data

    @classmethod
    def verify_audit_chain(
        cls,
        log_path: Optional[str] = None,
        *,
        require_signatures: bool = False,
        expected_pubkey: Optional[str] = None,
        strict: bool = False,
    ) -> AuditIntegrityResult:
        path = log_path or cls.DEFAULT_LOG_PATH
        if os.path.islink(path):
            return AuditIntegrityResult(False, 0, f"Refusing symlink audit trail file: {path}")
        if not os.path.isfile(path):
            return AuditIntegrityResult(False, 0, f"Audit trail file not found: {path}")

        prev_hash = GENESIS_PREV_HASH
        expected_seq = 1
        verified = 0
        entries_status: List[Dict[str, Any]] = []
        exp_pk = expected_pubkey.strip().lower() if expected_pubkey else None

        try:
            with open_read_no_symlink(path) as bf:
                with io.TextIOWrapper(bf, encoding="utf-8") as f:
                    raw_lines = f.readlines()
        except (OSError, UnicodeDecodeError) as exc:
            return AuditIntegrityResult(False, 0, f"Audit trail read/decode error: {exc}", entries_status)

        for lineno, raw_line in enumerate(raw_lines, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                entry = strict_json_loads(line)
            except (json.JSONDecodeError, ValueError) as exc:
                return AuditIntegrityResult(False, verified, f"Line {lineno}: corrupt JSON ({exc})", entries_status)
            if not isinstance(entry, dict):
                return AuditIntegrityResult(False, verified, f"Line {lineno}: entry is not an object", entries_status)
            seq = entry.get("sequence")
            if type(seq) is not int or seq != expected_seq:
                return AuditIntegrityResult(
                    False, verified, f"Line {lineno}: expected sequence {expected_seq}, got {seq}", entries_status
                )
            if entry.get("prev_hash") != prev_hash:
                return AuditIntegrityResult(
                    False, verified, f"Line {lineno}: prev_hash mismatch (broken chain)", entries_status
                )

            scheme_ok, scheme = cls._extract_scheme(entry)
            if not scheme_ok:
                return AuditIntegrityResult(
                    False, verified, f"Line {lineno}: invalid or conflicting scheme/sig_scheme", entries_status
                )

            has_sig = bool(entry.get("schnorr_signature") or entry.get("signature"))
            has_signer = bool(entry.get("signer_pubkey"))

            stored_hash = entry.get("entry_hash")
            recomputed = cls._compute_entry_hash(entry)
            if stored_hash != recomputed:
                if scheme is None and not strict and has_sig:
                    legacy_recomputed = cls._compute_legacy_entry_hash(entry)
                    if stored_hash == legacy_recomputed:
                        recomputed = legacy_recomputed
                    else:
                        return AuditIntegrityResult(
                            False, verified, f"Line {lineno}: HASH_MISMATCH (entry_hash mismatch / tampered record)", entries_status
                        )
                else:
                    return AuditIntegrityResult(
                        False, verified, f"Line {lineno}: HASH_MISMATCH (entry_hash mismatch / tampered record)", entries_status
                    )

            if scheme is not None and scheme != cls.AUDIT_SIG_SCHEME_V1:
                return AuditIntegrityResult(
                    False, verified, f"Line {lineno}: unsupported signature scheme {scheme!r}", entries_status
                )
            if (scheme is not None or has_signer) and not has_sig:
                return AuditIntegrityResult(
                    False, verified, f"Line {lineno}: signed metadata present without BIP-340 signature", entries_status
                )
            if (require_signatures or exp_pk) and not has_sig:
                return AuditIntegrityResult(
                    False, verified, f"Line {lineno}: missing required BIP-340 signature", entries_status
                )
            if has_sig:
                if scheme is None and strict:
                    return AuditIntegrityResult(
                        False, verified, f"Line {lineno}: legacy untagged signature rejected in strict mode", entries_status
                    )
                pub_hex = str(entry.get("signer_pubkey") or "").strip().lower()
                if exp_pk and pub_hex != exp_pk:
                    return AuditIntegrityResult(
                        False, verified, f"Line {lineno}: signer_pubkey does not match expected_pubkey", entries_status
                    )
                try:
                    pub_bytes = bytes.fromhex(pub_hex)
                except ValueError:
                    return AuditIntegrityResult(False, verified, f"Line {lineno}: invalid signer_pubkey hex", entries_status)
                if len(pub_bytes) != 32 or not cls._verify_entry(entry, pub_bytes, strict=strict):
                    return AuditIntegrityResult(
                        False, verified, f"Line {lineno}: invalid BIP-340 Schnorr signature", entries_status
                    )

            entries_status.append({"sequence": expected_seq, "valid": True, "signed": has_sig})
            prev_hash = recomputed
            expected_seq += 1
            verified += 1

        if verified == 0:
            return AuditIntegrityResult(False, 0, "Audit trail file is empty", entries_status)
        return AuditIntegrityResult(True, verified, f"OK: {verified} record(s) verified", entries_status)
