# -*- coding: utf-8 -*-
"""Agent Flight Recorder — Anterior Iteration Loop (Anti-Branching Causal Chain).

License: Apache-2.0 (see LICENSE and NOTICE).

Each agent reasoning/action step can only be appended after sealing the prior
step: SHA-256 over canonical JSON fields linked to parent `rolling_hash`.
Supports both pure-stdlib in-memory chains AND file-locked, fsync'd append-only
JSONL flight-recorder persistence with optional BIP-340 Schnorr signing.

Core safety invariants:
  1. Every new step starts strictly at `verifiability = "UNVERIFIED"`.
  2. Anti-Self-Certification: the loop author can never promote a step to
     `SETTLED_BY_ORACLE` or `SETTLED_BY_CONSENSUS`.
  3. External `CHALLENGED` annotations attach `challenge_ref` beside the seal
     without rewriting `rolling_hash`, preserving downstream chain continuity.
  4. `kdf_note` is fixed to `"not-a-stream-key"` (this chain never derives keys).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass, replace
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ._file_lock import (
    _sidecar_file_lock,
    open_append_no_symlink,
    open_read_no_symlink,
    reject_symlink_path,
)
from ._json_strict import strict_json_loads

GENESIS_PARENT_HASH = "0" * 64
KDF_NOTE = "not-a-stream-key"
FLIGHT_RECORDER_SCHEMA = "veritas_flight_recorder_v1"
STEP_SIG_SCHEME_V1 = "veritas/flight-step/v1"

VERIFIABILITY_UNVERIFIED = "UNVERIFIED"
VERIFIABILITY_CHALLENGED = "CHALLENGED"
SETTLED_VERIFIABILITY_STATES = frozenset({
    "SETTLED_BY_ORACLE",
    "SETTLED_BY_CONSENSUS",
})

_SEAL_VERIFIABILITY = VERIFIABILITY_UNVERIFIED


class IterationLoopError(ValueError):
    """Refused step: bad parent link, empty field, self-certification, or bad challenge."""


@dataclass(frozen=True)
class IterationStep:
    """One sealed causal step in an agent's flight recorder.

    `rolling_hash` covers the canonical seal fields (excluding itself and
    post-hoc annotations like `challenge_ref`, `recorded_at`, or signature).
    """

    index: int
    parent_rolling_hash: str
    hypothesis: str
    falsifier: str
    input_sha256: str
    procedure_sha256: str
    output_sha256: str
    kdf_note: str
    verifiability: str
    rolling_hash: str
    challenge_ref: Optional[str] = None
    recorded_at: Optional[str] = None
    signer_pubkey: Optional[str] = None
    schnorr_signature: Optional[str] = None
    sig_scheme: Optional[str] = None

    def seal_dict(self) -> Dict[str, Any]:
        """Canonical seal preimage fields (without rolling_hash or annotations)."""
        return {
            "index": self.index,
            "parent_rolling_hash": self.parent_rolling_hash,
            "hypothesis": self.hypothesis,
            "falsifier": self.falsifier,
            "input_sha256": self.input_sha256,
            "procedure_sha256": self.procedure_sha256,
            "output_sha256": self.output_sha256,
            "kdf_note": self.kdf_note,
            "verifiability": _SEAL_VERIFIABILITY,
        }

    def to_record(self) -> Dict[str, Any]:
        """Serialize step to a JSONL record dictionary."""
        rec: Dict[str, Any] = {
            "schema": FLIGHT_RECORDER_SCHEMA,
            "index": self.index,
            "parent_rolling_hash": self.parent_rolling_hash,
            "hypothesis": self.hypothesis,
            "falsifier": self.falsifier,
            "input_sha256": self.input_sha256,
            "procedure_sha256": self.procedure_sha256,
            "output_sha256": self.output_sha256,
            "kdf_note": self.kdf_note,
            "verifiability": self.verifiability,
            "rolling_hash": self.rolling_hash,
        }
        if self.challenge_ref is not None:
            rec["challenge_ref"] = self.challenge_ref
        if self.recorded_at is not None:
            rec["recorded_at"] = self.recorded_at
        if self.signer_pubkey is not None:
            rec["signer_pubkey"] = self.signer_pubkey
        if self.schnorr_signature is not None:
            rec["schnorr_signature"] = self.schnorr_signature
        if self.sig_scheme is not None:
            rec["sig_scheme"] = self.sig_scheme
        return rec

    @classmethod
    def from_record(cls, rec: Dict[str, Any]) -> "IterationStep":
        if not isinstance(rec, dict):
            raise IterationLoopError("JSONL record must be a JSON object")
        schema = rec.get("schema")
        if schema is not None and schema != FLIGHT_RECORDER_SCHEMA:
            raise IterationLoopError(f"Unsupported flight recorder schema: {schema!r}")
        idx = rec.get("index")
        if type(idx) is not int or idx < 0:
            raise IterationLoopError("Record index must be a non-negative integer")
        sig_scheme = rec.get("sig_scheme")
        if sig_scheme is not None and not isinstance(sig_scheme, str):
            raise IterationLoopError("Record sig_scheme must be a string when present")
        for opt_str_field in ("challenge_ref", "recorded_at", "signer_pubkey", "schnorr_signature"):
            val = rec.get(opt_str_field)
            if val is not None and not isinstance(val, str):
                raise IterationLoopError(f"Record {opt_str_field} must be a string when present")
        return cls(
            index=idx,
            parent_rolling_hash=str(rec.get("parent_rolling_hash") or ""),
            hypothesis=str(rec.get("hypothesis") or ""),
            falsifier=str(rec.get("falsifier") or ""),
            input_sha256=str(rec.get("input_sha256") or ""),
            procedure_sha256=str(rec.get("procedure_sha256") or ""),
            output_sha256=str(rec.get("output_sha256") or ""),
            kdf_note=str(rec.get("kdf_note") or ""),
            verifiability=str(rec.get("verifiability") or ""),
            rolling_hash=str(rec.get("rolling_hash") or ""),
            challenge_ref=rec.get("challenge_ref"),
            recorded_at=rec.get("recorded_at"),
            signer_pubkey=rec.get("signer_pubkey"),
            schnorr_signature=rec.get("schnorr_signature"),
            sig_scheme=sig_scheme,
        )


def sha256_hex(data: bytes | str) -> str:
    """Lowercase 64-hex SHA-256 for UTF-8 text or raw bytes."""
    if isinstance(data, str):
        raw = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
    else:
        raise IterationLoopError("sha256_hex accepts str or bytes")
    return hashlib.sha256(raw).hexdigest()


def canonical_seal_bytes(
    *,
    index: int,
    parent_rolling_hash: str,
    hypothesis: str,
    falsifier: str,
    input_sha256: str,
    procedure_sha256: str,
    output_sha256: str,
    kdf_note: str,
    verifiability: str,
) -> bytes:
    """Canonical compact UTF-8 JSON with sorted keys (single seal encoding)."""
    payload = {
        "falsifier": falsifier,
        "hypothesis": hypothesis,
        "index": index,
        "input_sha256": input_sha256,
        "kdf_note": kdf_note,
        "output_sha256": output_sha256,
        "parent_rolling_hash": parent_rolling_hash,
        "procedure_sha256": procedure_sha256,
        "verifiability": verifiability,
    }
    return json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")


_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")


def _hex64(value: object, field: str) -> str:
    if not isinstance(value, str) or not _HEX64_RE.fullmatch(value):
        raise IterationLoopError(f"{field} must be a 64-char lowercase hex string")
    return value


def _nonempty(value: object, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IterationLoopError(f"{field} cannot be empty")
    return value


def _same_as_step_hash(challenge_ref: str, rolling_hash: str) -> bool:
    return challenge_ref.strip().lower() == rolling_hash.strip().lower()


def advance(
    steps: Sequence[IterationStep],
    *,
    hypothesis: str,
    falsifier: str,
    input_sha256: str,
    procedure_sha256: str,
    output_sha256: str,
    parent_rolling_hash: Optional[str] = None,
    privkey: Optional[bytes] = None,
    recorded_at: Optional[str] = None,
) -> IterationStep:
    """Seal the next causal step, optionally signing `rolling_hash` via BIP-340."""
    hypothesis_text = _nonempty(hypothesis, "hypothesis")
    falsifier_text = _nonempty(falsifier, "falsifier")
    input_hex = _hex64(input_sha256, "input_sha256")
    procedure_hex = _hex64(procedure_sha256, "procedure_sha256")
    output_hex = _hex64(output_sha256, "output_sha256")

    if steps:
        expected_parent = _hex64(steps[-1].rolling_hash, "previous.rolling_hash")
        index = len(steps)
    else:
        expected_parent = GENESIS_PARENT_HASH
        index = 0

    parent = expected_parent if parent_rolling_hash is None else _hex64(parent_rolling_hash, "parent_rolling_hash")
    if parent != expected_parent:
        raise IterationLoopError(
            "advance refused: parent_rolling_hash does not match the previous step rolling_hash"
        )

    digest = hashlib.sha256(
        canonical_seal_bytes(
            index=index,
            parent_rolling_hash=parent,
            hypothesis=hypothesis_text,
            falsifier=falsifier_text,
            input_sha256=input_hex,
            procedure_sha256=procedure_hex,
            output_sha256=output_hex,
            kdf_note=KDF_NOTE,
            verifiability=_SEAL_VERIFIABILITY,
        )
    ).hexdigest()

    signer_pub: Optional[str] = None
    sig_hex: Optional[str] = None
    sig_scheme: Optional[str] = None
    if privkey is not None:
        from .crypto_core import sign_schnorr, xonly_pubkey_from_privkey

        signer_pub = xonly_pubkey_from_privkey(privkey).hex()
        sig_scheme = STEP_SIG_SCHEME_V1
        sig_hex = sign_schnorr(
            privkey,
            f"{STEP_SIG_SCHEME_V1}\n{digest}".encode("ascii"),
        ).hex()

    return IterationStep(
        index=index,
        parent_rolling_hash=parent,
        hypothesis=hypothesis_text,
        falsifier=falsifier_text,
        input_sha256=input_hex,
        procedure_sha256=procedure_hex,
        output_sha256=output_hex,
        kdf_note=KDF_NOTE,
        verifiability=_SEAL_VERIFIABILITY,
        rolling_hash=digest,
        recorded_at=recorded_at,
        signer_pubkey=signer_pub,
        schnorr_signature=sig_hex,
        sig_scheme=sig_scheme,
    )


def transition_verifiability(
    step: IterationStep,
    state: str,
    *,
    challenge_ref: Optional[str] = None,
) -> IterationStep:
    """Attach a verifiability annotation without mutating `rolling_hash`.

    Setting `SETTLED_BY_ORACLE` or `SETTLED_BY_CONSENSUS` is strictly refused
    under the Anti-Self-Certification Rule.
    """
    if not isinstance(step, IterationStep):
        raise IterationLoopError("Expected IterationStep")

    label = str(state or "").strip().upper()
    if label in SETTLED_VERIFIABILITY_STATES:
        raise IterationLoopError(
            "Anti-Self-Certification violation: loop author cannot promote its own step "
            "to SETTLED_BY_ORACLE or SETTLED_BY_CONSENSUS"
        )

    if label == VERIFIABILITY_CHALLENGED:
        if challenge_ref is None or not str(challenge_ref).strip():
            raise IterationLoopError("CHALLENGED requires a non-empty external challenge_ref")
        ref = str(challenge_ref).strip()
        if _same_as_step_hash(ref, step.rolling_hash):
            raise IterationLoopError("challenge_ref cannot equal the step's own rolling_hash")
        return replace(step, verifiability=VERIFIABILITY_CHALLENGED, challenge_ref=ref)

    if label == VERIFIABILITY_UNVERIFIED:
        return replace(step, verifiability=VERIFIABILITY_UNVERIFIED, challenge_ref=None)

    raise IterationLoopError(f"Disallowed verifiability state: {label}")


def _preimage_verifiability(step: IterationStep) -> Optional[str]:
    if step.kdf_note != KDF_NOTE:
        return None
    if step.verifiability == VERIFIABILITY_UNVERIFIED:
        if step.challenge_ref not in (None, ""):
            return None
        return _SEAL_VERIFIABILITY
    if step.verifiability == VERIFIABILITY_CHALLENGED:
        ref = step.challenge_ref or ""
        if not str(ref).strip() or _same_as_step_hash(str(ref), step.rolling_hash):
            return None
        return _SEAL_VERIFIABILITY
    return None


def verify_chain(
    steps: Sequence[IterationStep],
    *,
    require_signatures: bool = False,
    expected_pubkey: Optional[str] = None,
) -> bool:
    """Recompute every `rolling_hash`, verify parent links, and optionally verify BIP-340 signatures."""
    previous_hash: Optional[str] = None
    exp_pk = expected_pubkey.strip().lower() if expected_pubkey else None

    for index, step in enumerate(steps):
        if not isinstance(step, IterationStep) or type(step.index) is not int or step.index != index:
            return False
        seal_state = _preimage_verifiability(step)
        if seal_state is None:
            return False
        if not step.hypothesis.strip() or not step.falsifier.strip():
            return False
        try:
            parent = _hex64(step.parent_rolling_hash, "parent_rolling_hash")
            input_hex = _hex64(step.input_sha256, "input_sha256")
            procedure_hex = _hex64(step.procedure_sha256, "procedure_sha256")
            output_hex = _hex64(step.output_sha256, "output_sha256")
            stored = _hex64(step.rolling_hash, "rolling_hash")
        except IterationLoopError:
            return False

        expected_parent = GENESIS_PARENT_HASH if index == 0 else previous_hash
        if parent != expected_parent:
            return False

        recomputed = hashlib.sha256(
            canonical_seal_bytes(
                index=step.index,
                parent_rolling_hash=parent,
                hypothesis=step.hypothesis,
                falsifier=step.falsifier,
                input_sha256=input_hex,
                procedure_sha256=procedure_hex,
                output_sha256=output_hex,
                kdf_note=KDF_NOTE,
                verifiability=seal_state,
            )
        ).hexdigest()
        if recomputed != stored:
            return False

        has_sig = bool(step.schnorr_signature)
        if step.sig_scheme is not None and step.sig_scheme != STEP_SIG_SCHEME_V1:
            return False
        if (step.sig_scheme is not None or step.signer_pubkey) and not has_sig:
            return False
        if (require_signatures or exp_pk) and not has_sig:
            return False
        if has_sig:
            if not isinstance(step.signer_pubkey, str) or not isinstance(step.schnorr_signature, str):
                return False
            pub = step.signer_pubkey.strip().lower()
            if exp_pk and pub != exp_pk:
                return False
            try:
                pub_bytes = bytes.fromhex(pub)
                sig_bytes = bytes.fromhex(step.schnorr_signature.strip())
                if len(pub_bytes) != 32 or len(sig_bytes) != 64:
                    return False
                if step.sig_scheme == STEP_SIG_SCHEME_V1:
                    from .crypto_core import verify_schnorr

                    if not verify_schnorr(
                        pub_bytes,
                        f"{STEP_SIG_SCHEME_V1}\n{stored}".encode("ascii"),
                        sig_bytes,
                    ):
                        return False
                elif step.sig_scheme is None:
                    # Legacy pre-v1.1 raw-32B-digest fallback ONLY when sig_scheme is absent
                    from .crypto_core import verify_schnorr_digest

                    if not verify_schnorr_digest(pub_bytes, bytes.fromhex(stored), sig_bytes):
                        return False
                else:
                    return False
            except Exception:
                return False

        previous_hash = stored
    return True


def _parse_jsonl_bytes(raw: bytes) -> List[IterationStep]:
    steps: List[IterationStep] = []
    if not raw:
        return steps
    text = raw.decode("utf-8")
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = strict_json_loads(stripped)
        except (json.JSONDecodeError, ValueError) as exc:
            raise IterationLoopError(f"Corrupt JSON on line {lineno}: {exc}") from exc
        steps.append(IterationStep.from_record(obj))
    return steps


def load_chain_jsonl(path: str) -> List[IterationStep]:
    """Load an Agent Flight Recorder JSONL file into IterationStep records."""
    reject_symlink_path(path)
    if not os.path.exists(path):
        return []
    with open_read_no_symlink(path) as f:
        return _parse_jsonl_bytes(f.read())


def append_step_jsonl(
    path: str,
    *,
    hypothesis: str,
    falsifier: str,
    input_sha256: str,
    procedure_sha256: str,
    output_sha256: str,
    privkey: Optional[bytes] = None,
    require_signatures: Optional[bool] = None,
    expected_pubkey: Optional[str] = None,
) -> IterationStep:
    """Atomically verify existing chain, seal the next step, and append+fsync to JSONL.

    Fail-closed: refuses to append onto a tampered or corrupt flight-recorder log.
    When `require_signatures` is omitted (`None`), it defaults to `bool(privkey)`.
    Uses a sidecar `<path>.lock` lock file so concurrent readers on Windows are never blocked.
    """
    reject_symlink_path(path)
    parent_dir = os.path.dirname(os.path.abspath(path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    eff_require_signatures = bool(privkey) if require_signatures is None else bool(require_signatures)

    with _sidecar_file_lock(path):
        with open_append_no_symlink(path) as f:
            f.seek(0)
            existing = _parse_jsonl_bytes(f.read())
            if existing and not verify_chain(
                existing,
                require_signatures=eff_require_signatures,
                expected_pubkey=expected_pubkey,
            ):
                raise IterationLoopError(
                    f"Refusing to append: existing flight-recorder chain at {path!r} failed integrity verification"
                )
            step = advance(
                existing,
                hypothesis=hypothesis,
                falsifier=falsifier,
                input_sha256=input_sha256,
                procedure_sha256=procedure_sha256,
                output_sha256=output_sha256,
                privkey=privkey,
                recorded_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            )
            line = (json.dumps(step.to_record(), ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
            f.seek(0, os.SEEK_END)
            f.write(line)
            f.flush()
            os.fsync(f.fileno())

    return step


def verify_chain_jsonl(
    path: str,
    *,
    require_signatures: bool = False,
    expected_pubkey: Optional[str] = None,
) -> Tuple[bool, int, str]:
    """Fail-closed verification of a persistent JSONL flight recorder.

    Returns (is_valid, step_count, message).
    """
    if os.path.islink(path):
        return False, 0, f"Refusing symlink chain file: {path}"
    if not os.path.isfile(path):
        return False, 0, f"Chain file not found: {path}"
    try:
        steps = load_chain_jsonl(path)
    except Exception as exc:
        return False, 0, f"Parse error: {exc}"
    if not steps:
        return False, 0, "Chain file is empty"
    ok = verify_chain(steps, require_signatures=require_signatures, expected_pubkey=expected_pubkey)
    if not ok:
        return False, len(steps), "FAIL: chain integrity, ordering, verifiability, or signature check failed"
    tip = steps[-1].rolling_hash
    return True, len(steps), f"OK: {len(steps)} step(s) verified, tip={tip}"


class AnteriorIterationLoop:
    """In-memory sequence of causal steps with advance() and verify_chain()."""

    def __init__(self) -> None:
        self.steps: List[IterationStep] = []

    def advance(
        self,
        *,
        hypothesis: str,
        falsifier: str,
        input_sha256: str,
        procedure_sha256: str,
        output_sha256: str,
        parent_rolling_hash: Optional[str] = None,
        privkey: Optional[bytes] = None,
    ) -> IterationStep:
        step = advance(
            self.steps,
            hypothesis=hypothesis,
            falsifier=falsifier,
            input_sha256=input_sha256,
            procedure_sha256=procedure_sha256,
            output_sha256=output_sha256,
            parent_rolling_hash=parent_rolling_hash,
            privkey=privkey,
        )
        self.steps.append(step)
        return step

    def verify_chain(
        self,
        *,
        require_signatures: bool = False,
        expected_pubkey: Optional[str] = None,
    ) -> bool:
        return verify_chain(
            self.steps,
            require_signatures=require_signatures,
            expected_pubkey=expected_pubkey,
        )
