# -*- coding: utf-8 -*-
"""Veritas Core Engine — Orthogonal Epistemic Mass, Seal IDs, and OP_RETURN.

License: Apache-2.0 (see LICENSE and NOTICE).

Core invariants:
  1. Proof-of-Work anchoring establishes commitment irreversibility and ordering
     only. It never establishes semantic truth.
  2. Epistemic Mass is strictly two-component:
         M_E = (M_irreversibility, M_verifiability) in [0, inf) x V
     Reducing M_E to a single scalar labeled "truth" is forbidden.
  3. Anti-Self-Certification Rule: a claimant (claimant_pubkey) can never
     unilaterally settle its own commitment into SETTLED_BY_ORACLE or
     SETTLED_BY_CONSENSUS.
  4. Canonical OP_RETURN scripts strictly obey Bitcoin Core standardness
     (at most 80 payload bytes / 83 script bytes; never silently truncated).
"""
from __future__ import annotations

import enum
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

# ─── Canonical Constants ──────────────────────────────────────────────
OPRETURN_MAX_BYTES_DEFAULT = 80
OPRETURN_HARD_LIMIT = 80        # Maximum raw data payload bytes
OPRETURN_MAX_SCRIPT_BYTES = 83  # OP_RETURN + OP_PUSHDATA1 + len + 80 B
_OP_RETURN = 0x6A
_OP_PUSHDATA1 = 0x4C
_MAX_DIRECT_PUSH = 75

SEAL_ID_HEX_LENGTH = 16
SEAL_ID_BLAKE2B_PREFIX = "blake2b_"
SEAL_ID_BLAKE2B_HEX_LENGTH = 64
SEAL_ID_BLAKE2B_FULL_LENGTH = len(SEAL_ID_BLAKE2B_PREFIX) + SEAL_ID_BLAKE2B_HEX_LENGTH
SEAL_ID_SHA256_PREFIX = "sha256_"
SEAL_ID_SHA256_HEX_LENGTH = 64
SEAL_ID_SHA256_FULL_LENGTH = len(SEAL_ID_SHA256_PREFIX) + SEAL_ID_SHA256_HEX_LENGTH

UNVERIFIED_CONTENT_NOTICE = (
    "UNVERIFIED CONTENT: PoW anchor proves commitment irreversibility only, not semantic truth."
)

EXTERNAL_TRUST_NOTICE = (
    "EXTERNAL TRUST: settlement depends on external mechanism {mechanism}. "
    "verifiability_evidence v1 checks syntax and claimant self-certification only; "
    "it does not authorize verifiers or prevent collusion between non-claimant parties."
)

VERIFIABILITY_EVIDENCE_SCHEMA_V1 = "verifiability_evidence_v1"
CHALLENGE_ATTESTATION_SCHEME = "veritas/challenge/v1"
SETTLEMENT_ATTESTATION_SCHEME = "veritas/settle/v1"

ALLOWED_ORACLE_MECHANISMS = frozenset({
    "bitvm_fraud_proof",
    "multiparty_witness_quorum",
    "level0_bonded_oracle",
})

ALLOWED_CONSENSUS_MECHANISMS = frozenset({
    "voice_power_kuhnian_window",
})

MIN_CONSENSUS_WINDOW_BLOCKS = 144
MIN_QUORUM_INDEPENDENT_SIGNERS = 2

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")

_FORBIDDEN_SELF_DERIVED_MECHANISMS = frozenset({
    "pow",
    "proof_of_work",
    "block_height",
    "confirmations",
    "dual_rail_final",
    "final_version_dual_rail",
    "fidelity_bond",
    "op_return",
    "ots",
    "opentimestamps",
})

DEPTH_CONVENTION = "delta_h = max(0, h_tip - h_anchor)"

_EVIDENCE_EXTRA_KEYS = (
    "verifier_pubkeys",
    "verifier_sigs",
    "resolution_hash",
    "window_blocks",
    "quorum_pubkeys",
    "quorum_sigs",
    "challenge_txid",
    "counter_seal_id",
    "challenger_pubkey",
    "challenger_sig",
    "challenge_bond_sats",
    "bundle_digest",
    "content_sha256",
)


def external_trust_notice(mechanism: Optional[str]) -> str:
    return EXTERNAL_TRUST_NOTICE.format(mechanism=mechanism or "unspecified")


class VerifiabilityState(str, enum.Enum):
    """Discrete verifiability states V for the second component of M_E."""

    UNVERIFIED = "UNVERIFIED"
    CHALLENGED = "CHALLENGED"
    SETTLED_BY_ORACLE = "SETTLED_BY_ORACLE"
    SETTLED_BY_CONSENSUS = "SETTLED_BY_CONSENSUS"


VALID_VERIFIABILITY_STATES = frozenset(s.value for s in VerifiabilityState)
SETTLED_VERIFIABILITY_STATES = frozenset({
    VerifiabilityState.SETTLED_BY_ORACLE.value,
    VerifiabilityState.SETTLED_BY_CONSENSUS.value,
})


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val.strip()))


def _is_hex64_ref(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    for prefix in ("txid:", "sha256:", "0x"):
        if s.lower().startswith(prefix):
            s = s[len(prefix):]
            break
    return bool(_HEX64_RE.match(s))


def _is_hex128(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX128_RE.match(val.strip()))


def _has_control_chars(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)


# ─── Cryptographic Attestation Messages & Helpers ────────────────────
def canonical_challenge_message(target_digest: str, challenge_ref: str) -> bytes:
    """Domain-separated canonical JSON message signed by `challenger_pubkey` for CHALLENGED evidence.

    In bundle verification `target_digest` MUST be the bundle's canonical `bundle_digest`
    (binding the dispute to the author's specific `ai_claim` + `identity` + `seal` + `content_sha256`).
    """
    payload = {
        "target_digest": str(target_digest or "").strip().lower(),
        "challenge_ref": str(challenge_ref or "").strip(),
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return f"{CHALLENGE_ATTESTATION_SCHEME}\n{body}".encode("utf-8")


def canonical_settlement_message(
    state: str,
    target_digest: str,
    mechanism: str,
    evidence_ref: str,
    resolution_hash: str = "",
    window_blocks: Optional[int] = None,
) -> bytes:
    """Domain-separated canonical JSON message signed by independent verifiers/quorum for SETTLED_*.

    In bundle verification `target_digest` MUST be the bundle's canonical `bundle_digest`
    so a settlement for Alice's `ai_claim` can never be transplanted onto Bob's `ai_claim`
    over the same file bytes.
    """
    eff_window: Optional[int]
    if window_blocks is not None and not isinstance(window_blocks, bool):
        eff_window = int(window_blocks)
    else:
        eff_window = None
    payload: Dict[str, Any] = {
        "state": str(state or "").strip().upper(),
        "target_digest": str(target_digest or "").strip().lower(),
        "mechanism": str(mechanism or "").strip(),
        "evidence_ref": str(evidence_ref or "").strip(),
        "resolution_hash": str(resolution_hash or "").strip().lower(),
        "window_blocks": eff_window,
    }
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return f"{SETTLEMENT_ATTESTATION_SCHEME}\n{body}".encode("utf-8")


def sign_challenge_evidence(
    challenger_privkey: bytes,
    *,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
    challenge_txid: str = "",
    counter_seal_id: str = "",
    challenge_bond_sats: int = 0,
) -> Dict[str, Any]:
    """Create a cryptographically signed CHALLENGED verifiability_evidence payload.

    Prefer `bundle_digest` (binds challenge to the specific author commitment envelope).
    """
    from .crypto_core import sign_schnorr, xonly_pubkey_from_privkey

    if _has_control_chars(challenge_txid) or _has_control_chars(counter_seal_id):
        raise ValueError("challenge_txid and counter_seal_id must not contain control characters")
    ref = str(challenge_txid or counter_seal_id or "").strip()
    if not ref:
        raise ValueError("challenge_txid or counter_seal_id is required")
    target = str(bundle_digest or content_sha256 or "").strip().lower()
    if not _is_hex64(target):
        raise ValueError("bundle_digest (or standalone content_sha256) must be a 64-char hex digest")
    pub_hex = xonly_pubkey_from_privkey(challenger_privkey).hex()
    msg = canonical_challenge_message(target, ref)
    sig_hex = sign_schnorr(challenger_privkey, msg).hex()
    out: Dict[str, Any] = {
        "challenger_pubkey": pub_hex,
        "challenger_sig": sig_hex,
    }
    if bundle_digest:
        out["bundle_digest"] = target
    else:
        out["content_sha256"] = target
    if challenge_txid:
        out["challenge_txid"] = challenge_txid.strip()
    if counter_seal_id:
        out["counter_seal_id"] = counter_seal_id.strip()
    if challenge_bond_sats > 0:
        out["challenge_bond_sats"] = int(challenge_bond_sats)
    return out


def sign_settlement_evidence(
    state: str,
    *,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
    mechanism: str,
    evidence_ref: str,
    signer_privkeys: Sequence[bytes],
    resolution_hash: str = "",
    window_blocks: Optional[int] = None,
) -> Dict[str, Any]:
    """Create a cryptographically signed SETTLED_BY_ORACLE or SETTLED_BY_CONSENSUS evidence payload.

    Prefer `bundle_digest` (binds settlement to the author's specific `ai_claim` + file hashes).
    """
    from .crypto_core import sign_schnorr, xonly_pubkey_from_privkey

    st = str(state or "").strip().upper()
    if st not in SETTLED_VERIFIABILITY_STATES:
        raise ValueError(f"Unsupported settlement state: {st!r}")
    if _has_control_chars(evidence_ref):
        raise ValueError("evidence_ref must not contain control characters")
    target = str(bundle_digest or content_sha256 or "").strip().lower()
    if not _is_hex64(target):
        raise ValueError("bundle_digest (or standalone content_sha256) must be a 64-char hex digest")
    if not signer_privkeys:
        raise ValueError("At least one independent signer private key is required")

    eff_window: Optional[int] = None
    if st == VerifiabilityState.SETTLED_BY_CONSENSUS.value:
        if isinstance(window_blocks, bool):
            raise ValueError("window_blocks must be an integer, not bool")
        eff_window = int(MIN_CONSENSUS_WINDOW_BLOCKS if window_blocks is None else window_blocks)

    msg = canonical_settlement_message(
        st,
        target,
        mechanism,
        evidence_ref,
        resolution_hash,
        window_blocks=eff_window,
    )
    pubkeys: List[str] = []
    sigs: Dict[str, str] = {}
    for pk_bytes in signer_privkeys:
        pub_hex = xonly_pubkey_from_privkey(pk_bytes).hex()
        pubkeys.append(pub_hex)
        sigs[pub_hex] = sign_schnorr(pk_bytes, msg).hex()

    digest_field = {"bundle_digest": target} if bundle_digest else {"content_sha256": target}
    if st == VerifiabilityState.SETTLED_BY_ORACLE.value:
        return {
            **digest_field,
            "mechanism": mechanism,
            "evidence_ref": evidence_ref,
            "resolution_hash": resolution_hash,
            "verifier_pubkeys": pubkeys,
            "verifier_sigs": sigs,
        }
    return {
        **digest_field,
        "mechanism": mechanism,
        "evidence_ref": evidence_ref,
        "window_blocks": eff_window,
        "quorum_pubkeys": pubkeys,
        "quorum_sigs": sigs,
    }


def _verify_independent_sigs(
    *,
    independent_pks: List[str],
    raw_sigs: Any,
    message: bytes,
    field_name: str,
    required_count: int,
) -> List[str]:
    """Verify BIP-340 Schnorr signatures from ALL declared independent pubkeys (fail-closed)."""
    from .crypto_core import verify_schnorr

    errs: List[str] = []
    if not isinstance(raw_sigs, dict) or not raw_sigs:
        errs.append(
            f"epistemic_mass.m_verifiability: cryptographic attestation requires '{field_name}' "
            f"mapping independent pubkeys to valid 128-hex BIP-340 Schnorr signatures"
        )
        return errs

    norm_sigs = {
        str(k).strip().lower(): (str(v).strip().lower() if v is not None else "")
        for k, v in raw_sigs.items()
    }
    verified_count = 0
    for pk in independent_pks:
        sig_hex = norm_sigs.get(pk)
        if not sig_hex:
            errs.append(
                f"epistemic_mass.m_verifiability: missing BIP-340 Schnorr signature in '{field_name}' "
                f"for declared pubkey '{pk[:12]}...' (passenger pubkeys forbidden)"
            )
            continue
        if not _is_hex128(sig_hex):
            errs.append(
                f"epistemic_mass.m_verifiability: '{field_name}[{pk[:12]}...]' is not a valid 128-hex Schnorr signature"
            )
            continue
        try:
            ok = verify_schnorr(bytes.fromhex(pk), message, bytes.fromhex(sig_hex))
        except Exception as exc:
            errs.append(f"epistemic_mass.m_verifiability: '{field_name}[{pk[:12]}...]' verify error ({exc})")
            continue
        if not ok:
            errs.append(
                f"epistemic_mass.m_verifiability: '{field_name}[{pk[:12]}...]' BIP-340 Schnorr signature INVALID"
            )
        else:
            verified_count += 1

    if verified_count < required_count:
        errs.append(
            f"epistemic_mass.m_verifiability: requires at least {required_count} cryptographically verified "
            f"independent BIP-340 signature(s) in '{field_name}' (verified {verified_count})"
        )
    return errs


# ─── Evidence Validation & Anti-Self-Certification ────────────────────
def validate_verifiability_evidence(
    target_state: str,
    verifiability_evidence: Optional[Dict[str, Any]] = None,
    *,
    claimant_pubkey: Optional[str] = None,
    claimant_pubkeys: Optional[Sequence[str]] = None,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
) -> List[str]:
    """Validate verifiability_evidence v1 with cryptographic BIP-340 enforcement.

    Two-layer envelope binding:
      - When `bundle_digest` is supplied (bundle verification), external BIP-340
        attestations MUST verify strictly against `bundle_digest`, preventing
        cross-claim verdict transplant attacks on identical file bytes.
      - When called standalone without `bundle_digest`, falls back to `content_sha256`.
    """
    errs: List[str] = []
    state = str(target_state or "").strip().upper()
    if state == VerifiabilityState.UNVERIFIED.value:
        return errs

    ev = verifiability_evidence if isinstance(verifiability_evidence, dict) else {}

    # Track caller-supplied claimant keys (Layer 1 identity + bundle signatures)
    # separately from untrusted Layer 2 `ev.get("claimant_pubkey")` so an anonymous
    # bundle cannot inject a fake `claimant_pubkey` inside `m_verifiability` to
    # bypass Anti-Self-Certification.
    bundle_claimant_pks: Set[str] = set()
    if _is_hex64(claimant_pubkey):
        bundle_claimant_pks.add(str(claimant_pubkey).strip().lower())
    if claimant_pubkeys is not None:
        if isinstance(claimant_pubkeys, str):
            if _is_hex64(claimant_pubkeys):
                bundle_claimant_pks.add(claimant_pubkeys.strip().lower())
        else:
            for raw_cpk in claimant_pubkeys:
                if _is_hex64(raw_cpk):
                    bundle_claimant_pks.add(str(raw_cpk).strip().lower())

    claimant_pks: Set[str] = set(bundle_claimant_pks)
    ev_claimant_pk = ev.get("claimant_pubkey")
    if _is_hex64(ev_claimant_pk):
        claimant_pks.add(str(ev_claimant_pk).strip().lower())

    has_bundle_digest = bundle_digest is not None and bool(str(bundle_digest).strip())
    if has_bundle_digest:
        eff_target_digest = str(bundle_digest).strip().lower()
        ev_bd = str(ev.get("bundle_digest") or "").strip().lower()
        if ev_bd and ev_bd != eff_target_digest:
            errs.append(
                f"epistemic_mass.m_verifiability: bundle_digest mismatch "
                f"(evidence={ev_bd[:16]}... != bundle={eff_target_digest[:16]}...; possible verdict transplant)"
            )
        if not bundle_claimant_pks and state in (
            VerifiabilityState.CHALLENGED.value,
            VerifiabilityState.SETTLED_BY_ORACLE.value,
            VerifiabilityState.SETTLED_BY_CONSENSUS.value,
        ):
            errs.append(
                "epistemic_mass.m_verifiability: Anti-Self-Certification violation — "
                "cannot verify verifier/challenger independence without a claimant identity pubkey"
            )
    else:
        eff_target_digest = str(
            ev.get("bundle_digest") or content_sha256 or ev.get("content_sha256") or ""
        ).strip().lower()

    for ref_field in ("evidence_ref", "challenge_txid", "counter_seal_id"):
        raw_ref_val = ev.get(ref_field)
        if isinstance(raw_ref_val, str) and _has_control_chars(raw_ref_val):
            errs.append(
                f"epistemic_mass.m_verifiability: '{ref_field}' must not contain control characters (\\n, \\r, \\x00)"
            )

    mechanism_raw = ev.get("mechanism")
    evidence_raw = ev.get("evidence_ref")
    mechanism = str(mechanism_raw).strip() if mechanism_raw is not None else ""
    evidence_ref = str(evidence_raw).strip() if evidence_raw is not None else ""

    mech_norm = mechanism.lower().replace("-", "_").replace(" ", "_")
    ev_norm = evidence_ref.lower().replace("-", "_").replace(" ", "_")
    if (
        mech_norm in _FORBIDDEN_SELF_DERIVED_MECHANISMS
        or ev_norm in _FORBIDDEN_SELF_DERIVED_MECHANISMS
        or ev_norm.startswith("height:")
        or ev_norm.startswith("block:")
        or ev_norm.startswith("confirmations:")
        or ev_norm.startswith("dual_rail")
        or bool(ev.get("derived_from_dual_rail"))
        or bool(ev.get("derived_from_block_height"))
    ):
        errs.append(
            f"epistemic_mass.m_verifiability: cannot derive state {state} from "
            f"PoW / block height / anchor finality alone (mechanism={mechanism!r}, "
            f"evidence_ref={evidence_ref!r}). Anchoring affects M_irreversibility only."
        )

    if state == VerifiabilityState.CHALLENGED.value:
        challenge_txid = str(ev.get("challenge_txid") or "").strip()
        counter_seal_id = str(ev.get("counter_seal_id") or "").strip()
        if not challenge_txid and not counter_seal_id:
            if _is_hex64(evidence_ref):
                challenge_txid = evidence_ref
            elif evidence_ref:
                counter_seal_id = evidence_ref

        if challenge_txid:
            if not _is_hex64(challenge_txid):
                errs.append("epistemic_mass.m_verifiability: CHALLENGED requires 64-hex challenge_txid")
        elif not counter_seal_id:
            errs.append(
                "epistemic_mass.m_verifiability: CHALLENGED requires challenge_txid (64-hex) or counter_seal_id"
            )

        challenger_pk = str(ev.get("challenger_pubkey") or "").strip().lower()
        if not _is_hex64(challenger_pk):
            errs.append("epistemic_mass.m_verifiability: CHALLENGED requires 64-hex x-only challenger_pubkey")
        elif challenger_pk in claimant_pks:
            errs.append(
                "epistemic_mass.m_verifiability: Anti-Self-Certification violation — "
                "challenger_pubkey must differ from claimant pubkey(s)"
            )

        challenger_sig = str(ev.get("challenger_sig") or "").strip()
        if not _is_hex128(challenger_sig):
            errs.append(
                "epistemic_mass.m_verifiability: CHALLENGED requires a valid 128-hex BIP-340 'challenger_sig'"
            )
        elif _is_hex64(challenger_pk):
            if not _is_hex64(eff_target_digest):
                errs.append(
                    "epistemic_mass.m_verifiability: CHALLENGED signature verification requires 64-hex bundle_digest (or content_sha256)"
                )
            else:
                from .crypto_core import verify_schnorr

                ref = challenge_txid or counter_seal_id
                msg = canonical_challenge_message(eff_target_digest, ref)
                try:
                    ok = verify_schnorr(bytes.fromhex(challenger_pk), msg, bytes.fromhex(challenger_sig))
                except Exception as exc:
                    errs.append(f"epistemic_mass.m_verifiability: challenger_sig verify error ({exc})")
                else:
                    if not ok:
                        errs.append(
                            "epistemic_mass.m_verifiability: challenger_sig BIP-340 Schnorr signature INVALID"
                        )
        return errs

    if state == VerifiabilityState.SETTLED_BY_ORACLE.value:
        if not mechanism or not evidence_ref:
            errs.append(
                "epistemic_mass.m_verifiability: SETTLED_BY_ORACLE requires non-empty mechanism and evidence_ref"
            )
            return errs
        if mechanism not in ALLOWED_ORACLE_MECHANISMS:
            errs.append(
                f"epistemic_mass.m_verifiability: disallowed mechanism={mechanism!r} for SETTLED_BY_ORACLE; "
                f"allowed: {sorted(ALLOWED_ORACLE_MECHANISMS)}"
            )
        if not _is_hex64_ref(evidence_ref):
            errs.append(
                "epistemic_mass.m_verifiability: SETTLED_BY_ORACLE requires 64-hex evidence_ref (txid or sha256)"
            )
        res_hash = str(ev.get("resolution_hash") or "").strip()
        if not _is_hex64(res_hash):
            errs.append("epistemic_mass.m_verifiability: SETTLED_BY_ORACLE requires 64-hex resolution_hash")

        raw_verifiers = ev.get("verifier_pubkeys")
        independent: List[str] = []
        if not isinstance(raw_verifiers, (list, tuple)) or len(raw_verifiers) == 0:
            errs.append(
                "epistemic_mass.m_verifiability: SETTLED_BY_ORACLE requires non-empty verifier_pubkeys"
            )
        else:
            valid_pks: List[str] = []
            for pk in raw_verifiers:
                if not _is_hex64(pk):
                    errs.append(
                        f"epistemic_mass.m_verifiability: invalid verifier_pubkeys entry ({pk!r}); expected 64-hex"
                    )
                else:
                    valid_pks.append(str(pk).strip().lower())
            unique_all = list(dict.fromkeys(valid_pks))
            self_certified_pks = [pk for pk in unique_all if pk in claimant_pks]
            independent = [pk for pk in unique_all if pk not in claimant_pks]
            if self_certified_pks:
                errs.append(
                    "epistemic_mass.m_verifiability: Anti-Self-Certification violation — "
                    "claimant pubkey cannot appear in verifier_pubkeys for SETTLED_BY_ORACLE"
                )
            elif len(independent) < 1:
                errs.append(
                    "epistemic_mass.m_verifiability: at least 1 independent verifier_pubkey (!= claimant_pubkey) required"
                )
            req_signers = MIN_QUORUM_INDEPENDENT_SIGNERS if mechanism == "multiparty_witness_quorum" else 1
            if len(independent) < req_signers:
                errs.append(
                    f"epistemic_mass.m_verifiability: {mechanism} requires at least "
                    f"{req_signers} independent verifiers (got {len(independent)})"
                )
            elif not _is_hex64(eff_target_digest):
                errs.append(
                    "epistemic_mass.m_verifiability: SETTLED_BY_ORACLE cryptographic verification requires 64-hex bundle_digest (or content_sha256)"
                )
            else:
                msg = canonical_settlement_message(state, eff_target_digest, mechanism, evidence_ref, res_hash)
                errs.extend(
                    _verify_independent_sigs(
                        independent_pks=independent,
                        raw_sigs=ev.get("verifier_sigs"),
                        message=msg,
                        field_name="verifier_sigs",
                        required_count=req_signers,
                    )
                )
        return errs

    if state == VerifiabilityState.SETTLED_BY_CONSENSUS.value:
        if not mechanism or not evidence_ref:
            errs.append(
                "epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS requires non-empty mechanism and evidence_ref"
            )
            return errs
        if mechanism not in ALLOWED_CONSENSUS_MECHANISMS:
            errs.append(
                f"epistemic_mass.m_verifiability: disallowed mechanism={mechanism!r} for SETTLED_BY_CONSENSUS; "
                f"expected 'voice_power_kuhnian_window'"
            )
        if not _is_hex64_ref(evidence_ref):
            errs.append("epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS requires 64-hex evidence_ref")
        raw_window = ev.get("window_blocks")
        valid_window_int = not isinstance(raw_window, bool) and isinstance(raw_window, int)
        if not valid_window_int or raw_window < MIN_CONSENSUS_WINDOW_BLOCKS:
            errs.append(
                f"epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS requires window_blocks >= "
                f"{MIN_CONSENSUS_WINDOW_BLOCKS} (got {raw_window!r})"
            )
        raw_quorum = ev.get("quorum_pubkeys")
        if not isinstance(raw_quorum, (list, tuple)) or len(raw_quorum) == 0:
            errs.append(
                "epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS requires quorum_pubkeys with >= 2 independent keys"
            )
        else:
            valid_q: List[str] = []
            for pk in raw_quorum:
                if not _is_hex64(pk):
                    errs.append(
                        f"epistemic_mass.m_verifiability: invalid quorum_pubkeys entry ({pk!r}); expected 64-hex"
                    )
                else:
                    valid_q.append(str(pk).strip().lower())
            unique_all = list(dict.fromkeys(valid_q))
            self_certified_pks = [pk for pk in unique_all if pk in claimant_pks]
            independent = [pk for pk in unique_all if pk not in claimant_pks]
            if self_certified_pks:
                errs.append(
                    "epistemic_mass.m_verifiability: Anti-Self-Certification violation — "
                    "claimant pubkey cannot appear in quorum_pubkeys for SETTLED_BY_CONSENSUS"
                )
            elif len(independent) < MIN_QUORUM_INDEPENDENT_SIGNERS:
                errs.append(
                    f"epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS requires at least "
                    f"{MIN_QUORUM_INDEPENDENT_SIGNERS} independent quorum_pubkeys (got {len(independent)})"
                )
            elif not _is_hex64(eff_target_digest):
                errs.append(
                    "epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS cryptographic verification requires 64-hex bundle_digest (or content_sha256)"
                )
            else:
                msg = canonical_settlement_message(
                    state,
                    eff_target_digest,
                    mechanism,
                    evidence_ref,
                    "",
                    window_blocks=raw_window if valid_window_int else None,
                )
                errs.extend(
                    _verify_independent_sigs(
                        independent_pks=independent,
                        raw_sigs=ev.get("quorum_sigs"),
                        message=msg,
                        field_name="quorum_sigs",
                        required_count=MIN_QUORUM_INDEPENDENT_SIGNERS,
                    )
                )
        return errs

    return errs


# ─── Two-Component Epistemic Mass ─────────────────────────────────────
@dataclass(frozen=True)
class IrreversibilityParams:
    version: str
    gamma_dual: float
    gamma_single: float
    fee_weight: float
    fee_scale_sats: float
    bond_weight: float
    bond_scale_sats: float


# Explicitly parameterized L3 ordering index (NOT a physical unit or truth score).
IRREVERSIBILITY_PARAMS_V1 = IrreversibilityParams(
    version="irreversibility_params_v1",
    gamma_dual=1.50,
    gamma_single=1.00,
    fee_weight=0.25,
    fee_scale_sats=1000.0,
    bond_weight=1.50,
    bond_scale_sats=100_000.0,
)
IRREVERSIBILITY_PARAMS_BY_VERSION = {IRREVERSIBILITY_PARAMS_V1.version: IRREVERSIBILITY_PARAMS_V1}


@dataclass(frozen=True)
class EpistemicMass:
    """Two-component Epistemic Mass M_E = (M_irreversibility, M_verifiability).

    Never reduces M_E to a single scalar labeled as "truth".
    """

    m_irreversibility: float
    m_verifiability: str = VerifiabilityState.UNVERIFIED.value
    components: Dict[str, Any] = field(default_factory=dict)
    warning_unverified: bool = True

    def as_tuple(self) -> Tuple[float, str]:
        return (self.m_irreversibility, self.m_verifiability)

    def to_dict(self) -> Dict[str, Any]:
        comp = self.components or {}
        irrev_dict = {
            "score": round(float(self.m_irreversibility), 6),
            "unit": "veritas_pow_commitment_index_l3",
            "params_version": comp.get("params_version", IRREVERSIBILITY_PARAMS_V1.version),
            "depth_convention": DEPTH_CONVENTION,
            "confirmations_btc": int(comp.get("confirmations_btc", 0)),
            "confirmations_xtb": int(comp.get("confirmations_xtb", 0)),
            "dual_rail_final": bool(comp.get("dual_rail_final", False)),
            "fee_sats": int(comp.get("fee_sats", 0)),
            "fidelity_bond_sats": int(comp.get("fidelity_bond_sats", 0)),
            "semantics": (
                "Ordering index (not a physical unit) of the cost of revising the public commitment, "
                "computed from the currently observed tips. Does NOT measure truth of content."
            ),
        }
        verif_dict: Dict[str, Any] = {
            "state": self.m_verifiability,
            "mechanism": comp.get("mechanism"),
            "evidence_ref": comp.get("evidence_ref"),
            "notice": comp.get("notice") or (
                UNVERIFIED_CONTENT_NOTICE
                if self.m_verifiability == VerifiabilityState.UNVERIFIED.value
                else f"External verification state: {self.m_verifiability} (mechanism={comp.get('mechanism')})."
            ),
        }
        if self.m_verifiability in SETTLED_VERIFIABILITY_STATES:
            verif_dict["trust_boundary"] = external_trust_notice(comp.get("mechanism"))
        if self.m_verifiability != VerifiabilityState.UNVERIFIED.value:
            for extra_key in _EVIDENCE_EXTRA_KEYS:
                if comp.get(extra_key) is not None:
                    verif_dict[extra_key] = comp.get(extra_key)
        return {
            "m_irreversibility": irrev_dict,
            "m_verifiability": verif_dict,
            "warning_unverified": bool(self.warning_unverified),
        }

    def format_report(self) -> str:
        return format_epistemic_mass_report(self)


def compute_irreversibility_mass(
    *,
    confirmations_btc: int = 0,
    confirmations_xtb: int = 0,
    anchor_height_btc: Optional[int] = None,
    tip_height_btc: Optional[int] = None,
    anchor_height_xtb: Optional[int] = None,
    tip_height_xtb: Optional[int] = None,
    dual_rail_final: bool = False,
    fee_sats: int = 0,
    fidelity_bond_sats: int = 0,
    params: IrreversibilityParams = IRREVERSIBILITY_PARAMS_V1,
) -> Tuple[float, Dict[str, Any]]:
    """Compute M_irreversibility in [0, inf) from observed chain depth and cost.

    Depth convention: delta_h = max(0, h_tip - h_anchor).
    Measures revision cost of the public commitment ONLY; zero information on truth.
    """
    def _depth(delta_h: int, anchor_h: Optional[int], tip_h: Optional[int]) -> int:
        delta_h = max(0, int(delta_h or 0))
        if delta_h == 0 and anchor_h is not None and tip_h is not None and int(anchor_h) > 0:
            delta_h = max(0, int(tip_h) - int(anchor_h))
        return delta_h

    conf_b = _depth(confirmations_btc, anchor_height_btc, tip_height_btc)
    conf_a = _depth(confirmations_xtb, anchor_height_xtb, tip_height_xtb)
    fees = max(0, int(fee_sats or 0))
    bond = max(0, int(fidelity_bond_sats or 0))
    is_dual = bool(dual_rail_final)

    w_depth_b = math.log1p(conf_b)
    w_depth_a = math.log1p(conf_a) if (is_dual or conf_b == 0) else 0.0
    w_depth = w_depth_b + w_depth_a
    w_fee = params.fee_weight * math.log1p(fees / params.fee_scale_sats)
    w_bond = params.bond_weight * math.log1p(bond / params.bond_scale_sats)
    gamma_rail = params.gamma_dual if is_dual else params.gamma_single

    score = float(gamma_rail * (w_depth + w_fee + w_bond))
    details = {
        "params_version": params.version,
        "confirmations_btc": conf_b,
        "confirmations_xtb": conf_a,
        "dual_rail_final": is_dual,
        "fee_sats": fees,
        "fidelity_bond_sats": bond,
        "w_depth": round(w_depth, 6),
        "w_fee": round(w_fee, 6),
        "w_bond": round(w_bond, 6),
        "gamma_rail": gamma_rail,
    }
    return score, details


def verify_irreversibility_score(irrev: Dict[str, Any], *, tolerance: float = 1e-5) -> List[str]:
    """Deterministically recompute M_irreversibility.score when params_version is known (fail-closed)."""
    errs: List[str] = []
    if not isinstance(irrev, dict):
        return ["epistemic_mass.m_irreversibility: expected JSON object"]

    params_ver = irrev.get("params_version")
    if params_ver not in IRREVERSIBILITY_PARAMS_BY_VERSION:
        return errs

    raw_score = irrev.get("score")
    if isinstance(raw_score, bool) or raw_score is None:
        return ["epistemic_mass.m_irreversibility.score is missing or invalid"]
    try:
        claimed_score = float(raw_score)
    except (TypeError, ValueError):
        return ["epistemic_mass.m_irreversibility.score is not a number"]
    if not math.isfinite(claimed_score):
        return ["epistemic_mass.m_irreversibility.score must be finite"]

    raw_dual = irrev.get("dual_rail_final", False)
    if not isinstance(raw_dual, bool):
        return [
            f"epistemic_mass.m_irreversibility.dual_rail_final must be a boolean (got {type(raw_dual).__name__})"
        ]

    try:
        raw_c_btc = irrev.get("confirmations_btc", 0)
        raw_c_xtb = irrev.get("confirmations_xtb", 0)
        raw_fee = irrev.get("fee_sats", 0)
        raw_bond = irrev.get("fidelity_bond_sats", 0)
        if any(isinstance(v, bool) for v in (raw_c_btc, raw_c_xtb, raw_fee, raw_bond)):
            return ["epistemic_mass.m_irreversibility: boolean values forbidden for numeric components"]
        c_btc = int(raw_c_btc or 0)
        c_xtb = int(raw_c_xtb or 0)
        fee_s = int(raw_fee or 0)
        bond_s = int(raw_bond or 0)
    except (TypeError, ValueError) as exc:
        return [f"epistemic_mass.m_irreversibility: invalid numeric component ({exc})"]

    if c_btc < 0 or c_xtb < 0 or fee_s < 0 or bond_s < 0:
        return ["epistemic_mass.m_irreversibility: negative confirmation/fee/bond values forbidden"]

    expected_score, _ = compute_irreversibility_mass(
        confirmations_btc=c_btc,
        confirmations_xtb=c_xtb,
        dual_rail_final=raw_dual,
        fee_sats=fee_s,
        fidelity_bond_sats=bond_s,
        params=IRREVERSIBILITY_PARAMS_BY_VERSION[params_ver],
    )
    expected_rounded = round(expected_score, 6)
    if abs(claimed_score - expected_rounded) > tolerance:
        errs.append(
            f"epistemic_mass.m_irreversibility.score mismatch: "
            f"claimed={claimed_score:.6f} expected={expected_rounded:.6f} (params={params_ver})"
        )
    return errs


def resolve_verifiability_state(
    verifiability_state: Optional[Union[str, VerifiabilityState]] = None,
    verifiability_evidence: Optional[Dict[str, Any]] = None,
    *,
    claimant_pubkey: Optional[str] = None,
    claimant_pubkeys: Optional[Sequence[str]] = None,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
) -> Tuple[str, Optional[str], Optional[str], str]:
    """Resolve M_verifiability fail-closed under Non-Derivability and Anti-Self-Certification."""
    ev = verifiability_evidence if isinstance(verifiability_evidence, dict) else {}
    raw_state = verifiability_state
    if raw_state is None and ev:
        raw_state = ev.get("state")

    if isinstance(raw_state, VerifiabilityState):
        target_state = raw_state.value
    elif isinstance(raw_state, str) and raw_state.strip():
        target_state = raw_state.strip().upper()
    else:
        target_state = VerifiabilityState.UNVERIFIED.value

    if target_state not in VALID_VERIFIABILITY_STATES:
        raise ValueError(
            f"Invalid M_verifiability state: {target_state!r}. Allowed: {sorted(VALID_VERIFIABILITY_STATES)}"
        )

    mechanism = str(ev.get("mechanism") or "").strip() or None
    evidence_ref = (
        str(
            ev.get("evidence_ref")
            or ev.get("challenge_ref")
            or ev.get("challenge_txid")
            or ev.get("counter_seal_id")
            or ""
        ).strip()
        or None
    )

    if target_state != VerifiabilityState.UNVERIFIED.value:
        ev_errs = validate_verifiability_evidence(
            target_state,
            ev,
            claimant_pubkey=claimant_pubkey,
            claimant_pubkeys=claimant_pubkeys,
            bundle_digest=bundle_digest,
            content_sha256=content_sha256,
        )
        if ev_errs:
            target_state = VerifiabilityState.UNVERIFIED.value
            mechanism = None
            evidence_ref = None
        elif target_state == VerifiabilityState.CHALLENGED.value:
            mechanism = mechanism or "l1_challenge"
            evidence_ref = (
                evidence_ref
                or str(ev.get("challenge_txid") or ev.get("counter_seal_id") or "").strip()
                or None
            )

    if target_state == VerifiabilityState.UNVERIFIED.value:
        notice = UNVERIFIED_CONTENT_NOTICE
    elif target_state == VerifiabilityState.CHALLENGED.value:
        notice = (
            f"CHALLENGED CONTENT: Active dispute or conflicting commitment "
            f"(mechanism={mechanism or 'l1_challenge'}, ref={evidence_ref or 'unspecified'})."
        )
    else:
        notice = (
            f"DEPENDENT ON EXTERNAL MECHANISM ({target_state}): "
            f"Settled via {mechanism} [ref: {evidence_ref}]. PoW guarantees commitment sequence only. "
            f"{external_trust_notice(mechanism)}"
        )

    return target_state, mechanism, evidence_ref, notice


def compute_epistemic_mass(
    *,
    confirmations_btc: int = 0,
    confirmations_xtb: int = 0,
    anchor_height_btc: Optional[int] = None,
    tip_height_btc: Optional[int] = None,
    anchor_height_xtb: Optional[int] = None,
    tip_height_xtb: Optional[int] = None,
    dual_rail_final: bool = False,
    fee_sats: int = 0,
    fidelity_bond_sats: int = 0,
    verifiability_state: Optional[Union[str, VerifiabilityState]] = None,
    verifiability_evidence: Optional[Dict[str, Any]] = None,
    claimant_pubkey: Optional[str] = None,
    claimant_pubkeys: Optional[Sequence[str]] = None,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
) -> EpistemicMass:
    """Compute canonical two-component Epistemic Mass M_E = (M_irreversibility, M_verifiability)."""
    irrev_score, irrev_details = compute_irreversibility_mass(
        confirmations_btc=confirmations_btc,
        confirmations_xtb=confirmations_xtb,
        anchor_height_btc=anchor_height_btc,
        tip_height_btc=tip_height_btc,
        anchor_height_xtb=anchor_height_xtb,
        tip_height_xtb=tip_height_xtb,
        dual_rail_final=dual_rail_final,
        fee_sats=fee_sats,
        fidelity_bond_sats=fidelity_bond_sats,
    )
    v_state, mechanism, evidence_ref, notice = resolve_verifiability_state(
        verifiability_state=verifiability_state,
        verifiability_evidence=verifiability_evidence,
        claimant_pubkey=claimant_pubkey,
        claimant_pubkeys=claimant_pubkeys,
        bundle_digest=bundle_digest,
        content_sha256=content_sha256,
    )
    warning_unverified = v_state == VerifiabilityState.UNVERIFIED.value
    ev_dict = (
        verifiability_evidence
        if (isinstance(verifiability_evidence, dict) and v_state != VerifiabilityState.UNVERIFIED.value)
        else {}
    )
    components = {
        **irrev_details,
        "state": v_state,
        "mechanism": mechanism,
        "evidence_ref": evidence_ref,
        "notice": notice,
    }
    for extra_key in _EVIDENCE_EXTRA_KEYS:
        if ev_dict.get(extra_key) is not None:
            components[extra_key] = ev_dict.get(extra_key)
    return EpistemicMass(
        m_irreversibility=round(irrev_score, 6),
        m_verifiability=v_state,
        components=components,
        warning_unverified=warning_unverified,
    )


def format_epistemic_mass_report(mass: Union[EpistemicMass, Dict[str, Any]]) -> str:
    """Format two-component Epistemic Mass for human-readable CLI verification output."""
    if isinstance(mass, EpistemicMass):
        d = mass.to_dict()
    elif isinstance(mass, dict):
        d = mass
    else:
        raise TypeError("Expected EpistemicMass or dict with two-component M_E decomposition.")

    irrev = d.get("m_irreversibility") or {}
    verif = d.get("m_verifiability") or {}
    score = float(irrev.get("score", 0.0))
    conf_b = int(irrev.get("confirmations_btc", 0))
    fee = int(irrev.get("fee_sats", 0))
    bond = int(irrev.get("fidelity_bond_sats", 0))
    params_version = irrev.get("params_version") or "unversioned"

    state = str(verif.get("state") or VerifiabilityState.UNVERIFIED.value)
    mech = verif.get("mechanism") or "none"
    ev_ref = verif.get("evidence_ref") or "none"
    notice = str(verif.get("notice") or UNVERIFIED_CONTENT_NOTICE)

    lines = [
        "EPISTEMIC MASS M_E = (M_irreversibility, M_verifiability):",
        (
            f"  [1] M_irreversibility : {score:.4f} "
            f"(dh_btc={conf_b}, fee={fee} sats, bond={bond} sats, params={params_version})"
        ),
        "      -> Ordering index of commitment revision cost only; NOT a physical unit or truth score.",
        f"  [2] M_verifiability   : {state} (mechanism={mech}, evidence_ref={ev_ref})",
    ]
    if state == VerifiabilityState.UNVERIFIED.value:
        lines.append(f"      -> NOTICE: {UNVERIFIED_CONTENT_NOTICE}")
    elif state in SETTLED_VERIFIABILITY_STATES:
        lines.append(f"      -> External mechanism: {notice}")
        if EXTERNAL_TRUST_NOTICE.split("{", 1)[0] not in notice:
            lines.append(f"      -> {external_trust_notice(verif.get('mechanism'))}")
    else:
        lines.append(f"      -> Status: {notice}")
    return "\n".join(lines)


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


# ─── Canonical Bitcoin Mainnet OP_RETURN Builder ──────────────────────
def build_op_return_script(payload_bytes: bytes) -> bytes:
    """Build a canonical Bitcoin OP_RETURN scriptPubKey (data <= 80 B, script <= 83 B).

    - 0 <= len <= 75: OP_RETURN || len || data (direct push)
    - 76 <= len <= 80: OP_RETURN || OP_PUSHDATA1 (0x4c) || len || data
    - len > 80: raises ValueError (never silently truncates)
    """
    if not isinstance(payload_bytes, (bytes, bytearray)):
        raise TypeError(f"OP_RETURN payload must be bytes, got {type(payload_bytes).__name__}")
    payload = bytes(payload_bytes)
    length = len(payload)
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
