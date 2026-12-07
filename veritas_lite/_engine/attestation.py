# -*- coding: utf-8 -*-
"""Cryptographic attestation message canonicalization, signing, and verification."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence

from .constants import (
    CHALLENGE_ATTESTATION_SCHEME,
    MIN_CONSENSUS_WINDOW_BLOCKS,
    SETTLED_VERIFIABILITY_STATES,
    SETTLEMENT_ATTESTATION_SCHEME,
    VerifiabilityState,
    _has_control_chars,
    _is_hex128,
    _is_hex64,
)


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
    from ..crypto_core import sign_schnorr, xonly_pubkey_from_privkey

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
    from ..crypto_core import sign_schnorr, xonly_pubkey_from_privkey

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
    from ..crypto_core import verify_schnorr

    errs: List[str] = []
    if not isinstance(raw_sigs, dict) or not raw_sigs:
        errs.append(
            f"epistemic_mass.m_verifiability: cryptographic attestation requires '{field_name}' "
            f"mapping independent pubkeys to valid 128-hex BIP-340 Schnorr signatures"
        )
        return errs

    independent_pk_set = set(independent_pks)
    norm_sigs: Dict[str, str] = {}
    for raw_k, raw_v in raw_sigs.items():
        if not isinstance(raw_k, str):
            errs.append(
                f"epistemic_mass.m_verifiability: '{field_name}' contains non-string pubkey key {raw_k!r}"
            )
            continue
        nk = raw_k.strip().lower()
        if nk in norm_sigs:
            errs.append(
                f"epistemic_mass.m_verifiability: duplicate or case-colliding pubkey key '{nk[:12]}...' in '{field_name}'"
            )
            continue
        if nk not in independent_pk_set:
            errs.append(
                f"epistemic_mass.m_verifiability: unexpected or claimant pubkey '{nk[:12]}...' in '{field_name}'"
            )
            continue
        if not isinstance(raw_v, str):
            errs.append(
                f"epistemic_mass.m_verifiability: non-string signature for '{nk[:12]}...' in '{field_name}'"
            )
            continue
        norm_sigs[nk] = raw_v.strip().lower()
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
