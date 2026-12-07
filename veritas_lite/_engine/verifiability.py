# -*- coding: utf-8 -*-
"""Verifiability evidence validation, Anti-Self-Certification, and state resolution."""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from .attestation import (
    _verify_independent_sigs,
    canonical_challenge_message,
    canonical_settlement_message,
)
from .constants import (
    ALLOWED_CONSENSUS_MECHANISMS,
    ALLOWED_ORACLE_MECHANISMS,
    CHALLENGE_ATTESTATION_SCHEME,
    MIN_CONSENSUS_WINDOW_BLOCKS,
    MIN_QUORUM_INDEPENDENT_SIGNERS,
    SETTLEMENT_ATTESTATION_SCHEME,
    UNVERIFIED_CONTENT_NOTICE,
    VALID_VERIFIABILITY_STATES,
    VerifiabilityState,
    _FORBIDDEN_SELF_DERIVED_MECHANISMS,
    _has_control_chars,
    _is_hex128,
    _is_hex64,
    _is_hex64_ref,
    external_trust_notice,
)


def _partition_independent_pubkeys(
    raw_pks: Sequence[Any],
    *,
    field_name: str,
    state: str,
    claimant_pks: Set[str],
    errs: List[str],
) -> Tuple[List[str], bool]:
    """Validate 64-hex pubkeys and enforce Anti-Self-Certification against claimant_pks."""
    valid_pks: List[str] = []
    for pk in raw_pks:
        if not _is_hex64(pk):
            errs.append(f"epistemic_mass.m_verifiability: invalid {field_name} entry ({pk!r}); expected 64-hex")
        else:
            valid_pks.append(str(pk).strip().lower())
    unique_all = list(dict.fromkeys(valid_pks))
    self_certified_pks = [pk for pk in unique_all if pk in claimant_pks]
    independent = [pk for pk in unique_all if pk not in claimant_pks]
    if self_certified_pks:
        errs.append(
            f"epistemic_mass.m_verifiability: Anti-Self-Certification violation — "
            f"claimant pubkey cannot appear in {field_name} for {state}"
        )
    return independent, bool(self_certified_pks)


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
    if "claimant_pubkey" in ev and ev.get("claimant_pubkey") is not None:
        ev_claimant_pk = ev.get("claimant_pubkey")
        if not _is_hex64(ev_claimant_pk):
            errs.append("epistemic_mass.m_verifiability: invalid claimant_pubkey (expected 64-hex x-only pubkey)")
        else:
            claimant_pks.add(str(ev_claimant_pk).strip().lower())

    if "attestation_scheme" in ev and ev.get("attestation_scheme") is not None:
        raw_scheme = ev.get("attestation_scheme")
        if not isinstance(raw_scheme, str) or not raw_scheme.strip():
            errs.append("epistemic_mass.m_verifiability: attestation_scheme must be a non-empty string when present")
        else:
            scheme_val = raw_scheme.strip()
            allowed_schemes = (
                {CHALLENGE_ATTESTATION_SCHEME, "veritas/challenge/v2"}
                if state == VerifiabilityState.CHALLENGED.value
                else {SETTLEMENT_ATTESTATION_SCHEME, "veritas/settle/v2"}
            )
            if scheme_val not in allowed_schemes:
                errs.append(
                    f"epistemic_mass.m_verifiability: unknown attestation_scheme={scheme_val!r} for {state}"
                )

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
            errs.append(f"epistemic_mass.m_verifiability: '{ref_field}' must not contain control characters (\\n, \\r, \\x00)")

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
            errs.append("epistemic_mass.m_verifiability: CHALLENGED requires challenge_txid (64-hex) or counter_seal_id")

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
            errs.append("epistemic_mass.m_verifiability: CHALLENGED requires a valid 128-hex BIP-340 'challenger_sig'")
        elif _is_hex64(challenger_pk):
            if not _is_hex64(eff_target_digest):
                errs.append("epistemic_mass.m_verifiability: CHALLENGED signature verification requires 64-hex bundle_digest (or content_sha256)")
            else:
                from ..crypto_core import verify_schnorr

                ref = challenge_txid or counter_seal_id
                raw_scheme = ev.get("attestation_scheme")
                att_scheme = raw_scheme.strip() if isinstance(raw_scheme, str) else ""
                if att_scheme == "veritas/challenge/v2":
                    from ..pqc_core import canonical_challenge_message_v2

                    msg = canonical_challenge_message_v2(eff_target_digest, ref)
                else:
                    msg = canonical_challenge_message(eff_target_digest, ref)
                try:
                    ok = verify_schnorr(bytes.fromhex(challenger_pk), msg, bytes.fromhex(challenger_sig))
                except Exception as exc:
                    errs.append(f"epistemic_mass.m_verifiability: challenger_sig verify error ({exc})")
                else:
                    if not ok:
                        errs.append("epistemic_mass.m_verifiability: challenger_sig BIP-340 Schnorr signature INVALID")
        return errs

    if state == VerifiabilityState.SETTLED_BY_ORACLE.value:
        if not mechanism or not evidence_ref:
            errs.append("epistemic_mass.m_verifiability: SETTLED_BY_ORACLE requires non-empty mechanism and evidence_ref")
            return errs
        if mechanism not in ALLOWED_ORACLE_MECHANISMS:
            errs.append(
                f"epistemic_mass.m_verifiability: disallowed mechanism={mechanism!r} for SETTLED_BY_ORACLE; "
                f"allowed: {sorted(ALLOWED_ORACLE_MECHANISMS)}"
            )
        if not _is_hex64_ref(evidence_ref):
            errs.append("epistemic_mass.m_verifiability: SETTLED_BY_ORACLE requires 64-hex evidence_ref (txid or sha256)")
        res_hash = str(ev.get("resolution_hash") or "").strip()
        if not _is_hex64(res_hash):
            errs.append("epistemic_mass.m_verifiability: SETTLED_BY_ORACLE requires 64-hex resolution_hash")

        raw_verifiers = ev.get("verifier_pubkeys")
        if not isinstance(raw_verifiers, (list, tuple)) or len(raw_verifiers) == 0:
            errs.append("epistemic_mass.m_verifiability: SETTLED_BY_ORACLE requires non-empty verifier_pubkeys")
        else:
            independent, has_self_cert = _partition_independent_pubkeys(
                raw_verifiers, field_name="verifier_pubkeys", state=state, claimant_pks=claimant_pks, errs=errs
            )
            if not has_self_cert and len(independent) < 1:
                errs.append("epistemic_mass.m_verifiability: at least 1 independent verifier_pubkey (!= claimant_pubkey) required")
            req_signers = MIN_QUORUM_INDEPENDENT_SIGNERS if mechanism == "multiparty_witness_quorum" else 1
            if len(independent) < req_signers:
                errs.append(
                    f"epistemic_mass.m_verifiability: {mechanism} requires at least "
                    f"{req_signers} independent verifiers (got {len(independent)})"
                )
            elif not _is_hex64(eff_target_digest):
                errs.append("epistemic_mass.m_verifiability: SETTLED_BY_ORACLE cryptographic verification requires 64-hex bundle_digest (or content_sha256)")
            else:
                raw_scheme = ev.get("attestation_scheme")
                att_scheme = raw_scheme.strip() if isinstance(raw_scheme, str) else ""
                if att_scheme == "veritas/settle/v2":
                    from ..pqc_core import canonical_settlement_message_v2

                    msg = canonical_settlement_message_v2(state, eff_target_digest, mechanism, evidence_ref, res_hash)
                else:
                    msg = canonical_settlement_message(state, eff_target_digest, mechanism, evidence_ref, res_hash)
                errs.extend(_verify_independent_sigs(
                    independent_pks=independent, raw_sigs=ev.get("verifier_sigs"),
                    message=msg, field_name="verifier_sigs", required_count=req_signers,
                ))
        return errs

    if state == VerifiabilityState.SETTLED_BY_CONSENSUS.value:
        if not mechanism or not evidence_ref:
            errs.append("epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS requires non-empty mechanism and evidence_ref")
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
            errs.append("epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS requires quorum_pubkeys with >= 2 independent keys")
        else:
            independent, has_self_cert = _partition_independent_pubkeys(
                raw_quorum, field_name="quorum_pubkeys", state=state, claimant_pks=claimant_pks, errs=errs
            )
            if not has_self_cert:
                if len(independent) < MIN_QUORUM_INDEPENDENT_SIGNERS:
                    errs.append(
                        f"epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS requires at least "
                        f"{MIN_QUORUM_INDEPENDENT_SIGNERS} independent quorum_pubkeys (got {len(independent)})"
                    )
                elif not _is_hex64(eff_target_digest):
                    errs.append("epistemic_mass.m_verifiability: SETTLED_BY_CONSENSUS cryptographic verification requires 64-hex bundle_digest (or content_sha256)")
                else:
                    raw_scheme = ev.get("attestation_scheme")
                    att_scheme = raw_scheme.strip() if isinstance(raw_scheme, str) else ""
                    eff_win = raw_window if valid_window_int else None
                    if att_scheme == "veritas/settle/v2":
                        from ..pqc_core import canonical_settlement_message_v2

                        msg = canonical_settlement_message_v2(
                            state, eff_target_digest, mechanism, evidence_ref, "",
                            window_blocks=eff_win,
                        )
                    else:
                        msg = canonical_settlement_message(
                            state, eff_target_digest, mechanism, evidence_ref, "",
                            window_blocks=eff_win,
                        )
                    errs.extend(_verify_independent_sigs(
                        independent_pks=independent, raw_sigs=ev.get("quorum_sigs"),
                        message=msg, field_name="quorum_sigs", required_count=MIN_QUORUM_INDEPENDENT_SIGNERS,
                    ))
        return errs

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
        raise ValueError(f"Invalid M_verifiability state: {target_state!r}. Allowed: {sorted(VALID_VERIFIABILITY_STATES)}")

    mechanism = str(ev.get("mechanism") or "").strip() or None
    evidence_ref = (
        str(ev.get("evidence_ref") or ev.get("challenge_ref") or ev.get("challenge_txid") or ev.get("counter_seal_id") or "").strip()
        or None
    )

    if target_state != VerifiabilityState.UNVERIFIED.value:
        ev_errs = validate_verifiability_evidence(
            target_state, ev, claimant_pubkey=claimant_pubkey,
            claimant_pubkeys=claimant_pubkeys, bundle_digest=bundle_digest, content_sha256=content_sha256,
        )
        if ev_errs:
            target_state = VerifiabilityState.UNVERIFIED.value
            mechanism = None
            evidence_ref = None
        elif target_state == VerifiabilityState.CHALLENGED.value:
            mechanism = mechanism or "l1_challenge"
            evidence_ref = evidence_ref or str(ev.get("challenge_txid") or ev.get("counter_seal_id") or "").strip() or None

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
