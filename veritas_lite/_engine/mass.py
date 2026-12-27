# -*- coding: utf-8 -*-
"""Two-component Epistemic Mass M_E = (M_irreversibility, M_verifiability) computation & reporting."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .constants import (
    DEPTH_CONVENTION,
    EXTERNAL_TRUST_NOTICE,
    SETTLED_VERIFIABILITY_STATES,
    UNVERIFIED_CONTENT_NOTICE,
    VerifiabilityState,
    _EVIDENCE_EXTRA_KEYS,
    external_trust_notice,
)
from .verifiability import resolve_verifiability_state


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
            "confirmations_xbt": int(comp.get("confirmations_xbt", comp.get("confirmations_xtb", 0))),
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


def _resolve_xbt_alias(xbt_val: Any, xtb_val: Any, *, default: Any, label: str) -> Any:
    """Resolve canonical `*_xbt` parameter with backward-compatible legacy `*_xtb` alias."""
    if xtb_val is None:
        return xbt_val
    if xbt_val != default and xbt_val != xtb_val:
        raise ValueError(
            f"Conflicting {label}_xbt={xbt_val!r} and legacy {label}_xtb={xtb_val!r}"
        )
    return xtb_val


def compute_irreversibility_mass(
    *,
    confirmations_btc: int = 0,
    confirmations_xbt: int = 0,
    anchor_height_btc: Optional[int] = None,
    tip_height_btc: Optional[int] = None,
    anchor_height_xbt: Optional[int] = None,
    tip_height_xbt: Optional[int] = None,
    dual_rail_final: bool = False,
    fee_sats: int = 0,
    fidelity_bond_sats: int = 0,
    params: IrreversibilityParams = IRREVERSIBILITY_PARAMS_V1,
    confirmations_xtb: Optional[int] = None,
    anchor_height_xtb: Optional[int] = None,
    tip_height_xtb: Optional[int] = None,
) -> Tuple[float, Dict[str, Any]]:
    """Compute M_irreversibility in [0, inf) from observed chain depth and cost.

    Depth convention: delta_h = max(0, h_tip - h_anchor).
    Measures revision cost of the public commitment ONLY; zero information on truth.
    """
    eff_conf_xbt = _resolve_xbt_alias(confirmations_xbt, confirmations_xtb, default=0, label="confirmations")
    eff_anchor_xbt = _resolve_xbt_alias(anchor_height_xbt, anchor_height_xtb, default=None, label="anchor_height")
    eff_tip_xbt = _resolve_xbt_alias(tip_height_xbt, tip_height_xtb, default=None, label="tip_height")

    def _depth(delta_h: int, anchor_h: Optional[int], tip_h: Optional[int]) -> int:
        delta_h = max(0, int(delta_h or 0))
        if delta_h == 0 and anchor_h is not None and tip_h is not None and int(anchor_h) > 0:
            delta_h = max(0, int(tip_h) - int(anchor_h))
        return delta_h

    conf_b = _depth(confirmations_btc, anchor_height_btc, tip_height_btc)
    conf_a = _depth(eff_conf_xbt, eff_anchor_xbt, eff_tip_xbt)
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
        "confirmations_xbt": conf_a,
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

    raw_c_btc = irrev.get("confirmations_btc")
    if type(raw_c_btc) is not int or raw_c_btc < 0:
        return ["epistemic_mass.m_irreversibility: confirmations_btc must be a non-negative integer"]
    has_xbt = "confirmations_xbt" in irrev
    has_xtb = "confirmations_xtb" in irrev
    c_xbt = 0
    if has_xbt:
        raw_c_xbt = irrev.get("confirmations_xbt")
        if type(raw_c_xbt) is not int or raw_c_xbt < 0:
            return ["epistemic_mass.m_irreversibility: confirmations_xbt must be a non-negative integer"]
        c_xbt = raw_c_xbt
    if has_xtb:
        raw_c_xtb = irrev.get("confirmations_xtb")
        if type(raw_c_xtb) is not int or raw_c_xtb < 0:
            return ["epistemic_mass.m_irreversibility: confirmations_xtb must be a non-negative integer"]
        if has_xbt and raw_c_xtb != c_xbt:
            return [
                f"epistemic_mass.m_irreversibility: conflicting confirmations_xbt={c_xbt} and legacy confirmations_xtb={raw_c_xtb}"
            ]
        c_xbt = raw_c_xtb
    raw_fee = irrev.get("fee_sats")
    if type(raw_fee) is not int or raw_fee < 0:
        return ["epistemic_mass.m_irreversibility: fee_sats must be a non-negative integer"]
    raw_bond = irrev.get("fidelity_bond_sats")
    if type(raw_bond) is not int or raw_bond < 0:
        return ["epistemic_mass.m_irreversibility: fidelity_bond_sats must be a non-negative integer"]
    c_btc = raw_c_btc
    fee_s = raw_fee
    bond_s = raw_bond

    expected_score, _ = compute_irreversibility_mass(
        confirmations_btc=c_btc,
        confirmations_xbt=c_xbt,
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


def compute_epistemic_mass(
    *,
    confirmations_btc: int = 0,
    confirmations_xbt: int = 0,
    anchor_height_btc: Optional[int] = None,
    tip_height_btc: Optional[int] = None,
    anchor_height_xbt: Optional[int] = None,
    tip_height_xbt: Optional[int] = None,
    dual_rail_final: bool = False,
    fee_sats: int = 0,
    fidelity_bond_sats: int = 0,
    verifiability_state: Optional[Union[str, VerifiabilityState]] = None,
    verifiability_evidence: Optional[Dict[str, Any]] = None,
    claimant_pubkey: Optional[str] = None,
    claimant_pubkeys: Optional[Sequence[str]] = None,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
    claimant_pqc_pubkeys: Optional[Sequence[str]] = None,
    require_pqc: bool = False,
    confirmations_xtb: Optional[int] = None,
    anchor_height_xtb: Optional[int] = None,
    tip_height_xtb: Optional[int] = None,
) -> EpistemicMass:
    """Compute canonical two-component Epistemic Mass M_E = (M_irreversibility, M_verifiability)."""
    irrev_score, irrev_details = compute_irreversibility_mass(
        confirmations_btc=confirmations_btc,
        confirmations_xbt=confirmations_xbt,
        anchor_height_btc=anchor_height_btc,
        tip_height_btc=tip_height_btc,
        anchor_height_xbt=anchor_height_xbt,
        tip_height_xbt=tip_height_xbt,
        dual_rail_final=dual_rail_final,
        fee_sats=fee_sats,
        fidelity_bond_sats=fidelity_bond_sats,
        confirmations_xtb=confirmations_xtb,
        anchor_height_xtb=anchor_height_xtb,
        tip_height_xtb=tip_height_xtb,
    )
    v_state, mechanism, evidence_ref, notice = resolve_verifiability_state(
        verifiability_state=verifiability_state,
        verifiability_evidence=verifiability_evidence,
        claimant_pubkey=claimant_pubkey,
        claimant_pubkeys=claimant_pubkeys,
        bundle_digest=bundle_digest,
        content_sha256=content_sha256,
        claimant_pqc_pubkeys=claimant_pqc_pubkeys,
        require_pqc=require_pqc,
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
