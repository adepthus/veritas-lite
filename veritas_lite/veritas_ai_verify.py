# -*- coding: utf-8 -*-
"""Fail-closed verifier for `veritas_ai_bundle_v1`.

License: Apache-2.0 (see LICENSE and NOTICE).

Verifies:
  - Bundle structure and content hashes (SHA-256 + BLAKE2b-256 against --content),
  - Deterministic seal_id reconstruction,
  - BIP-340 Schnorr two-layer envelope signatures (`veritas/bundle-sig/v1`):
      * Layer 1 (author commitment): `AUTHOR_COMMITMENT_FIELDS` (`schema`, `created_at`,
        `content_sha256`, `content_blake2b`, `content_name`, `identity`, `seal`, `ai_claim`)
        -> defines canonical `bundle_digest`, signed by the author,
      * Layer 2 (mutable post-signing state): `l1`, `l2`, and `epistemic_mass` sit beside
        the author's signature so chain depth growth and external CHALLENGED / SETTLED_*
        attestations (bound cryptographically to `bundle_digest`) never invalidate the author
        signature,
      * Explicit legacy content-hash-only fallback (rejected under `--require-envelope-signature`),
  - Canonical Bitcoin Mainnet OP_RETURN scripts when present in `l1.op_return_hex`,
  - Two-component Epistemic Mass M_E = (M_irreversibility, M_verifiability):
      * deterministically recomputes `m_irreversibility.score` for known `params_version`,
      * cryptographically verifies BIP-340 verifier/quorum/challenger attestations,
      * rejects forbidden scalar truth keys (SCALAR_TRUTH),
      * enforces Anti-Self-Certification and external evidence v1,
      * rejects deriving verifiability from PoW / block height / anchor depth,
      * marks unversioned or missing mass as LEGACY_NONCANONICAL (fails under --require-canonical-mass).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from ._json_strict import strict_json_load_file
from .veritas_ai_bundle import (
    BUNDLE_SIG_SCHEME_V1,
    BUNDLE_SIG_SCHEME_V2,
    MAX_BUNDLE_SIGNATURES,
    SCHEMA,
    canonical_bundle_signing_bytes,
    canonical_bundle_signing_bytes_v2,
    compute_bundle_digest,
    validate_ai_bundle_structure,
)
from .veritas_engine import (
    IRREVERSIBILITY_PARAMS_BY_VERSION,
    SETTLED_VERIFIABILITY_STATES,
    UNVERIFIED_CONTENT_NOTICE,
    VALID_VERIFIABILITY_STATES,
    VerifiabilityState,
    external_trust_notice,
    format_epistemic_mass_report,
    validate_verifiability_evidence,
    verify_irreversibility_score,
)

EPISTEMIC_MASS_STATUS_CANONICAL = "CANONICAL"
EPISTEMIC_MASS_STATUS_LEGACY = "LEGACY_NONCANONICAL"
EPISTEMIC_MASS_STATUS_INVALID = "INVALID"

LEGACY_NONCANONICAL_NOTE = (
    "epistemic_mass_status=LEGACY_NONCANONICAL: bundle lacks a two-component epistemic_mass section "
    "(or known params_version); mass is NOT canonical."
)

_SCALAR_MASS_KEYS = frozenset({
    "mass",
    "truth",
    "truth_score",
    "truth_value",
    "truth_mass",
    "epistemic_score",
    "epistemic_truth",
    "m_e",
})

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}\Z")
_LOWER_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
_HEX_EVEN = re.compile(r"^[0-9a-fA-F]+\Z")
_NOTARY_SEAL = re.compile(r"^VERITAS-([0-9A-F]{8})-\d+\Z")


def validate_op_return_hex(opr_hex: str) -> List[str]:
    """Validate canonical Bitcoin Mainnet OP_RETURN script hex (1..80 B data / <= 83 B script)."""
    errs: List[str] = []
    h = str(opr_hex or "").strip().lower()
    if not h:
        return ["op_return_hex is empty"]
    if len(h) % 2 != 0 or not _HEX_EVEN.match(h):
        return ["op_return_hex is not valid hex"]
    if not h.startswith("6a"):
        return ["op_return_hex does not start with OP_RETURN (0x6a)"]
    if len(h) > 166:
        return [f"op_return_hex exceeds 83-byte standard limit ({len(h) // 2} B > 83 B)"]
    script_bytes = bytes.fromhex(h)
    if len(script_bytes) < 3:
        return ["op_return_hex payload is empty (requires 1..80 bytes)"]
    op1 = script_bytes[1]
    if 1 <= op1 <= 75:
        if len(script_bytes) != 2 + op1:
            errs.append("op_return_hex pushdata length mismatch (direct push 1..75 B)")
    elif op1 == 0x4C:
        if len(script_bytes) < 4:
            errs.append("op_return_hex truncated OP_PUSHDATA1")
        else:
            dlen = script_bytes[2]
            if not (76 <= dlen <= 80) or len(script_bytes) != 3 + dlen:
                errs.append("op_return_hex invalid OP_PUSHDATA1 range (expected 76..80 B)")
    else:
        errs.append("op_return_hex uses non-canonical push opcode")
    return errs


def resolve_identity_pubkey(identity: Any) -> Tuple[Optional[str], List[str]]:
    """Resolve and validate the untweaked BIP-340 x-only pubkey from ``identity``.

    Accepts ``pubkey_xonly`` (canonical) and/or ``taproot_xonly`` (legacy alias).
    Fails closed when both are non-empty and disagree, or when ``key_type`` is
    present and non-empty and not equal to ``"bip340-untweaked-xonly"``.
    """
    if identity is None:
        return None, []
    if not isinstance(identity, dict):
        return None, ["identity must be a JSON object"]

    errs: List[str] = []
    raw_kt_val = identity.get("key_type")
    if raw_kt_val is not None:
        raw_kt = str(raw_kt_val).strip()
        if raw_kt and raw_kt != "bip340-untweaked-xonly":
            errs.append(
                f"identity: unsupported key_type={raw_kt!r} (expected 'bip340-untweaked-xonly')"
            )

    raw_pk = str(identity.get("pubkey_xonly") or "").strip().lower()
    raw_tap = str(identity.get("taproot_xonly") or "").strip().lower()

    if raw_pk and not _HEX64.match(raw_pk):
        errs.append("identity: pubkey_xonly is not a valid 64-char hex x-only pubkey")
    if raw_tap and not _HEX64.match(raw_tap):
        errs.append("identity: taproot_xonly is not a valid 64-char hex x-only pubkey")

    if raw_pk and raw_tap and raw_pk != raw_tap:
        errs.append("identity: pubkey_xonly != taproot_xonly (alias mismatch)")

    if errs:
        return None, errs

    return (raw_pk or raw_tap or None), []


def validate_epistemic_mass_section(
    epistemic_mass: Any,
    *,
    seal: Optional[Dict[str, Any]] = None,
    l1: Optional[Dict[str, Any]] = None,
    identity: Optional[Dict[str, Any]] = None,
    claimant_pubkey: Optional[str] = None,
    claimant_pubkeys: Optional[Sequence[str]] = None,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
    claimant_pqc_pubkeys: Optional[Sequence[str]] = None,
    require_pqc: bool = False,
) -> Tuple[List[str], List[str]]:
    """Validate two-component `epistemic_mass`, recompute `score`, and enforce BIP-340 attestations."""
    errs: List[str] = []
    notes: List[str] = []

    ident_pub, ident_errs = resolve_identity_pubkey(identity)
    errs.extend(ident_errs)

    eff_claimant_pk = str(claimant_pubkey or ident_pub or "").strip() or None

    eff_claimant_set: Set[str] = set()
    for raw_pk in (claimant_pubkey, ident_pub):
        s_pk = str(raw_pk or "").strip().lower()
        if s_pk and _HEX64.match(s_pk):
            eff_claimant_set.add(s_pk)
    if claimant_pubkeys is not None:
        if isinstance(claimant_pubkeys, str):
            s_pk = claimant_pubkeys.strip().lower()
            if s_pk and _HEX64.match(s_pk):
                eff_claimant_set.add(s_pk)
        else:
            for raw_pk in claimant_pubkeys:
                s_pk = str(raw_pk or "").strip().lower()
                if s_pk and _HEX64.match(s_pk):
                    eff_claimant_set.add(s_pk)
    eff_claimant_pks = sorted(eff_claimant_set)

    if epistemic_mass is None:
        notes.append(LEGACY_NONCANONICAL_NOTE)
        return errs, notes

    if isinstance(epistemic_mass, (int, float, str, bool, list)):
        errs.append(
            "epistemic_mass: forbidden scalar value — requires two-component decomposition "
            "(m_irreversibility, m_verifiability); PoW measures commitment irreversibility only."
        )
        return errs, notes

    if not isinstance(epistemic_mass, dict):
        errs.append("epistemic_mass: expected JSON object with m_irreversibility and m_verifiability")
        return errs, notes

    if "m_irreversibility" not in epistemic_mass or "m_verifiability" not in epistemic_mass:
        errs.append(
            "epistemic_mass: missing required decomposition into 'm_irreversibility' and 'm_verifiability'"
        )
        return errs, notes

    irrev = epistemic_mass.get("m_irreversibility")
    verif = epistemic_mass.get("m_verifiability")

    if not isinstance(irrev, dict):
        errs.append("epistemic_mass.m_irreversibility: expected JSON object")
        return errs, notes
    if not isinstance(verif, dict):
        errs.append("epistemic_mass.m_verifiability: expected JSON object")
        return errs, notes

    missing_irrev = False
    for k in ("confirmations_btc", "fee_sats", "fidelity_bond_sats"):
        if k not in irrev:
            errs.append(f"epistemic_mass.m_irreversibility: missing required field '{k}'")
            missing_irrev = True

    score_valid = True
    raw_score = irrev.get("score", 0.0)
    if isinstance(raw_score, bool) or not isinstance(raw_score, (int, float)):
        errs.append("epistemic_mass.m_irreversibility.score is not a number")
        score = 0.0
        score_valid = False
    else:
        score = float(raw_score)
        if not math.isfinite(score):
            errs.append("epistemic_mass.m_irreversibility.score must be finite")
            score_valid = False
        elif score < 0:
            errs.append("epistemic_mass.m_irreversibility.score must be >= 0")
            score_valid = False

    # Deterministically recompute M_irreversibility.score when params_version is known
    if score_valid and not missing_irrev:
        errs.extend(verify_irreversibility_score(irrev))

    state = str(verif.get("state") or "").strip().upper()
    if state not in VALID_VERIFIABILITY_STATES:
        errs.append(
            f"epistemic_mass.m_verifiability.state={state!r} outside {sorted(VALID_VERIFIABILITY_STATES)}"
        )
        return errs, notes

    mechanism = str(verif.get("mechanism") or "").strip()
    evidence_ref = str(verif.get("evidence_ref") or "").strip()
    notice = str(verif.get("notice") or "").strip()

    if state != VerifiabilityState.UNVERIFIED.value:
        errs.extend(
            validate_verifiability_evidence(
                state,
                verif,
                claimant_pubkey=eff_claimant_pk,
                claimant_pubkeys=eff_claimant_pks,
                bundle_digest=bundle_digest,
                content_sha256=content_sha256,
            )
        )
    else:
        if UNVERIFIED_CONTENT_NOTICE not in notice:
            errs.append(
                f"epistemic_mass.m_verifiability.notice: UNVERIFIED requires explicit notice {UNVERIFIED_CONTENT_NOTICE!r}"
            )

    from .pqc_core import evidence_has_pqc_fields, validate_pqc_verifiability_evidence

    if evidence_has_pqc_fields(verif) or (require_pqc and state != VerifiabilityState.UNVERIFIED.value):
        pqc_claimant_set: Set[str] = set()
        ident_pqc = identity.get("pqc_pubkey") if isinstance(identity, dict) else None
        if isinstance(ident_pqc, str) and ident_pqc.strip():
            pqc_claimant_set.add(ident_pqc.strip())
        if claimant_pqc_pubkeys is not None:
            for item_pqc in claimant_pqc_pubkeys:
                if isinstance(item_pqc, str) and item_pqc.strip():
                    pqc_claimant_set.add(item_pqc.strip())
        eff_target = str(
            bundle_digest
            or verif.get("bundle_digest")
            or content_sha256
            or verif.get("content_sha256")
            or ""
        ).strip().lower()
        for p_err in validate_pqc_verifiability_evidence(
            state,
            verif,
            claimant_pqc_pubkeys=sorted(pqc_claimant_set),
            eff_target_digest=eff_target,
            require_pqc=require_pqc,
        ):
            if p_err not in errs:
                errs.append(p_err)

    if not errs:
        if state == VerifiabilityState.UNVERIFIED.value:
            notes.append(
                f"epistemic_mass: m_irreversibility={score:.4f}, m_verifiability=UNVERIFIED — {UNVERIFIED_CONTENT_NOTICE}"
            )
        else:
            notes.append(
                f"epistemic_mass: m_irreversibility={score:.4f}, m_verifiability={state} "
                f"(mechanism={mechanism}, evidence_ref={evidence_ref})"
            )
            if state in SETTLED_VERIFIABILITY_STATES:
                notes.append(f"epistemic_mass: {external_trust_notice(mechanism)}")

    return errs, notes


def classify_epistemic_mass(bundle: Dict[str, Any]) -> str:
    em = bundle.get("epistemic_mass") if isinstance(bundle, dict) else None
    if em is None:
        return EPISTEMIC_MASS_STATUS_LEGACY
    if not isinstance(em, dict):
        return EPISTEMIC_MASS_STATUS_INVALID
    irrev = em.get("m_irreversibility")
    if not isinstance(irrev, dict) or not isinstance(em.get("m_verifiability"), dict):
        return EPISTEMIC_MASS_STATUS_INVALID
    if irrev.get("params_version") not in IRREVERSIBILITY_PARAMS_BY_VERSION:
        return EPISTEMIC_MASS_STATUS_LEGACY
    return EPISTEMIC_MASS_STATUS_CANONICAL


def _top_level_scalar_mass_keys(bundle: Dict[str, Any]) -> List[str]:
    found: List[str] = [
        str(k) for k in bundle.keys()
        if str(k).lower() in _SCALAR_MASS_KEYS
    ]
    extra = bundle.get("extra")
    if isinstance(extra, dict):
        for k in extra.keys():
            if str(k).lower() in _SCALAR_MASS_KEYS:
                found.append(f"extra.{k}")
    return found


def _hash_file(path: str) -> Tuple[str, str]:
    sha = hashlib.sha256()
    b2b = hashlib.blake2b(digest_size=32)
    with open(path, "rb") as cf:
        for chunk in iter(lambda: cf.read(1 << 20), b""):
            sha.update(chunk)
            b2b.update(chunk)
    return sha.hexdigest(), b2b.hexdigest()


def _expected_seal_id(seal: Dict[str, Any], content_sha: str) -> Optional[str]:
    sid = str(seal.get("seal_id") or "")
    m = _NOTARY_SEAL.match(sid)
    if m:
        return f"VERITAS-{content_sha[:8].upper()}-{sid.rsplit('-', 1)[1]}"
    glyph = seal.get("glyph")
    tag = seal.get("epistemic_tag", seal.get("layer_tag"))
    if glyph is None or tag is None or not seal.get("hash_a"):
        return None
    from . import veritas_engine as ve

    dual = bool(seal.get("hash_b"))
    args_single = (seal.get("height_a"), seal.get("hash_a"), glyph, tag)
    args_dual = (seal.get("height_a"), seal.get("hash_a"), seal.get("height_b"), seal.get("hash_b"), glyph, tag)
    if sid.startswith(ve.SEAL_ID_BLAKE2B_PREFIX):
        return ve.generate_dual_blake2b_seal_id(*args_dual) if dual else ve.generate_blake2b_seal_id(*args_single)
    if sid.startswith(ve.SEAL_ID_SHA256_PREFIX):
        return ve.generate_dual_sha256_seal_id(*args_dual) if dual else ve.generate_sha256_seal_id(*args_single)
    if sid.startswith("0x"):
        return ve.generate_dual_seal_id(*args_dual) if dual else ve.generate_deterministic_seal_id(*args_single)
    return None


def _signature_entries(bundle: Dict[str, Any]) -> List[Dict[str, Any]]:
    sigs = bundle.get("signatures")
    if sigs is None:
        return []
    ident = bundle.get("identity") if isinstance(bundle.get("identity"), dict) else {}
    ident_pub, ident_errs = resolve_identity_pubkey(ident)
    default_pub = ident_pub or ""
    ident_invalid = "; ".join(ident_errs) if ident_errs else ""
    entries: List[Dict[str, Any]] = []
    if isinstance(sigs, dict):
        sig_hex = str(sigs.get("schnorr_hex") or sigs.get("sig") or "").strip()
        explicit_pub = str(sigs.get("pubkey") or "").strip()
        scheme = str(sigs.get("scheme") or "").strip()
        bundle_digest = str(sigs.get("bundle_digest") or "").strip()
        if sig_hex:
            entry: Dict[str, Any] = {
                "sig": sig_hex,
                "pubkey": explicit_pub or default_pub,
                "explicit_pubkey": explicit_pub,
                "scheme": scheme,
                "bundle_digest": bundle_digest,
                "pqc_alg": sigs.get("pqc_alg"),
                "pqc_pubkey": sigs.get("pqc_pubkey") if "pqc_pubkey" in sigs else ident.get("pqc_pubkey"),
                "explicit_pqc_pubkey": sigs.get("pqc_pubkey"),
                "pqc_sig": sigs.get("pqc_sig"),
            }
            if ident_invalid and not explicit_pub:
                entry["invalid"] = ident_invalid
            entries.append(entry)
        elif sigs:
            entries.append({
                "sig": "",
                "pubkey": explicit_pub or default_pub,
                "explicit_pubkey": explicit_pub,
                "scheme": scheme,
                "bundle_digest": bundle_digest,
                "pqc_alg": sigs.get("pqc_alg"),
                "pqc_pubkey": sigs.get("pqc_pubkey"),
                "explicit_pqc_pubkey": sigs.get("pqc_pubkey"),
                "pqc_sig": sigs.get("pqc_sig"),
                "invalid": ident_invalid or "incomplete signature metadata (non-empty signatures object missing schnorr_hex)",
            })
    elif isinstance(sigs, list):
        for item in sigs:
            if isinstance(item, dict):
                sig_hex = str(item.get("sig") or item.get("schnorr_hex") or "").strip()
                explicit_pub = str(item.get("pubkey") or "").strip()
                entry = {
                    "sig": sig_hex,
                    "pubkey": explicit_pub or default_pub,
                    "explicit_pubkey": explicit_pub,
                    "scheme": str(item.get("scheme") or "").strip(),
                    "bundle_digest": str(item.get("bundle_digest") or "").strip(),
                    "pqc_alg": item.get("pqc_alg"),
                    "pqc_pubkey": item.get("pqc_pubkey") if "pqc_pubkey" in item else ident.get("pqc_pubkey"),
                    "explicit_pqc_pubkey": item.get("pqc_pubkey"),
                    "pqc_sig": item.get("pqc_sig"),
                }
                if ident_invalid and not explicit_pub:
                    entry["invalid"] = ident_invalid
                elif not sig_hex:
                    entry["invalid"] = "incomplete signature metadata (signature entry missing schnorr_hex)"
                entries.append(entry)
            else:
                entries.append({
                    "sig": "",
                    "pubkey": "",
                    "explicit_pubkey": "",
                    "scheme": "",
                    "bundle_digest": "",
                    "invalid": "signature entry is not an object",
                })
    else:
        entries.append({
            "sig": "",
            "pubkey": "",
            "explicit_pubkey": "",
            "scheme": "",
            "bundle_digest": "",
            "invalid": "signatures must be a JSON object or array",
        })
    return entries


def _collect_claimant_pubkeys(
    bundle: Dict[str, Any],
    entries: Optional[List[Dict[str, str]]] = None,
) -> Tuple[List[str], List[str]]:
    """Collect all valid 64-hex claimant pubkeys from identity + signatures and detect mismatches."""
    claimant_set: Set[str] = set()
    mismatch_errs: List[str] = []

    ident = bundle.get("identity") if isinstance(bundle.get("identity"), dict) else {}
    ident_pub, ident_errs = resolve_identity_pubkey(ident)
    mismatch_errs.extend(ident_errs)
    if ident_pub and _HEX64.match(ident_pub):
        claimant_set.add(ident_pub)

    sig_entries = _signature_entries(bundle) if entries is None else entries
    for idx, e in enumerate(sig_entries):
        ep = str(e.get("pubkey") or "").strip().lower()
        if ep and _HEX64.match(ep):
            claimant_set.add(ep)
        exp_p = str(e.get("explicit_pubkey") or "").strip().lower()
        if ident_pub and exp_p and exp_p != ident_pub:
            mismatch_errs.append(
                f"signatures[{idx}]: pubkey mismatch "
                f"(signature pubkey={exp_p[:16]}... != identity={ident_pub[:16]}...)"
            )

    sigs_raw = bundle.get("signatures")
    if isinstance(sigs_raw, dict):
        raw_sp = str(sigs_raw.get("pubkey") or "").strip().lower()
        if raw_sp and _HEX64.match(raw_sp):
            claimant_set.add(raw_sp)
        if ident_pub and raw_sp and raw_sp != ident_pub and not sig_entries:
            mismatch_errs.append(
                f"signatures: pubkey mismatch "
                f"(signature pubkey={raw_sp[:16]}... != identity={ident_pub[:16]}...)"
            )

    return sorted(claimant_set), mismatch_errs


def _collect_claimant_pqc_pubkeys(
    bundle: Dict[str, Any],
    entries: Optional[List[Dict[str, Any]]] = None,
) -> Tuple[List[str], List[str]]:
    """Collect valid PQC claimant pubkeys from identity + signatures and catch mismatches."""
    from .pqc_core import validate_pqc_alg, validate_pqc_pubkey_hex

    pqc_set: Set[str] = set()
    errs: List[str] = []

    ident = bundle.get("identity") if isinstance(bundle.get("identity"), dict) else {}
    ident_pqc_alg = ident.get("pqc_alg")
    if ident_pqc_alg is not None:
        alg_err = validate_pqc_alg(ident_pqc_alg)
        if alg_err:
            errs.append(f"identity: {alg_err}")
    ident_pqc_pub = ident.get("pqc_pubkey")
    valid_ident_pqc: Optional[str] = None
    if ident_pqc_pub is not None:
        _, pk_err = validate_pqc_pubkey_hex(ident_pqc_pub)
        if pk_err:
            errs.append(f"identity: {pk_err}")
        else:
            valid_ident_pqc = str(ident_pqc_pub)
            pqc_set.add(valid_ident_pqc)

    sig_entries = _signature_entries(bundle) if entries is None else entries
    for idx, e in enumerate(sig_entries):
        ep = e.get("explicit_pqc_pubkey")
        if ep is not None:
            _, ep_err = validate_pqc_pubkey_hex(ep)
            if ep_err is None:
                pqc_set.add(str(ep))
                if valid_ident_pqc is not None and str(ep) != valid_ident_pqc:
                    errs.append(
                        f"signatures[{idx}]: pqc_pubkey mismatch "
                        f"(signature={str(ep)[:16]}... != identity={valid_ident_pqc[:16]}...)"
                    )
        if e.get("pqc_alg") is not None and ident_pqc_alg is not None and e.get("pqc_alg") != ident_pqc_alg:
            errs.append(f"signatures[{idx}]: pqc_alg mismatch with identity")

    return sorted(pqc_set), errs


def _normalize_expected_verifier_keys(
    raw: Union[Sequence[str], str, None],
    *,
    field_name: str,
) -> Tuple[Optional[Tuple[str, ...]], List[str]]:
    """Normalize opt-in verifier allowlist pins (strict lowercase 64-hex, no whitespace stripping)."""
    if raw is None:
        return None, []
    tokens: List[str] = []
    if isinstance(raw, str):
        parts = raw.split(",")
        if not parts:
            return None, [f"{field_name} invalid: must not be empty"]
        tokens.extend(parts)
    elif isinstance(raw, (bytes, bytearray)) or not isinstance(raw, Sequence):
        return None, [f"{field_name} invalid: must be a string or sequence of 64-char lowercase hex keys"]
    else:
        if len(raw) == 0:
            return None, [f"{field_name} invalid: sequence must not be empty"]
        for item in raw:
            if not isinstance(item, str):
                return None, [f"{field_name} invalid: entries must be strings"]
            tokens.extend(item.split(","))

    if not tokens:
        return None, [f"{field_name} invalid: must contain at least one 64-char lowercase hex key"]
    for tok in tokens:
        if not _LOWER_HEX64.fullmatch(tok):
            return None, [
                f"{field_name} invalid: each key must be strictly 64 lowercase hex characters (got {tok!r})"
            ]
    return tuple(dict.fromkeys(tokens)), []


def _verify_verifier_pins(
    bundle: Dict[str, Any],
    *,
    claimant_pks: Sequence[str],
    claimant_pqc_pks: Sequence[str],
    expected_verifier_pubkeys: Optional[Union[Sequence[str], str]] = None,
    expected_verifier_pqc_pubkeys: Optional[Union[Sequence[str], str]] = None,
) -> List[str]:
    """Enforce opt-in external verifier/challenger allowlist pins and Anti-Self-Certification."""
    errs: List[str] = []
    allow_bip, bip_errs = _normalize_expected_verifier_keys(
        expected_verifier_pubkeys, field_name="expected_verifier_pubkeys"
    )
    allow_pqc, pqc_errs = _normalize_expected_verifier_keys(
        expected_verifier_pqc_pubkeys, field_name="expected_verifier_pqc_pubkeys"
    )
    errs.extend(bip_errs)
    errs.extend(pqc_errs)
    if allow_bip is None and allow_pqc is None:
        return errs

    claimant_set = {pk.lower() for pk in claimant_pks if isinstance(pk, str)}
    claimant_pqc_set = {pk for pk in claimant_pqc_pks if isinstance(pk, str)}

    if allow_bip is not None:
        if any(pk in claimant_set for pk in allow_bip):
            errs.append(
                "Anti-Self-Certification violation: expected_verifier_pubkeys overlaps claimant pubkey(s)"
            )
    if allow_pqc is not None:
        if any(pk in claimant_pqc_set for pk in allow_pqc):
            errs.append(
                "Anti-Self-Certification violation: expected_verifier_pqc_pubkeys overlaps claimant PQC pubkey(s)"
            )

    em = bundle.get("epistemic_mass")
    verif = em.get("m_verifiability") if isinstance(em, dict) else None
    if not isinstance(em, dict) or not isinstance(verif, dict):
        if allow_pqc is not None:
            from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

            errs.append(
                f"{PQC_REQUIRED_DOWNGRADE_REJECTED}: expected_verifier_pqc_pubkeys pin requires "
                "canonical hybrid v2 epistemic_mass.m_verifiability"
            )
        if allow_bip is not None:
            errs.append("expected_verifier_pubkeys pin failed: missing epistemic_mass.m_verifiability")
        return errs

    state = str(verif.get("state") or "").strip().upper()
    if state not in ("CHALLENGED", "SETTLED_BY_ORACLE", "SETTLED_BY_CONSENSUS"):
        if allow_pqc is not None:
            from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

            errs.append(
                f"{PQC_REQUIRED_DOWNGRADE_REJECTED}: expected_verifier_pqc_pubkeys pin requires "
                f"external v2 CHALLENGED/SETTLED_* attestation (got {state or 'UNVERIFIED'})"
            )
        if allow_bip is not None:
            errs.append(
                f"expected_verifier_pubkeys pin failed: m_verifiability.state={state or 'MISSING'} "
                "is not externally attested"
            )
        return errs

    if allow_pqc is not None:
        from .pqc_core import (
            CHALLENGE_ATTESTATION_SCHEME_V2,
            PQC_REQUIRED_DOWNGRADE_REJECTED,
            SETTLEMENT_ATTESTATION_SCHEME_V2,
            evidence_has_pqc_fields,
        )

        expected_scheme = (
            CHALLENGE_ATTESTATION_SCHEME_V2
            if state == "CHALLENGED"
            else SETTLEMENT_ATTESTATION_SCHEME_V2
        )
        scheme = str(verif.get("attestation_scheme") or "").strip()
        if scheme != expected_scheme or not evidence_has_pqc_fields(verif):
            errs.append(
                f"{PQC_REQUIRED_DOWNGRADE_REJECTED}: expected_verifier_pqc_pubkeys pin requires "
                f"{expected_scheme} (got {scheme or 'v1'})"
            )

    if allow_bip is not None:
        allow_bip_set = set(allow_bip)
        if state == "CHALLENGED":
            raw_bip = [verif.get("challenger_pubkey")] if verif.get("challenger_pubkey") is not None else []
            field_lbl = "challenger_pubkey"
        elif state == "SETTLED_BY_ORACLE":
            raw_bip = verif.get("verifier_pubkeys")
            field_lbl = "verifier_pubkeys"
        else:
            raw_bip = verif.get("quorum_pubkeys")
            field_lbl = "quorum_pubkeys"
        if not isinstance(raw_bip, (list, tuple)) or not raw_bip:
            errs.append(f"expected_verifier_pubkeys pin failed: missing {field_lbl}")
        else:
            bad_bip = False
            for pk in raw_bip:
                if not isinstance(pk, str) or not _HEX64.fullmatch(pk.strip()):
                    bad_bip = True
                    break
                if pk.strip().lower() not in allow_bip_set:
                    bad_bip = True
                    break
            if bad_bip:
                errs.append(
                    f"expected_verifier_pubkeys mismatch: {field_lbl} contains key outside pinned verifier allowlist"
                )

    if allow_pqc is not None:
        allow_pqc_set = set(allow_pqc)
        if state == "CHALLENGED":
            raw_pqc = (
                [verif.get("challenger_pqc_pubkey")]
                if verif.get("challenger_pqc_pubkey") is not None
                else []
            )
            pqc_lbl = "challenger_pqc_pubkey"
        elif state == "SETTLED_BY_ORACLE":
            raw_pqc = verif.get("verifier_pqc_pubkeys")
            pqc_lbl = "verifier_pqc_pubkeys"
        else:
            raw_pqc = verif.get("quorum_pqc_pubkeys")
            pqc_lbl = "quorum_pqc_pubkeys"
        if not isinstance(raw_pqc, (list, tuple)) or not raw_pqc:
            errs.append(f"expected_verifier_pqc_pubkeys pin failed: missing {pqc_lbl}")
        else:
            if any(not isinstance(pk, str) or pk not in allow_pqc_set for pk in raw_pqc):
                errs.append(
                    f"expected_verifier_pqc_pubkeys mismatch: {pqc_lbl} contains key outside pinned PQC verifier allowlist"
                )
    return errs


def verify_bundle_dict(
    bundle: Dict[str, Any],
    content_path: Optional[str] = None,
    require_signature: bool = False,
    require_canonical_mass: bool = False,
    require_envelope_signature: bool = False,
    require_pqc: bool = False,
    *,
    expected_verifier_pubkeys: Optional[Union[Sequence[str], str]] = None,
    expected_verifier_pqc_pubkeys: Optional[Union[Sequence[str], str]] = None,
) -> Tuple[List[str], List[str]]:
    """Fail-closed verification of a `veritas_ai_bundle_v1` dict.

    Returns (errors, notes). Empty errors list means verification passed.
    """
    eff_require_pqc = bool(require_pqc or expected_verifier_pqc_pubkeys is not None)
    errs = validate_ai_bundle_structure(bundle)
    notes: List[str] = []
    if errs:
        return errs, notes

    c_sha = str(bundle.get("content_sha256") or "").lower()
    c_b2b = str(bundle.get("content_blake2b") or "").lower()
    if c_b2b and not _HEX64.match(c_b2b):
        errs.append("content_blake2b is not a valid 64-char hex BLAKE2b-256")

    if content_path:
        try:
            got_sha, got_b2b = _hash_file(content_path)
        except OSError as exc:
            errs.append(f"cannot read content file {content_path!r}: {exc}")
        else:
            if got_sha != c_sha:
                errs.append(f"SHA-256 mismatch: file={got_sha} bundle={c_sha}")
            if c_b2b and got_b2b != c_b2b:
                errs.append(f"BLAKE2b mismatch: file={got_b2b} bundle={c_b2b}")
            elif not c_b2b:
                notes.append("content_blake2b absent — verified SHA-256 only")
    else:
        notes.append("no --content supplied: live file bytes were not re-hashed")

    seal_raw = bundle.get("seal")
    seal = seal_raw if isinstance(seal_raw, dict) else {}
    if seal_raw is not None and not isinstance(seal_raw, dict):
        errs.append("seal must be a JSON object")
    raw_hash_a = seal.get("hash_a")
    raw_height_a = seal.get("height_a")
    raw_hash_b = str(seal.get("hash_b") or "").strip()
    is_block_anchored_seal = bool(raw_hash_b) or (
        not isinstance(raw_height_a, bool)
        and isinstance(raw_height_a, int)
        and raw_height_a > 0
    )
    if raw_hash_a is not None and str(raw_hash_a).strip() and not is_block_anchored_seal:
        norm_hash_a = str(raw_hash_a).strip().lower()
        if norm_hash_a != c_sha:
            errs.append(f"seal.hash_a mismatch: seal={norm_hash_a} bundle={c_sha}")
    sid = str(seal.get("seal_id") or "")
    if sid:
        try:
            expected = _expected_seal_id(seal, c_sha)
        except Exception as exc:
            errs.append(f"seal_id reconstruction error: {exc}")
            expected = None
        if expected is None:
            errs.append(f"seal_id {sid!r}: not reconstructible from bundle fields")
        elif expected != sid:
            errs.append(f"seal_id mismatch: expected={expected} bundle={sid}")
    else:
        errs.append("seal_id empty")

    l1_raw = bundle.get("l1")
    if l1_raw is not None and not isinstance(l1_raw, dict):
        errs.append("l1 must be a JSON object")
    l1 = l1_raw if isinstance(l1_raw, dict) else {}
    if l1.get("op_return_hex"):
        errs.extend(validate_op_return_hex(str(l1["op_return_hex"])))

    b_digest: Optional[str]
    try:
        b_digest = compute_bundle_digest(bundle)
    except (ValueError, TypeError) as exc:
        errs.append(f"invalid non-canonical bundle fields (cannot compute bundle_digest): {exc}")
        b_digest = None
    entries = _signature_entries(bundle)
    claimant_pks, pk_mismatch_errs = _collect_claimant_pubkeys(bundle, entries)
    errs.extend(pk_mismatch_errs)
    claimant_pqc_pks, pqc_pk_errs = _collect_claimant_pqc_pubkeys(bundle, entries)
    errs.extend(pqc_pk_errs)

    em_errs, em_notes = validate_epistemic_mass_section(
        bundle.get("epistemic_mass"),
        seal=seal if isinstance(seal, dict) else None,
        l1=l1 if isinstance(l1, dict) else None,
        identity=bundle.get("identity") if isinstance(bundle.get("identity"), dict) else None,
        claimant_pubkeys=claimant_pks,
        bundle_digest=b_digest,
        content_sha256=c_sha,
        claimant_pqc_pubkeys=claimant_pqc_pks,
        require_pqc=eff_require_pqc,
    )
    errs.extend(em_errs)
    notes.extend(em_notes)

    sigs_raw = bundle.get("signatures")
    for key in _top_level_scalar_mass_keys(bundle):
        errs.append(
            f"{key}: forbidden top-level scalar truth/mass field — use two-component epistemic_mass"
        )

    em_status = classify_epistemic_mass(bundle)
    notes.append(f"epistemic_mass_status={em_status}")
    if em_status == EPISTEMIC_MASS_STATUS_LEGACY and require_canonical_mass:
        errs.append("epistemic_mass_status=LEGACY_NONCANONICAL (--require-canonical-mass enabled)")

    if not entries:
        if eff_require_pqc:
            from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

            errs.append(
                f"{PQC_REQUIRED_DOWNGRADE_REJECTED}: unsigned bundle rejected (--require-pqc requires {BUNDLE_SIG_SCHEME_V2})"
            )
        elif require_signature or require_envelope_signature:
            errs.append("missing BIP-340 Schnorr signature (--require-signature enabled)")
        else:
            notes.append("bundle unsigned")
    else:
        from .crypto_core import verify_schnorr

        envelope_msg: Optional[bytes]
        envelope_msg_v2: Optional[bytes]
        try:
            envelope_msg = canonical_bundle_signing_bytes(bundle)
            envelope_msg_v2 = canonical_bundle_signing_bytes_v2(bundle)
        except (ValueError, TypeError):
            envelope_msg = None
            envelope_msg_v2 = None
        legacy_msg = c_sha.encode("utf-8")
        for idx, e in enumerate(entries):
            claimed_bd = str(e.get("bundle_digest") or "").strip().lower()
            if claimed_bd and b_digest is not None and claimed_bd != b_digest:
                errs.append(
                    f"signatures[{idx}].bundle_digest mismatch: claimed={claimed_bd} computed={b_digest}"
                )
            if e.get("invalid"):
                errs.append(f"signatures[{idx}]: {e['invalid']}")
                continue
            if not e["pubkey"]:
                errs.append(f"signatures[{idx}]: missing public key (identity.pubkey_xonly / identity.taproot_xonly)")
                continue
            scheme = e.get("scheme") or ""
            if scheme == BUNDLE_SIG_SCHEME_V2:
                from .pqc_core import (
                    PQC_BACKEND_UNAVAILABLE,
                    get_pqc_backend,
                    validate_pqc_alg,
                    validate_pqc_pubkey_hex,
                    validate_pqc_sig_b64,
                )

                if envelope_msg_v2 is None:
                    errs.append(f"signatures[{idx}]: cannot serialize canonical v2 envelope for signature verification")
                    continue
                ident_d = bundle.get("identity") if isinstance(bundle.get("identity"), dict) else {}
                ident_pub, ident_pub_errs = resolve_identity_pubkey(ident_d)
                if ident_pub_errs:
                    continue
                if not ident_pub:
                    errs.append(
                        f"signatures[{idx}]: {BUNDLE_SIG_SCHEME_V2} requires identity.pubkey_xonly "
                        "(or taproot_xonly) to be committed inside AUTHOR_COMMITMENT_FIELDS"
                    )
                    continue
                if ident_pub != str(e.get("pubkey") or "").strip().lower():
                    errs.append(f"signatures[{idx}]: pubkey mismatch with identity")
                    continue
                ident_alg = ident_d.get("pqc_alg")
                ident_pqc_pk = ident_d.get("pqc_pubkey")
                if ident_alg is None or ident_pqc_pk is None:
                    errs.append(
                        f"signatures[{idx}]: {BUNDLE_SIG_SCHEME_V2} requires identity.pqc_alg and identity.pqc_pubkey "
                        "to be committed inside AUTHOR_COMMITMENT_FIELDS"
                    )
                    continue
                ident_alg_err = validate_pqc_alg(ident_alg)
                _, ident_pqc_pk_err = validate_pqc_pubkey_hex(ident_pqc_pk)
                if ident_alg_err or ident_pqc_pk_err:
                    for sub_err in (ident_alg_err, ident_pqc_pk_err):
                        if sub_err:
                            errs.append(f"identity: {sub_err}")
                    continue
                alg_err = validate_pqc_alg(e.get("pqc_alg"))
                pqc_pk_bytes, pqc_pk_err = validate_pqc_pubkey_hex(e.get("pqc_pubkey"))
                pqc_sig_bytes, pqc_sig_err = validate_pqc_sig_b64(e.get("pqc_sig"))
                if alg_err or pqc_pk_err or pqc_sig_err:
                    for sub_err in (alg_err, pqc_pk_err, pqc_sig_err):
                        if sub_err:
                            errs.append(f"signatures[{idx}]: {sub_err}")
                    continue
                if str(e.get("pqc_alg")) != str(ident_alg):
                    errs.append(f"signatures[{idx}]: pqc_alg mismatch with identity")
                    continue
                if str(e.get("pqc_pubkey")) != str(ident_pqc_pk):
                    errs.append(f"signatures[{idx}]: pqc_pubkey mismatch with identity")
                    continue
                try:
                    ok_bip = verify_schnorr(bytes.fromhex(e["pubkey"]), envelope_msg_v2, bytes.fromhex(e["sig"]))
                except Exception as exc:
                    errs.append(f"signatures[{idx}]: invalid BIP-340 format ({exc})")
                    ok_bip = False
                else:
                    if not ok_bip:
                        errs.append(f"signatures[{idx}]: BIP-340 Schnorr signature INVALID")
                backend = get_pqc_backend()
                if backend is None:
                    errs.append(
                        f"signatures[{idx}]: {PQC_BACKEND_UNAVAILABLE} — "
                        "cannot verify veritas/bundle-sig/v2 without NIST FIPS 205 backend"
                    )
                    continue
                try:
                    ok_pqc = bool(
                        pqc_pk_bytes is not None
                        and pqc_sig_bytes is not None
                        and backend.verify(pqc_pk_bytes, envelope_msg_v2, pqc_sig_bytes)
                    )
                except (ValueError, TypeError) as exc:
                    errs.append(f"signatures[{idx}]: SLH-DSA-SHA2-128s verification error ({exc})")
                    ok_pqc = False
                else:
                    if not ok_pqc:
                        errs.append(f"signatures[{idx}]: SLH-DSA-SHA2-128s signature INVALID")
                if ok_bip and ok_pqc:
                    notes.append(
                        f"signatures[{idx}]: Hybrid BIP-340 + SLH-DSA-SHA2-128s signature OK "
                        f"({BUNDLE_SIG_SCHEME_V2}, {e['pubkey'][:16]}...)"
                    )
                continue

            if scheme in (BUNDLE_SIG_SCHEME_V1, "") and any(
                e.get(k) is not None for k in ("pqc_alg", "explicit_pqc_pubkey", "pqc_sig")
            ):
                errs.append(
                    f"signatures[{idx}]: non-v2 signature must not contain PQC fields "
                    "(pqc_alg/pqc_pubkey/pqc_sig)"
                )
                continue

            if scheme == BUNDLE_SIG_SCHEME_V1:
                if eff_require_pqc:
                    from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

                    errs.append(
                        f"signatures[{idx}]: {PQC_REQUIRED_DOWNGRADE_REJECTED} — "
                        f"legacy v1 signature rejected (--require-pqc requires {BUNDLE_SIG_SCHEME_V2})"
                    )
                    continue
                if envelope_msg is None:
                    errs.append(f"signatures[{idx}]: cannot serialize canonical envelope for signature verification")
                    continue
                message = envelope_msg
            elif scheme == "":
                if eff_require_pqc:
                    from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

                    errs.append(
                        f"signatures[{idx}]: {PQC_REQUIRED_DOWNGRADE_REJECTED} — "
                        f"legacy content-hash-only signature rejected (--require-pqc requires {BUNDLE_SIG_SCHEME_V2})"
                    )
                    continue
                if require_envelope_signature:
                    errs.append(
                        f"signatures[{idx}]: legacy content-hash-only signature rejected "
                        f"(--require-envelope-signature requires {BUNDLE_SIG_SCHEME_V1})"
                    )
                    continue
                message = legacy_msg
            else:
                errs.append(f"signatures[{idx}]: unsupported signature scheme {scheme!r}")
                continue
            try:
                ok = verify_schnorr(bytes.fromhex(e["pubkey"]), message, bytes.fromhex(e["sig"]))
            except Exception as exc:
                errs.append(f"signatures[{idx}]: invalid format ({exc})")
                continue
            if not ok:
                errs.append(f"signatures[{idx}]: BIP-340 Schnorr signature INVALID")
            elif scheme == BUNDLE_SIG_SCHEME_V1:
                notes.append(
                    f"signatures[{idx}]: BIP-340 full-envelope signature OK ({BUNDLE_SIG_SCHEME_V1}, {e['pubkey'][:16]}...)"
                )
            else:
                notes.append(
                    f"signatures[{idx}]: LEGACY content-sha256-only signature OK ({e['pubkey'][:16]}...) "
                    "— warning: ai_claim and metadata are not covered; upgrade to veritas/bundle-sig/v1"
                )

    if expected_verifier_pubkeys is not None or expected_verifier_pqc_pubkeys is not None:
        vpin_errs = _verify_verifier_pins(
            bundle,
            claimant_pks=claimant_pks,
            claimant_pqc_pks=claimant_pqc_pks,
            expected_verifier_pubkeys=expected_verifier_pubkeys,
            expected_verifier_pqc_pubkeys=expected_verifier_pqc_pubkeys,
        )
        for v_err in vpin_errs:
            if v_err not in errs:
                errs.append(v_err)

    return errs, notes


def verify_bundle_key_pins(
    bundle: Dict[str, Any],
    *,
    expected_pubkey: Optional[str] = None,
    expected_pqc_pubkey: Optional[str] = None,
    expected_verifier_pubkeys: Optional[Union[Sequence[str], str]] = None,
    expected_verifier_pqc_pubkeys: Optional[Union[Sequence[str], str]] = None,
) -> List[str]:
    """Enforce optional publisher/verifier key pinning and signature-entry structure.

    NOTE: This helper does NOT verify cryptographic signatures itself; always
    pair it with full verification (``verify_bundle_dict`` or ``check_document``).
    """
    errs: List[str] = []
    if (
        expected_pubkey is None
        and expected_pqc_pubkey is None
        and expected_verifier_pubkeys is None
        and expected_verifier_pqc_pubkeys is None
    ):
        return errs

    valid_exp_pub: Optional[str] = None
    if expected_pubkey is not None:
        if not isinstance(expected_pubkey, str) or not _LOWER_HEX64.fullmatch(expected_pubkey):
            errs.append("expected_pubkey must be a 64-char lowercase hex x-only BIP-340 public key")
        else:
            valid_exp_pub = expected_pubkey

    valid_exp_pqc: Optional[str] = None
    if expected_pqc_pubkey is not None:
        from .pqc_core import validate_pqc_pubkey_hex

        _, pin_err = validate_pqc_pubkey_hex(expected_pqc_pubkey)
        if pin_err:
            errs.append(f"expected_pqc_pubkey invalid: {pin_err}")
        else:
            valid_exp_pqc = str(expected_pqc_pubkey)

    if not isinstance(bundle, dict):
        errs.append("bundle is not a JSON object")
        return errs

    sigs_raw = bundle.get("signatures")
    if isinstance(sigs_raw, list) and len(sigs_raw) > MAX_BUNDLE_SIGNATURES:
        errs.append(f"signatures list exceeds maximum of {MAX_BUNDLE_SIGNATURES} entries")

    entries = _signature_entries(bundle)
    ident_raw = bundle.get("identity")
    ident = ident_raw if isinstance(ident_raw, dict) else {}
    ident_pub, ident_errs = resolve_identity_pubkey(ident_raw if ident_raw is not None else ident)
    errs.extend(ident_errs)

    for idx, e in enumerate(entries):
        if e.get("invalid"):
            errs.append(
                f"signatures[{idx}]: invalid signature entry rejected under key pinning ({e['invalid']})"
            )

    if valid_exp_pub is not None:
        if not entries:
            errs.append(f"expected_pubkey pin failed: bundle is unsigned (expected {valid_exp_pub[:16]}...)")
        else:
            if ident_pub and ident_pub != valid_exp_pub:
                errs.append(
                    f"expected_pubkey mismatch in identity: got={ident_pub[:16]}... expected={valid_exp_pub[:16]}..."
                )
            if not all(
                not e.get("invalid")
                and isinstance(e.get("pubkey"), str)
                and bool(_HEX64.fullmatch(e["pubkey"]))
                and e["pubkey"].lower() == valid_exp_pub
                for e in entries
            ):
                errs.append(
                    f"expected_pubkey mismatch: every signature must match pinned key {valid_exp_pub[:16]}..."
                )

    if valid_exp_pqc is not None:
        from .pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED

        v2_entries = [e for e in entries if (e.get("scheme") or "") == BUNDLE_SIG_SCHEME_V2]
        if not entries or not v2_entries:
            errs.append(
                f"{PQC_REQUIRED_DOWNGRADE_REJECTED}: expected_pqc_pubkey pin requires {BUNDLE_SIG_SCHEME_V2}"
            )
        else:
            if len(v2_entries) != len(entries):
                errs.append(
                    f"{PQC_REQUIRED_DOWNGRADE_REJECTED}: all signature entries must use {BUNDLE_SIG_SCHEME_V2} "
                    "when expected_pqc_pubkey pin is active"
                )
            if ident.get("pqc_pubkey") != valid_exp_pqc:
                errs.append(
                    f"expected_pqc_pubkey mismatch in identity (expected {valid_exp_pqc[:16]}...)"
                )
            if not all(
                not e.get("invalid")
                and isinstance(e.get("pqc_pubkey"), str)
                and e.get("pqc_pubkey") == valid_exp_pqc
                for e in v2_entries
            ):
                errs.append(
                    f"expected_pqc_pubkey mismatch: every v2 signature must match pinned key {valid_exp_pqc[:16]}..."
                )

    claimant_pks, _ = _collect_claimant_pubkeys(bundle, entries)
    claimant_pqc_pks, _ = _collect_claimant_pqc_pubkeys(bundle, entries)

    if expected_verifier_pubkeys is not None or expected_verifier_pqc_pubkeys is not None:
        vpin_errs = _verify_verifier_pins(
            bundle,
            claimant_pks=claimant_pks,
            claimant_pqc_pks=claimant_pqc_pks,
            expected_verifier_pubkeys=expected_verifier_pubkeys,
            expected_verifier_pqc_pubkeys=expected_verifier_pqc_pubkeys,
        )
        for v_err in vpin_errs:
            if v_err not in errs:
                errs.append(v_err)

    if valid_exp_pqc is not None or expected_verifier_pqc_pubkeys is not None:
        em = bundle.get("epistemic_mass")
        verif = em.get("m_verifiability") if isinstance(em, dict) else None
        if isinstance(verif, dict):
            state = str(verif.get("state") or "").strip().upper()
            if state in ("CHALLENGED", "SETTLED_BY_ORACLE", "SETTLED_BY_CONSENSUS"):
                from .pqc_core import validate_pqc_verifiability_evidence

                try:
                    b_digest: Optional[str] = compute_bundle_digest(bundle)
                except (ValueError, TypeError):
                    b_digest = None
                eff_target = str(
                    b_digest
                    or bundle.get("content_sha256")
                    or verif.get("bundle_digest")
                    or verif.get("content_sha256")
                    or ""
                ).strip().lower()
                pqc_verif_errs = validate_pqc_verifiability_evidence(
                    state,
                    verif,
                    claimant_pqc_pubkeys=claimant_pqc_pks,
                    eff_target_digest=eff_target,
                    require_pqc=True,
                )
                for p_err in pqc_verif_errs:
                    if p_err not in errs:
                        errs.append(p_err)

    return errs


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        description="Fail-closed verifier for veritas_ai_bundle_v1 (hashes, seal_id, Schnorr, M_E)."
    )
    p.add_argument("bundle", help="Path to veritas_ai_bundle_v1 JSON")
    p.add_argument("--content", help="Optional content file to re-hash", default=None)
    p.add_argument("--require-signature", action="store_true", help="Fail if no valid Schnorr signature")
    p.add_argument(
        "--require-envelope-signature",
        action="store_true",
        help="Fail unless signed with full-envelope veritas/bundle-sig/v1 scheme",
    )
    p.add_argument("--require-canonical-mass", action="store_true", help="Fail if epistemic_mass is LEGACY_NONCANONICAL")
    p.add_argument(
        "--require-pqc",
        action="store_true",
        help="Require hybrid post-quantum veritas/bundle-sig/v2 (BIP-340 + SLH-DSA-SHA2-128s); reject v1 downgrade",
    )
    p.add_argument(
        "--expected-pubkey",
        default=None,
        help="Pin publisher BIP-340 x-only pubkey (64 hex chars)",
    )
    p.add_argument(
        "--expected-pqc-pubkey",
        default=None,
        help="Pin publisher NIST FIPS 205 SLH-DSA-SHA2-128s pubkey (64 lowercase hex chars; implies v2)",
    )
    p.add_argument(
        "--expected-verifier-pubkey",
        action="append",
        default=None,
        help="Pin allowlisted external verifier/challenger BIP-340 x-only pubkey (64 lowercase hex; repeatable/comma-separated)",
    )
    p.add_argument(
        "--expected-verifier-pqc-pubkey",
        action="append",
        default=None,
        help="Pin allowlisted external verifier/challenger SLH-DSA-SHA2-128s pubkey (64 lowercase hex; repeatable/comma-separated; implies v2)",
    )
    args = p.parse_args(argv)

    try:
        bundle = strict_json_load_file(args.bundle)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print("FAIL", args.bundle)
        print(" -", f"cannot load bundle JSON: {exc}")
        return 1

    eff_require_pqc = bool(
        args.require_pqc
        or args.expected_pqc_pubkey is not None
        or args.expected_verifier_pqc_pubkey is not None
    )
    eff_require_sig = bool(args.require_signature or args.expected_pubkey is not None)
    errs, notes = verify_bundle_dict(
        bundle,
        args.content,
        require_signature=eff_require_sig,
        require_canonical_mass=args.require_canonical_mass,
        require_envelope_signature=args.require_envelope_signature,
        require_pqc=eff_require_pqc,
        expected_verifier_pubkeys=args.expected_verifier_pubkey,
        expected_verifier_pqc_pubkeys=args.expected_verifier_pqc_pubkey,
    )
    errs.extend(
        verify_bundle_key_pins(
            bundle,
            expected_pubkey=args.expected_pubkey,
            expected_pqc_pubkey=args.expected_pqc_pubkey,
            expected_verifier_pubkeys=args.expected_verifier_pubkey,
            expected_verifier_pqc_pubkeys=args.expected_verifier_pqc_pubkey,
        )
    )
    errs = list(dict.fromkeys(errs))
    em_status = classify_epistemic_mass(bundle)
    if errs:
        print("FAIL", args.bundle)
        print(" epistemic_mass_status:", em_status)
        for e in errs:
            print(" -", e)
        return 1
    print("OK", SCHEMA, args.bundle)
    print(" content_sha256:", bundle.get("content_sha256"))
    print(" seal_id:", (bundle.get("seal") or {}).get("seal_id"))
    print(" epistemic_mass_status:", em_status)
    em_section = bundle.get("epistemic_mass")
    if isinstance(em_section, dict):
        print(format_epistemic_mass_report(em_section))
    for n in notes:
        print(" *", n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
