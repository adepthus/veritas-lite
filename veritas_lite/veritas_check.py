# -*- coding: utf-8 -*-
"""Offline profile auditor (`CHECK-V1`).

License: Apache-2.0 (see LICENSE and NOTICE).

Default stdout is international ASCII: `OK\\n` (exit 0) or `FAIL\\n` (exit 1),
with a single machine-readable reason token on stderr when failing:
`SCHEMA`, `SCALAR_TRUTH`, `LEGACY_NONCANONICAL`, `SELF_CERTIFIED`,
`SCORE_MISMATCH`, `HASH_MISMATCH`, `SEAL`, `SIGNATURE`,
`PQC_BACKEND_UNAVAILABLE`, `PQC_REQUIRED_DOWNGRADE_REJECTED`, `USAGE`.

Optional `--legacy-pl-check` outputs legacy Polish tokens (`zgodne\\n` / `niezgodne\\n`)
for backward compatibility with archived CHECK-V1 audit scripts.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple, Union

from ._json_strict import strict_json_load_file
from .crypto_core import verify_schnorr
from .veritas_ai_bundle import (
    BUNDLE_SIG_SCHEME_V1,
    BUNDLE_SIG_SCHEME_V2,
    canonical_bundle_signing_bytes,
    canonical_bundle_signing_bytes_v2,
    compute_bundle_digest,
)
from .veritas_ai_verify import (
    _collect_claimant_pqc_pubkeys,
    _normalize_expected_verifier_keys,
    _signature_entries,
    resolve_identity_pubkey,
    validate_epistemic_mass_section,
    validate_op_return_hex,
    verify_bundle_key_pins,
)
from .veritas_engine import generate_blake2b_seal_id

PROFILE = "CHECK-V1"
SCHEMA = "veritas_ai_bundle_v1"
PARAMS_VERSION = "irreversibility_params_v1"
UNVERIFIED_NOTICE = (
    "UNVERIFIED CONTENT: PoW anchor proves commitment irreversibility only, not semantic truth."
)
_V_STATES = frozenset({
    "UNVERIFIED",
    "CHALLENGED",
    "SETTLED_BY_ORACLE",
    "SETTLED_BY_CONSENSUS",
})
_SETTLED = frozenset({"SETTLED_BY_ORACLE", "SETTLED_BY_CONSENSUS"})
_SCALAR_KEYS = frozenset({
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
_HEX128 = re.compile(r"^[0-9a-fA-F]{128}\Z")
_SEAL = re.compile(r"^blake2b_[0-9a-f]{64}\Z")

Doc = Dict[str, Any]
Reason = Optional[str]


def _out(data: bytes) -> None:
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stdout.write(data.decode("ascii"))
        sys.stdout.flush()


def _err(token: str) -> None:
    data = (token + "\n").encode("ascii")
    buf = getattr(sys.stderr, "buffer", None)
    if buf is not None:
        buf.write(data)
        buf.flush()
    else:
        sys.stderr.write(token + "\n")
        sys.stderr.flush()


def _hex64(value: Any) -> Optional[str]:
    if not isinstance(value, str) or not _HEX64.match(value):
        return None
    return value.lower()


def _scalar_truth(doc: Doc) -> bool:
    em = doc.get("epistemic_mass")
    if "epistemic_mass" in doc and isinstance(em, (int, float, str, bool, list)):
        return True
    for key in doc:
        if str(key).lower() in _SCALAR_KEYS:
            return True
    extra = doc.get("extra")
    if isinstance(extra, dict):
        for key in extra:
            if str(key).lower() in _SCALAR_KEYS:
                return True
    return False


def _identify(doc: Doc) -> Reason:
    profile = doc.get("profile") if "profile" in doc else None
    schema = doc.get("schema") if "schema" in doc else None
    if "profile" in doc and profile != PROFILE:
        return "SCHEMA"
    if "schema" in doc and schema != SCHEMA:
        return "SCHEMA"
    if profile is None and schema is None:
        return "SCHEMA"
    return None


def _collect_claimant_pubkeys(doc: Doc) -> Tuple[Set[str], bool]:
    claimant_pks: Set[str] = set()
    mismatch = False

    ident = doc.get("identity") if isinstance(doc.get("identity"), dict) else {}
    ident_pub, ident_errs = resolve_identity_pubkey(ident)
    if ident_errs:
        mismatch = True
    if ident_pub:
        claimant_pks.add(ident_pub)

    for entry in _signature_entries(doc):
        ep = _hex64(str(entry.get("pubkey") or "").strip())
        if ep:
            claimant_pks.add(ep)
        exp_p = str(entry.get("explicit_pubkey") or "").strip().lower()
        if ident_pub and exp_p and exp_p != ident_pub:
            mismatch = True

    sigs = doc.get("signatures")
    if isinstance(sigs, dict):
        raw_sp = str(sigs.get("pubkey") or "").strip().lower()
        sp = _hex64(raw_sp)
        if sp:
            claimant_pks.add(sp)
        if ident_pub and raw_sp and raw_sp != ident_pub:
            mismatch = True

    return claimant_pks, mismatch


def _self_certified(doc: Doc) -> bool:
    em = doc.get("epistemic_mass")
    if not isinstance(em, dict):
        return False
    verif = em.get("m_verifiability")
    if not isinstance(verif, dict):
        return False
    state = str(verif.get("state") or "").strip().upper()
    if state not in _SETTLED and state != "CHALLENGED":
        return False
    claimant_pks, _ = _collect_claimant_pubkeys(doc)
    claimant_pqc_pks, _ = _collect_claimant_pqc_pubkeys(doc)
    claimant_pqc_set = set(claimant_pqc_pks)
    if not claimant_pks:
        return True
    if state == "CHALLENGED":
        chal_pk = _hex64(str(verif.get("challenger_pubkey") or "").strip())
        if chal_pk and chal_pk in claimant_pks:
            return True
        chal_pqc = verif.get("challenger_pqc_pubkey")
        return bool(isinstance(chal_pqc, str) and chal_pqc in claimant_pqc_set)
    raw = verif.get("verifier_pubkeys") if state == "SETTLED_BY_ORACLE" else verif.get("quorum_pubkeys")
    if not isinstance(raw, list) or not raw:
        return False
    for item in raw:
        if isinstance(item, str):
            pk = _hex64(item.strip())
            if pk and pk in claimant_pks:
                return True
    pqc_field = "verifier_pqc_pubkeys" if state == "SETTLED_BY_ORACLE" else "quorum_pqc_pubkeys"
    raw_pqc = verif.get(pqc_field)
    if isinstance(raw_pqc, list):
        for item in raw_pqc:
            if isinstance(item, str) and item in claimant_pqc_set:
                return True
    return False


def _mass_structure(doc: Doc) -> Reason:
    if _scalar_truth(doc):
        return "SCALAR_TRUTH"
    if "epistemic_mass" not in doc or doc.get("epistemic_mass") is None:
        return "LEGACY_NONCANONICAL"
    em = doc.get("epistemic_mass")
    if not isinstance(em, dict):
        return "SCHEMA"
    irrev = em.get("m_irreversibility")
    verif = em.get("m_verifiability")
    if not isinstance(irrev, dict) or not isinstance(verif, dict):
        return "SCHEMA"
    if irrev.get("params_version") != PARAMS_VERSION:
        return "LEGACY_NONCANONICAL"
    for key in ("confirmations_btc", "fee_sats", "fidelity_bond_sats"):
        val = irrev.get(key)
        if type(val) is not int or val < 0:
            return "SCHEMA"
    score = irrev.get("score")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(float(score)) or score < 0:
        return "SCHEMA"
    state = str(verif.get("state") or "").strip().upper()
    if state not in _V_STATES:
        return "SCHEMA"
    if state == "UNVERIFIED" and UNVERIFIED_NOTICE not in str(verif.get("notice") or ""):
        return "SCHEMA"
    return None


def _mass(doc: Doc, *, require_pqc: bool = False) -> Reason:
    struct_reason = _mass_structure(doc)
    if struct_reason:
        return struct_reason
    if _self_certified(doc):
        return "SELF_CERTIFIED"
    em = doc["epistemic_mass"]
    ident = doc.get("identity") if isinstance(doc.get("identity"), dict) else None
    claimant_pks, _ = _collect_claimant_pubkeys(doc)
    c_sha = _hex64(doc.get("content_sha256"))
    try:
        b_digest = compute_bundle_digest(doc)
    except (ValueError, TypeError):
        return "SCHEMA"
    claimant_pqc_pks, pqc_ident_errs = _collect_claimant_pqc_pubkeys(doc)
    errs, _notes = validate_epistemic_mass_section(
        em,
        identity=ident,
        claimant_pubkeys=sorted(claimant_pks),
        bundle_digest=b_digest,
        content_sha256=c_sha,
        claimant_pqc_pubkeys=claimant_pqc_pks,
        require_pqc=require_pqc,
    )
    for p_err in pqc_ident_errs:
        if p_err not in errs:
            errs.append(p_err)
    if errs:
        blob = " ".join(errs)
        if "PQC_BACKEND_UNAVAILABLE" in blob:
            return "PQC_BACKEND_UNAVAILABLE"
        if "PQC_REQUIRED_DOWNGRADE_REJECTED" in blob:
            return "PQC_REQUIRED_DOWNGRADE_REJECTED"
        if "Anti-Self-Certification" in blob:
            return "SELF_CERTIFIED"
        if "score mismatch" in blob:
            return "SCORE_MISMATCH"
        if (
            "signature" in blob.lower()
            or "verifier_sigs" in blob
            or "quorum_sigs" in blob
            or "challenger_sig" in blob
            or "bundle_digest" in blob
            or "alias mismatch" in blob
            or "key_type" in blob
            or "pqc_alg" in blob
            or "pqc_pubkey" in blob
        ):
            return "SIGNATURE"
        return "SCHEMA"
    return None


def _seal_block(doc: Doc) -> Union[Reason, Dict[str, Any]]:
    if not isinstance(doc.get("content_utf8"), str):
        return "SCHEMA"
    sha = _hex64(doc.get("content_sha256"))
    blake = _hex64(doc.get("content_blake2b"))
    seal = doc.get("seal")
    if sha is None or blake is None or not isinstance(seal, dict):
        return "SCHEMA"
    height = seal.get("height_a")
    if type(height) is not int or height < 0:
        return "SCHEMA"
    hash_a = _hex64(seal.get("hash_a"))
    if hash_a is None:
        return "SCHEMA"
    if not isinstance(seal.get("glyph"), str) or not isinstance(seal.get("epistemic_tag"), str):
        return "SCHEMA"
    seal_id = seal.get("seal_id")
    if not isinstance(seal_id, str):
        return "SCHEMA"
    return {
        "sha": sha,
        "blake": blake,
        "height": height,
        "hash_a": hash_a,
        "glyph": seal.get("glyph"),
        "tag": seal.get("epistemic_tag"),
        "seal_id": seal_id.lower(),
    }


def _hashes(doc: Doc, fields: Dict[str, Any]) -> Reason:
    try:
        raw = doc["content_utf8"].encode("utf-8")
    except UnicodeEncodeError:
        return "SCHEMA"
    sha = hashlib.sha256(raw).hexdigest()
    blake = hashlib.blake2b(raw, digest_size=32).hexdigest()
    if fields["sha"] != sha or fields["blake"] != blake or fields["hash_a"] != sha:
        return "HASH_MISMATCH"
    return None


def _seal_id(fields: Dict[str, Any]) -> Reason:
    if not _SEAL.match(fields["seal_id"]):
        return "SEAL"
    expected = generate_blake2b_seal_id(
        fields["height"], fields["sha"], fields["glyph"], fields["tag"]
    )
    if fields["seal_id"] != expected:
        return "SEAL"
    return None


def _l1(doc: Doc) -> Reason:
    l1 = doc.get("l1")
    if l1 is None or l1 == {}:
        return None
    if not isinstance(l1, dict):
        return "SCHEMA"
    if l1.get("op_return_hex"):
        if validate_op_return_hex(str(l1["op_return_hex"])):
            return "SCHEMA"
    return None


def _signature(doc: Doc, content_sha256: str, *, require_pqc: bool = False) -> Reason:
    ident = doc.get("identity") if isinstance(doc.get("identity"), dict) else {}
    ident_pub, ident_errs = resolve_identity_pubkey(ident)
    if ident_errs:
        return "SIGNATURE"
    _, pqc_ident_errs = _collect_claimant_pqc_pubkeys(doc)
    if pqc_ident_errs:
        return "SIGNATURE"
    if "signatures" not in doc or doc.get("signatures") is None:
        return "PQC_REQUIRED_DOWNGRADE_REJECTED" if require_pqc else None
    sigs = doc.get("signatures")
    if sigs == {}:
        return "PQC_REQUIRED_DOWNGRADE_REJECTED" if require_pqc else None
    if not isinstance(sigs, dict):
        return "SCHEMA"
    sig_pub = str(sigs.get("pubkey") or "").strip().lower()
    if ident_pub and sig_pub and ident_pub != sig_pub:
        return "SIGNATURE"
    sig_hex = sigs.get("schnorr_hex")
    if sigs.get("bundle_digest"):
        try:
            computed_bd = compute_bundle_digest(doc)
        except (ValueError, TypeError):
            return "SCHEMA"
        if str(sigs.get("bundle_digest") or "").strip().lower() != computed_bd:
            return "SIGNATURE"
    if not isinstance(sig_hex, str) or not _HEX128.match(sig_hex):
        return "SIGNATURE"
    pub = sigs.get("pubkey") or ident_pub or ""
    if not isinstance(pub, str) or not _HEX64.match(pub):
        return "SIGNATURE"
    scheme = str(sigs.get("scheme") or "").strip()
    if scheme == BUNDLE_SIG_SCHEME_V2:
        from .pqc_core import (
            get_pqc_backend,
            validate_pqc_alg,
            validate_pqc_pubkey_hex,
            validate_pqc_sig_b64,
        )

        if not ident_pub or ident_pub != pub.lower():
            return "SIGNATURE"
        ident_alg = ident.get("pqc_alg")
        ident_pqc_pk = ident.get("pqc_pubkey")
        if ident_alg is None or ident_pqc_pk is None:
            return "SIGNATURE"
        if validate_pqc_alg(ident_alg) or validate_pqc_pubkey_hex(ident_pqc_pk)[1]:
            return "SIGNATURE"
        pqc_alg_err = validate_pqc_alg(sigs.get("pqc_alg"))
        raw_pqc_pk = sigs.get("pqc_pubkey") if "pqc_pubkey" in sigs else ident_pqc_pk
        pqc_pk_b, pqc_pk_err = validate_pqc_pubkey_hex(raw_pqc_pk)
        pqc_sig_b, pqc_sig_err = validate_pqc_sig_b64(sigs.get("pqc_sig"))
        if pqc_alg_err or pqc_pk_err or pqc_sig_err or pqc_pk_b is None or pqc_sig_b is None:
            return "SIGNATURE"
        if str(sigs.get("pqc_alg")) != str(ident_alg) or str(raw_pqc_pk) != str(ident_pqc_pk):
            return "SIGNATURE"
        try:
            msg_v2 = canonical_bundle_signing_bytes_v2(doc)
        except (ValueError, TypeError):
            return "SCHEMA"
        backend = get_pqc_backend()
        if backend is None:
            return "PQC_BACKEND_UNAVAILABLE"
        try:
            ok_bip = verify_schnorr(bytes.fromhex(pub), msg_v2, bytes.fromhex(sig_hex))
        except Exception:
            return "SIGNATURE"
        if not ok_bip:
            return "SIGNATURE"
        try:
            ok_pqc = bool(backend.verify(pqc_pk_b, msg_v2, pqc_sig_b))
        except (ValueError, TypeError):
            return "SIGNATURE"
        return None if ok_pqc else "SIGNATURE"

    if scheme == BUNDLE_SIG_SCHEME_V1:
        if require_pqc:
            return "PQC_REQUIRED_DOWNGRADE_REJECTED"
        if any(sigs.get(k) is not None for k in ("pqc_alg", "pqc_pubkey", "pqc_sig")):
            return "SIGNATURE"
        try:
            msg = canonical_bundle_signing_bytes(doc)
        except (ValueError, TypeError):
            return "SCHEMA"
    elif scheme == "":
        if require_pqc:
            return "PQC_REQUIRED_DOWNGRADE_REJECTED"
        if any(sigs.get(k) is not None for k in ("pqc_alg", "pqc_pubkey", "pqc_sig")):
            return "SIGNATURE"
        msg = content_sha256.encode("utf-8")
    else:
        return "SIGNATURE"
    try:
        ok = verify_schnorr(
            bytes.fromhex(pub),
            msg,
            bytes.fromhex(sig_hex),
        )
    except Exception:
        return "SIGNATURE"
    return None if ok else "SIGNATURE"


def check_document(
    doc: Any,
    *,
    require_pqc: bool = False,
    expected_pubkey: Optional[str] = None,
    expected_pqc_pubkey: Optional[str] = None,
    expected_verifier_pubkeys: Optional[Union[Sequence[str], str]] = None,
    expected_verifier_pqc_pubkeys: Optional[Union[Sequence[str], str]] = None,
) -> Tuple[bool, Optional[str]]:
    """Return (True, None) on pass or (False, reason_token) on fail."""
    if expected_pubkey is not None:
        if not isinstance(expected_pubkey, str) or not _LOWER_HEX64.fullmatch(expected_pubkey):
            return False, "USAGE"
    if expected_pqc_pubkey is not None:
        from .pqc_core import validate_pqc_pubkey_hex

        _, pin_err = validate_pqc_pubkey_hex(expected_pqc_pubkey)
        if pin_err:
            return False, "USAGE"
    allow_bip, bip_pin_errs = _normalize_expected_verifier_keys(
        expected_verifier_pubkeys, field_name="expected_verifier_pubkeys"
    )
    if bip_pin_errs:
        return False, "USAGE"
    allow_pqc, pqc_pin_errs = _normalize_expected_verifier_keys(
        expected_verifier_pqc_pubkeys, field_name="expected_verifier_pqc_pubkeys"
    )
    if pqc_pin_errs:
        return False, "USAGE"

    if not isinstance(doc, dict):
        return False, "SCHEMA"
    if doc.get("identity") is not None and not isinstance(doc.get("identity"), dict):
        return False, "SCHEMA"
    reason = _identify(doc)
    if reason:
        return False, reason
    reason = _mass_structure(doc)
    if reason:
        return False, reason
    fields = _seal_block(doc)
    if isinstance(fields, str):
        return False, fields
    reason = _l1(doc)
    if reason:
        return False, reason
    try:
        compute_bundle_digest(doc)
    except (ValueError, TypeError):
        return False, "SCHEMA"

    if _self_certified(doc):
        return False, "SELF_CERTIFIED"
    if allow_bip is not None:
        claimant_pks, _ = _collect_claimant_pubkeys(doc)
        if any(pk in claimant_pks for pk in allow_bip):
            return False, "SELF_CERTIFIED"
    if allow_pqc is not None:
        claimant_pqc_pks, _ = _collect_claimant_pqc_pubkeys(doc)
        claimant_pqc_set = set(claimant_pqc_pks)
        if any(pk in claimant_pqc_set for pk in allow_pqc):
            return False, "SELF_CERTIFIED"

    eff_require_pqc = bool(
        require_pqc
        or expected_pqc_pubkey is not None
        or expected_verifier_pqc_pubkeys is not None
    )
    mass_reason = _mass(doc, require_pqc=eff_require_pqc)
    if mass_reason and mass_reason != "SIGNATURE":
        return False, mass_reason
    if mass_reason is None:
        reason = _hashes(doc, fields)
        if reason:
            return False, reason
        reason = _seal_id(fields)
        if reason:
            return False, reason
    sig_reason = _signature(doc, fields["sha"], require_pqc=eff_require_pqc)
    if sig_reason == "PQC_REQUIRED_DOWNGRADE_REJECTED":
        return False, sig_reason
    pin_errs = verify_bundle_key_pins(
        doc,
        expected_pubkey=expected_pubkey,
        expected_pqc_pubkey=expected_pqc_pubkey,
        expected_verifier_pubkeys=expected_verifier_pubkeys,
        expected_verifier_pqc_pubkeys=expected_verifier_pqc_pubkeys,
    )
    if pin_errs:
        if any("PQC_REQUIRED_DOWNGRADE_REJECTED" in e for e in pin_errs):
            return False, "PQC_REQUIRED_DOWNGRADE_REJECTED"
        if any("Anti-Self-Certification" in e for e in pin_errs):
            return False, "SELF_CERTIFIED"
        if any(
            "expected_pubkey must be" in e
            or "expected_pqc_pubkey invalid" in e
            or "expected_verifier_pubkeys invalid" in e
            or "expected_verifier_pqc_pubkeys invalid" in e
            for e in pin_errs
        ):
            return False, "USAGE"
    if mass_reason:
        return False, mass_reason
    if sig_reason:
        return False, sig_reason
    if pin_errs:
        return False, "SIGNATURE"
    return True, None


def check_file(
    path: str,
    *,
    require_pqc: bool = False,
    expected_pubkey: Optional[str] = None,
    expected_pqc_pubkey: Optional[str] = None,
    expected_verifier_pubkeys: Optional[Union[Sequence[str], str]] = None,
    expected_verifier_pqc_pubkeys: Optional[Union[Sequence[str], str]] = None,
) -> Tuple[bool, Optional[str]]:
    if not os.path.isfile(path):
        return False, "USAGE"
    try:
        doc = strict_json_load_file(path)
    except Exception:
        return False, "SCHEMA"
    return check_document(
        doc,
        require_pqc=require_pqc,
        expected_pubkey=expected_pubkey,
        expected_pqc_pubkey=expected_pqc_pubkey,
        expected_verifier_pubkeys=expected_verifier_pubkeys,
        expected_verifier_pqc_pubkeys=expected_verifier_pqc_pubkeys,
    )


def main(argv: Optional[List[str]] = None) -> int:
    raw_args = list(sys.argv[1:] if argv is None else argv)
    legacy_pl = False
    require_pqc = False
    expected_pubkey: Optional[str] = None
    expected_pqc_pubkey: Optional[str] = None
    expected_verifier_pubkeys: Optional[List[str]] = None
    expected_verifier_pqc_pubkeys: Optional[List[str]] = None
    seen_expected_pubkey = False
    seen_expected_pqc_pubkey = False
    usage_error = False
    positional: List[str] = []

    i = 0
    while i < len(raw_args):
        tok = raw_args[i]
        if tok == "--legacy-pl-check":
            legacy_pl = True
        elif tok == "--require-pqc":
            require_pqc = True
        elif tok == "--expected-pubkey":
            if seen_expected_pubkey or i + 1 >= len(raw_args):
                usage_error = True
                if i + 1 < len(raw_args) and not raw_args[i + 1].startswith("-"):
                    i += 1
            else:
                seen_expected_pubkey = True
                i += 1
                expected_pubkey = raw_args[i]
        elif tok.startswith("--expected-pubkey="):
            if seen_expected_pubkey:
                usage_error = True
            else:
                seen_expected_pubkey = True
                expected_pubkey = tok.split("=", 1)[1]
        elif tok == "--expected-pqc-pubkey":
            if seen_expected_pqc_pubkey or i + 1 >= len(raw_args):
                usage_error = True
                if i + 1 < len(raw_args) and not raw_args[i + 1].startswith("-"):
                    i += 1
            else:
                seen_expected_pqc_pubkey = True
                i += 1
                expected_pqc_pubkey = raw_args[i]
        elif tok.startswith("--expected-pqc-pubkey="):
            if seen_expected_pqc_pubkey:
                usage_error = True
            else:
                seen_expected_pqc_pubkey = True
                expected_pqc_pubkey = tok.split("=", 1)[1]
        elif tok == "--expected-verifier-pubkey":
            if i + 1 >= len(raw_args):
                usage_error = True
            else:
                i += 1
                if expected_verifier_pubkeys is None:
                    expected_verifier_pubkeys = []
                expected_verifier_pubkeys.append(raw_args[i])
        elif tok.startswith("--expected-verifier-pubkey="):
            if expected_verifier_pubkeys is None:
                expected_verifier_pubkeys = []
            expected_verifier_pubkeys.append(tok.split("=", 1)[1])
        elif tok == "--expected-verifier-pqc-pubkey":
            if i + 1 >= len(raw_args):
                usage_error = True
            else:
                i += 1
                if expected_verifier_pqc_pubkeys is None:
                    expected_verifier_pqc_pubkeys = []
                expected_verifier_pqc_pubkeys.append(raw_args[i])
        elif tok.startswith("--expected-verifier-pqc-pubkey="):
            if expected_verifier_pqc_pubkeys is None:
                expected_verifier_pqc_pubkeys = []
            expected_verifier_pqc_pubkeys.append(tok.split("=", 1)[1])
        else:
            positional.append(tok)
        i += 1

    ok_token = b"zgodne\n" if legacy_pl else b"OK\n"
    fail_token = b"niezgodne\n" if legacy_pl else b"FAIL\n"

    if usage_error or len(positional) != 1 or positional[0].startswith("-"):
        _out(fail_token)
        _err("USAGE")
        return 1

    ok, reason = check_file(
        positional[0],
        require_pqc=require_pqc,
        expected_pubkey=expected_pubkey,
        expected_pqc_pubkey=expected_pqc_pubkey,
        expected_verifier_pubkeys=expected_verifier_pubkeys,
        expected_verifier_pqc_pubkeys=expected_verifier_pqc_pubkeys,
    )
    if ok:
        _out(ok_token)
        return 0
    _out(fail_token)
    _err(reason or "SCHEMA")
    return 1


if __name__ == "__main__":
    sys.exit(main())
