# -*- coding: utf-8 -*-
"""Veritas AI-verifiable provenance bundle (`veritas_ai_bundle_v1`).

License: Apache-2.0 (see LICENSE and NOTICE).

Builds and writes integrity/provenance bundles with formal two-component
Epistemic Mass M_E = (M_irreversibility, M_verifiability).
Chain-neutral default: Bitcoin Mainnet (OP_RETURN / OpenTimestamps) + RFC 3161.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from typing import Any, Dict, List, Optional, Sequence

SCHEMA = "veritas_ai_bundle_v1"
BUNDLE_SIG_SCHEME_V1 = "veritas/bundle-sig/v1"
BUNDLE_SIG_SCHEME_V2 = "veritas/bundle-sig/v2"
MAX_BUNDLE_SIGNATURES = 64
AUTHOR_COMMITMENT_FIELDS = (
    "schema",
    "created_at",
    "content_sha256",
    "content_blake2b",
    "content_name",
    "identity",
    "seal",
    "ai_claim",
)
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def canonical_bundle_signing_bytes(bundle: Dict[str, Any]) -> bytes:
    """Domain-separated canonical JSON preimage covering the immutable author commitment.

    Two-layer envelope binding:
      - Layer 1 (signed by author): `{schema, created_at, content_sha256, content_blake2b,
        content_name, identity, seal, ai_claim}` -> defines canonical `bundle_digest`.
      - Layer 2 (mutable post-signing state): `l1`, `l2`, `epistemic_mass` sit beside the
        author's signature so Bitcoin confirmation growth and external CHALLENGED / SETTLED_*
        attestations never invalidate the author's original signature, while external
        verdicts bind cryptographically to `bundle_digest` (preventing claim-transplant attacks).
    """
    payload = {k: bundle.get(k) for k in AUTHOR_COMMITMENT_FIELDS}
    body = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")
    return (BUNDLE_SIG_SCHEME_V1 + "\n").encode("utf-8") + body


def compute_bundle_digest(bundle: Dict[str, Any]) -> str:
    """Canonical 64-hex SHA-256 digest of the author's immutable commitment envelope."""
    return hashlib.sha256(canonical_bundle_signing_bytes(bundle)).hexdigest()


def canonical_bundle_signing_bytes_v2(bundle: Dict[str, Any]) -> bytes:
    """Domain-separated binary preimage signed in hybrid v2: `b'veritas/bundle-sig/v2' + bundle_digest_bytes`."""
    return BUNDLE_SIG_SCHEME_V2.encode("ascii") + bytes.fromhex(compute_bundle_digest(bundle))


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _blake2b_file(path: str, digest_size: int = 32) -> str:
    h = hashlib.blake2b(digest_size=digest_size)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _enforce_builder_pqc_verifiability(
    em_dict: Dict[str, Any],
    *,
    verifiability_evidence: Optional[Dict[str, Any]],
    claimant_pqc_pubkeys: Sequence[str],
    bundle_digest: Optional[str],
    content_sha256: Optional[str],
) -> Dict[str, Any]:
    """Fail-closed builder guard: validate PQC evidence lazily and demote invalid/self-certified state to UNVERIFIED."""
    verif = em_dict.get("m_verifiability")
    if not isinstance(verif, dict):
        return em_dict
    state = str(verif.get("state") or "").strip().upper()
    if state == "UNVERIFIED":
        return em_dict
    ev = verifiability_evidence if isinstance(verifiability_evidence, dict) else {}
    if not ev:
        return em_dict

    from .pqc_core import evidence_has_pqc_fields

    if not evidence_has_pqc_fields(ev):
        return em_dict

    from ._engine.constants import UNVERIFIED_CONTENT_NOTICE
    from .pqc_core import validate_pqc_verifiability_evidence

    eff_target = str(
        bundle_digest or ev.get("bundle_digest") or content_sha256 or ev.get("content_sha256") or ""
    ).strip().lower()
    pqc_errs = validate_pqc_verifiability_evidence(
        state,
        ev,
        claimant_pqc_pubkeys=list(claimant_pqc_pubkeys),
        eff_target_digest=eff_target,
        require_pqc=False,
    )
    if pqc_errs:
        em_dict["m_verifiability"] = {
            "state": "UNVERIFIED",
            "mechanism": None,
            "evidence_ref": None,
            "notice": UNVERIFIED_CONTENT_NOTICE,
        }
        em_dict["warning_unverified"] = True
    return em_dict


def build_epistemic_mass_section(
    *,
    seal: Optional[Dict[str, Any]] = None,
    l1: Optional[Dict[str, Any]] = None,
    confirmations_btc: Optional[int] = None,
    tip_height_btc: Optional[int] = None,
    fidelity_bond_sats: int = 0,
    verifiability_state: Optional[str] = None,
    verifiability_evidence: Optional[Dict[str, Any]] = None,
    claimant_pubkey: Optional[str] = None,
    bundle_digest: Optional[str] = None,
    content_sha256: Optional[str] = None,
    claimant_pqc_pubkeys: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Build canonical two-component `epistemic_mass` section for `veritas_ai_bundle_v1`.

    Core invariant: confirmations, fees, and fidelity bonds affect `m_irreversibility`
    only and have strictly zero effect (dM_verifiability/dM_irreversibility = 0).
    """
    from .veritas_engine import compute_epistemic_mass

    seal_d = seal if isinstance(seal, dict) else {}
    l1_d = l1 if isinstance(l1, dict) else {}

    try:
        fee_sats = int(l1_d.get("fee_sats") or 0)
    except (TypeError, ValueError):
        fee_sats = 0

    if confirmations_btc is None:
        if "confirmations_btc" in l1_d:
            confirmations_btc = int(l1_d.get("confirmations_btc") or 0)
        elif "confirmations" in l1_d:
            confirmations_btc = max(0, int(l1_d.get("confirmations") or 0) - 1)
        else:
            confirmations_btc = 0

    bond_sats = int(fidelity_bond_sats or l1_d.get("fidelity_bond_sats") or 0)
    anchor_h = int(seal_d.get("height_b") or seal_d.get("height_a") or 0) or None

    em = compute_epistemic_mass(
        confirmations_btc=int(confirmations_btc or 0),
        anchor_height_btc=anchor_h,
        tip_height_btc=tip_height_btc,
        fee_sats=fee_sats,
        fidelity_bond_sats=bond_sats,
        verifiability_state=verifiability_state,
        verifiability_evidence=verifiability_evidence,
        claimant_pubkey=claimant_pubkey,
        bundle_digest=bundle_digest,
        content_sha256=content_sha256,
        claimant_pqc_pubkeys=claimant_pqc_pubkeys,
    )
    return _enforce_builder_pqc_verifiability(
        em.to_dict(),
        verifiability_evidence=verifiability_evidence,
        claimant_pqc_pubkeys=list(claimant_pqc_pubkeys or []),
        bundle_digest=bundle_digest,
        content_sha256=content_sha256,
    )


def build_ai_bundle(
    *,
    content_path: Optional[str] = None,
    content_bytes: Optional[bytes] = None,
    content_sha256: Optional[str] = None,
    content_blake2b: Optional[str] = None,
    created_at: Optional[str] = None,
    identity: Optional[Dict[str, Any]] = None,
    seal: Optional[Dict[str, Any]] = None,
    l2: Optional[Dict[str, Any]] = None,
    l1: Optional[Dict[str, Any]] = None,
    signatures: Optional[Dict[str, Any]] = None,
    ai_claim: str = "",
    epistemic_mass: Optional[Dict[str, Any]] = None,
    confirmations_btc: Optional[int] = None,
    fidelity_bond_sats: int = 0,
    verifiability_state: Optional[str] = None,
    verifiability_evidence: Optional[Dict[str, Any]] = None,
    sign_privkey: Optional[bytes] = None,
    extra: Optional[Dict[str, Any]] = None,
    sign_pqc_privkey: Optional[bytes] = None,
    pqc_pubkey: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct a `veritas_ai_bundle_v1` dict with v1 (BIP-340) or hybrid v2 (BIP-340 + SLH-DSA) binding."""
    sha = content_sha256
    blake = content_blake2b
    if content_path:
        if not os.path.isfile(content_path):
            raise FileNotFoundError(f"Content file not found: {content_path}")
        sha = sha or _sha256_file(content_path)
        blake = blake or _blake2b_file(content_path)
    elif content_bytes is not None:
        sha = sha or hashlib.sha256(content_bytes).hexdigest()
        blake = blake or hashlib.blake2b(content_bytes, digest_size=32).hexdigest()

    eff_identity = dict(identity or {})
    if signatures is not None and not isinstance(signatures, (dict, list)):
        raise TypeError("signatures must be a dict, list, or None")
    if sign_privkey is not None and signatures is not None and not isinstance(signatures, dict):
        raise TypeError("signatures must be a dict or None when signing a bundle")
    eff_sigs: Any = (
        {}
        if signatures is None
        else (dict(signatures) if isinstance(signatures, dict) else list(signatures))
    )
    if isinstance(eff_sigs, list) and len(eff_sigs) > MAX_BUNDLE_SIGNATURES:
        raise ValueError(f"signatures list exceeds maximum of {MAX_BUNDLE_SIGNATURES} entries")
    signer_pub_hex: Optional[str] = None

    if sign_privkey is not None and sha:
        from .crypto_core import KEY_TYPE_BIP340_UNTWEAKED, xonly_pubkey_from_privkey

        signer_pub_hex = xonly_pubkey_from_privkey(sign_privkey).hex()
        for pk_field in ("pubkey_xonly", "taproot_xonly"):
            existing_pk = eff_identity.get(pk_field)
            if existing_pk is not None and str(existing_pk).strip():
                if not isinstance(existing_pk, str) or existing_pk.strip().lower() != signer_pub_hex:
                    raise ValueError(
                        f"identity.{pk_field} conflicts with pubkey derived from sign_privkey"
                    )
        existing_kt = eff_identity.get("key_type")
        if existing_kt is not None and str(existing_kt).strip():
            if not isinstance(existing_kt, str) or existing_kt.strip().lower() != KEY_TYPE_BIP340_UNTWEAKED:
                raise ValueError(
                    f"identity.key_type conflicts with expected {KEY_TYPE_BIP340_UNTWEAKED!r}"
                )
        eff_identity.setdefault("pubkey_xonly", signer_pub_hex)
        eff_identity.setdefault("taproot_xonly", signer_pub_hex)
        eff_identity.setdefault("key_type", KEY_TYPE_BIP340_UNTWEAKED)

    pqc_pub_hex: Optional[str] = None
    if sign_pqc_privkey is not None:
        if sign_privkey is None or not sha:
            raise ValueError("Hybrid v2 signing requires both BIP-340 sign_privkey and content hashes")
        from .pqc_core import (
            PQC_ALG_SLH_DSA_SHA2_128S,
            PQC_PRIVKEY_BYTES,
            validate_pqc_pubkey_hex,
        )

        sk_pqc_bytes = bytes(sign_pqc_privkey)
        if len(sk_pqc_bytes) != PQC_PRIVKEY_BYTES:
            raise ValueError(f"sign_pqc_privkey must be {PQC_PRIVKEY_BYTES} bytes, got {len(sk_pqc_bytes)}")
        derived_pqc_pub = sk_pqc_bytes[32:].hex()
        pqc_pub_hex = pqc_pubkey if pqc_pubkey is not None else derived_pqc_pub
        _, pk_err = validate_pqc_pubkey_hex(pqc_pub_hex)
        if pk_err:
            raise ValueError(f"Invalid pqc_pubkey: {pk_err}")
        if pqc_pub_hex != derived_pqc_pub:
            raise ValueError("Provided pqc_pubkey does not match sign_pqc_privkey")
        existing_alg = eff_identity.get("pqc_alg")
        if existing_alg is not None and str(existing_alg).strip():
            if not isinstance(existing_alg, str) or existing_alg.strip() != PQC_ALG_SLH_DSA_SHA2_128S:
                raise ValueError(
                    f"identity.pqc_alg conflicts with {PQC_ALG_SLH_DSA_SHA2_128S!r}"
                )
        existing_pqc_pk = eff_identity.get("pqc_pubkey")
        if existing_pqc_pk is not None and str(existing_pqc_pk).strip():
            if not isinstance(existing_pqc_pk, str) or existing_pqc_pk != pqc_pub_hex:
                raise ValueError(
                    "identity.pqc_pubkey conflicts with pubkey derived from sign_pqc_privkey"
                )
        eff_identity.setdefault("pqc_alg", PQC_ALG_SLH_DSA_SHA2_128S)
        eff_identity.setdefault("pqc_pubkey", pqc_pub_hex)

    eff_seal = dict(seal or {})
    if not eff_seal.get("seal_id") and sha:
        from .veritas_engine import generate_blake2b_seal_id

        eff_seal.setdefault("height_a", 0)
        eff_seal.setdefault("hash_a", sha.lower())
        eff_seal.setdefault("glyph", "")
        eff_seal.setdefault("epistemic_tag", "VERITAS-LITE-V1")
        eff_seal["seal_id"] = generate_blake2b_seal_id(
            eff_seal["height_a"],
            eff_seal["hash_a"],
            eff_seal["glyph"],
            eff_seal["epistemic_tag"],
        )

    eff_l1 = l1 or {"txid": None, "rail": "none", "intent": "notary"}

    bundle: Dict[str, Any] = {
        "schema": SCHEMA,
        "created_at": created_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "content_sha256": (sha or "").lower(),
        "content_blake2b": (blake or "").lower(),
        "identity": eff_identity,
        "seal": eff_seal,
        "l2": l2 or {},
        "l1": eff_l1,
        "epistemic_mass": {},
        "signatures": eff_sigs,
        "ai_claim": ai_claim or "",
    }
    if content_path:
        bundle["content_name"] = os.path.basename(content_path)
    if extra:
        bundle["extra"] = extra

    b_digest = compute_bundle_digest(bundle)

    if epistemic_mass is None:
        claimant_pqc_list: List[str] = []
        raw_ident_pqc = eff_identity.get("pqc_pubkey")
        if isinstance(raw_ident_pqc, str) and raw_ident_pqc.strip():
            claimant_pqc_list.append(raw_ident_pqc.strip())
        if pqc_pub_hex and pqc_pub_hex not in claimant_pqc_list:
            claimant_pqc_list.append(pqc_pub_hex)
        epistemic_mass = build_epistemic_mass_section(
            seal=eff_seal,
            l1=eff_l1,
            confirmations_btc=confirmations_btc,
            fidelity_bond_sats=fidelity_bond_sats,
            verifiability_state=verifiability_state,
            verifiability_evidence=verifiability_evidence,
            claimant_pubkey=str(
                eff_identity.get("pubkey_xonly") or eff_identity.get("taproot_xonly") or ""
            ).strip() or None,
            bundle_digest=b_digest,
            content_sha256=(sha or "").lower() or None,
            claimant_pqc_pubkeys=claimant_pqc_list or None,
        )
    bundle["epistemic_mass"] = epistemic_mass

    if sign_privkey is not None and sha and signer_pub_hex:
        from .crypto_core import sign_schnorr

        if sign_pqc_privkey is not None and pqc_pub_hex:
            from .pqc_core import (
                PQC_ALG_SLH_DSA_SHA2_128S,
                encode_pqc_sig_b64,
                sign_slh_dsa,
            )

            envelope_v2 = canonical_bundle_signing_bytes_v2(bundle)
            sig_hex = sign_schnorr(sign_privkey, envelope_v2).hex()
            pqc_sig_b64 = encode_pqc_sig_b64(sign_slh_dsa(sign_pqc_privkey, envelope_v2))
            if isinstance(bundle["signatures"], dict):
                bundle["signatures"]["scheme"] = BUNDLE_SIG_SCHEME_V2
                bundle["signatures"]["bundle_digest"] = b_digest
                bundle["signatures"]["pubkey"] = signer_pub_hex
                bundle["signatures"]["schnorr_hex"] = sig_hex
                bundle["signatures"]["pqc_alg"] = PQC_ALG_SLH_DSA_SHA2_128S
                bundle["signatures"]["pqc_pubkey"] = pqc_pub_hex
                bundle["signatures"]["pqc_sig"] = pqc_sig_b64
        else:
            envelope_bytes = canonical_bundle_signing_bytes(bundle)
            sig_hex = sign_schnorr(sign_privkey, envelope_bytes).hex()
            if isinstance(bundle["signatures"], dict):
                bundle["signatures"]["scheme"] = BUNDLE_SIG_SCHEME_V1
                bundle["signatures"]["bundle_digest"] = b_digest
                bundle["signatures"]["pubkey"] = signer_pub_hex
                bundle["signatures"]["schnorr_hex"] = sig_hex

    return bundle


def write_ai_bundle(bundle: Dict[str, Any], out_path: str) -> str:
    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, ensure_ascii=False, indent=2, allow_nan=False)
        f.write("\n")
    return out_path


def validate_ai_bundle_structure(bundle: Dict[str, Any]) -> List[str]:
    """Structural checks only (no crypto verification). Returns list of errors."""
    errs: List[str] = []
    if not isinstance(bundle, dict):
        return ["bundle is not a JSON object"]
    if bundle.get("schema") != SCHEMA:
        errs.append(f"schema != {SCHEMA}")
    sha = str(bundle.get("content_sha256") or "")
    if not sha:
        errs.append("missing content_sha256")
    elif not _HEX64.match(sha):
        errs.append("content_sha256 is not a valid 64-char hex SHA-256")
    if "identity" not in bundle:
        errs.append("missing identity")
    elif not isinstance(bundle.get("identity"), dict):
        errs.append("identity must be a JSON object")
    if "seal" not in bundle:
        errs.append("missing seal")
    elif not isinstance(bundle.get("seal"), dict):
        errs.append("seal must be a JSON object")
    if bundle.get("l1") is not None and not isinstance(bundle.get("l1"), dict):
        errs.append("l1 must be a JSON object")
    sigs = bundle.get("signatures")
    if isinstance(sigs, list) and len(sigs) > MAX_BUNDLE_SIGNATURES:
        errs.append(f"signatures list exceeds maximum of {MAX_BUNDLE_SIGNATURES} entries")
    return errs
