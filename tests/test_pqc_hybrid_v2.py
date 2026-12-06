# -*- coding: utf-8 -*-
"""Hostile & interoperability test suite for hybrid `veritas/bundle-sig/v2` (BIP-340 + FIPS 205 SLH-DSA)."""
from __future__ import annotations

import base64
import copy
import json
import os
from pathlib import Path
from typing import Any, Dict

import pytest

from veritas_lite import pqc_core
from veritas_lite.cli import main as cli_main
from veritas_lite.pqc_core import (
    BUNDLE_SIG_SCHEME_V2,
    PQC_ALG_SLH_DSA_SHA2_128S,
    PQC_BACKEND_UNAVAILABLE,
    PQC_REQUIRED_DOWNGRADE_REJECTED,
    PQC_SIG_BYTES,
    generate_pqc_keypair,
    sign_challenge_evidence_v2,
    sign_settlement_evidence_v2,
    validate_pqc_alg,
    validate_pqc_pubkey_hex,
    validate_pqc_sig_b64,
)
from veritas_lite.veritas_ai_bundle import build_ai_bundle, compute_bundle_digest
from veritas_lite.veritas_ai_verify import verify_bundle_dict
from veritas_lite.veritas_check import check_document

VECTORS_DIR = Path(__file__).resolve().parent.parent / "test_vectors" / "check_v1_pqc"


def _load_vec(name: str) -> Dict[str, Any]:
    return json.loads((VECTORS_DIR / name).read_text(encoding="utf-8"))


def _require_backend_or_skip() -> pqc_core.PqcBackend:
    backend = pqc_core.get_pqc_backend()
    if backend is None:
        if os.environ.get("VERITAS_REQUIRE_PQC_TESTS") == "1":
            pytest.fail("VERITAS_REQUIRE_PQC_TESTS=1 is set but no PQC backend is installed")
        pytest.skip("Optional [pqc] backend (pqcrypto / pycryptodome) not installed")
    return backend


# ─── 1. Strict Input Validation (Fail-Closed BEFORE Calling Backend) ─────────
def test_strict_pqc_input_validators_fail_closed():
    assert validate_pqc_alg(PQC_ALG_SLH_DSA_SHA2_128S) is None
    for bad_alg in ("slh-dsa-sha2-128s", "SLH-DSA-SHA2-128f", "ML-DSA-44", "", None, 205):
        assert validate_pqc_alg(bad_alg) is not None

    good_pk = "ab" * 32
    pk_b, pk_err = validate_pqc_pubkey_hex(good_pk)
    assert pk_err is None and pk_b == bytes.fromhex(good_pk)
    for bad_pk in (good_pk.upper(), f" {good_pk}", f"{good_pk}\n", "ab" * 31, "ab" * 33, "zz" * 32, None):
        b, err = validate_pqc_pubkey_hex(bad_pk)
        assert b is None and err is not None

    raw_sig = bytes([0x5A]) * PQC_SIG_BYTES
    good_b64 = base64.b64encode(raw_sig).decode("ascii")
    sig_b, sig_err = validate_pqc_sig_b64(good_b64)
    assert sig_err is None and sig_b == raw_sig

    # Mutate unused padding bit in final group (index -2 before '='): same decoded bytes, non-canonical base64.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    idx = alphabet.index(good_b64[-2])
    flipped_ch = alphabet[idx ^ 0x01]
    non_canonical_b64 = good_b64[:-2] + flipped_ch + good_b64[-1:]
    assert base64.b64decode(non_canonical_b64.encode("ascii"), validate=True) == raw_sig
    sb, serr = validate_pqc_sig_b64(non_canonical_b64)
    assert sb is None and serr is not None and "non-canonical" in serr

    for bad_sig in (
        good_b64 + "\n",
        " " + good_b64,
        base64.b64encode(b"\x00" * (PQC_SIG_BYTES - 1)).decode("ascii"),
        base64.b64encode(b"\x00" * (PQC_SIG_BYTES + 1)).decode("ascii"),
        "",
        None,
    ):
        sb, serr = validate_pqc_sig_b64(bad_sig)
        assert sb is None and serr is not None


def test_pqc_backend_unavailable_raises_cleanly_on_ops(monkeypatch):
    monkeypatch.setattr(pqc_core, "get_pqc_backend", lambda preferred=None: None)
    with pytest.raises(pqc_core.PqcBackendUnavailableError, match=PQC_BACKEND_UNAVAILABLE):
        generate_pqc_keypair()


# ─── 2. Official NIST ACVP FIPS 205 (ctx = b"") KAT Vector ──────────────────
def test_nist_fips205_slh_dsa_sha2_128s_kat_vector():
    backend = _require_backend_or_skip()
    kat = _load_vec("nist_fips205_kat.json")
    assert kat["parameterSet"] == "SLH-DSA-SHA2-128s"
    assert kat["signatureInterface"] == "external"
    assert kat["preHash"] == "pure"
    assert kat["context"] == ""

    pk = bytes.fromhex(kat["pk"])
    msg = bytes.fromhex(kat["message"])
    sig = bytes.fromhex(kat["signature"])

    assert backend.verify(pk, msg, sig) is True
    # 1-bit flip in message and signature MUST fail.
    bad_msg = bytes([msg[0] ^ 0x01]) + msg[1:]
    bad_sig = bytes([sig[0] ^ 0x01]) + sig[1:]
    assert backend.verify(pk, bad_msg, sig) is False
    assert backend.verify(pk, msg, bad_sig) is False


# ─── 3. Hostile Test Vectors (Active PQC Backend) ────────────────────────────
def test_vectors_with_active_pqc_backend(tmp_path):
    _require_backend_or_skip()

    # valid_v2.json -> PASS both verify_bundle_dict and check_document (default + require_pqc=True)
    valid_v2 = _load_vec("valid_v2.json")
    content_file = tmp_path / "payload.txt"
    content_file.write_bytes(valid_v2["content_utf8"].encode("utf-8"))

    for req_pqc in (False, True):
        errs, notes = verify_bundle_dict(
            valid_v2,
            content_path=str(content_file),
            require_signature=True,
            require_envelope_signature=True,
            require_canonical_mass=True,
            require_pqc=req_pqc,
        )
        assert errs == [], f"valid_v2 failed (require_pqc={req_pqc}): {errs}"
        assert any(BUNDLE_SIG_SCHEME_V2 in n for n in notes)

        ok, reason = check_document(valid_v2, require_pqc=req_pqc)
        assert ok is True and reason is None

    # forged_bip340_v2.json -> FAIL (BIP-340 broken, SLH-DSA untouched)
    forged_bip = _load_vec("forged_bip340_v2.json")
    errs_bip, _ = verify_bundle_dict(forged_bip, require_signature=True, require_pqc=True)
    assert any("BIP-340" in e and "INVALID" in e for e in errs_bip)
    ok_b, reason_b = check_document(forged_bip, require_pqc=True)
    assert ok_b is False and reason_b == "SIGNATURE"

    # forged_slhdsa_v2.json -> FAIL (SLH-DSA broken, BIP-340 untouched)
    forged_pqc = _load_vec("forged_slhdsa_v2.json")
    errs_pqc, _ = verify_bundle_dict(forged_pqc, require_signature=True, require_pqc=True)
    assert any("SLH-DSA" in e and "INVALID" in e for e in errs_pqc)
    ok_p, reason_p = check_document(forged_pqc, require_pqc=True)
    assert ok_p is False and reason_p == "SIGNATURE"

    # self_certified_pqc_only_v2.json -> FAIL SELF_CERTIFIED (different BIP-340, SAME PQC key!)
    self_pqc = _load_vec("self_certified_pqc_only_v2.json")
    errs_sc, _ = verify_bundle_dict(self_pqc, require_signature=True, require_pqc=True)
    assert any("Anti-Self-Certification" in e for e in errs_sc)
    ok_sc, reason_sc = check_document(self_pqc, require_pqc=True)
    assert ok_sc is False and reason_sc == "SELF_CERTIFIED"

    # transplanted_pqc_v2.json -> FAIL SIGNATURE (claim transplant invalidates bundle_digest binding)
    transplanted = _load_vec("transplanted_pqc_v2.json")
    errs_tr, _ = verify_bundle_dict(transplanted, require_signature=True, require_pqc=True)
    assert any("mismatch" in e or "INVALID" in e for e in errs_tr)
    ok_tr, reason_tr = check_document(transplanted, require_pqc=True)
    assert ok_tr is False and reason_tr == "SIGNATURE"

    # downgrade_v1.json -> PASS default, FAIL PQC_REQUIRED_DOWNGRADE_REJECTED under require_pqc=True
    v1_doc = _load_vec("downgrade_v1.json")
    errs_v1_ok, _ = verify_bundle_dict(v1_doc, require_signature=True, require_pqc=False)
    assert errs_v1_ok == []
    assert check_document(v1_doc, require_pqc=False) == (True, None)

    errs_v1_down, _ = verify_bundle_dict(v1_doc, require_signature=True, require_pqc=True)
    assert any(PQC_REQUIRED_DOWNGRADE_REJECTED in e for e in errs_v1_down)
    assert check_document(v1_doc, require_pqc=True) == (False, PQC_REQUIRED_DOWNGRADE_REJECTED)


# ─── 4. Simulated Missing PQC Backend (Zero Silent Downgrade) ────────────────
def test_vectors_with_simulated_absent_pqc_backend(monkeypatch):
    monkeypatch.setattr(pqc_core, "get_pqc_backend", lambda preferred=None: None)

    valid_v2 = _load_vec("valid_v2.json")
    for req_pqc in (False, True):
        errs, _ = verify_bundle_dict(valid_v2, require_pqc=req_pqc)
        assert any(PQC_BACKEND_UNAVAILABLE in e for e in errs)
        ok, reason = check_document(valid_v2, require_pqc=req_pqc)
        assert ok is False and reason == PQC_BACKEND_UNAVAILABLE

    # Legacy v1 bundle still works under require_pqc=False, fails under require_pqc=True.
    v1_doc = _load_vec("downgrade_v1.json")
    assert verify_bundle_dict(v1_doc, require_signature=True, require_pqc=False)[0] == []
    assert check_document(v1_doc, require_pqc=False) == (True, None)

    errs_down, _ = verify_bundle_dict(v1_doc, require_signature=True, require_pqc=True)
    assert any(PQC_REQUIRED_DOWNGRADE_REJECTED in e for e in errs_down)
    assert check_document(v1_doc, require_pqc=True) == (False, PQC_REQUIRED_DOWNGRADE_REJECTED)


# ─── 5. Dual Anti-Self-Certification (OR) Across ORACLE, CONSENSUS, CHALLENGED ─
def test_dual_anti_self_certification_or_all_states():
    _require_backend_or_skip()

    author_bip = bytes.fromhex("11" * 32)
    other_bip = bytes.fromhex("22" * 32)
    other2_bip = bytes.fromhex("33" * 32)

    author_pqc_kp = generate_pqc_keypair()
    other_pqc_kp = generate_pqc_keypair()
    other2_pqc_kp = generate_pqc_keypair()

    author_pqc_sk = bytes.fromhex(author_pqc_kp["pqc_privkey_hex"])
    other_pqc_sk = bytes.fromhex(other_pqc_kp["pqc_privkey_hex"])
    other2_pqc_sk = bytes.fromhex(other2_pqc_kp["pqc_privkey_hex"])

    base_bundle = build_ai_bundle(
        content_bytes=b"dual-or-self-cert-test\n",
        created_at="2026-12-06T12:00:00Z",
        ai_claim="Dual anti-self-cert claim",
        sign_privkey=author_bip,
        sign_pqc_privkey=author_pqc_sk,
    )
    base_bundle["content_utf8"] = "dual-or-self-cert-test\n"
    bd = compute_bundle_digest(base_bundle)

    # Case A: CHALLENGED — matching BIP-340 only -> SELF_CERTIFIED
    chal_bip_match = sign_challenge_evidence_v2(
        author_bip, other_pqc_sk, bundle_digest=bd, challenge_txid="a" * 64
    )
    # Case B: CHALLENGED — matching PQC only -> SELF_CERTIFIED
    chal_pqc_match = sign_challenge_evidence_v2(
        other_bip, author_pqc_sk, bundle_digest=bd, challenge_txid="b" * 64
    )
    # Case C: CHALLENGED — both distinct -> PASS
    chal_valid = sign_challenge_evidence_v2(
        other_bip, other_pqc_sk, bundle_digest=bd, challenge_txid="c" * 64
    )

    for ev_bad in (chal_bip_match, chal_pqc_match):
        b_bad = copy.deepcopy(base_bundle)
        b_bad["epistemic_mass"]["m_verifiability"] = {"state": "CHALLENGED", "notice": "disputed", **ev_bad}
        errs, _ = verify_bundle_dict(b_bad, require_pqc=True)
        assert any("Anti-Self-Certification" in e for e in errs)
        assert check_document(b_bad, require_pqc=True) == (False, "SELF_CERTIFIED")

    b_chal_ok = copy.deepcopy(base_bundle)
    b_chal_ok["epistemic_mass"]["m_verifiability"] = {"state": "CHALLENGED", "notice": "disputed", **chal_valid}
    assert verify_bundle_dict(b_chal_ok, require_pqc=True)[0] == []
    assert check_document(b_chal_ok, require_pqc=True) == (True, None)

    # Case D: SETTLED_BY_CONSENSUS — one quorum PQC key overlaps claimant PQC key -> SELF_CERTIFIED
    cons_pqc_match = sign_settlement_evidence_v2(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=bd,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="d" * 64,
        signer_privkeys=[other_bip, other2_bip],
        pqc_signer_privkeys=[other_pqc_sk, author_pqc_sk],
        window_blocks=144,
    )
    b_cons_bad = copy.deepcopy(base_bundle)
    b_cons_bad["epistemic_mass"]["m_verifiability"] = {"state": "SETTLED_BY_CONSENSUS", "notice": "ok", **cons_pqc_match}
    errs_cb, _ = verify_bundle_dict(b_cons_bad, require_pqc=True)
    assert any("Anti-Self-Certification" in e for e in errs_cb)
    assert check_document(b_cons_bad, require_pqc=True) == (False, "SELF_CERTIFIED")

    # Case E: SETTLED_BY_CONSENSUS — both BIP-340 and PQC independent (2 + 2) -> PASS
    cons_valid = sign_settlement_evidence_v2(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=bd,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="e" * 64,
        signer_privkeys=[other_bip, other2_bip],
        pqc_signer_privkeys=[other_pqc_sk, other2_pqc_sk],
        window_blocks=144,
    )
    b_cons_ok = copy.deepcopy(base_bundle)
    b_cons_ok["epistemic_mass"]["m_verifiability"] = {"state": "SETTLED_BY_CONSENSUS", "notice": "ok", **cons_valid}
    assert verify_bundle_dict(b_cons_ok, require_pqc=True)[0] == []
    assert check_document(b_cons_ok, require_pqc=True) == (True, None)


# ─── 6. Strict Encoding Tampering & CLI `--require-pqc` ───────────────────────
def test_strict_encoding_and_cli_require_pqc(tmp_path):
    _require_backend_or_skip()

    valid_v2 = _load_vec("valid_v2.json")
    v1_doc = _load_vec("downgrade_v1.json")

    content_file = tmp_path / "payload.bin"
    content_file.write_bytes(valid_v2["content_utf8"].encode("utf-8"))
    v2_path = tmp_path / "v2.bundle.json"
    v2_path.write_text(json.dumps(valid_v2), encoding="utf-8")
    v1_path = tmp_path / "v1.bundle.json"
    v1_path.write_text(json.dumps(v1_doc), encoding="utf-8")

    # CLI verify / check / gate with --require-pqc
    assert cli_main(["verify", str(v2_path), "--content", str(content_file), "--require-pqc"]) == 0
    assert cli_main(["verify", str(v1_path), "--content", str(content_file), "--require-pqc"]) != 0
    assert cli_main(["check", str(v2_path), "--require-pqc"]) == 0
    assert cli_main(["check", str(v1_path), "--require-pqc"]) != 0
    assert cli_main(["gate", "--bundle", str(v2_path), "--content", str(content_file), "--require-pqc"]) == 0
    assert cli_main(["gate", "--bundle", str(v1_path), "--content", str(content_file), "--require-pqc"]) != 0

    # Uppercase pqc_pubkey in signature -> fail before backend
    bad_upper = copy.deepcopy(valid_v2)
    bad_upper["signatures"]["pqc_pubkey"] = bad_upper["signatures"]["pqc_pubkey"].upper()
    errs_u, _ = verify_bundle_dict(bad_upper, require_pqc=True)
    assert any("lowercase hex" in e for e in errs_u)

    # Whitespace inside pqc_sig -> fail before backend
    bad_ws = copy.deepcopy(valid_v2)
    bad_ws["signatures"]["pqc_sig"] = bad_ws["signatures"]["pqc_sig"] + "\n"
    errs_w, _ = verify_bundle_dict(bad_ws, require_pqc=True)
    assert any("whitespace" in e for e in errs_w)
