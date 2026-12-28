# -*- coding: utf-8 -*-
"""Comprehensive adversarial regression tests for v1.2.2 6-point audit hardening (R2-R7).

Covers:
  - Point 1 (R2): Opt-in verifier allowlist pinning across all APIs & CLIs,
    Dual Anti-Self-Certification, standalone empty-claimant guard, engine PQC
    fail-closed resolution, and Sybil boundary notice.
  - Point 2 (R3): Hybrid v2 preimage key/alg binding, verify_bundle_key_pins
    downgrade parity, stream.py PQC_REQUIRED_DOWNGRADE_REJECTED, length-first
    validate_pqc_sig_b64, and cardinality/length caps.
  - Point 3 (R4): Strict JSON parser (non-finite floats, -0.0, lone UTF-16
    surrogates, depth > 64, max_bytes) and allow_nan=False canonical dumps.
  - Point 4 (R5): VeritasToolGate deep-copy freeze, _normalize_for_json
    hardening, BaseException/asyncio.shield durability, lock non-reentrancy,
    symlink rejection (islink/O_NOFOLLOW), and fsync_parent_dir invocations.
  - Point 5 (R6): Fail-closed seal_id in veritas_ai_verify, bounded ec.ECError
    keygen retries, and backend.verify() call-site exception handling.
  - Point 6 (R7): 0 < x < SECP256K1_P range check, native libsecp256k1
    enforcement vs py_secp256k1 fallback, and bounded embit dependency.
"""
from __future__ import annotations

import array
import asyncio
import base64
import collections
import copy
import io
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict

import pytest

from veritas_lite import pqc_core
from veritas_lite._file_lock import (
    _sidecar_file_lock,
    fsync_parent_dir,
    open_append_no_symlink,
    reject_symlink_path,
)
from veritas_lite._json_strict import MAX_JSON_DEPTH, strict_json_load_file, strict_json_loads
from veritas_lite.agent_gate import (
    PreExecutionGateError,
    VeritasToolGate,
    _canonical_json_bytes,
    _normalize_for_json,
)
from veritas_lite.audit_trail import AuditTrailError, VeritasAuditTrail
from veritas_lite.cli import main as cli_main
from veritas_lite.crypto_core import (
    SECP256K1_P,
    generate_signing_keypair,
    sign_schnorr,
    verify_schnorr,
    xonly_pubkey_from_privkey,
)
from veritas_lite.extensions.robot_mesh.robot_supervisor import (
    TelemetryMerkleBatcher,
    _append_jsonl_locked,
)
from veritas_lite.stream import (
    MAX_STREAM_CHECKPOINTS,
    VeritasStream,
    verify_checkpoint,
    verify_stream,
)
from veritas_lite.veritas_ai_bundle import (
    BUNDLE_SIG_SCHEME_V1,
    BUNDLE_SIG_SCHEME_V2,
    MAX_BUNDLE_SIGNATURES,
    build_ai_bundle,
    build_epistemic_mass_section,
    compute_bundle_digest,
    validate_ai_bundle_structure,
    write_ai_bundle,
)
from veritas_lite.veritas_ai_verify import (
    main as ai_verify_main,
    verify_bundle_dict,
    verify_bundle_key_pins,
)
from veritas_lite.veritas_check import check_document, main as check_cli_main
from veritas_lite._engine.constants import (
    MAX_COUNTER_SEAL_ID_LEN,
    MAX_VERIFIER_PUBKEYS,
)
from veritas_lite.veritas_engine import (
    EXTERNAL_TRUST_NOTICE,
    UNVERIFIED_CONTENT_NOTICE,
    VerifiabilityState,
    compute_epistemic_mass,
    external_trust_notice,
    resolve_verifiability_state,
    sign_challenge_evidence,
    sign_settlement_evidence,
    validate_verifiability_evidence,
)
from veritas_lite.veritas_integrity_gate import main as gate_cli_main
from veritas_lite.veritas_iteration_loop import (
    IterationLoopError,
    append_step_jsonl,
    load_chain_jsonl,
    sha256_hex,
    verify_chain_jsonl,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

AUTHOR_SK = bytes.fromhex("11" * 32)
VERIFIER1_SK = bytes.fromhex("22" * 32)
VERIFIER2_SK = bytes.fromhex("33" * 32)
ROGUE_SK = bytes.fromhex("44" * 32)

AUTHOR_PK = xonly_pubkey_from_privkey(AUTHOR_SK).hex()
VERIFIER1_PK = xonly_pubkey_from_privkey(VERIFIER1_SK).hex()
VERIFIER2_PK = xonly_pubkey_from_privkey(VERIFIER2_SK).hex()
ROGUE_PK = xonly_pubkey_from_privkey(ROGUE_SK).hex()


def _require_pqc_or_skip():
    backend = pqc_core.get_pqc_backend()
    if backend is None:
        if os.environ.get("VERITAS_REQUIRE_PQC_TESTS") == "1":
            pytest.fail("PQC backend required by VERITAS_REQUIRE_PQC_TESTS=1")
        pytest.skip("Optional [pqc] backend not installed in this environment")
    return backend


def _build_bundle(
    tmp_path: Path,
    *,
    sign_privkey: bytes | None = AUTHOR_SK,
    sign_pqc_privkey: bytes | None = None,
    name: str = "payload.txt",
) -> tuple[Dict[str, Any], Path, Path]:
    text = f"veritas-audit-{name}\n"
    content_file = tmp_path / name
    content_file.write_bytes(text.encode("utf-8"))
    bundle = build_ai_bundle(
        content_path=str(content_file),
        ai_claim=f"claim-{name}",
        sign_privkey=sign_privkey,
        sign_pqc_privkey=sign_pqc_privkey,
        confirmations_btc=6,
    )
    bundle["content_utf8"] = text
    bundle_file = tmp_path / f"{name}.bundle.json"
    write_ai_bundle(bundle, str(bundle_file))
    return bundle, content_file, bundle_file


# =============================================================================
# POINT 1 (R2): Opt-In Verifier Key Pinning, Standalone Guard, Engine PQC & Sybil
# =============================================================================

def test_r2_expected_verifier_pubkeys_allowlist_and_self_cert(tmp_path: Path):
    bundle, content_file, _ = _build_bundle(tmp_path)
    bd = compute_bundle_digest(bundle)

    # 1. SETTLED_BY_ORACLE (v1)
    ev_oracle = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        bundle_digest=bd,
        mechanism="bitvm_fraud_proof",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[VERIFIER1_SK],
    )
    b_oracle = copy.deepcopy(bundle)
    b_oracle["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=ev_oracle,
        claimant_pubkey=AUTHOR_PK,
        bundle_digest=bd,
    )

    # Backward-compatible unpinned verification passes
    assert verify_bundle_dict(b_oracle, content_path=str(content_file))[0] == []
    assert check_document(b_oracle) == (True, None)

    # Pinned to allowlist containing VERIFIER1_PK passes (list, single str, comma-str)
    for pin_arg in ([VERIFIER1_PK], VERIFIER1_PK, f"{ROGUE_PK},{VERIFIER1_PK}"):
        assert verify_bundle_dict(b_oracle, expected_verifier_pubkeys=pin_arg)[0] == []
        assert verify_bundle_key_pins(b_oracle, expected_verifier_pubkeys=pin_arg) == []
        assert check_document(b_oracle, expected_verifier_pubkeys=pin_arg) == (True, None)

    # Pinned to wrong verifier allowlist fails closed
    errs_mis, _ = verify_bundle_dict(b_oracle, expected_verifier_pubkeys=[ROGUE_PK])
    assert any("expected_verifier_pubkeys mismatch" in e for e in errs_mis)
    assert check_document(b_oracle, expected_verifier_pubkeys=[ROGUE_PK]) == (False, "SIGNATURE")

    # Anti-Self-Certification: pinning claimant key fails even if attestation came from VERIFIER1_PK
    errs_sc, _ = verify_bundle_dict(b_oracle, expected_verifier_pubkeys=[AUTHOR_PK, VERIFIER1_PK])
    assert any("Anti-Self-Certification" in e for e in errs_sc)
    assert check_document(b_oracle, expected_verifier_pubkeys=[AUTHOR_PK, VERIFIER1_PK]) == (False, "SELF_CERTIFIED")

    # UNVERIFIED bundle rejected when expected_verifier_pubkeys is active
    errs_unv, _ = verify_bundle_dict(bundle, expected_verifier_pubkeys=[VERIFIER1_PK])
    assert any("expected_verifier_pubkeys pin failed" in e for e in errs_unv)
    assert check_document(bundle, expected_verifier_pubkeys=[VERIFIER1_PK]) == (False, "SIGNATURE")

    # 2. SETTLED_BY_CONSENSUS (strict subset: all quorum signers must be allowlisted)
    ev_cons = sign_settlement_evidence(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=bd,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="cc" * 32,
        window_blocks=144,
        signer_privkeys=[VERIFIER1_SK, VERIFIER2_SK],
    )
    b_cons = copy.deepcopy(bundle)
    b_cons["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_CONSENSUS",
        verifiability_evidence=ev_cons,
        claimant_pubkey=AUTHOR_PK,
        bundle_digest=bd,
    )
    assert verify_bundle_dict(b_cons, expected_verifier_pubkeys=[VERIFIER1_PK])[0] != []
    assert check_document(b_cons, expected_verifier_pubkeys=[VERIFIER1_PK]) == (False, "SIGNATURE")
    assert verify_bundle_dict(b_cons, expected_verifier_pubkeys=[VERIFIER1_PK, VERIFIER2_PK])[0] == []
    assert check_document(b_cons, expected_verifier_pubkeys=[VERIFIER1_PK, VERIFIER2_PK]) == (True, None)

    # 3. CHALLENGED state
    ev_chal = sign_challenge_evidence(VERIFIER1_SK, bundle_digest=bd, challenge_txid="dd" * 32)
    b_chal = copy.deepcopy(bundle)
    b_chal["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="CHALLENGED",
        verifiability_evidence=ev_chal,
        claimant_pubkey=AUTHOR_PK,
        bundle_digest=bd,
    )
    assert check_document(b_chal, expected_verifier_pubkeys=[VERIFIER1_PK]) == (True, None)
    assert check_document(b_chal, expected_verifier_pubkeys=[VERIFIER2_PK]) == (False, "SIGNATURE")

    # 4. Invalid pin syntax -> fails closed with USAGE in check_document
    for bad_pin in ("", "   ", VERIFIER1_PK.upper(), f"0x{VERIFIER1_PK}", f" {VERIFIER1_PK}", []):
        assert check_document(b_oracle, expected_verifier_pubkeys=bad_pin) == (False, "USAGE")
        assert verify_bundle_key_pins(b_oracle, expected_verifier_pubkeys=bad_pin) != []


def test_r2_expected_verifier_pqc_pubkeys_and_cli_flags(tmp_path: Path):
    _require_pqc_or_skip()
    author_pqc = pqc_core.generate_pqc_keypair()
    v1_pqc = pqc_core.generate_pqc_keypair()
    rogue_pqc = pqc_core.generate_pqc_keypair()
    author_pqc_sk = bytes.fromhex(author_pqc["pqc_privkey_hex"])
    v1_pqc_sk = bytes.fromhex(v1_pqc["pqc_privkey_hex"])

    # v1 bundle for downgrade rejection checks
    b_v1, c_v1, b_v1_path = _build_bundle(tmp_path, name="v1.txt")
    bd_v1 = compute_bundle_digest(b_v1)
    ev_v1 = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        bundle_digest=bd_v1,
        mechanism="bitvm_fraud_proof",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[VERIFIER1_SK],
    )
    b_v1["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=ev_v1,
        claimant_pubkey=AUTHOR_PK,
        bundle_digest=bd_v1,
    )
    write_ai_bundle(b_v1, str(b_v1_path))

    # v2 hybrid bundle with v2 oracle settlement
    b_v2, c_v2, b_v2_path = _build_bundle(
        tmp_path, sign_privkey=AUTHOR_SK, sign_pqc_privkey=author_pqc_sk, name="v2.txt"
    )
    bd_v2 = compute_bundle_digest(b_v2)
    ev_v2 = pqc_core.sign_settlement_evidence_v2(
        "SETTLED_BY_ORACLE",
        bundle_digest=bd_v2,
        mechanism="bitvm_fraud_proof",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[VERIFIER1_SK],
        pqc_signer_privkeys=[v1_pqc_sk],
    )
    b_v2["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=ev_v2,
        claimant_pubkey=AUTHOR_PK,
        bundle_digest=bd_v2,
        claimant_pqc_pubkeys=[author_pqc["pqc_pubkey"]],
    )
    write_ai_bundle(b_v2, str(b_v2_path))

    # Rejects v1 downgrade with PQC_REQUIRED_DOWNGRADE_REJECTED
    errs_v1, _ = verify_bundle_dict(
        b_v1, expected_verifier_pqc_pubkeys=[v1_pqc["pqc_pubkey"]]
    )
    assert any(pqc_core.PQC_REQUIRED_DOWNGRADE_REJECTED in e for e in errs_v1)
    assert check_document(b_v1, expected_verifier_pqc_pubkeys=[v1_pqc["pqc_pubkey"]]) == (
        False,
        "PQC_REQUIRED_DOWNGRADE_REJECTED",
    )

    # Anti-Self-Certification on PQC verifier pin (OR rule)
    assert check_document(
        b_v2,
        expected_verifier_pubkeys=[VERIFIER1_PK],
        expected_verifier_pqc_pubkeys=[author_pqc["pqc_pubkey"], v1_pqc["pqc_pubkey"]],
    ) == (False, "SELF_CERTIFIED")

    # Mismatch on PQC verifier pin
    assert check_document(
        b_v2,
        expected_verifier_pubkeys=[VERIFIER1_PK],
        expected_verifier_pqc_pubkeys=[rogue_pqc["pqc_pubkey"]],
    ) == (False, "SIGNATURE")

    # CLI flags across verify, check, gate (repeatable AND comma-separated)
    assert cli_main([
        "verify", str(b_v2_path), "--content", str(c_v2),
        "--expected-verifier-pubkey", ROGUE_PK,
        "--expected-verifier-pubkey", VERIFIER1_PK,
        "--expected-verifier-pqc-pubkey", f"{rogue_pqc['pqc_pubkey']},{v1_pqc['pqc_pubkey']}",
    ]) == 0
    assert cli_main([
        "check", str(b_v2_path),
        "--expected-verifier-pubkey", VERIFIER1_PK,
        "--expected-verifier-pqc-pubkey", v1_pqc["pqc_pubkey"],
    ]) == 0
    assert cli_main([
        "gate", "--bundle", str(b_v2_path), "--content", str(c_v2),
        "--expected-verifier-pubkey", VERIFIER1_PK,
        "--expected-verifier-pqc-pubkey", v1_pqc["pqc_pubkey"],
    ]) == 0

    # Gate fails on v1 downgrade & mismatch, check fails with USAGE on empty pin
    assert gate_cli_main([
        "--bundle", str(b_v1_path), "--content", str(c_v1),
        "--expected-verifier-pqc-pubkey", v1_pqc["pqc_pubkey"],
    ]) != 0
    assert check_cli_main([str(b_v2_path), "--expected-verifier-pubkey", ""]) == 1
    assert ai_verify_main([str(b_v2_path), "--expected-verifier-pubkey", ROGUE_PK]) == 1


def test_r2_standalone_guard_engine_pqc_fail_closed_and_sybil_notice():
    # 1. Standalone validate_verifiability_evidence MUST fail closed without claimant_pubkey
    # even when bundle_digest is omitted (content_sha256 only or neither).
    c_sha = "12" * 32
    ev_v1 = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        content_sha256=c_sha,
        mechanism="bitvm_fraud_proof",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[VERIFIER1_SK],
    )
    errs_no_claimant = validate_verifiability_evidence(
        "SETTLED_BY_ORACLE",
        ev_v1,
        content_sha256=c_sha,
    )
    assert any("Anti-Self-Certification" in e for e in errs_no_claimant)

    # 2. resolve_verifiability_state & compute_epistemic_mass enforce require_pqc=True fail-closed
    state, mech, ref, notice = resolve_verifiability_state(
        "SETTLED_BY_ORACLE",
        ev_v1,
        claimant_pubkey=AUTHOR_PK,
        content_sha256=c_sha,
        require_pqc=True,
    )
    assert (state, mech, ref, notice) == ("UNVERIFIED", None, None, UNVERIFIED_CONTENT_NOTICE)

    em = compute_epistemic_mass(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=ev_v1,
        claimant_pubkey=AUTHOR_PK,
        content_sha256=c_sha,
        require_pqc=True,
    )
    assert em.m_verifiability == "UNVERIFIED"
    assert em.warning_unverified is True

    # 3. Forged PQC evidence demotes even when require_pqc=False
    forged_pqc_ev = {
        **ev_v1,
        "attestation_scheme": pqc_core.SETTLEMENT_ATTESTATION_SCHEME_V2,
        "pqc_alg": pqc_core.PQC_ALG_SLH_DSA_SHA2_128S,
        "verifier_pqc_pubkeys": ["ab" * 32],
        "verifier_pqc_sigs": {"ab" * 32: "bad"},
    }
    state_fp, _, _, _ = resolve_verifiability_state(
        "SETTLED_BY_ORACLE",
        forged_pqc_ev,
        claimant_pubkey=AUTHOR_PK,
        content_sha256=c_sha,
        require_pqc=False,
    )
    assert state_fp == "UNVERIFIED"

    # 4. Sybil boundary explicitly documented in EXTERNAL_TRUST_NOTICE while keeping required substrings
    rendered = external_trust_notice("bitvm_fraud_proof")
    assert "depends on external mechanism bitvm_fraud_proof" in rendered
    assert "does not authorize verifiers" in rendered
    assert "Sybil" in EXTERNAL_TRUST_NOTICE
    assert "expected_verifier_pubkeys" in EXTERNAL_TRUST_NOTICE


# =============================================================================
# POINT 2 (R3): Hybrid Combiner Preimages, Downgrade Parity, Bounds & Sig B64
# =============================================================================

def test_r3_v2_attestation_preimage_binds_keys_and_alg():
    _require_pqc_or_skip()
    v1_pqc = pqc_core.generate_pqc_keypair()
    v2_pqc = pqc_core.generate_pqc_keypair()
    rogue_pqc = pqc_core.generate_pqc_keypair()
    v1_pqc_sk = bytes.fromhex(v1_pqc["pqc_privkey_hex"])
    v2_pqc_sk = bytes.fromhex(v2_pqc["pqc_privkey_hex"])

    bd = "99" * 32
    # Challenge v2 preimage binds challenger_pubkey, challenger_pqc_pubkey, pqc_alg
    m1 = pqc_core.canonical_challenge_message_v2(
        bd, "aa" * 32, challenger_pubkey=VERIFIER1_PK, challenger_pqc_pubkey=v1_pqc["pqc_pubkey"]
    )
    m2 = pqc_core.canonical_challenge_message_v2(
        bd, "aa" * 32, challenger_pubkey=VERIFIER2_PK, challenger_pqc_pubkey=v1_pqc["pqc_pubkey"]
    )
    m3 = pqc_core.canonical_challenge_message_v2(
        bd, "aa" * 32, challenger_pubkey=VERIFIER1_PK, challenger_pqc_pubkey=v2_pqc["pqc_pubkey"]
    )
    m4 = pqc_core.canonical_challenge_message_v2(
        bd, "aa" * 32, challenger_pubkey=VERIFIER1_PK, challenger_pqc_pubkey=v1_pqc["pqc_pubkey"], pqc_alg="OTHER-ALG"
    )
    assert len({m1, m2, m3, m4}) == 4

    # Settlement v2 preimage is order-insensitive (sorted) for identical sets, distinct on key swap
    s_ab = pqc_core.canonical_settlement_message_v2(
        "SETTLED_BY_CONSENSUS",
        bd,
        "voice_power_kuhnian_window",
        "ee" * 32,
        window_blocks=144,
        signer_pubkeys=[VERIFIER1_PK, VERIFIER2_PK],
        pqc_signer_pubkeys=[v1_pqc["pqc_pubkey"], v2_pqc["pqc_pubkey"]],
    )
    s_ba = pqc_core.canonical_settlement_message_v2(
        "SETTLED_BY_CONSENSUS",
        bd,
        "voice_power_kuhnian_window",
        "ee" * 32,
        window_blocks=144,
        signer_pubkeys=[VERIFIER2_PK, VERIFIER1_PK],
        pqc_signer_pubkeys=[v2_pqc["pqc_pubkey"], v1_pqc["pqc_pubkey"]],
    )
    assert s_ab == s_ba

    # End-to-end key-set swap attack: take VERIFIER1's valid sigs from [V1, V2] settlement
    # and transplant into a [V1, ROGUE] oracle/consensus structure -> MUST fail BOTH BIP-340 & SLH-DSA!
    ev_2 = pqc_core.sign_settlement_evidence_v2(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=bd,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="ee" * 32,
        window_blocks=144,
        signer_privkeys=[VERIFIER1_SK, VERIFIER2_SK],
        pqc_signer_privkeys=[v1_pqc_sk, v2_pqc_sk],
    )
    # Build rogue-signed sigs over [V1, ROGUE] to test that V1's original sigs no longer verify
    rogue_pqc_sk = bytes.fromhex(rogue_pqc["pqc_privkey_hex"])
    ev_rogue = pqc_core.sign_settlement_evidence_v2(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=bd,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="ee" * 32,
        window_blocks=144,
        signer_privkeys=[VERIFIER1_SK, ROGUE_SK],
        pqc_signer_privkeys=[v1_pqc_sk, rogue_pqc_sk],
    )
    hybrid_swap = copy.deepcopy(ev_rogue)
    hybrid_swap["quorum_sigs"][VERIFIER1_PK] = ev_2["quorum_sigs"][VERIFIER1_PK]
    hybrid_swap["quorum_pqc_sigs"][v1_pqc["pqc_pubkey"]] = ev_2["quorum_pqc_sigs"][v1_pqc["pqc_pubkey"]]

    bip_errs = validate_verifiability_evidence(
        "SETTLED_BY_CONSENSUS", hybrid_swap, claimant_pubkey=AUTHOR_PK, bundle_digest=bd
    )
    assert any("INVALID" in e for e in bip_errs)
    pqc_errs = pqc_core.validate_pqc_verifiability_evidence(
        "SETTLED_BY_CONSENSUS", hybrid_swap, claimant_pqc_pubkeys=[], eff_target_digest=bd, require_pqc=True
    )
    assert any("INVALID" in e for e in pqc_errs)


def test_r3_verify_bundle_key_pins_pqc_downgrade_and_stream_downgrade(tmp_path: Path):
    _require_pqc_or_skip()
    author_pqc = pqc_core.generate_pqc_keypair()
    author_pqc_sk = bytes.fromhex(author_pqc["pqc_privkey_hex"])

    # v2-signed bundle whose m_verifiability was downgraded to v1 SETTLED_BY_ORACLE
    b_v2, _, _ = _build_bundle(tmp_path, sign_privkey=AUTHOR_SK, sign_pqc_privkey=author_pqc_sk, name="pin.txt")
    bd = compute_bundle_digest(b_v2)
    ev_v1 = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        bundle_digest=bd,
        mechanism="bitvm_fraud_proof",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[VERIFIER1_SK],
    )
    b_v2["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=ev_v1,
        claimant_pubkey=AUTHOR_PK,
        bundle_digest=bd,
    )
    assert verify_bundle_dict(b_v2)[0] == []
    pin_errs = verify_bundle_key_pins(b_v2, expected_pqc_pubkey=author_pqc["pqc_pubkey"])
    assert any(pqc_core.PQC_REQUIRED_DOWNGRADE_REJECTED in e for e in pin_errs)

    # Partial/non-canonical bundle passed to verify_bundle_key_pins(expected_pqc_pubkey=...) does not crash
    partial = {
        "schema": "veritas_ai_bundle_v1",
        "signatures": {"scheme": BUNDLE_SIG_SCHEME_V1, "pubkey": AUTHOR_PK, "schnorr_hex": "00" * 64},
        "epistemic_mass": {"m_verifiability": {"state": "SETTLED_BY_ORACLE"}},
    }
    partial_errs = verify_bundle_key_pins(partial, expected_pqc_pubkey=author_pqc["pqc_pubkey"])
    assert any(pqc_core.PQC_REQUIRED_DOWNGRADE_REJECTED in e for e in partial_errs)

    # Stream: v1 stream with expected_pqc_pubkey emits PQC_REQUIRED_DOWNGRADE_REJECTED
    s1 = VeritasStream("s1", privkey=AUTHOR_SK)
    s1.append(b"hello")
    s1.close()
    ok_s, errs_s = verify_stream(
        s1.to_dict(),
        expected_pqc_pubkey=author_pqc["pqc_pubkey"],
    )
    assert ok_s is False
    assert any(pqc_core.PQC_REQUIRED_DOWNGRADE_REJECTED in e for e in errs_s)


def test_r3_validate_pqc_sig_b64_order_and_cardinality_caps():
    # Wrong length with non-ASCII + whitespace -> length check fires FIRST
    _, err_short_nonascii = pqc_core.validate_pqc_sig_b64("é\n" * 10)
    assert err_short_nonascii is not None and "length must be" in err_short_nonascii

    _, err_long_ws = pqc_core.validate_pqc_sig_b64(("A" * pqc_core.PQC_SIG_B64_LEN) + "\n")
    assert err_long_ws is not None and "length must be" in err_long_ws

    # Exact length with non-ASCII
    _, err_exact_nonascii = pqc_core.validate_pqc_sig_b64("é" + "A" * (pqc_core.PQC_SIG_B64_LEN - 1))
    assert err_exact_nonascii is not None and "ASCII" in err_exact_nonascii

    # Exact length with embedded whitespace
    _, err_exact_ws = pqc_core.validate_pqc_sig_b64(" " + "A" * (pqc_core.PQC_SIG_B64_LEN - 1))
    assert err_exact_ws is not None and "whitespace" in err_exact_ws

    # Cardinality caps
    with pytest.raises(ValueError, match="MAX_BUNDLE_SIGNATURES|exceeds maximum"):
        build_ai_bundle(content_bytes=b"cap", signatures=[{} for _ in range(MAX_BUNDLE_SIGNATURES + 1)])

    struct_errs = validate_ai_bundle_structure({
        "schema": "veritas_ai_bundle_v1",
        "content_sha256": "00" * 32,
        "identity": {},
        "seal": {},
        "signatures": [{} for _ in range(MAX_BUNDLE_SIGNATURES + 1)],
    })
    assert any("exceeds maximum" in e for e in struct_errs)

    # Verifier pubkey cardinality cap (65 > MAX_VERIFIER_PUBKEYS=64)
    too_many_pks = [AUTHOR_PK] * (MAX_VERIFIER_PUBKEYS + 1)
    ver_errs = validate_verifiability_evidence(
        "SETTLED_BY_ORACLE",
        {
            "mechanism": "bitvm_fraud_proof",
            "evidence_ref": "aa" * 32,
            "resolution_hash": "bb" * 32,
            "verifier_pubkeys": too_many_pks,
            "verifier_sigs": {},
        },
        claimant_pubkey=VERIFIER1_PK,
        bundle_digest="99" * 32,
    )
    assert any("exceeds maximum cardinality" in e for e in ver_errs)

    pqc_cap_errs = pqc_core.validate_pqc_verifiability_evidence(
        "SETTLED_BY_ORACLE",
        {
            "attestation_scheme": pqc_core.SETTLEMENT_ATTESTATION_SCHEME_V2,
            "pqc_alg": pqc_core.PQC_ALG_SLH_DSA_SHA2_128S,
            "mechanism": "bitvm_fraud_proof",
            "evidence_ref": "aa" * 32,
            "resolution_hash": "bb" * 32,
            "verifier_pubkeys": [VERIFIER1_PK],
            "verifier_pqc_pubkeys": ["ab" * 32] * (MAX_VERIFIER_PUBKEYS + 1),
            "verifier_pqc_sigs": {},
        },
        claimant_pqc_pubkeys=[],
        eff_target_digest="99" * 32,
        require_pqc=True,
    )
    assert any("exceeds maximum cardinality" in e for e in pqc_cap_errs)

    # MAX_COUNTER_SEAL_ID_LEN (256)
    long_ref = "x" * (MAX_COUNTER_SEAL_ID_LEN + 1)
    with pytest.raises(ValueError, match="maximum length"):
        sign_challenge_evidence(VERIFIER1_SK, bundle_digest="99" * 32, counter_seal_id=long_ref)

    # MAX_STREAM_CHECKPOINTS (10_000)
    ok_cap, errs_cap = verify_stream({
        "schema": "veritas_stream_v1",
        "stream_id": "s1",
        "chunks": [{}],
        "checkpoints": [{} for _ in range(MAX_STREAM_CHECKPOINTS + 1)],
    })
    assert ok_cap is False
    assert any("exceeds maximum cardinality" in e for e in errs_cap)


# =============================================================================
# POINT 3 (R4): Strict JSON Parsing & Canonicalization
# =============================================================================

def test_r4_strict_json_rejections_and_canonical_allow_nan(tmp_path: Path):
    # Non-finite floats, constants, -0.0
    for bad in ("1e500", "-1e500", "NaN", "Infinity", "-Infinity", "-0.0", '{"a": -0.0}', '{"a": 1e500}'):
        with pytest.raises(ValueError):
            strict_json_loads(bad)

    # Legitimate finite floats preserved (e.g. m_irreversibility.score)
    parsed = strict_json_loads('{"score": 1.9459, "zero": 0.0, "msg": "[[[[not depth"}')
    assert parsed["score"] == pytest.approx(1.9459)
    assert parsed["zero"] == 0.0

    # Nesting depth limit (64 allowed, 65 rejected cleanly with ValueError)
    ok_64 = ("[" * MAX_JSON_DEPTH) + "1" + ("]" * MAX_JSON_DEPTH)
    assert strict_json_loads(ok_64) is not None
    bad_65 = ("[" * (MAX_JSON_DEPTH + 1)) + "1" + ("]" * (MAX_JSON_DEPTH + 1))
    with pytest.raises(ValueError, match="depth"):
        strict_json_loads(bad_65)

    # Max bytes limit (str and file)
    with pytest.raises(ValueError, match="maximum size"):
        strict_json_loads('{"k":"' + ("a" * 40) + '"}', max_bytes=32)
    big_file = tmp_path / "big.json"
    big_file.write_text('{"k":"' + ("a" * 40) + '"}', encoding="utf-8")
    with pytest.raises(ValueError, match="maximum size"):
        strict_json_load_file(big_file, max_bytes=32)

    # Lone UTF-16 surrogates (raw char AND escaped \ud800 / \udfff)
    for sur_payload in ('{"k":"\\ud800"}', '{"\\udfff":"v"}', '{"k":"\ud800"}'):
        with pytest.raises(ValueError, match="surrogate"):
            strict_json_loads(sur_payload)

    # Duplicate keys
    with pytest.raises(ValueError, match="duplicate"):
        strict_json_loads('{"a": 1, "a": 2}')

    # allow_nan=False enforced in canonical serialization paths (never emits bare NaN/Infinity)
    with pytest.raises(ValueError):
        VeritasAuditTrail._compute_entry_hash({"sequence": 1, "nan_val": float("nan")})
    with pytest.raises(ValueError):
        write_ai_bundle({"bad": float("inf")}, str(tmp_path / "nan.json"))
    with pytest.raises(ValueError):
        _append_jsonl_locked(str(tmp_path / "robot.jsonl"), {"x": float("nan")})
    # TelemetryMerkleBatcher normalizes NaN via _canonical_json_bytes to tagged JSON (never bare NaN)
    batcher = TelemetryMerkleBatcher()
    assert batcher.record_sample({"x": float("nan")}) == 1
    assert b"NaN" in _canonical_json_bytes({"x": float("nan")})
    assert strict_json_loads(_canonical_json_bytes({"x": float("nan")}).decode("utf-8")) == {
        "x": {"__type__": "float", "v": "NaN"}
    }


# =============================================================================
# POINT 4 (R5): VeritasToolGate Freeze, Normalization, Crash Durability, Locks & Symlinks
# =============================================================================

def test_r5_tool_gate_deepcopy_freeze_and_normalization(tmp_path: Path):
    chain = tmp_path / "freeze.jsonl"
    observed_in_policy = []

    def policy_fn(tool: str, args_payload: Dict[str, Any], hyp: str, fal: str) -> bool:
        # Mutate argument inside policy_fn -> MUST NOT affect fn or committed PRE hash!
        args_payload["args"][0].append("tamper_policy")
        if "cfg" in args_payload["kwargs"]:
            args_payload["kwargs"]["cfg"]["flag"] = False
        observed_in_policy.append(copy.deepcopy(args_payload))
        return True

    gate = VeritasToolGate(str(chain), privkey=AUTHOR_SK, require_signed_precommit=True, policy_fn=policy_fn)

    shared_list = ["orig"]
    shared_cfg = {"flag": True}
    returned_backing = {"items": [1, 2]}

    def tool_fn(lst, *, cfg):
        assert lst == ["orig"]
        assert cfg == {"flag": True}
        # Mutate inputs after precommit -> MUST NOT tamper committed PRE hash
        lst.append("mutated_in_fn")
        cfg["flag"] = "changed"
        return returned_backing

    res = gate.call_tool(
        "mut_tool",
        tool_fn,
        shared_list,
        cfg=shared_cfg,
        hypothesis="verify deep-copy freeze",
        falsifier="mutations leak",
    )
    # Caller's original inputs were isolated from fn mutations
    assert shared_list == ["orig"]
    assert shared_cfg == {"flag": True}
    # Mutating returned_backing after call_tool MUST NOT alter returned snapshot
    returned_backing["items"].append(999)
    assert res == {"items": [1, 2]}
    assert len(observed_in_policy) == 1
    assert gate.verify() == (True, 2, gate.verify()[2])

    # Async freeze check
    async def async_tool(lst, *, cfg):
        assert lst == ["a"]
        assert cfg == {"flag": True}
        lst.append("async_mut")
        cfg["flag"] = "mutated_async"
        return {"out": lst, "cfg": cfg}

    async_in = ["a"]
    async_cfg = {"flag": True}
    async_res = asyncio.run(
        gate.call_tool_async(
            "async_mut", async_tool, async_in, cfg=async_cfg, hypothesis="async freeze", falsifier="no leak"
        )
    )
    assert async_in == ["a"]
    assert async_cfg == {"flag": True}
    assert async_res == {"out": ["a", "async_mut"], "cfg": {"flag": "mutated_async"}}

    # _normalize_for_json: stateful containers, -0.0 normalization, depth limit, opaque rejection
    d_norm = _normalize_for_json(collections.deque([1, 2], maxlen=4))
    assert d_norm == {"__type__": "deque", "maxlen": 4, "v": [1, 2]}
    a_norm = _normalize_for_json(array.array("i", [7, 8]))
    assert a_norm == {"__type__": "array", "typecode": "i", "v": [7, 8]}
    bio = io.BytesIO(b"hello")
    sio = io.StringIO("world")
    assert _normalize_for_json(bio) == {"__type__": "BytesIO", "v": base64.b64encode(b"hello").decode("ascii")}
    assert _normalize_for_json(sio) == {"__type__": "StringIO", "v": "world"}
    assert _canonical_json_bytes(-0.0) == _canonical_json_bytes(0.0)

    class EmptySlots:
        __slots__ = ()

    for opaque in ((x for x in range(2)), EmptySlots(), threading.Lock()):
        with pytest.raises(PreExecutionGateError):
            _normalize_for_json(opaque)

    # Depth > 64 rejected
    deep: Any = 1
    for _ in range(70):
        deep = [deep]
    with pytest.raises(PreExecutionGateError, match="depth"):
        _normalize_for_json(deep)
    with pytest.raises(PreExecutionGateError):
        gate.call_tool("deep", lambda x: x, deep, hypothesis="depth", falsifier="fail")


def test_r5_base_exception_shield_and_export_bundle_no_deadlock(tmp_path: Path):
    chain = tmp_path / "crash.jsonl"
    gate = VeritasToolGate(str(chain), privkey=AUTHOR_SK, require_signed_precommit=True)

    def exit_tool():
        raise SystemExit(42)

    with pytest.raises(SystemExit):
        gate.call_tool("exit_op", exit_tool, hypothesis="test SystemExit", falsifier="records POST")

    steps = load_chain_jsonl(str(chain))
    assert len(steps) == 2
    assert "[POST:exit_op:ERROR:SystemExit]" in steps[1].hypothesis

    # verify() and export_bundle() run cleanly under _sidecar_file_lock without deadlocking
    ok, cnt, _ = gate.verify()
    assert ok is True and cnt == 2
    bundle_out = tmp_path / "exported.bundle.json"
    exported = gate.export_bundle(str(bundle_out))
    assert verify_bundle_dict(exported, content_path=str(chain), require_signature=True)[0] == []


def test_r5_symlink_rejection_and_fsync_parent_dir(tmp_path: Path, monkeypatch):
    real_file = tmp_path / "real.jsonl"
    real_file.write_text("", encoding="utf-8")
    link_file = tmp_path / "link.jsonl"
    try:
        os.symlink(real_file, link_file)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"Symlink creation unavailable on this host: {exc}")

    # Direct symlink guards
    with pytest.raises(OSError, match="symlink"):
        reject_symlink_path(link_file)
    with pytest.raises(OSError, match="symlink"):
        with _sidecar_file_lock(str(link_file)):
            pass
    with pytest.raises(OSError, match="symlink"):
        with open_append_no_symlink(str(link_file)):
            pass

    # Sidecar .lock symlink rejected even when chain_path itself is regular
    regular_target = tmp_path / "regular.jsonl"
    regular_target.write_text("", encoding="utf-8")
    lock_symlink = tmp_path / "regular.jsonl.lock"
    os.symlink(real_file, lock_symlink)
    with pytest.raises(OSError, match="symlink"):
        with _sidecar_file_lock(str(regular_target)):
            pass

    # Module-level symlink rejection across VeritasToolGate, iteration_loop, audit_trail, robot_supervisor
    with pytest.raises(OSError, match="symlink"):
        VeritasToolGate(str(link_file))
    with pytest.raises((OSError, IterationLoopError)):
        append_step_jsonl(
            str(link_file),
            hypothesis="h",
            falsifier="f",
            input_sha256=sha256_hex("i"),
            procedure_sha256=sha256_hex("p"),
            output_sha256=sha256_hex("o"),
        )
    with pytest.raises((OSError, AuditTrailError)):
        VeritasAuditTrail.append_onchain_record(txid="11" * 32, seal_id="s", log_path=str(link_file))
    with pytest.raises(OSError, match="symlink"):
        _append_jsonl_locked(str(link_file), {"k": 1})

    # Verify fsync_parent_dir is called on creation / os.replace and executes POSIX O_DIRECTORY fsync
    fsync_calls = []
    import veritas_lite._file_lock as fl_mod
    import veritas_lite.cli as cli_mod

    orig_fsync_parent = fl_mod.fsync_parent_dir

    def spy_fsync(p):
        fsync_calls.append(os.path.abspath(os.fspath(p)))
        return orig_fsync_parent(p)

    monkeypatch.setattr(fl_mod, "fsync_parent_dir", spy_fsync)
    monkeypatch.setattr(cli_mod, "fsync_parent_dir", spy_fsync)

    new_chain = tmp_path / "new_chain.jsonl"
    append_step_jsonl(
        str(new_chain),
        hypothesis="h",
        falsifier="f",
        input_sha256=sha256_hex("i"),
        procedure_sha256=sha256_hex("p"),
        output_sha256=sha256_hex("o"),
    )
    assert str(new_chain.resolve()) in fsync_calls

    key_out = tmp_path / "key.json"
    assert cli_main(["keygen", "--out", str(key_out)]) == 0
    assert str(key_out.resolve()) in fsync_calls

    # POSIX fsync_parent_dir branch unit check
    opened = []
    fsynced = []
    closed = []
    monkeypatch.setattr(fl_mod.sys, "platform", "linux")
    monkeypatch.setattr(fl_mod.os, "open", lambda path, flags: (opened.append((path, flags)) or 99))
    monkeypatch.setattr(fl_mod.os, "fsync", lambda fd: fsynced.append(fd))
    monkeypatch.setattr(fl_mod.os, "close", lambda fd: closed.append(fd))
    orig_fsync_parent(str(tmp_path / "x.txt"))
    assert opened and fsynced == [99] and closed == [99]


# =============================================================================
# POINT 5 (R6): Fail-Closed seal_id, Bounded ECError Retries & Backend Call Sites
# =============================================================================

def test_r6_seal_id_fail_closed_ec_error_and_backend_verify_sites(tmp_path: Path, monkeypatch):
    bundle, _, _ = _build_bundle(tmp_path, name="seal.txt")

    # 1. Empty and unreconstructible seal_id fail closed in verify_bundle_dict (matching check_document)
    b_empty_sid = copy.deepcopy(bundle)
    b_empty_sid["seal"]["seal_id"] = ""
    errs_empty, _ = verify_bundle_dict(b_empty_sid)
    assert any("seal_id empty" in e for e in errs_empty)
    assert check_document(b_empty_sid) == (False, "SEAL")

    b_bad_sid = copy.deepcopy(bundle)
    b_bad_sid["seal"]["seal_id"] = "local-smoke"
    errs_bad, _ = verify_bundle_dict(b_bad_sid)
    assert any("not reconstructible" in e for e in errs_bad)
    assert check_document(b_bad_sid) == (False, "SEAL")

    # 2. crypto_core.generate_signing_keypair narrows catch to ec.ECError with bounded 64 attempts
    from embit import ec
    import veritas_lite.crypto_core as cc_mod

    class AlwaysECErrorPriv:
        def __init__(self, raw):
            raise ec.ECError("out of range")

    monkeypatch.setattr(ec, "PrivateKey", AlwaysECErrorPriv)
    with pytest.raises(RuntimeError, match="64 attempts"):
        generate_signing_keypair()

    class UnexpectedCrashPriv:
        def __init__(self, raw):
            raise ZeroDivisionError("unexpected internal bug")

    monkeypatch.setattr(ec, "PrivateKey", UnexpectedCrashPriv)
    with pytest.raises(ZeroDivisionError):
        generate_signing_keypair()
    monkeypatch.undo()

    # 3. backend.verify() raising ValueError/TypeError at call sites fails closed without crashing
    class RaisingBackend:
        name = "raising-mock"
        algorithm = pqc_core.PQC_ALG_SLH_DSA_SHA2_128S

        def verify(self, pk, msg, sig):
            raise TypeError("simulated backend error")

    monkeypatch.setattr(pqc_core, "get_pqc_backend", lambda preferred=None: RaisingBackend())
    assert pqc_core.verify_slh_dsa(b"\x01" * 32, b"msg", b"\x02" * pqc_core.PQC_SIG_BYTES) is False

    fake_b64 = pqc_core.encode_pqc_sig_b64(b"\x02" * pqc_core.PQC_SIG_BYTES)
    b_v2_fake = copy.deepcopy(bundle)
    b_v2_fake["identity"]["pqc_alg"] = pqc_core.PQC_ALG_SLH_DSA_SHA2_128S
    b_v2_fake["identity"]["pqc_pubkey"] = "ab" * 32
    b_v2_fake["signatures"] = {
        "scheme": BUNDLE_SIG_SCHEME_V2,
        "pubkey": AUTHOR_PK,
        "bundle_digest": compute_bundle_digest(b_v2_fake),
        "schnorr_hex": "00" * 64,
        "pqc_alg": pqc_core.PQC_ALG_SLH_DSA_SHA2_128S,
        "pqc_pubkey": "ab" * 32,
        "pqc_sig": fake_b64,
    }
    errs_v2_callsite, _ = verify_bundle_dict(b_v2_fake, require_pqc=True)
    assert any("verification error" in e or "INVALID" in e for e in errs_v2_callsite)
    assert check_document(b_v2_fake, require_pqc=True) == (False, "SIGNATURE")

    # Stream checkpoint backend.verify() failure fails closed
    fake_cp = {
        "schema": "veritas_stream_checkpoint_v1",
        "scheme": "veritas/stream-checkpoint/v2",
        "stream_id": "s1",
        "seq": 0,
        "tree_size": 1,
        "tree_root": "aa" * 32,
        "last_chunk_hash": "bb" * 32,
        "is_eos": True,
        "pubkey": AUTHOR_PK,
        "schnorr_hex": sign_schnorr(
            AUTHOR_SK,
            pqc_core.canonical_settlement_message_v2("SETTLED_BY_ORACLE", "aa" * 32, "bitvm_fraud_proof", "bb" * 32),
        ).hex(),
        "pqc_alg": pqc_core.PQC_ALG_SLH_DSA_SHA2_128S,
        "pqc_pubkey": "ab" * 32,
        "pqc_sig": fake_b64,
    }
    ok_cp, cp_errs = verify_checkpoint(fake_cp, require_pqc=True)
    assert ok_cp is False and len(cp_errs) >= 1


# =============================================================================
# POINT 6 (R7): Field Bounds, Native libsecp256k1 Check & Bounded embit Dep
# =============================================================================

def test_r7_secp256k1_field_bounds_native_libsecp256k1_and_pyproject(monkeypatch):
    # 1. Explicit 0 < x < SECP256K1_P range check rejects 0, P, P+1
    msg = b"field-bound-check"
    sig = sign_schnorr(AUTHOR_SK, msg)
    for bad_x in (0, SECP256K1_P, SECP256K1_P + 1):
        assert verify_schnorr(bad_x.to_bytes(32, "big"), msg, sig) is False

    # 2. Native libsecp256k1 guard checks active embit.util.secp256k1 bindings (not sys.modules history)
    from embit.util import secp256k1 as embit_secp

    monkeypatch.delenv("VERITAS_ALLOW_PY_SECP256K1", raising=False)
    monkeypatch.setitem(sys.modules, "embit.util.py_secp256k1", object())
    assert verify_schnorr(bytes.fromhex(AUTHOR_PK), msg, sig) is True

    orig_parse = embit_secp.ec_pubkey_parse

    def _fake_py_parse(*a, **kw):
        return orig_parse(*a, **kw)

    _fake_py_parse.__module__ = "embit.util.py_secp256k1"
    monkeypatch.setattr(embit_secp, "ec_pubkey_parse", _fake_py_parse)
    with pytest.raises(RuntimeError, match="Native libsecp256k1 required"):
        verify_schnorr(bytes.fromhex(AUTHOR_PK), msg, sig)

    # Explicit opt-in env var permits test fallback
    monkeypatch.setenv("VERITAS_ALLOW_PY_SECP256K1", "1")
    assert verify_schnorr(bytes.fromhex(AUTHOR_PK), msg, sig) is True

    # 3. pyproject.toml enforces upper bound on embit and keeps PQC optional
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "embit>=0.6.0,<0.9.0" in pyproject


def test_followup_audit_fixes_pqc_json_and_double_cancel(tmp_path: Path, monkeypatch):
    # (a) & (b) strict str type checks in canonical_*_v2 and validate_pqc_verifiability_evidence
    with pytest.raises(TypeError, match="challenge_ref"):
        pqc_core.canonical_challenge_message_v2("aa" * 32, 123)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="challenger_pubkey"):
        pqc_core.canonical_challenge_message_v2("aa" * 32, "ref", challenger_pubkey=["bad"])  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="evidence_ref"):
        pqc_core.canonical_settlement_message_v2(
            "SETTLED_BY_ORACLE", "aa" * 32, "bitvm_fraud_proof", 456  # type: ignore[arg-type]
        )
    with pytest.raises(TypeError, match="signer_pubkeys"):
        pqc_core.canonical_settlement_message_v2(
            "SETTLED_BY_ORACLE", "aa" * 32, "bitvm_fraud_proof", "bb" * 32, signer_pubkeys=[True]  # type: ignore[list-item]
        )

    # Oversized / non-str secondary fields rejected even when short challenge_txid takes priority
    bad_ch_ev = {
        "attestation_scheme": pqc_core.CHALLENGE_ATTESTATION_SCHEME_V2,
        "pqc_alg": pqc_core.PQC_ALG_SLH_DSA_SHA2_128S,
        "challenge_txid": "cc" * 32,
        "counter_seal_id": "x" * (pqc_core.MAX_COUNTER_SEAL_ID_LEN + 1),
        "evidence_ref": 123,
        "resolution_hash": ["not-a-str"],
        "challenger_pubkey": VERIFIER1_PK,
        "challenger_pqc_pubkey": "ab" * 32,
        "challenger_pqc_sig": pqc_core.encode_pqc_sig_b64(b"\x01" * pqc_core.PQC_SIG_BYTES),
    }
    ch_errs = pqc_core.validate_pqc_verifiability_evidence(
        "CHALLENGED",
        bad_ch_ev,
        claimant_pqc_pubkeys=[],
        eff_target_digest="99" * 32,
    )
    assert any("counter_seal_id" in e and "maximum length" in e for e in ch_errs)
    assert any("evidence_ref" in e and "must be a string" in e for e in ch_errs)
    assert any("resolution_hash" in e and "must be a string" in e for e in ch_errs)

    # Garbage / non-str entries inside raw_bip_pks fail closed (never silently dropped)
    bad_bip_ev = {
        "attestation_scheme": pqc_core.SETTLEMENT_ATTESTATION_SCHEME_V2,
        "pqc_alg": pqc_core.PQC_ALG_SLH_DSA_SHA2_128S,
        "mechanism": "bitvm_fraud_proof",
        "evidence_ref": "aa" * 32,
        "resolution_hash": "bb" * 32,
        "verifier_pubkeys": [VERIFIER1_PK, "garbage", 123],
        "verifier_pqc_pubkeys": ["ab" * 32],
        "verifier_pqc_sigs": {"ab" * 32: pqc_core.encode_pqc_sig_b64(b"\x01" * pqc_core.PQC_SIG_BYTES)},
    }
    bip_errs = pqc_core.validate_pqc_verifiability_evidence(
        "SETTLED_BY_ORACLE",
        bad_bip_ev,
        claimant_pqc_pubkeys=[],
        eff_target_digest="99" * 32,
    )
    assert any("verifier_pubkeys[1]" in e for e in bip_errs)
    assert any("verifier_pubkeys[2]" in e for e in bip_errs)

    # (c) strict_json_loads rejects 4301-digit integer via _parse_strict_int
    with pytest.raises(ValueError, match="4300 digits"):
        strict_json_loads('{"n":' + ("9" * 4301) + "}")

    # (d) strict_json_load_file rejects non-regular files (FIFO) and keeps FileNotFoundError
    import stat
    import types
    import veritas_lite._json_strict as js_mod

    missing = tmp_path / "does_not_exist.json"
    with pytest.raises(FileNotFoundError):
        strict_json_load_file(missing)

    reg_file = tmp_path / "reg.json"
    reg_file.write_text('{"ok":true}', encoding="utf-8")
    monkeypatch.setattr(js_mod.os, "stat", lambda _p: types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600))
    with pytest.raises(ValueError, match="regular file"):
        strict_json_load_file(reg_file)
    monkeypatch.undo()

    # Test post-open fstat FIFO check
    monkeypatch.setattr(js_mod.os, "fstat", lambda _fd: types.SimpleNamespace(st_mode=stat.S_IFIFO | 0o600))
    with pytest.raises(ValueError, match="regular file"):
        strict_json_load_file(reg_file)
    monkeypatch.undo()

    # (e) Double CancelledError on call_tool_async consumes failing commit task exception via done_callback
    async def _run_double_cancel():
        loop = asyncio.get_running_loop()
        unretrieved = []
        orig_handler = loop.get_exception_handler()
        loop.set_exception_handler(lambda _l, ctx: unretrieved.append(ctx))
        try:
            chain = tmp_path / "double_cancel.jsonl"
            gate = VeritasToolGate(str(chain), privkey=AUTHOR_SK, require_signed_precommit=True)
            commit_started = asyncio.Event()
            commit_finished = asyncio.Event()
            tool_started = asyncio.Event()

            async def _failing_commit(*_a, **_kw):
                commit_started.set()
                try:
                    await asyncio.sleep(0.05)
                    raise RuntimeError("simulated post-cancel commit failure")
                finally:
                    commit_finished.set()

            monkeypatch.setattr(gate, "_commit_outcome_async", _failing_commit)

            async def _slow_tool():
                tool_started.set()
                await asyncio.sleep(10)

            task = asyncio.create_task(
                gate.call_tool_async("slow", _slow_tool, hypothesis="h", falsifier="f")
            )
            await asyncio.wait_for(tool_started.wait(), timeout=5.0)
            task.cancel()
            await asyncio.wait_for(commit_started.wait(), timeout=5.0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=5.0)
            await asyncio.wait_for(commit_finished.wait(), timeout=5.0)
            await asyncio.sleep(0.05)
            assert unretrieved == []
        finally:
            loop.set_exception_handler(orig_handler)

    asyncio.run(_run_double_cancel())


# =============================================================================
# PRE-LAUNCH SOAK BACKPORT (1a + 3): Manifest Symlink/Strict-Tree & Safe CLI Secrets
# =============================================================================

def _try_symlink_soak(src: Path, dst: Path, *, target_is_directory: bool = False) -> bool:
    try:
        os.symlink(str(src), str(dst), target_is_directory=target_is_directory)
        return True
    except OSError:
        return False


def test_soak_backport_manifest_symlinks_before_skip_and_strict_tree(tmp_path: Path):
    from veritas_lite.veritas_manifest import (
        build_manifest,
        main as manifest_cli_main,
        write_manifest,
    )

    model_dir = tmp_path / "llm_model"
    model_dir.mkdir()
    (model_dir / "weights.safetensors").write_bytes(b"weights-v1")
    (model_dir / "config.json").write_text('{"arch": "llama"}\n', encoding="utf-8")

    m_path = tmp_path / "model.manifest.json"
    baseline = build_manifest(str(model_dir))
    write_manifest(baseline, str(m_path))

    # 1. Default mode skips real .pyc / __pycache__ for v1.2.2 desktop compatibility,
    #    while --strict-tree / strict_no_bytecode=True fails closed on .pyc/.pyo/__pycache__
    for bc_name in ("evil.pyc", "evil.pyo"):
        rogue_bc = model_dir / bc_name
        rogue_bc.write_bytes(b"\x00\x00bytecode")
        assert build_manifest(str(model_dir))["root_sha256"] == baseline["root_sha256"]
        with pytest.raises(ValueError, match="(?i)bytecode"):
            build_manifest(str(model_dir), strict_no_bytecode=True)
        assert manifest_cli_main([str(model_dir), "--check", str(m_path), "--strict-tree"]) != 0
        rogue_bc.unlink()

    pycache = model_dir / "__pycache__"
    pycache.mkdir()
    (pycache / "mod.cpython-312.pyc").write_bytes(b"\x00\x00")
    assert build_manifest(str(model_dir))["root_sha256"] == baseline["root_sha256"]
    with pytest.raises(ValueError, match="(?i)bytecode|__pycache__"):
        build_manifest(str(model_dir), strict_no_bytecode=True)
    assert manifest_cli_main([str(model_dir), "--check", str(m_path), "--strict-tree"]) != 0
    (pycache / "mod.cpython-312.pyc").unlink()
    pycache.rmdir()

    # 2. Symlinks fail closed BY DEFAULT — including symlinks named *.pyc, __pycache__, or .git!
    outside = tmp_path / "outside_payload.py"
    outside.write_text("print('pwned')\n", encoding="utf-8")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "hook.py").write_text("x = 1\n", encoding="utf-8")

    evil_link = model_dir / "modeling_evil.py"
    if not _try_symlink_soak(outside, evil_link):
        pytest.skip("OS environment does not permit creating symlinks")

    with pytest.raises(ValueError, match="(?i)symlink"):
        build_manifest(str(model_dir))
    assert manifest_cli_main([str(model_dir), "--check", str(m_path)]) != 0
    assert build_manifest(str(model_dir), reject_symlinks=False)["root_sha256"] == baseline["root_sha256"]
    assert manifest_cli_main([str(model_dir), "--check", str(m_path), "--allow-symlinks"]) == 0
    evil_link.unlink()

    # Symlink named sneaky.pyc MUST still fail closed by default (checked before _skip_file_name)
    sym_pyc = model_dir / "sneaky.pyc"
    assert _try_symlink_soak(outside, sym_pyc)
    with pytest.raises(ValueError, match="(?i)symlink"):
        build_manifest(str(model_dir))
    assert manifest_cli_main([str(model_dir), "--check", str(m_path)]) != 0
    sym_pyc.unlink()

    # Symlink directories (including __pycache__ and .git) MUST fail closed by default
    for dname in ("custom_code", "__pycache__", ".git"):
        sym_dir = model_dir / dname
        assert _try_symlink_soak(outside_dir, sym_dir, target_is_directory=True)
        with pytest.raises(ValueError, match="(?i)symlink"):
            build_manifest(str(model_dir))
        assert manifest_cli_main([str(model_dir), "--check", str(m_path)]) != 0
        sym_dir.unlink()

    # write_manifest rejects symlink output destination
    out_link = tmp_path / "out_manifest_link.json"
    assert _try_symlink_soak(outside, out_link)
    with pytest.raises(OSError, match="(?i)symlink"):
        write_manifest(baseline, str(out_link))


def test_soak_backport_safe_cli_secret_loading_and_argv_warnings(tmp_path: Path, monkeypatch, capsys):
    import stat as _stat
    from veritas_lite.crypto_core import derive_veritas_signing_key

    content = tmp_path / "doc.txt"
    content.write_text("soak secret payload\n", encoding="utf-8")

    # 1. keygen --out -> bundle --privkey-file (zero secrets in argv)
    key_json = tmp_path / "agent_key.json"
    assert cli_main(["keygen", "--out", str(key_json)]) == 0
    capsys.readouterr()
    key_doc = json.loads(key_json.read_text(encoding="utf-8"))
    pub_hex = key_doc["pubkey_xonly"]
    priv_hex = key_doc["privkey_hex"]

    b_from_json = tmp_path / "from_json.bundle.json"
    assert cli_main([
        "bundle", "--content", str(content), "--privkey-file", str(key_json), "--out", str(b_from_json),
    ]) == 0
    assert "WARNING:" not in capsys.readouterr().err
    assert cli_main([
        "verify", str(b_from_json), "--content", str(content), "--require-envelope-signature", "--expected-pubkey", pub_hex,
    ]) == 0

    # 2. step --privkey-file - (stdin) & bundle --privkey-env
    chain_path = tmp_path / "flight.jsonl"
    monkeypatch.setattr("sys.stdin", io.StringIO(priv_hex + "\n"))
    assert cli_main([
        "step", "--chain", str(chain_path),
        "--hypothesis", "stdin key", "--falsifier", "verify fails",
        "--input-text", "in", "--procedure-text", "proc", "--output-text", "out",
        "--privkey-file", "-",
    ]) == 0
    ok_c, cnt_c, _ = verify_chain_jsonl(str(chain_path), require_signatures=True, expected_pubkey=pub_hex)
    assert ok_c and cnt_c == 1

    monkeypatch.setenv("TEST_SOAK_SK", priv_hex)
    b_from_env = tmp_path / "from_env.bundle.json"
    assert cli_main([
        "bundle", "--content", str(content), "--privkey-env", "TEST_SOAK_SK", "--out", str(b_from_env),
    ]) == 0
    assert cli_main([
        "verify", str(b_from_env), "--content", str(content), "--require-envelope-signature", "--expected-pubkey", pub_hex,
    ]) == 0

    # 3. keygen --derive-from-seed-file (raw hex, JSON, stdin) & --derive-from-seed-env
    seed_hex = "05" * 32
    expected_der = derive_veritas_signing_key(bytes.fromhex(seed_hex), role=1, index=2, include_secret=True)
    seed_file = tmp_path / "seed.hex"
    seed_file.write_text(seed_hex + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(seed_file, 0o600)
    capsys.readouterr()
    assert cli_main(["keygen", "--derive-from-seed-file", str(seed_file), "--role", "1", "--index", "2", "--json"]) == 0
    cap_sf = capsys.readouterr()
    assert json.loads(cap_sf.out)["pubkey_xonly"] == expected_der["pubkey_xonly"]
    assert "WARNING:" not in cap_sf.err

    seed_json = tmp_path / "seed.json"
    seed_json.write_text(json.dumps({"seed_hex": seed_hex}), encoding="utf-8")
    if os.name != "nt":
        os.chmod(seed_json, 0o600)
    assert cli_main(["keygen", "--derive-from-seed-file", str(seed_json), "--role", "1", "--index", "2", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["pubkey_xonly"] == expected_der["pubkey_xonly"]

    monkeypatch.setattr("sys.stdin", io.StringIO(seed_hex + "\n"))
    assert cli_main(["keygen", "--derive-from-seed-file", "-", "--role", "1", "--index", "2", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["pubkey_xonly"] == expected_der["pubkey_xonly"]

    monkeypatch.setenv("TEST_SOAK_SEED", seed_hex)
    assert cli_main(["keygen", "--derive-from-seed-env", "TEST_SOAK_SEED", "--role", "1", "--index", "2", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["pubkey_xonly"] == expected_der["pubkey_xonly"]

    # 4. Dual source conflict fails closed; legacy --*-hex emits stderr WARNING
    assert cli_main([
        "bundle", "--content", str(content), "--privkey-hex", priv_hex, "--privkey-file", str(key_json),
        "--out", str(tmp_path / "conflict.json"),
    ]) != 0
    assert cli_main(["keygen", "--derive-from-seed-hex", seed_hex, "--derive-from-seed-file", str(seed_file)]) != 0
    capsys.readouterr()

    assert cli_main([
        "bundle", "--content", str(content), "--privkey-hex", priv_hex, "--out", str(tmp_path / "warn.json"),
    ]) == 0
    assert "WARNING:" in capsys.readouterr().err

    assert cli_main(["keygen", "--derive-from-seed-hex", seed_hex, "--role", "1", "--index", "2", "--json"]) == 0
    assert "WARNING:" in capsys.readouterr().err

    # 5. Symlink key/seed files and open POSIX perms (0644) fail closed
    key_link = tmp_path / "key_link.json"
    if _try_symlink_soak(key_json, key_link):
        assert cli_main(["bundle", "--content", str(content), "--privkey-file", str(key_link), "--out", str(tmp_path / "s.json")]) != 0
        assert cli_main(["keygen", "--out", str(key_link)]) != 0
        assert cli_main(["keygen", "--derive-from-seed-file", str(key_link)]) != 0

    real_stat = os.stat

    class _FakeStat:
        def __init__(self, st):
            self.st_size = st.st_size
            self.st_mode = _stat.S_IFREG | 0o644

    monkeypatch.setattr("veritas_lite.cli.os.name", "posix", raising=False)
    monkeypatch.setattr("veritas_lite.cli.os.stat", lambda p, *a, **kw: _FakeStat(real_stat(p, *a, **kw)))
    assert cli_main(["bundle", "--content", str(content), "--privkey-file", str(key_json), "--out", str(tmp_path / "open.json")]) != 0
