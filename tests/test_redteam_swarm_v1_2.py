# -*- coding: utf-8 -*-
"""Adversarial red-team regression suite produced during /swarm on veritas-lite v1.2.0."""
from __future__ import annotations

import copy
import os

import pytest

from veritas_lite import pqc_core
from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.pqc_core import (
    BUNDLE_SIG_SCHEME_V2,
    PQC_REQUIRED_DOWNGRADE_REJECTED,
    generate_pqc_keypair,
    sign_settlement_evidence_v2,
    validate_pqc_verifiability_evidence,
)
from veritas_lite.stream import (
    ERR_EQUIVOCATION_SAME_SEQ,
    STREAM_CHECKPOINT_SCHEME_V1,
    StreamError,
    VeritasStream,
    detect_equivocation,
    verify_checkpoint,
    verify_equivocation_proof,
    verify_stream,
)
from veritas_lite.veritas_ai_bundle import build_ai_bundle
from veritas_lite.veritas_ai_verify import verify_bundle_dict
from veritas_lite.veritas_engine import VerifiabilityState, sign_settlement_evidence


def _require_pqc_or_skip():
    backend = pqc_core.get_pqc_backend()
    if backend is None:
        if os.environ.get("VERITAS_REQUIRE_PQC_TESTS") == "1":
            pytest.fail("VERITAS_REQUIRE_PQC_TESTS=1 is set but no PQC backend is installed")
        pytest.skip("Optional [pqc] backend not installed")
    return backend


# ── Iteration 1: v1 Checkpoint PQC Injection Framing & Non-Finite Crash ───────

def test_iter1_v1_checkpoint_rejects_any_pqc_field():
    sk = bytes.fromhex("11" * 32)
    s = VeritasStream("iter1-stream", privkey=sk, checkpoint_interval=10)
    s.append(b"chunk-0")
    cp = s.checkpoint(is_eos=False)
    assert verify_checkpoint(cp) == (True, [])

    # Even empty string or non-None PQC metadata must be rejected on v1
    for field, val in (
        ("pqc_alg", "SLH-DSA-SHA2-128s"),
        ("pqc_alg", ""),
        ("pqc_pubkey", "ab" * 32),
        ("pqc_pubkey", ""),
        ("pqc_sig", "AA=="),
        ("pqc_sig", ""),
    ):
        forged = copy.deepcopy(cp)
        forged[field] = val
        ok, errs = verify_checkpoint(forged)
        assert ok is False, f"v1 accepted {field}={val!r}: {errs}"


def test_iter1_v1_checkpoint_pqc_injection_cannot_frame_v2_curator():
    _require_pqc_or_skip()

    alice_bip = bytes.fromhex("21" * 32)
    alice_pqc_kp = generate_pqc_keypair()
    alice_pqc_sk = bytes.fromhex(alice_pqc_kp["pqc_privkey_hex"])
    alice_pqc_pk = alice_pqc_kp["pqc_pubkey"]

    s_alice = VeritasStream("shared-stream", privkey=alice_bip, pqc_privkey=alice_pqc_sk, checkpoint_interval=10)
    s_alice.append(b"alice-0")
    cp_alice = s_alice.checkpoint(is_eos=False)

    # Mallory owns zero of Alice's keys: signs a v1 checkpoint with Mallory's BIP-340 key
    # while injecting Alice's pqc_pubkey into the unsigned/unverified v1 slot!
    mallory_bip = bytes.fromhex("22" * 32)
    s_mallory = VeritasStream("shared-stream", privkey=mallory_bip, checkpoint_interval=10)
    s_mallory.append(b"mallory-CONFLICT")
    cp_mallory = s_mallory.checkpoint(is_eos=False)
    cp_mallory["pqc_pubkey"] = alice_pqc_pk  # Note: NOT covered by v1 canonical payload? Actually wait: reconstruct properly!
    # Re-sign cp_mallory honestly with canonical_checkpoint_bytes_v1 including pqc_pubkey=alice_pqc_pk!
    from veritas_lite.crypto_core import sign_schnorr
    from veritas_lite.stream import canonical_checkpoint_bytes_v1

    cp_mallory["schnorr_hex"] = sign_schnorr(mallory_bip, canonical_checkpoint_bytes_v1(cp_mallory)).hex()

    # Negative assertions: must NOT pass verify_checkpoint, MUST NOT produce EQUIVOCATION_PROOF
    ok_m, _ = verify_checkpoint(cp_mallory)
    assert ok_m is False

    with pytest.raises(StreamError):
        detect_equivocation(cp_alice, cp_mallory)

    crafted_frame = {
        "schema": "veritas_equivocation_proof_v1",
        "violation": ERR_EQUIVOCATION_SAME_SEQ,
        "stream_id": "shared-stream",
        "checkpoint_a": cp_alice,
        "checkpoint_b": cp_mallory,
    }
    ok_eq, errs_eq = verify_equivocation_proof(crafted_frame)
    assert ok_eq is False and errs_eq


def test_iter1_checkpoint_nonfinite_anchor_before_ots_fails_closed():
    sk = bytes.fromhex("23" * 32)
    s = VeritasStream("nan-stream", privkey=sk, checkpoint_interval=10)
    s.append(b"chunk-0")
    cp = s.checkpoint(is_eos=False)

    for bad_anchor in ({"bad": float("nan")}, {"nested": [float("inf")]}):
        bad_cp = copy.deepcopy(cp)
        bad_cp["anchor_before_ots"] = bad_anchor
        ok, errs = verify_checkpoint(bad_cp)
        assert ok is False and errs


# ── Iteration 2: Multi-Signer Stream Hijack, Mid-Stream Downgrade & Bool Seq ─

def test_iter2_stream_rejects_mixed_curator_hijack():
    alice_sk = bytes.fromhex("31" * 32)
    mallory_sk = bytes.fromhex("32" * 32)

    s_alice = VeritasStream("hijack-log", privkey=alice_sk, checkpoint_interval=1)
    s_alice.append(b"alice-0")

    # Mallory continues the exact chunk hash chain under Mallory's key and closes EOS
    s_mallory = VeritasStream("hijack-log", privkey=mallory_sk, checkpoint_interval=1)
    s_mallory.append(b"alice-0")
    s_mallory.append(b"mallory-injected-eos")
    cp_mallory_eos = s_mallory.close()

    doc = s_alice.to_dict()
    doc["chunks"].append(dict(s_mallory.chunks[1]))
    doc["checkpoints"].append(cp_mallory_eos)

    ok, errs = verify_stream(doc, require_eos=True)
    assert ok is False and any("inconsistent" in e or "pubkey" in e for e in errs)


def test_iter2_stream_rejects_midstream_pqc_downgrade_and_pqc_key_swap():
    _require_pqc_or_skip()

    curator_bip = bytes.fromhex("33" * 32)
    pqc_kp1 = generate_pqc_keypair()
    pqc_sk1 = bytes.fromhex(pqc_kp1["pqc_privkey_hex"])
    pqc_kp2 = generate_pqc_keypair()
    pqc_sk2 = bytes.fromhex(pqc_kp2["pqc_privkey_hex"])

    # Stream 1: v2 cp0 -> v1 cp1 downgrade mid-stream
    s_v2 = VeritasStream("pqc-downgrade", privkey=curator_bip, pqc_privkey=pqc_sk1, checkpoint_interval=1)
    s_v2.append(b"m0")
    s_v1 = VeritasStream("pqc-downgrade", privkey=curator_bip, checkpoint_interval=10)
    s_v1.append(b"m0")
    s_v1.append(b"m1")
    cp_v1_eos = s_v1.close()

    downgraded = s_v2.to_dict()
    downgraded["chunks"].append(dict(s_v1.chunks[1]))
    downgraded["checkpoints"].append(cp_v1_eos)
    ok_d, errs_d = verify_stream(downgraded, require_eos=True, require_pqc=False)
    assert ok_d is False and any(PQC_REQUIRED_DOWNGRADE_REJECTED in e for e in errs_d)

    # Stream 2: v2(pqc_kp1) cp0 -> v2(pqc_kp2) cp1 PQC key swap mid-stream
    s_swap = VeritasStream("pqc-swap", privkey=curator_bip, pqc_privkey=pqc_sk2, checkpoint_interval=10)
    s_swap.append(b"m0")
    s_swap.append(b"m1")
    cp_swap_eos = s_swap.close()

    s_v2_base = VeritasStream("pqc-swap", privkey=curator_bip, pqc_privkey=pqc_sk1, checkpoint_interval=1)
    s_v2_base.append(b"m0")
    swapped = s_v2_base.to_dict()
    swapped["chunks"].append(dict(s_swap.chunks[1]))
    swapped["checkpoints"].append(cp_swap_eos)
    ok_s, errs_s = verify_stream(swapped, require_eos=True, require_pqc=False)
    assert ok_s is False and any("pqc_pubkey" in e for e in errs_s)


def test_iter2_stream_rejects_bool_seq_type_confusion():
    sk = bytes.fromhex("34" * 32)
    s = VeritasStream("bool-seq", privkey=sk, checkpoint_interval=10)
    s.append(b"c0")
    s.append(b"c1")
    s.close()
    doc = s.to_dict()
    doc["chunks"][0]["seq"] = False
    doc["chunks"][1]["seq"] = True
    ok, errs = verify_stream(doc, require_eos=True)
    assert ok is False and errs


# ── Iteration 3: PQC Field Smuggling, Extra Sigs & Claimant Field Validation ──

def test_iter3_pqc_fields_on_unverified_state_fail_closed():
    ev = {
        "pqc_alg": "SLH-DSA-SHA2-128s",
        "verifier_pqc_pubkeys": ["ab" * 32],
    }
    errs = validate_pqc_verifiability_evidence(
        "UNVERIFIED",
        ev,
        claimant_pqc_pubkeys=[],
        eff_target_digest="cd" * 32,
        require_pqc=False,
    )
    assert errs


def test_iter3_malformed_or_uppercase_claimant_pqc_pubkey_fails_closed():
    _require_pqc_or_skip()

    verifier_bip = bytes.fromhex("41" * 32)
    verifier_pqc = generate_pqc_keypair()
    sk_pqc_v = bytes.fromhex(verifier_pqc["pqc_privkey_hex"])
    target_digest = "ee" * 32

    ev = sign_settlement_evidence_v2(
        VerifiabilityState.SETTLED_BY_ORACLE.value,
        bundle_digest=target_digest,
        mechanism="oracle_signed_attestation",
        evidence_ref="12" * 32,
        resolution_hash="34" * 32,
        signer_privkeys=[verifier_bip],
        pqc_signer_privkeys=[sk_pqc_v],
    )
    assert (
        validate_pqc_verifiability_evidence(
            "SETTLED_BY_ORACLE",
            ev,
            claimant_pqc_pubkeys=[],
            eff_target_digest=target_digest,
        )
        == []
    )

    for bad_cpk in (verifier_pqc["pqc_pubkey"].upper(), "not-hex", ""):
        mutated = copy.deepcopy(ev)
        mutated["claimant_pqc_pubkey"] = bad_cpk
        errs = validate_pqc_verifiability_evidence(
            "SETTLED_BY_ORACLE",
            mutated,
            claimant_pqc_pubkeys=[],
            eff_target_digest=target_digest,
        )
        assert errs, f"Accepted invalid ev.claimant_pqc_pubkey={bad_cpk!r}"


def test_iter3_extra_or_claimant_key_in_verifier_pqc_sigs_fails_closed():
    _require_pqc_or_skip()

    verifier_bip = bytes.fromhex("42" * 32)
    verifier_pqc = generate_pqc_keypair()
    sk_pqc_v = bytes.fromhex(verifier_pqc["pqc_privkey_hex"])
    claimant_pqc = generate_pqc_keypair()["pqc_pubkey"]
    target_digest = "ef" * 32

    ev = sign_settlement_evidence_v2(
        VerifiabilityState.SETTLED_BY_ORACLE.value,
        bundle_digest=target_digest,
        mechanism="oracle_signed_attestation",
        evidence_ref="56" * 32,
        resolution_hash="78" * 32,
        signer_privkeys=[verifier_bip],
        pqc_signer_privkeys=[sk_pqc_v],
    )

    # Inject unlisted extra key or claimant's own key into verifier_pqc_sigs
    for injected_pk in ("ff" * 32, claimant_pqc, "INVALID_KEY"):
        mutated = copy.deepcopy(ev)
        mutated["verifier_pqc_sigs"][injected_pk] = mutated["verifier_pqc_sigs"][verifier_pqc["pqc_pubkey"]]
        errs = validate_pqc_verifiability_evidence(
            "SETTLED_BY_ORACLE",
            mutated,
            claimant_pqc_pubkeys=[claimant_pqc],
            eff_target_digest=target_digest,
        )
        assert errs, f"Accepted unlisted/injected key {injected_pk!r} in verifier_pqc_sigs"


def test_iter3_v1_bundle_signature_rejects_smuggled_pqc_fields(tmp_path):
    target_file = tmp_path / "artifact.bin"
    target_file.write_bytes(b"iter3 payload bytes\n")
    sk = bytes.fromhex("43" * 32)
    pub_hex = xonly_pubkey_from_privkey(sk).hex()

    bundle = build_ai_bundle(
        content_path=str(target_file),
        ai_claim="valid v1 claim",
        identity={"pubkey_xonly": pub_hex, "key_type": "bip340-untweaked-xonly"},
        sign_privkey=sk,
    )
    assert verify_bundle_dict(bundle, content_path=str(target_file), require_envelope_signature=True)[0] == []

    for field, val in (
        ("pqc_alg", "SLH-DSA-SHA2-128s"),
        ("pqc_pubkey", "ab" * 32),
        ("pqc_sig", ""),
    ):
        smuggled = copy.deepcopy(bundle)
        smuggled["signatures"][field] = val
        errs, _ = verify_bundle_dict(smuggled, content_path=str(target_file), require_envelope_signature=True)
        assert errs, f"v1 bundle signature accepted smuggled signatures.{field}={val!r}"


