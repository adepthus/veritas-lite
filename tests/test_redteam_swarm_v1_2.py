# -*- coding: utf-8 -*-
"""Adversarial red-team regression suite produced during /swarm on veritas-lite v1.2.0."""
from __future__ import annotations

import copy
import os

import pytest

from veritas_lite import pqc_core
from veritas_lite.pqc_core import PQC_REQUIRED_DOWNGRADE_REJECTED, generate_pqc_keypair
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

