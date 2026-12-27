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
    ERR_EQUIVOCATION_POST_EOS,
    ERR_EQUIVOCATION_SAME_SEQ,
    ERR_TRUNCATED_STREAM,
    STREAM_CHECKPOINT_SCHEME_V1,
    STREAM_CHECKPOINT_SCHEME_V2,
    StreamError,
    VeritasStream,
    canonical_checkpoint_bytes_v2,
    detect_equivocation,
    verify_checkpoint,
    verify_equivocation_proof,
    verify_stream,
)
from veritas_lite.veritas_ai_bundle import build_ai_bundle
from veritas_lite.veritas_ai_verify import verify_bundle_dict
from veritas_lite.veritas_check import check_document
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


# ── Iteration 4A: Stream Semantics & Verifier/PQC Parity (H1, H4, M2, H2, H3) ──

def test_iter4_h1_honest_close_at_same_seq_not_equivocation():
    sk = bytes.fromhex("44" * 32)
    s = VeritasStream("iter4-h1-honest", privkey=sk, checkpoint_interval=2)
    s.append(b"chunk-0")
    s.append(b"chunk-1")
    cp_open = copy.deepcopy(s.checkpoints[-1])
    assert cp_open["seq"] == 1 and cp_open["is_eos"] is False

    # Honest close at same seq transitions only is_eos: False -> True on identical prefix
    cp_eos = s.close()
    assert cp_eos["seq"] == 1 and cp_eos["is_eos"] is True
    assert cp_eos["tree_root"] == cp_open["tree_root"]
    assert cp_eos["last_chunk_hash"] == cp_open["last_chunk_hash"]

    assert detect_equivocation(cp_open, cp_eos) is None

    forged_proof = {
        "schema": "veritas_equivocation_proof_v1",
        "violation": ERR_EQUIVOCATION_SAME_SEQ,
        "stream_id": "iter4-h1-honest",
        "checkpoint_a": cp_open,
        "checkpoint_b": cp_eos,
    }
    ok_forged, errs_forged = verify_equivocation_proof(forged_proof)
    assert ok_forged is False, f"Honest close was falsely convicted as equivocation: {errs_forged}"

    # Real conflicting history at same seq MUST still emit and verify EQUIVOCATION_SAME_SEQ
    s_fork = VeritasStream("iter4-h1-honest", privkey=sk, checkpoint_interval=2)
    s_fork.append(b"chunk-0")
    s_fork.append(b"chunk-1-FORK")
    cp_fork = s_fork.close()
    real_proof = detect_equivocation(cp_open, cp_fork)
    assert real_proof is not None and real_proof["violation"] == ERR_EQUIVOCATION_SAME_SEQ
    assert verify_equivocation_proof(real_proof)[0] is True


def test_iter4_h4_uncheckpointed_trailing_chunks_rejected_when_require_eos_false():
    sk = bytes.fromhex("45" * 32)
    s = VeritasStream("iter4-h4-trailing", privkey=sk, checkpoint_interval=2)
    payloads = [b"c0", b"c1", b"c2-unsigned-trailing"]
    for p in payloads:
        s.append(p)
    doc_uncheckpointed = s.to_dict()
    assert doc_uncheckpointed["checkpoints"][-1]["seq"] == 1
    assert len(doc_uncheckpointed["chunks"]) == 3

    ok, errs = verify_stream(doc_uncheckpointed, payloads=payloads, require_eos=False)
    assert ok is False, "Accepted uncheckpointed trailing chunk under require_eos=False!"
    assert any(ERR_TRUNCATED_STREAM in e for e in errs), errs

    # Signing the trailing chunk checkpoint (without EOS) makes require_eos=False pass
    s.checkpoint(is_eos=False)
    doc_checkpointed = s.to_dict()
    assert verify_stream(doc_checkpointed, payloads=payloads, require_eos=False)[0] is True
    ok_req_eos, errs_req_eos = verify_stream(doc_checkpointed, payloads=payloads, require_eos=True)
    assert ok_req_eos is False and any(ERR_TRUNCATED_STREAM in e for e in errs_req_eos)


def test_iter4_m2_midstream_v1_to_v2_upgrade_rejected():
    _require_pqc_or_skip()
    from veritas_lite.crypto_core import sign_schnorr
    from veritas_lite.pqc_core import PQC_ALG_SLH_DSA_SHA2_128S, encode_pqc_sig_b64, sign_slh_dsa

    sk_bip = bytes.fromhex("46" * 32)
    kp_pqc = generate_pqc_keypair()
    sk_pqc = bytes.fromhex(kp_pqc["pqc_privkey_hex"])
    pk_pqc = kp_pqc["pqc_pubkey"]

    s = VeritasStream("iter4-m2-upgrade", privkey=sk_bip, checkpoint_interval=10)
    s.append(b"c0")
    s.checkpoint(is_eos=False)
    s.append(b"c1")
    s.close()
    doc = s.to_dict()

    # Re-sign second checkpoint as v2 -> mid-stream v1 -> v2 scheme switch must be rejected
    cp1 = copy.deepcopy(doc["checkpoints"][1])
    cp1["pqc_alg"] = PQC_ALG_SLH_DSA_SHA2_128S
    cp1["pqc_pubkey"] = pk_pqc
    cp1["scheme"] = STREAM_CHECKPOINT_SCHEME_V2
    msg_v2 = canonical_checkpoint_bytes_v2(cp1)
    cp1["schnorr_hex"] = sign_schnorr(sk_bip, msg_v2).hex()
    cp1["pqc_sig"] = encode_pqc_sig_b64(sign_slh_dsa(sk_pqc, msg_v2))
    doc["checkpoints"][1] = cp1

    ok, errs = verify_stream(doc, payloads=[b"c0", b"c1"], require_eos=True)
    assert ok is False, f"Accepted mid-stream v1 -> v2 scheme upgrade: {errs}"


def test_iter4_h2_unverified_with_pqc_fields_or_claimant_pqc_pubkey_rejected_e2e():
    _require_pqc_or_skip()
    sk_bip = bytes.fromhex("47" * 32)
    pub_bip = xonly_pubkey_from_privkey(sk_bip).hex()
    pk_pqc = generate_pqc_keypair()["pqc_pubkey"]
    raw_bytes = b"iter4-h2 payload\n"

    for extra_verif in (
        {"pqc_alg": "SLH-DSA-SHA2-128s"},
        {"claimant_pqc_pubkey": "JUNK"},
        {"claimant_pqc_pubkey": pk_pqc},
    ):
        bundle = build_ai_bundle(
            content_bytes=raw_bytes,
            ai_claim="iter4 h2 claim",
            identity={"pubkey_xonly": pub_bip, "key_type": "bip340-untweaked-xonly"},
            sign_privkey=sk_bip,
        )
        bundle["content_utf8"] = raw_bytes.decode("utf-8")
        # Rebuild after updating m_verifiability with injected PQC fields so Layer 1 signature is valid
        mutated_em = copy.deepcopy(bundle["epistemic_mass"])
        mutated_em["m_verifiability"].update(extra_verif)
        resigned = build_ai_bundle(
            content_bytes=raw_bytes,
            ai_claim="iter4 h2 claim",
            identity={"pubkey_xonly": pub_bip, "key_type": "bip340-untweaked-xonly"},
            epistemic_mass=mutated_em,
            sign_privkey=sk_bip,
        )
        resigned["content_utf8"] = raw_bytes.decode("utf-8")

        errs, _ = verify_bundle_dict(resigned, require_envelope_signature=True)
        assert errs, f"verify_bundle_dict accepted UNVERIFIED with {extra_verif!r}"
        ok_chk, reason_chk = check_document(resigned)
        assert ok_chk is False, f"check_document accepted UNVERIFIED with {extra_verif!r}: {reason_chk}"


def test_iter4_h3_veritas_check_rejects_v1_and_empty_scheme_pqc_smuggling():
    from veritas_lite.crypto_core import sign_schnorr

    sk_bip = bytes.fromhex("48" * 32)
    pub_bip = xonly_pubkey_from_privkey(sk_bip).hex()
    raw_bytes = b"iter4-h3 smuggling payload\n"

    bundle_v1 = build_ai_bundle(
        content_bytes=raw_bytes,
        ai_claim="iter4 h3 claim",
        identity={"pubkey_xonly": pub_bip, "key_type": "bip340-untweaked-xonly"},
        sign_privkey=sk_bip,
    )
    bundle_v1["content_utf8"] = raw_bytes.decode("utf-8")
    assert verify_bundle_dict(bundle_v1, require_envelope_signature=True)[0] == []
    assert check_document(bundle_v1) == (True, None)

    for pqc_field, val in (
        ("pqc_alg", "SLH-DSA-SHA2-128s"),
        ("pqc_pubkey", "ab" * 32),
        ("pqc_sig", ""),
    ):
        smuggled_v1 = copy.deepcopy(bundle_v1)
        smuggled_v1["signatures"][pqc_field] = val
        assert check_document(smuggled_v1) == (False, "SIGNATURE"), (
            f"check_document accepted v1 signature with smuggled signatures.{pqc_field}={val!r}"
        )
        assert verify_bundle_dict(smuggled_v1, require_envelope_signature=True)[0]

    # Empty scheme (legacy raw content_sha256 Schnorr) with smuggled PQC field
    legacy = copy.deepcopy(bundle_v1)
    legacy["signatures"] = {
        "pubkey": pub_bip,
        "schnorr_hex": sign_schnorr(sk_bip, bundle_v1["content_sha256"].encode("utf-8")).hex(),
        "pqc_sig": "AA==",
    }
    assert check_document(legacy) == (False, "SIGNATURE")


# ── Iteration 4B: Attestation Hardening, Type Strictness & Extensions (M1, M3, M4, LOW) ──

def _make_settled_oracle_bundle(
    claimant_priv: bytes,
    verifier_priv: bytes,
    *,
    raw_bytes: bytes = b"iter4b settled payload\n",
):
    from veritas_lite.veritas_ai_bundle import build_epistemic_mass_section, compute_bundle_digest

    claimant_pub = xonly_pubkey_from_privkey(claimant_priv).hex()
    ident = {"pubkey_xonly": claimant_pub, "key_type": "bip340-untweaked-xonly"}
    bundle = build_ai_bundle(
        content_bytes=raw_bytes,
        ai_claim="iter4b settled claim",
        identity=ident,
        confirmations_btc=10,
        fidelity_bond_sats=10_000,
        sign_privkey=claimant_priv,
    )
    digest = compute_bundle_digest(bundle)
    ev = sign_settlement_evidence(
        VerifiabilityState.SETTLED_BY_ORACLE.value,
        bundle_digest=digest,
        mechanism="level0_bonded_oracle",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[verifier_priv],
    )
    bundle["epistemic_mass"] = build_epistemic_mass_section(
        seal=bundle["seal"],
        l1=bundle["l1"],
        confirmations_btc=10,
        fidelity_bond_sats=10_000,
        verifiability_state=VerifiabilityState.SETTLED_BY_ORACLE.value,
        verifiability_evidence=ev,
        claimant_pubkey=claimant_pub,
        bundle_digest=digest,
        content_sha256=bundle["content_sha256"],
    )
    bundle["content_utf8"] = raw_bytes.decode("utf-8")
    assert bundle["epistemic_mass"]["m_verifiability"]["state"] == VerifiabilityState.SETTLED_BY_ORACLE.value
    return bundle


def test_iter4_m1_bip340_sig_map_rejects_extra_claimant_and_case_collision_e2e():
    claimant_sk = bytes.fromhex("51" * 32)
    verifier_sk = bytes.fromhex("52" * 32)
    outsider_sk = bytes.fromhex("53" * 32)
    claimant_pk = xonly_pubkey_from_privkey(claimant_sk).hex()
    verifier_pk = xonly_pubkey_from_privkey(verifier_sk).hex()
    outsider_pk = xonly_pubkey_from_privkey(outsider_sk).hex()

    base = _make_settled_oracle_bundle(claimant_sk, verifier_sk)
    assert verify_bundle_dict(base, require_envelope_signature=True)[0] == []
    assert check_document(base) == (True, None)

    valid_sig = base["epistemic_mass"]["m_verifiability"]["verifier_sigs"][verifier_pk]

    # Case 1: Extra unlisted / claimant key injected into verifier_sigs
    for extra_pk in (outsider_pk, claimant_pk):
        mutated = copy.deepcopy(base)
        mutated["epistemic_mass"]["m_verifiability"]["verifier_sigs"][extra_pk] = valid_sig
        assert verify_bundle_dict(mutated, require_envelope_signature=True)[0], (
            f"verify_bundle_dict accepted extra key {extra_pk[:12]} in verifier_sigs"
        )
        assert check_document(mutated)[0] is False, (
            f"check_document accepted extra key {extra_pk[:12]} in verifier_sigs"
        )

    # Case 2: Case-colliding duplicate keys in verifier_sigs ("abcd..." + "ABCD...")
    colliding = copy.deepcopy(base)
    colliding["epistemic_mass"]["m_verifiability"]["verifier_sigs"][verifier_pk.upper()] = "00" * 64
    assert verify_bundle_dict(colliding, require_envelope_signature=True)[0], (
        "verify_bundle_dict accepted case-colliding key in verifier_sigs"
    )
    assert check_document(colliding)[0] is False, (
        "check_document accepted case-colliding key in verifier_sigs"
    )


def test_iter4_m3_strict_types_evidence_claimant_scheme_and_pqc_pk_binding():
    _require_pqc_or_skip()
    from veritas_lite.pqc_core import sign_challenge_evidence_v2
    from veritas_lite.veritas_engine import verify_irreversibility_score

    claimant_sk = bytes.fromhex("54" * 32)
    verifier_sk = bytes.fromhex("55" * 32)
    base = _make_settled_oracle_bundle(claimant_sk, verifier_sk)

    # 1. Float / str / bool in m_irreversibility numeric fields
    for field, bad_val in (
        ("confirmations_btc", 10.9),
        ("fee_sats", "1000"),
        ("fidelity_bond_sats", True),
        ("confirmations_xbt", 1.5),
        ("confirmations_xbt", "2"),
        ("confirmations_xbt", True),
        ("confirmations_xtb", 1.5),
        ("confirmations_xtb", "2"),
        ("confirmations_xtb", True),
    ):
        mutated = copy.deepcopy(base)
        mutated["epistemic_mass"]["m_irreversibility"][field] = bad_val
        assert verify_irreversibility_score(mutated["epistemic_mass"]["m_irreversibility"]), (
            f"verify_irreversibility_score accepted {field}={bad_val!r}"
        )
        assert verify_bundle_dict(mutated, require_envelope_signature=True)[0], (
            f"verify_bundle_dict accepted {field}={bad_val!r}"
        )
        assert check_document(mutated)[0] is False, (
            f"check_document accepted {field}={bad_val!r}"
        )

    # 2. Invalid non-64-hex ev.claimant_pubkey
    bad_cpk = copy.deepcopy(base)
    bad_cpk["epistemic_mass"]["m_verifiability"]["claimant_pubkey"] = "NOT_HEX"
    assert verify_bundle_dict(bad_cpk, require_envelope_signature=True)[0]
    assert check_document(bad_cpk)[0] is False

    # 3. Unknown ev.attestation_scheme on settled and challenged bundles
    bad_scheme = copy.deepcopy(base)
    bad_scheme["epistemic_mass"]["m_verifiability"]["attestation_scheme"] = "veritas/settle/v999"
    assert verify_bundle_dict(bad_scheme, require_envelope_signature=True)[0]
    assert check_document(bad_scheme)[0] is False

    from veritas_lite.veritas_ai_bundle import build_epistemic_mass_section, compute_bundle_digest
    from veritas_lite.veritas_engine import sign_challenge_evidence

    draft_c = build_ai_bundle(
        content_bytes=b"iter4b challenged\n",
        ai_claim="challenged claim",
        sign_privkey=claimant_sk,
    )
    c_digest = compute_bundle_digest(draft_c)
    ch_ev = sign_challenge_evidence(
        verifier_sk,
        bundle_digest=c_digest,
        challenge_txid="cd" * 32,
    )
    ch_ev["attestation_scheme"] = "veritas/challenge/v999"
    draft_c["epistemic_mass"] = build_epistemic_mass_section(
        seal=draft_c["seal"],
        l1=draft_c["l1"],
        verifiability_state=VerifiabilityState.CHALLENGED.value,
        verifiability_evidence=ch_ev,
        claimant_pubkey=xonly_pubkey_from_privkey(claimant_sk).hex(),
        bundle_digest=c_digest,
        content_sha256=draft_c["content_sha256"],
    )
    draft_c["epistemic_mass"]["m_verifiability"]["attestation_scheme"] = "veritas/challenge/v999"
    draft_c["epistemic_mass"]["m_verifiability"]["state"] = VerifiabilityState.CHALLENGED.value
    draft_c["content_utf8"] = "iter4b challenged\n"
    assert verify_bundle_dict(draft_c, require_envelope_signature=True)[0]
    assert check_document(draft_c)[0] is False

    # 4. Caller-supplied mismatched PQC pubkey in v2 signing helpers
    kp1 = generate_pqc_keypair()
    kp2 = generate_pqc_keypair()
    sk_pqc1 = bytes.fromhex(kp1["pqc_privkey_hex"])
    pk_pqc2 = kp2["pqc_pubkey"]

    with pytest.raises(ValueError):
        sign_challenge_evidence_v2(
            verifier_sk,
            sk_pqc1,
            challenger_pqc_pubkey=pk_pqc2,
            bundle_digest="ab" * 32,
            challenge_txid="cd" * 32,
        )
    with pytest.raises(ValueError):
        sign_settlement_evidence_v2(
            VerifiabilityState.SETTLED_BY_ORACLE.value,
            bundle_digest="ab" * 32,
            mechanism="level0_bonded_oracle",
            evidence_ref="cd" * 32,
            resolution_hash="ef" * 32,
            signer_privkeys=[verifier_sk],
            pqc_signer_privkeys=[sk_pqc1],
            pqc_signer_pubkeys=[pk_pqc2],
        )


def test_iter4_m4_robot_supervisor_persisted_state_and_dual_rail_fail_closed(tmp_path):
    from veritas_lite.agent_gate import PreExecutionGateError
    from veritas_lite.extensions.dual_rail import build_dual_rail_final_l1, validate_dual_rail_final_l1
    from veritas_lite.extensions.robot_mesh import RobotNodeSupervisor, build_and_sign_roster

    op_sk = bytes.fromhex("60" * 32)
    op_pk = xonly_pubkey_from_privkey(op_sk).hex()
    r_a_sk = bytes.fromhex("61" * 32)
    r_a_pk = xonly_pubkey_from_privkey(r_a_sk).hex()
    r_b_sk = bytes.fromhex("62" * 32)
    r_b_pk = xonly_pubkey_from_privkey(r_b_sk).hex()
    roster = build_and_sign_roster(
        fleet_id="iter4-fleet",
        operator_signer=op_sk,
        members=[
            {"robot_id": "robot-a", "pubkey": r_a_pk, "role": "worker"},
            {"robot_id": "robot-b", "pubkey": r_b_pk, "role": "worker"},
        ],
        quorum_threshold=2,
        version=1,
    )

    # Corrupt observed_tips.jsonl must fail closed on startup
    dir_tips = tmp_path / "corrupt_tips"
    dir_tips.mkdir()
    (dir_tips / "observed_tips.jsonl").write_text("{not valid json\n", encoding="utf-8")
    with pytest.raises(PreExecutionGateError):
        RobotNodeSupervisor(
            robot_id="robot-a",
            work_dir=str(dir_tips),
            privkey=r_a_sk,
            fleet_roster=roster,
            operator_pubkey=op_pk,
        )

    # Forged QuarantineVote in quarantine_log.jsonl must fail closed on startup
    dir_votes = tmp_path / "forged_vote"
    dir_votes.mkdir()
    forged_vote = {
        "schema": "veritas_mesh_quarantine_vote_v1",
        "voter_id": "robot-b",
        "voter_pubkey": r_b_pk,
        "target_pubkey": r_a_pk,
        "reason": "EQUIVOCATION",
        "evidence_sha256": "11" * 32,
        "sig": "00" * 64,
    }
    import json

    (dir_votes / "quarantine_log.jsonl").write_text(json.dumps(forged_vote) + "\n", encoding="utf-8")
    with pytest.raises(PreExecutionGateError):
        RobotNodeSupervisor(
            robot_id="robot-a",
            work_dir=str(dir_votes),
            privkey=r_a_sk,
            fleet_roster=roster,
            operator_pubkey=op_pk,
        )

    # Forged TipGossip signature in observed_tips.jsonl must fail closed on startup
    dir_forged_tip = tmp_path / "forged_tip"
    dir_forged_tip.mkdir()
    forged_tip = {
        "schema": "veritas_mesh_tip_gossip_v1",
        "robot_id": "robot-b",
        "pubkey": r_b_pk,
        "step_index": 0,
        "rolling_hash": "22" * 32,
        "sig": "00" * 64,
    }
    (dir_forged_tip / "observed_tips.jsonl").write_text(json.dumps(forged_tip) + "\n", encoding="utf-8")
    with pytest.raises(PreExecutionGateError):
        RobotNodeSupervisor(
            robot_id="robot-a",
            work_dir=str(dir_forged_tip),
            privkey=r_a_sk,
            fleet_roster=roster,
            operator_pubkey=op_pk,
        )

    # Unknown schema record in quarantine_log.jsonl must fail closed on startup
    dir_unknown = tmp_path / "unknown_rec"
    dir_unknown.mkdir()
    (dir_unknown / "quarantine_log.jsonl").write_text(json.dumps({"unexpected": 1}) + "\n", encoding="utf-8")
    with pytest.raises(PreExecutionGateError):
        RobotNodeSupervisor(
            robot_id="robot-a",
            work_dir=str(dir_unknown),
            privkey=r_a_sk,
            fleet_roster=roster,
            operator_pubkey=op_pk,
        )

    # Valid persisted TipGossip, QuarantineVote, and summary line must rehydrate cleanly
    from veritas_lite.extensions.robot_mesh import create_quarantine_vote, create_tip_gossip

    dir_valid = tmp_path / "valid_persist"
    dir_valid.mkdir()
    valid_tip = create_tip_gossip(r_b_sk, robot_id="robot-b", step_index=1, rolling_hash="33" * 32)
    valid_vote = create_quarantine_vote(
        r_b_sk,
        voter_id="robot-b",
        target_pubkey=r_a_pk,
        reason="EQUIVOCATION",
        evidence_sha256="44" * 32,
    )
    summary_rec = {
        "target_pubkey": r_a_pk,
        "quarantined": False,
        "approving_pubkeys": [r_b_pk],
        "triggered_by_operator": False,
    }
    (dir_valid / "observed_tips.jsonl").write_text(json.dumps(valid_tip.to_dict()) + "\n", encoding="utf-8")
    (dir_valid / "quarantine_log.jsonl").write_text(
        json.dumps(valid_vote.to_dict()) + "\n" + json.dumps(summary_rec) + "\n",
        encoding="utf-8",
    )
    rehydrated = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(dir_valid),
        privkey=r_a_sk,
        fleet_roster=roster,
        operator_pubkey=op_pk,
    )
    assert len(rehydrated._observed_tips) == 1
    assert len(rehydrated._quarantine_votes) == 1

    # dual_rail.validate_dual_rail_final_l1 must cleanly reject bool/float/str fee_sats in errs
    l1 = build_dual_rail_final_l1(
        btc_txid="12" * 32,
        xbt_txid="34" * 32,
        op_return_payload=b"dual-rail-iter4",
    )
    assert validate_dual_rail_final_l1(l1)[0] == []
    for bad_fee in (True, 1.5, "100", "not-an-int"):
        mut_btc = copy.deepcopy(l1)
        mut_btc["btc_notary"]["fee_sats"] = bad_fee
        assert validate_dual_rail_final_l1(mut_btc)[0], f"Accepted btc fee_sats={bad_fee!r}"

        mut_xbt = copy.deepcopy(l1)
        mut_xbt["xbt_protect"]["fee_sats"] = bad_fee
        assert validate_dual_rail_final_l1(mut_xbt)[0], f"Accepted xbt fee_sats={bad_fee!r}"


def test_iter4_low_flight_recorder_bool_index_and_agent_gate_type_escape():
    from veritas_lite.agent_gate import _canonical_json_bytes, _normalize_for_json
    from veritas_lite.veritas_iteration_loop import (
        GENESIS_PARENT_HASH,
        KDF_NOTE,
        IterationStep,
        canonical_seal_bytes,
        sha256_hex,
        verify_chain,
    )
    import hashlib

    # bool index=False must be rejected even though False == 0 in Python
    bad_idx = False
    seal = canonical_seal_bytes(
        index=bad_idx,  # type: ignore[arg-type]
        parent_rolling_hash=GENESIS_PARENT_HASH,
        hypothesis="H",
        falsifier="F",
        input_sha256=sha256_hex("i"),
        procedure_sha256=sha256_hex("p"),
        output_sha256=sha256_hex("o"),
        kdf_note=KDF_NOTE,
        verifiability="UNVERIFIED",
    )
    step = IterationStep(
        index=bad_idx,  # type: ignore[arg-type]
        parent_rolling_hash=GENESIS_PARENT_HASH,
        hypothesis="H",
        falsifier="F",
        input_sha256=sha256_hex("i"),
        procedure_sha256=sha256_hex("p"),
        output_sha256=sha256_hex("o"),
        kdf_note=KDF_NOTE,
        verifiability="UNVERIFIED",
        rolling_hash=hashlib.sha256(seal).hexdigest(),
    )
    assert verify_chain([step]) is False

    # Plain dict with "__type__" key must not collide with bytes_b64 normalization
    assert _normalize_for_json(b"abc") == {"__type__": "bytes_b64", "v": "YWJj"}
    assert _canonical_json_bytes(b"abc") != _canonical_json_bytes({"__type__": "bytes_b64", "v": "YWJj"})


# ── v1.2.0 Polish Round: Type Guards, Quorum Cardinality, Builder & Batch Parity ──

def test_polish_stream_expected_pubkey_type_validation_and_exit_code(tmp_path):
    import json
    from veritas_lite.stream import main as stream_cli_main

    sk = bytes.fromhex("71" * 32)
    s_a = VeritasStream("polish-stream", privkey=sk, checkpoint_interval=1)
    s_a.append(b"chunk-a")
    cp_a = s_a.close()
    doc_a = s_a.to_dict()

    for bad_pk in (b"bytes-not-str", 123, "", "not-hex"):
        ok, errs = verify_stream(doc_a, expected_pubkey=bad_pk)  # type: ignore[arg-type]
        assert ok is False and errs, f"Accepted invalid expected_pubkey={bad_pk!r}"

    for bad_pqc in (b"bytes-not-str", 123, "", "AA" * 32):
        ok, errs = verify_stream(doc_a, expected_pqc_pubkey=bad_pqc)  # type: ignore[arg-type]
        assert ok is False and errs, f"Accepted invalid expected_pqc_pubkey={bad_pqc!r}"

    # detect-equivocation exit codes: 0 when honest/no equivocation, 3 when equivocation detected
    s_b = VeritasStream("polish-stream", privkey=sk, checkpoint_interval=1)
    s_b.append(b"chunk-b-FORK")
    cp_b = s_b.close()

    cp_a_path = tmp_path / "cp_a.json"
    cp_b_path = tmp_path / "cp_b.json"
    cp_a_path.write_text(json.dumps(cp_a), encoding="utf-8")
    cp_b_path.write_text(json.dumps(cp_b), encoding="utf-8")

    assert stream_cli_main(["detect-equivocation", str(cp_a_path), str(cp_a_path)]) == 0
    assert stream_cli_main(["detect-equivocation", str(cp_a_path), str(cp_b_path)]) == 3


def test_polish_pqc_hybrid_quorum_cardinality_parity_e2e():
    _require_pqc_or_skip()
    from veritas_lite.crypto_core import sign_schnorr
    from veritas_lite.pqc_core import canonical_settlement_message_v2
    from veritas_lite.veritas_ai_bundle import build_epistemic_mass_section, compute_bundle_digest

    author_sk = bytes.fromhex("72" * 32)
    author_pqc_sk = bytes.fromhex(generate_pqc_keypair()["pqc_privkey_hex"])
    author_pk = xonly_pubkey_from_privkey(author_sk).hex()

    v1_sk, v2_sk, v3_sk = bytes.fromhex("73" * 32), bytes.fromhex("74" * 32), bytes.fromhex("75" * 32)
    v1_pqc_sk = bytes.fromhex(generate_pqc_keypair()["pqc_privkey_hex"])
    v2_pqc_sk = bytes.fromhex(generate_pqc_keypair()["pqc_privkey_hex"])

    base = build_ai_bundle(
        content_bytes=b"polish quorum cardinality\n",
        created_at="2026-12-07T10:00:00Z",
        ai_claim="quorum cardinality check",
        sign_privkey=author_sk,
        sign_pqc_privkey=author_pqc_sk,
    )
    base["content_utf8"] = "polish quorum cardinality\n"
    bd = compute_bundle_digest(base)

    # 3 BIP-340 signers vs only 2 PQC signers in SETTLED_BY_CONSENSUS
    ev_2v2 = sign_settlement_evidence_v2(
        VerifiabilityState.SETTLED_BY_CONSENSUS.value,
        bundle_digest=bd,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="aa" * 32,
        signer_privkeys=[v1_sk, v2_sk],
        pqc_signer_privkeys=[v1_pqc_sk, v2_pqc_sk],
        window_blocks=144,
    )
    v3_pk = xonly_pubkey_from_privkey(v3_sk).hex()
    msg_v2 = canonical_settlement_message_v2(
        VerifiabilityState.SETTLED_BY_CONSENSUS.value,
        bd,
        "voice_power_kuhnian_window",
        "aa" * 32,
        "",
        window_blocks=144,
    )
    ev_3bip_2pqc = copy.deepcopy(ev_2v2)
    ev_3bip_2pqc["quorum_pubkeys"].append(v3_pk)
    ev_3bip_2pqc["quorum_sigs"][v3_pk] = sign_schnorr(v3_sk, msg_v2).hex()

    b_cons = copy.deepcopy(base)
    b_cons["epistemic_mass"] = build_epistemic_mass_section(
        seal=base["seal"],
        l1=base["l1"],
        verifiability_state=VerifiabilityState.SETTLED_BY_CONSENSUS.value,
        verifiability_evidence=ev_3bip_2pqc,
        claimant_pubkey=author_pk,
        bundle_digest=bd,
        content_sha256=base["content_sha256"],
    )
    assert b_cons["epistemic_mass"]["m_verifiability"]["state"] == VerifiabilityState.UNVERIFIED.value
    # Also simulate post-build tampering directly on the bundle
    b_tampered = copy.deepcopy(base)
    b_tampered["epistemic_mass"]["m_verifiability"] = {
        "state": VerifiabilityState.SETTLED_BY_CONSENSUS.value,
        "notice": "tampered partial hybrid quorum",
        **ev_3bip_2pqc,
    }
    errs, _ = verify_bundle_dict(b_tampered, require_pqc=True)
    assert any("cardinality mismatch" in e for e in errs), errs
    assert check_document(b_tampered, require_pqc=True)[0] is False

    # 2 BIP-340 signers vs 1 PQC signer in SETTLED_BY_ORACLE
    ev_1v1 = sign_settlement_evidence_v2(
        VerifiabilityState.SETTLED_BY_ORACLE.value,
        bundle_digest=bd,
        mechanism="level0_bonded_oracle",
        evidence_ref="bb" * 32,
        resolution_hash="cc" * 32,
        signer_privkeys=[v1_sk],
        pqc_signer_privkeys=[v1_pqc_sk],
    )
    msg_oracle_v2 = canonical_settlement_message_v2(
        VerifiabilityState.SETTLED_BY_ORACLE.value,
        bd,
        "level0_bonded_oracle",
        "bb" * 32,
        "cc" * 32,
    )
    ev_oracle_mismatch = copy.deepcopy(ev_1v1)
    v2_pk = xonly_pubkey_from_privkey(v2_sk).hex()
    ev_oracle_mismatch["verifier_pubkeys"].append(v2_pk)
    ev_oracle_mismatch["verifier_sigs"][v2_pk] = sign_schnorr(v2_sk, msg_oracle_v2).hex()

    b_oracle = copy.deepcopy(base)
    b_oracle["epistemic_mass"]["m_verifiability"] = {
        "state": VerifiabilityState.SETTLED_BY_ORACLE.value,
        "notice": "tampered oracle hybrid quorum",
        **ev_oracle_mismatch,
    }
    errs_o, _ = verify_bundle_dict(b_oracle, require_pqc=True)
    assert any("cardinality mismatch" in e for e in errs_o), errs_o
    assert check_document(b_oracle, require_pqc=True)[0] is False


def test_polish_build_ai_bundle_identity_conflicts_and_pqc_demotion():
    _require_pqc_or_skip()
    from veritas_lite.veritas_ai_bundle import compute_bundle_digest

    sk_a = bytes.fromhex("76" * 32)
    sk_b = bytes.fromhex("77" * 32)
    pk_b = xonly_pubkey_from_privkey(sk_b).hex()
    kp_a = generate_pqc_keypair()
    kp_b = generate_pqc_keypair()
    sk_pqc_a = bytes.fromhex(kp_a["pqc_privkey_hex"])

    for bad_ident in (
        {"pubkey_xonly": pk_b},
        {"taproot_xonly": pk_b},
        {"key_type": "taproot-tweaked"},
    ):
        with pytest.raises(ValueError, match="conflicts"):
            build_ai_bundle(
                content_bytes=b"conflict check",
                identity=bad_ident,
                sign_privkey=sk_a,
            )

    for bad_pqc_ident in (
        {"pqc_alg": "ML-DSA-44"},
        {"pqc_pubkey": kp_b["pqc_pubkey"]},
    ):
        with pytest.raises(ValueError, match="conflicts"):
            build_ai_bundle(
                content_bytes=b"pqc conflict check",
                identity=bad_pqc_ident,
                sign_privkey=sk_a,
                sign_pqc_privkey=sk_pqc_a,
            )

    # Dual Anti-Self-Certification in PQC: claimant's own PQC key signs settlement -> demoted to UNVERIFIED in builder
    draft = build_ai_bundle(
        content_bytes=b"builder pqc demotion\n",
        created_at="2026-12-07T10:05:00Z",
        sign_privkey=sk_a,
        sign_pqc_privkey=sk_pqc_a,
    )
    bd = compute_bundle_digest(draft)
    self_cert_pqc_ev = sign_settlement_evidence_v2(
        VerifiabilityState.SETTLED_BY_ORACLE.value,
        bundle_digest=bd,
        mechanism="level0_bonded_oracle",
        evidence_ref="dd" * 32,
        resolution_hash="ee" * 32,
        signer_privkeys=[sk_b],
        pqc_signer_privkeys=[sk_pqc_a],
    )
    built = build_ai_bundle(
        content_bytes=b"builder pqc demotion\n",
        created_at="2026-12-07T10:05:00Z",
        verifiability_state=VerifiabilityState.SETTLED_BY_ORACLE.value,
        verifiability_evidence=self_cert_pqc_ev,
        sign_privkey=sk_a,
        sign_pqc_privkey=sk_pqc_a,
    )
    assert built["epistemic_mass"]["m_verifiability"]["state"] == VerifiabilityState.UNVERIFIED.value
    assert "verifier_pqc_sigs" not in built["epistemic_mass"]["m_verifiability"]
    assert verify_bundle_dict(built, require_pqc=True)[0] == []


def test_polish_batch_require_pqc_cli_and_engine(tmp_path):
    _require_pqc_or_skip()
    import json
    from veritas_lite.cli import main as cli_main
    from veritas_lite.timestamp_engine import build_epoch_batch, verify_epoch_batch

    sk_bip = bytes.fromhex("78" * 32)
    sk_pqc = bytes.fromhex(generate_pqc_keypair()["pqc_privkey_hex"])

    v1_bundle = build_ai_bundle(
        content_bytes=b"batch v1 payload",
        ai_claim="v1 bundle",
        sign_privkey=sk_bip,
    )
    v2_bundle = build_ai_bundle(
        content_bytes=b"batch v2 payload",
        ai_claim="v2 bundle",
        sign_privkey=sk_bip,
        sign_pqc_privkey=sk_pqc,
    )
    v1_path = tmp_path / "v1.json"
    v2_path = tmp_path / "v2.json"
    out_path = tmp_path / "epoch.json"
    v1_path.write_text(json.dumps(v1_bundle), encoding="utf-8")
    v2_path.write_text(json.dumps(v2_bundle), encoding="utf-8")

    with pytest.raises(ValueError, match=PQC_REQUIRED_DOWNGRADE_REJECTED):
        build_epoch_batch(bundle_paths=[str(v1_path)], require_pqc=True)

    assert cli_main(["batch", "--bundle", str(v1_path), "--require-pqc"]) == 1

    assert (
        cli_main([
            "batch",
            "--bundle",
            str(v2_path),
            "--require-signatures",
            "--require-envelope-signature",
            "--require-pqc",
            "-o",
            str(out_path),
        ])
        == 0
    )
    epoch_doc = json.loads(out_path.read_text(encoding="utf-8"))
    assert verify_epoch_batch(epoch_doc) == (True, [])


def test_polish_verify_release_ignores_untracked_zip(tmp_path):
    import sys
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    scripts_dir = str(repo_root / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import verify_release  # type: ignore[import-not-found]

    (tmp_path / "good.txt").write_text("ok\n", encoding="utf-8")
    (tmp_path / "veritas_lite.zip").write_bytes(b"PK\x03\x04dummy-zip")
    rels = [rel for rel, _ in verify_release.collect_release_files(tmp_path)]
    assert "good.txt" in rels
    assert "veritas_lite.zip" not in rels

    sums_lines = (repo_root / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    assert not any(line.endswith("veritas_lite.zip") for line in sums_lines)


def test_audit_stream_cli_expected_pqc_pubkey(tmp_path):
    _require_pqc_or_skip()
    import json
    from veritas_lite.stream import main as stream_cli_main

    sk_bip = bytes.fromhex("79" * 32)
    kp = generate_pqc_keypair()
    sk_pqc = bytes.fromhex(kp["pqc_privkey_hex"])
    pk_pqc = kp["pqc_pubkey"]
    wrong_pk_pqc = generate_pqc_keypair()["pqc_pubkey"]

    s = VeritasStream("cli-expected-pqc", privkey=sk_bip, pqc_privkey=sk_pqc, checkpoint_interval=1)
    s.append(b"stream-pqc-item")
    s.close()
    stream_path = tmp_path / "v2_stream.json"
    stream_path.write_text(json.dumps(s.to_dict()), encoding="utf-8")

    assert (
        stream_cli_main(["verify", str(stream_path), "--require-pqc", "--expected-pqc-pubkey", pk_pqc])
        == 0
    )
    assert (
        stream_cli_main(["verify", str(stream_path), "--require-pqc", "--expected-pqc-pubkey", wrong_pk_pqc])
        == 1
    )
    assert (
        stream_cli_main(["verify", str(stream_path), "--require-pqc", "--expected-pqc-pubkey", pk_pqc.upper()])
        == 1
    )
    assert (
        stream_cli_main(["verify", str(stream_path), "--require-pqc", "--expected-pqc-pubkey", "bad-hex"])
        == 1
    )


def test_audit_cli_pqc_keygen_and_bundle_v2_e2e(tmp_path, monkeypatch, capsys):
    _require_pqc_or_skip()
    import json
    from veritas_lite.cli import main as cli_main
    from veritas_lite.pqc_core import PQC_BACKEND_UNAVAILABLE

    key_file = tmp_path / "hybrid_keys.json"
    payload_bytes = b"cli hybrid v2 artifact\n"
    payload_file = tmp_path / "artifact.txt"
    payload_file.write_bytes(payload_bytes)
    bundle_file = tmp_path / "v2.bundle.json"
    check_file = tmp_path / "v2.check.json"

    assert cli_main(["keygen", "--pqc", "--out", str(key_file), "--json"]) == 0
    out_kg = capsys.readouterr().out
    public_view = json.loads(out_kg)
    assert "pubkey_xonly" in public_view and "pqc_pubkey" in public_view
    assert "privkey_hex" not in public_view and "pqc_privkey_hex" not in public_view
    assert "privkey_hex" not in out_kg and "pqc_privkey_hex" not in out_kg

    secret_doc = json.loads(key_file.read_text(encoding="utf-8"))
    priv_hex = secret_doc["privkey_hex"]
    pqc_priv_hex = secret_doc["pqc_privkey_hex"]
    assert len(bytes.fromhex(priv_hex)) == 32
    assert len(bytes.fromhex(pqc_priv_hex)) == 64

    # Missing --privkey-hex with --pqc-privkey-hex must fail closed cleanly
    capsys.readouterr()
    assert (
        cli_main([
            "bundle",
            "--content",
            str(payload_file),
            "--out",
            str(tmp_path / "bad.bundle.json"),
            "--pqc-privkey-hex",
            pqc_priv_hex,
        ])
        == 1
    )

    # Full CLI v2 flow: keygen --pqc -> bundle --pqc-privkey-hex -> verify / batch / check --require-pqc
    assert (
        cli_main([
            "bundle",
            "--content",
            str(payload_file),
            "--out",
            str(bundle_file),
            "--claim",
            "cli v2 claim",
            "--privkey-hex",
            priv_hex,
            "--pqc-privkey-hex",
            pqc_priv_hex,
        ])
        == 0
    )
    bundle_doc = json.loads(bundle_file.read_text(encoding="utf-8"))
    assert bundle_doc["signatures"]["scheme"] == BUNDLE_SIG_SCHEME_V2

    assert (
        cli_main([
            "verify",
            str(bundle_file),
            "--content",
            str(payload_file),
            "--require-envelope-signature",
            "--require-pqc",
        ])
        == 0
    )
    assert (
        cli_main([
            "batch",
            "--bundle",
            str(bundle_file),
            "--require-signatures",
            "--require-envelope-signature",
            "--require-pqc",
        ])
        == 0
    )

    check_doc = dict(bundle_doc)
    check_doc["content_utf8"] = payload_bytes.decode("utf-8")
    check_file.write_text(json.dumps(check_doc), encoding="utf-8")
    assert cli_main(["check", str(check_file), "--require-pqc"]) == 0

    # Simulated absent PQC backend must fail closed with PQC_BACKEND_UNAVAILABLE (no traceback)
    monkeypatch.setattr(pqc_core, "get_pqc_backend", lambda preferred=None: None)
    capsys.readouterr()
    assert cli_main(["keygen", "--pqc"]) == 1
    assert PQC_BACKEND_UNAVAILABLE in capsys.readouterr().err

    assert (
        cli_main([
            "bundle",
            "--content",
            str(payload_file),
            "--out",
            str(tmp_path / "nobackend.bundle.json"),
            "--privkey-hex",
            priv_hex,
            "--pqc-privkey-hex",
            pqc_priv_hex,
        ])
        == 1
    )
    assert PQC_BACKEND_UNAVAILABLE in capsys.readouterr().err


# ── Pre-v1.2.0 5-Finding Hardening Regressions ───────────────────────────────

def _make_mesh_roster(*, threshold: int = 2, version: int = 1, revoked: tuple = ()) -> tuple:
    from veritas_lite.extensions.robot_mesh import build_and_sign_roster

    op_priv = bytes.fromhex("31" * 32)
    ra_priv = bytes.fromhex("32" * 32)
    rb_priv = bytes.fromhex("33" * 32)
    rc_priv = bytes.fromhex("34" * 32)
    rd_priv = bytes.fromhex("3b" * 32)
    roster = build_and_sign_roster(
        fleet_id="audit-mesh-1",
        operator_signer=op_priv,
        members=[
            {"robot_id": "robot-a", "pubkey": xonly_pubkey_from_privkey(ra_priv).hex(), "role": "worker"},
            {"robot_id": "robot-b", "pubkey": xonly_pubkey_from_privkey(rb_priv).hex(), "role": "worker"},
            {"robot_id": "robot-c", "pubkey": xonly_pubkey_from_privkey(rc_priv).hex(), "role": "inspector"},
            {"robot_id": "robot-d", "pubkey": xonly_pubkey_from_privkey(rd_priv).hex(), "role": "inspector"},
        ],
        quorum_threshold=threshold,
        version=version,
        revoked_pubkeys=revoked,
    )
    return roster, op_priv, ra_priv, rb_priv, rc_priv


def test_finding1_persisted_state_survives_peer_revocation_without_dos(tmp_path):
    from veritas_lite.agent_gate import PreExecutionGateError
    from veritas_lite.extensions.robot_mesh import (
        RobotNodeSupervisor,
        create_quarantine_vote,
        create_tip_gossip,
    )
    from veritas_lite.veritas_iteration_loop import sha256_hex

    roster_v1, op_priv, ra_priv, rb_priv, rc_priv = _make_mesh_roster(threshold=2, version=1)
    op_pub = xonly_pubkey_from_privkey(op_priv).hex()
    ra_pub = xonly_pubkey_from_privkey(ra_priv).hex()
    rc_pub = xonly_pubkey_from_privkey(rc_priv).hex()
    work_b = tmp_path / "node_b"

    node_b = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(work_b),
        privkey=rb_priv,
        fleet_roster=roster_v1,
        operator_pubkey=op_pub,
    )
    tip_a = create_tip_gossip(ra_priv, robot_id="robot-a", step_index=0, rolling_hash=sha256_hex("tip-a-0"))
    receipt_b, _, _ = node_b.witness_peer_tip(tip_a)
    assert receipt_b is not None

    vote_c_on_a = create_quarantine_vote(
        rc_priv,
        voter_id="robot-c",
        target_pubkey=ra_pub,
        reason="EQUIVOCATION",
        evidence_sha256=sha256_hex("ev-1"),
    )
    dec1 = node_b.ingest_quarantine_votes([vote_c_on_a], target_pubkey=ra_pub)
    assert dec1.quarantined is False

    # Revoke both robot-a (observed tip) and robot-c (persisted vote) and restart honest robot-b
    roster_v2, _, _, _, _ = _make_mesh_roster(threshold=2, version=2, revoked=(ra_pub, rc_pub))
    restarted_b = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(work_b),
        privkey=rb_priv,
        fleet_roster=roster_v2,
        operator_pubkey=op_pub,
    )
    # Revoked vote_c_on_a must NOT count toward active quorum after restart even if B votes too!
    vote_b_on_a = create_quarantine_vote(
        rb_priv,
        voter_id="robot-b",
        target_pubkey=ra_pub,
        reason="EQUIVOCATION",
        evidence_sha256=sha256_hex("ev-1"),
    )
    dec2 = restarted_b.ingest_quarantine_votes([vote_b_on_a], target_pubkey=ra_pub)
    assert dec2.quarantined is False and rc_pub not in dec2.approving_pubkeys

    # New gossip from revoked robot-a is still rejected live
    with pytest.raises(ValueError, match="unauthorized or revoked"):
        restarted_b.witness_peer_tip(
            create_tip_gossip(ra_priv, robot_id="robot-a", step_index=1, rolling_hash=sha256_hex("tip-a-1"))
        )

    # Forged signature inside persisted observed_tips.jsonl STILL fails closed on startup
    import json
    from pathlib import Path

    tips_file = Path(restarted_b.observed_tips_path)
    forged_line = json.loads(tips_file.read_text(encoding="utf-8").splitlines()[0])
    s = forged_line["sig"]
    forged_line["sig"] = s[:-1] + ("0" if s[-1] != "0" else "1")
    tips_file.write_text(json.dumps(forged_line) + "\n", encoding="utf-8")
    with pytest.raises(PreExecutionGateError, match="Invalid persisted TipGossip"):
        RobotNodeSupervisor(
            robot_id="robot-b",
            work_dir=str(work_b),
            privkey=rb_priv,
            fleet_roster=roster_v2,
            operator_pubkey=op_pub,
        )


def test_finding2_ologn_inconsistent_history_proof_and_anti_framing():
    from veritas_lite.stream import (
        ERR_EQUIVOCATION_INCONSISTENT_HISTORY,
        MAX_CONSISTENCY_PROOF_LEN,
        VeritasStream,
        detect_equivocation,
        verify_equivocation_proof,
    )

    sk = bytes.fromhex("35" * 32)
    s_honest = VeritasStream("ologn-stream", privkey=sk, checkpoint_interval=500)
    for i in range(64):
        s_honest.append(f"chunk-{i}".encode("utf-8"))
    cp_early = s_honest.checkpoint(is_eos=False)  # tree_size=64

    s_fork = VeritasStream("ologn-stream", privkey=sk, checkpoint_interval=500)
    for i in range(150):
        payload = b"FORKED-0" if i == 0 else f"chunk-{i}".encode("utf-8")
        s_fork.append(payload)
    cp_late = s_fork.close()  # tree_size=150

    proof = detect_equivocation(cp_early, cp_late, stream_b=s_fork.to_dict())
    assert proof is not None and proof["violation"] == ERR_EQUIVOCATION_INCONSISTENT_HISTORY
    assert "second_leaf_hashes" not in proof
    assert len(proof["consistency_proof"]) <= 16
    assert verify_equivocation_proof(proof) == (True, [])

    # Forged actual_prefix_root -> REJECTED
    bad_pref = copy.deepcopy(proof)
    bad_pref["actual_prefix_root"] = ("a" if bad_pref["actual_prefix_root"][0] != "a" else "b") + bad_pref["actual_prefix_root"][1:]
    assert verify_equivocation_proof(bad_pref)[0] is False

    # Forged consistency_proof -> REJECTED
    bad_cp = copy.deepcopy(proof)
    h0 = bad_cp["consistency_proof"][0]
    bad_cp["consistency_proof"][0] = ("c" if h0[0] != "c" else "d") + h0[1:]
    assert verify_equivocation_proof(bad_cp)[0] is False

    # Oversized consistency_proof DoS guard -> REJECTED
    huge_cp = copy.deepcopy(proof)
    huge_cp["consistency_proof"] = ["aa" * 32] * (MAX_CONSISTENCY_PROOF_LEN + 1)
    assert verify_equivocation_proof(huge_cp)[0] is False

    # Consistent prefix (actual_prefix_root == first.tree_root) -> REJECTED
    same_pref = copy.deepcopy(proof)
    same_pref["actual_prefix_root"] = cp_early["tree_root"]
    assert verify_equivocation_proof(same_pref)[0] is False


def test_finding3_v2_attestations_bind_bip340_against_pqc_stripping():
    _require_pqc_or_skip()
    from veritas_lite.pqc_core import sign_challenge_evidence_v2
    from veritas_lite.veritas_ai_bundle import compute_bundle_digest

    author_sk = bytes.fromhex("36" * 32)
    other1_sk = bytes.fromhex("37" * 32)
    other2_sk = bytes.fromhex("38" * 32)
    author_pqc = bytes.fromhex(generate_pqc_keypair()["pqc_privkey_hex"])
    other1_pqc = bytes.fromhex(generate_pqc_keypair()["pqc_privkey_hex"])
    other2_pqc = bytes.fromhex(generate_pqc_keypair()["pqc_privkey_hex"])

    base = build_ai_bundle(
        content_bytes=b"v2-attestation-strip-test\n",
        created_at="2026-12-07T11:30:00Z",
        ai_claim="anti-strip parity",
        sign_privkey=author_sk,
        sign_pqc_privkey=author_pqc,
    )
    base["content_utf8"] = "v2-attestation-strip-test\n"
    bd = compute_bundle_digest(base)

    ev_oracle = sign_settlement_evidence_v2(
        "SETTLED_BY_ORACLE",
        bundle_digest=bd,
        mechanism="level0_bonded_oracle",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[other1_sk],
        pqc_signer_privkeys=[other1_pqc],
    )
    ev_cons = sign_settlement_evidence_v2(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=bd,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="cc" * 32,
        signer_privkeys=[other1_sk, other2_sk],
        pqc_signer_privkeys=[other1_pqc, other2_pqc],
        window_blocks=144,
    )
    ev_chal = sign_challenge_evidence_v2(
        other1_sk,
        other1_pqc,
        bundle_digest=bd,
        challenge_txid="dd" * 32,
    )

    for state, ev in (
        ("SETTLED_BY_ORACLE", ev_oracle),
        ("SETTLED_BY_CONSENSUS", ev_cons),
        ("CHALLENGED", ev_chal),
    ):
        stripped = {
            k: v
            for k, v in ev.items()
            if k
            not in {
                "attestation_scheme",
                "pqc_alg",
                "verifier_pqc_pubkeys",
                "verifier_pqc_sigs",
                "quorum_pqc_pubkeys",
                "quorum_pqc_sigs",
                "challenger_pqc_pubkey",
                "challenger_pqc_sig",
                "claimant_pqc_pubkey",
            }
        }
        b = copy.deepcopy(base)
        b["epistemic_mass"]["m_verifiability"] = {
            "state": state,
            "notice": "stripped v2 -> v1 downgrade attempt",
            **stripped,
        }
        # Must fail even when require_pqc=False because BIP-340 was bound to msg_v2!
        errs, _ = verify_bundle_dict(b, require_pqc=False)
        assert errs and any("INVALID" in e for e in errs), (state, errs)
        ok_chk, reason_chk = check_document(b, require_pqc=False)
        assert ok_chk is False and reason_chk == "SIGNATURE", (state, ok_chk, reason_chk)


def test_finding4_witness_peer_tip_immediate_quorum_isolation(tmp_path):
    from veritas_lite.extensions.robot_mesh import RobotNodeSupervisor, create_quarantine_vote, create_tip_gossip
    from veritas_lite.veritas_iteration_loop import sha256_hex

    # (a) threshold=1 isolates immediately inside witness_peer_tip
    roster1, op_priv, ra_priv, rb_priv, _ = _make_mesh_roster(threshold=1, version=1)
    op_pub = xonly_pubkey_from_privkey(op_priv).hex()
    ra_pub = xonly_pubkey_from_privkey(ra_priv).hex()
    node_b1 = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(tmp_path / "imm_1"),
        privkey=rb_priv,
        fleet_roster=roster1,
        operator_pubkey=op_pub,
    )
    t1 = create_tip_gossip(ra_priv, robot_id="robot-a", step_index=1, rolling_hash=sha256_hex("b1"))
    t2 = create_tip_gossip(ra_priv, robot_id="robot-a", step_index=1, rolling_hash=sha256_hex("b2"))
    assert node_b1.witness_peer_tip(t1)[0] is not None
    _, proof1, vote1 = node_b1.witness_peer_tip(t2)
    assert proof1 is not None and vote1 is not None
    assert ra_pub in node_b1.isolated_peers
    with pytest.raises(ValueError, match="quarantined/isolated"):
        node_b1.witness_peer_tip(
            create_tip_gossip(ra_priv, robot_id="robot-a", step_index=2, rolling_hash=sha256_hex("b3"))
        )

    # (b) threshold=2: if peer C already voted on A, B's own detection triggers isolation immediately
    roster2, _, _, _, rc_priv = _make_mesh_roster(threshold=2, version=1)
    node_b2 = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(tmp_path / "imm_2"),
        privkey=rb_priv,
        fleet_roster=roster2,
        operator_pubkey=op_pub,
    )
    assert node_b2.witness_peer_tip(t1)[0] is not None
    t2_proof_hash = sha256_hex("equivocation-trigger")
    vote_c = create_quarantine_vote(
        rc_priv,
        voter_id="robot-c",
        target_pubkey=ra_pub,
        reason="EQUIVOCATION",
        evidence_sha256=t2_proof_hash,
    )
    assert node_b2.ingest_quarantine_votes([vote_c], target_pubkey=ra_pub).quarantined is False
    assert ra_pub not in node_b2.isolated_peers
    _, proof2, vote2 = node_b2.witness_peer_tip(t2)
    assert proof2 is not None and vote2 is not None
    assert ra_pub in node_b2.isolated_peers


def test_finding5_low_api_consistency_polish(tmp_path):
    _require_pqc_or_skip()
    from veritas_lite.agent_gate import VeritasToolGate
    from veritas_lite.veritas_ai_bundle import (
        BUNDLE_SIG_SCHEME_V2,
        build_epistemic_mass_section,
        compute_bundle_digest,
    )

    author_sk = bytes.fromhex("39" * 32)
    other_sk = bytes.fromhex("3a" * 32)
    author_pqc_sk = bytes.fromhex(generate_pqc_keypair()["pqc_privkey_hex"])
    author_pqc_pk = author_pqc_sk[32:].hex()

    # 5a: standalone build_epistemic_mass_section(..., claimant_pqc_pubkeys=[...]) demotes PQC self-cert
    tmp_b = build_ai_bundle(
        content_bytes=b"finding5a\n",
        ai_claim="standalone claimant_pqc_pubkeys check",
        sign_privkey=author_sk,
        sign_pqc_privkey=author_pqc_sk,
    )
    bd = compute_bundle_digest(tmp_b)
    ev_self_pqc = sign_settlement_evidence_v2(
        "SETTLED_BY_ORACLE",
        bundle_digest=bd,
        mechanism="level0_bonded_oracle",
        evidence_ref="ee" * 32,
        resolution_hash="ff" * 32,
        signer_privkeys=[other_sk],
        pqc_signer_privkeys=[author_pqc_sk],
    )
    em = build_epistemic_mass_section(
        seal=tmp_b["seal"],
        l1=tmp_b["l1"],
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=ev_self_pqc,
        claimant_pubkey=xonly_pubkey_from_privkey(author_sk).hex(),
        bundle_digest=bd,
        content_sha256=tmp_b["content_sha256"],
        claimant_pqc_pubkeys=[author_pqc_pk],
    )
    assert em["m_verifiability"]["state"] == "UNVERIFIED"

    # 5b: VeritasToolGate.export_bundle(..., sign_pqc_privkey=...) produces verifiable v2 bundle
    chain_path = tmp_path / "gate_chain.jsonl"
    out_bundle = tmp_path / "gate_v2_bundle.json"
    gate = VeritasToolGate(str(chain_path), privkey=author_sk)
    gate.call_tool(
        "echo_tool",
        lambda x: {"ok": x},
        "hi",
        hypothesis="Tool call succeeds deterministically",
        falsifier="Output ok != hi",
    )
    exported = gate.export_bundle(str(out_bundle), sign_pqc_privkey=author_pqc_sk)
    assert exported["signatures"]["scheme"] == BUNDLE_SIG_SCHEME_V2
    errs, _ = verify_bundle_dict(
        exported,
        content_path=str(chain_path),
        require_signature=True,
        require_envelope_signature=True,
        require_canonical_mass=True,
        require_pqc=True,
    )
    assert errs == []
    exported_chk = dict(exported)
    exported_chk["content_utf8"] = chain_path.read_text(encoding="utf-8")
    assert check_document(exported_chk, require_pqc=True) == (True, None)

    # 5c: bad identity.pqc_alg / pqc_pubkey in veritas_check._mass maps to SIGNATURE (parity with _signature)
    bad_alg = copy.deepcopy(exported_chk)
    bad_alg["identity"]["pqc_alg"] = "ML-DSA-44"
    assert check_document(bad_alg, require_pqc=False) == (False, "SIGNATURE")

    bad_pk = copy.deepcopy(exported_chk)
    bad_pk["identity"]["pqc_pubkey"] = "Z" * 64
    assert check_document(bad_pk, require_pqc=False) == (False, "SIGNATURE")







