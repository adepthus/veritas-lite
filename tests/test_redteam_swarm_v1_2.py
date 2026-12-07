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
        xtb_txid="34" * 32,
        op_return_payload=b"dual-rail-iter4",
    )
    assert validate_dual_rail_final_l1(l1)[0] == []
    for bad_fee in (True, 1.5, "100", "not-an-int"):
        mut_btc = copy.deepcopy(l1)
        mut_btc["btc_notary"]["fee_sats"] = bad_fee
        assert validate_dual_rail_final_l1(mut_btc)[0], f"Accepted btc fee_sats={bad_fee!r}"

        mut_xtb = copy.deepcopy(l1)
        mut_xtb["xtb_protect"]["fee_sats"] = bad_fee
        assert validate_dual_rail_final_l1(mut_xtb)[0], f"Accepted xtb fee_sats={bad_fee!r}"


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




