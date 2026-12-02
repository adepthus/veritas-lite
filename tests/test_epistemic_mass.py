# -*- coding: utf-8 -*-
"""Tests for orthogonal two-component Epistemic Mass, Anti-Self-Certification, and OP_RETURN."""
from __future__ import annotations

import pytest

from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.veritas_engine import (
    OPRETURN_HARD_LIMIT,
    UNVERIFIED_CONTENT_NOTICE,
    VerifiabilityState,
    build_op_return_script,
    compute_epistemic_mass,
    sign_settlement_evidence,
    validate_verifiability_evidence,
)
from veritas_lite.veritas_ai_verify import validate_epistemic_mass_section, validate_op_return_hex

CLAIMANT_PRIV = bytes.fromhex("11" * 32)
VERIFIER_A_PRIV = bytes.fromhex("22" * 32)
VERIFIER_B_PRIV = bytes.fromhex("33" * 32)
CLAIMANT = xonly_pubkey_from_privkey(CLAIMANT_PRIV).hex()
VERIFIER_A = xonly_pubkey_from_privkey(VERIFIER_A_PRIV).hex()
VERIFIER_B = xonly_pubkey_from_privkey(VERIFIER_B_PRIV).hex()
CONTENT_SHA = "cc" * 32
REF_HASH = "aa" * 32
RES_HASH = "bb" * 32


def test_pow_and_bond_never_promote_verifiability():
    em = compute_epistemic_mass(
        confirmations_btc=500_000,
        fee_sats=1_000_000,
        fidelity_bond_sats=100_000_000,
    )
    assert em.m_irreversibility > 10.0
    assert em.m_verifiability == VerifiabilityState.UNVERIFIED.value
    assert em.warning_unverified is True
    assert UNVERIFIED_CONTENT_NOTICE in em.to_dict()["m_verifiability"]["notice"]


def test_anti_self_certification_blocks_oracle_and_consensus_and_challenge():
    oracle_ev = {
        "mechanism": "level0_bonded_oracle",
        "evidence_ref": REF_HASH,
        "resolution_hash": RES_HASH,
        "verifier_pubkeys": [CLAIMANT],
    }
    errs = validate_verifiability_evidence("SETTLED_BY_ORACLE", oracle_ev, claimant_pubkey=CLAIMANT)
    assert any("Anti-Self-Certification" in e for e in errs)

    em = compute_epistemic_mass(
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=oracle_ev,
        claimant_pubkey=CLAIMANT,
    )
    assert em.m_verifiability == "UNVERIFIED"

    consensus_ev = {
        "mechanism": "voice_power_kuhnian_window",
        "evidence_ref": REF_HASH,
        "window_blocks": 200,
        "quorum_pubkeys": [CLAIMANT],
    }
    c_errs = validate_verifiability_evidence("SETTLED_BY_CONSENSUS", consensus_ev, claimant_pubkey=CLAIMANT)
    assert any("Anti-Self-Certification" in e for e in c_errs)

    chal_ev = {
        "challenge_txid": REF_HASH,
        "challenger_pubkey": CLAIMANT,
        "challenge_bond_sats": 1000,
    }
    ch_errs = validate_verifiability_evidence("CHALLENGED", chal_ev, claimant_pubkey=CLAIMANT)
    assert any("Anti-Self-Certification" in e for e in ch_errs)


def test_independent_verifiers_can_settle_oracle_and_consensus():
    # Unsigned verifier_pubkeys MUST fail closed (v1.1.0 BIP-340 enforcement)
    unsigned_ev = {
        "mechanism": "multiparty_witness_quorum",
        "evidence_ref": REF_HASH,
        "resolution_hash": RES_HASH,
        "verifier_pubkeys": [VERIFIER_A, VERIFIER_B],
    }
    unsigned_em = compute_epistemic_mass(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=unsigned_ev,
        claimant_pubkey=CLAIMANT,
        content_sha256=CONTENT_SHA,
    )
    assert unsigned_em.m_verifiability == "UNVERIFIED"

    # Real independent BIP-340 Schnorr attestations settle cleanly
    oracle_ev = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        content_sha256=CONTENT_SHA,
        mechanism="multiparty_witness_quorum",
        evidence_ref=REF_HASH,
        resolution_hash=RES_HASH,
        signer_privkeys=[VERIFIER_A_PRIV, VERIFIER_B_PRIV],
    )
    em = compute_epistemic_mass(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=oracle_ev,
        claimant_pubkey=CLAIMANT,
        content_sha256=CONTENT_SHA,
    )
    assert em.m_verifiability == "SETTLED_BY_ORACLE"
    assert em.warning_unverified is False
    assert "EXTERNAL TRUST" in em.to_dict()["m_verifiability"]["trust_boundary"]


def test_scalar_epistemic_mass_fails_closed():
    errs, _ = validate_epistemic_mass_section(0.95)
    assert errs and "scalar" in errs[0].lower()


def test_forbidden_pow_derivation_rejected():
    ev = {
        "mechanism": "proof_of_work",
        "evidence_ref": "confirmations:100",
        "resolution_hash": RES_HASH,
        "verifier_pubkeys": [VERIFIER_A],
    }
    errs = validate_verifiability_evidence("SETTLED_BY_ORACLE", ev, claimant_pubkey=CLAIMANT)
    assert any("PoW" in e for e in errs)


def test_canonical_op_return_boundaries():
    s75 = build_op_return_script(b"a" * 75)
    assert len(s75) == 77 and s75[0] == 0x6A and s75[1] == 75
    assert not validate_op_return_hex(s75.hex())

    s76 = build_op_return_script(b"b" * 76)
    assert len(s76) == 79 and s76[0] == 0x6A and s76[1] == 0x4C and s76[2] == 76
    assert not validate_op_return_hex(s76.hex())

    s80 = build_op_return_script(b"c" * OPRETURN_HARD_LIMIT)
    assert len(s80) == 83 and s80[1] == 0x4C and s80[2] == 80
    assert not validate_op_return_hex(s80.hex())

    with pytest.raises(ValueError):
        build_op_return_script(b"d" * 81)
