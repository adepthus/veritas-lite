# -*- coding: utf-8 -*-
"""Tests for BIP-340 crypto_core, RFC 3161/Merkle timestamp_engine, audit_trail, and optional dual-rail."""
from __future__ import annotations

import hashlib
import pytest

from veritas_lite.audit_trail import VeritasAuditTrail
from veritas_lite.crypto_core import (
    assert_schnorr_signature,
    derive_bip86_receive,
    sign_schnorr,
    sign_schnorr_digest,
    verify_schnorr,
    verify_schnorr_digest,
    xonly_pubkey_from_privkey,
)
from veritas_lite.extensions.dual_rail import build_dual_rail_final_l1, validate_dual_rail_final_l1
from veritas_lite.timestamp_engine import (
    build_rfc3161_timestamp_req,
    merkle_sha256,
    verify_ots_file,
    verify_rfc3161_digest,
)

PRIV = bytes.fromhex("55" * 32)
PUB = xonly_pubkey_from_privkey(PRIV)


def test_schnorr_sign_verify_and_der_rejection():
    msg = b"veritas-lite-v1"
    sig = sign_schnorr(PRIV, msg)
    assert len(sig) == 64
    assert verify_schnorr(PUB, msg, sig) is True
    assert verify_schnorr(PUB, b"tampered", sig) is False

    digest = hashlib.sha256(msg).digest()
    sig_d = sign_schnorr_digest(PRIV, digest)
    assert verify_schnorr_digest(PUB, digest, sig_d) is True

    with pytest.raises(ValueError):
        assert_schnorr_signature(b"\x30\x44" + b"\x00" * 68, "der_rejected")

    bip86 = derive_bip86_receive(b"\x01" * 32)
    assert bip86["path"] == "m/86'/0'/0'/0/0"
    assert len(bip86["xonly"]) == 64 and bip86["address"].startswith("bc1p")


def test_rfc3161_and_merkle_and_fail_closed_ots(tmp_path):
    digest = hashlib.sha256(b"anchored-artifact").digest()
    tsq = build_rfc3161_timestamp_req(digest)
    ok, note = verify_rfc3161_digest(tsq, digest)
    assert ok is True and "TSA signature was not checked" in note

    ok_bad, _ = verify_rfc3161_digest(tsq, hashlib.sha256(b"other").digest())
    assert ok_bad is False

    leaf = hashlib.sha256(b"leaf").digest()
    sib = hashlib.sha256(b"sib").digest()
    expected_leaf_hash = hashlib.sha256(b"\x00" + leaf).digest()
    assert merkle_sha256(leaf, [("right", sib)]) == hashlib.sha256(b"\x01" + expected_leaf_hash + sib).digest()

    ok_ots, _ = verify_ots_file(str(tmp_path / "missing.ots"), str(tmp_path / "missing.bin"))
    assert ok_ots is False


def test_audit_trail_signed_chain_and_tamper(tmp_path):
    log = tmp_path / "audit.jsonl"
    VeritasAuditTrail.append_onchain_record(
        txid="a" * 64, seal_id="blake2b_" + "1" * 64, identity_signer=PRIV, log_path=str(log)
    )
    VeritasAuditTrail.append_onchain_record(
        txid="b" * 64, seal_id="blake2b_" + "2" * 64, identity_signer=PRIV, log_path=str(log)
    )
    res = VeritasAuditTrail.verify_audit_chain(str(log), require_signatures=True, expected_pubkey=PUB.hex())
    assert res.is_valid and res.verified_count == 2

    log.write_text(log.read_text(encoding="utf-8").replace("b" * 64, "c" * 64, 1), encoding="utf-8")
    res_bad = VeritasAuditTrail.verify_audit_chain(str(log), require_signatures=True)
    assert res_bad.is_valid is False


def test_optional_dual_rail_extension_works_when_explicitly_imported():
    from embit import ec, hashes
    from veritas_lite.extensions.dual_rail import (
        XBT_P2C_SCHEMA,
        compute_xbt_p2c_commitment,
        compute_xbt_p2c_output,
        tweak_xbt_p2c_privkey,
        tweak_xbt_p2c_privkey_from_commitment,
        verify_xbt_p2c_output,
    )
    from veritas_lite.veritas_engine import compute_epistemic_mass, verify_irreversibility_score

    # Canonical XBT dual-rail (without P2C) + legacy xtb alias compatibility
    l1 = build_dual_rail_final_l1(
        btc_txid="1" * 64,
        xbt_txid="2" * 64,
        op_return_payload=b"VERITAS:TEST",
    )
    assert "xbt_protect" in l1 and "xtb_protect" not in l1
    errs, notes = validate_dual_rail_final_l1(l1)
    assert not errs and notes and "XBT" in notes[0]

    l1_legacy = build_dual_rail_final_l1(
        btc_txid="1" * 64,
        xtb_txid="2" * 64,
        op_return_payload=b"VERITAS:TEST",
    )
    assert validate_dual_rail_final_l1(l1_legacy)[0] == []
    # Reject conflicting xbt_protect + legacy xtb_protect simultaneously
    both_conflict = {**l1, "xtb_protect": dict(l1["xbt_protect"])}
    assert validate_dual_rail_final_l1(both_conflict)[0]

    # XBT-P2C-v1 BIP-341 Taproot Silent Commitment (0 B on-chain data, odd & even internal keys)
    digest = "ab" * 32
    salt = bytes.fromhex("cd" * 32)
    for sk_hex in ("11" * 32, "22" * 32):
        sk = ec.PrivateKey(bytes.fromhex(sk_hex))
        pk_xonly = sk.get_public_key().xonly().hex()
        p2c = compute_xbt_p2c_output(
            internal_pubkey_xonly=pk_xonly,
            bundle_digest=digest,
            salt=salt,
            network="main",
        )
        assert p2c["schema"] == XBT_P2C_SCHEMA
        assert p2c["datacarrier"] == 0
        assert p2c["onchain_data_bytes"] == 0
        assert p2c["output_script_hex"].startswith("5120") and len(p2c["output_script_hex"]) == 68
        assert p2c["bech32m_address"].startswith("bc1p")
        assert p2c["psbt_in_tap_merkle_root_keytype"] == "0x18"
        assert p2c["psbt_tap_merkle_root_hex"] == compute_xbt_p2c_commitment(digest, salt=salt)

        ok, p2c_errs = verify_xbt_p2c_output(
            internal_pubkey_xonly=pk_xonly,
            bundle_digest=digest,
            output_script_hex=p2c["output_script_hex"],
            tweaked_pubkey_xonly=p2c["tweaked_pubkey_xonly"],
            bech32m_address=p2c["bech32m_address"],
            salt=salt,
            expected_commitment_hex=p2c["commitment_hex"],
        )
        assert ok is True and p2c_errs == []

        # Prove real BIP-340 key-path spendability AND GDPR-safe spendability from opaque commitment alone
        tw_sk_full = tweak_xbt_p2c_privkey(bytes.fromhex(sk_hex), bundle_digest=digest, salt=salt)
        tw_sk_opaque = tweak_xbt_p2c_privkey_from_commitment(bytes.fromhex(sk_hex), p2c["commitment_hex"])
        assert tw_sk_full == tw_sk_opaque
        tw_priv = ec.PrivateKey(tw_sk_opaque)
        assert tw_priv.get_public_key().xonly().hex() == p2c["tweaked_pubkey_xonly"]
        spend_msg = hashes.tagged_hash("TapSighash", b"silent-xbt-spend")
        sig = tw_priv.schnorr_sign(spend_msg)
        q_pub = ec.PublicKey.from_xonly(bytes.fromhex(p2c["tweaked_pubkey_xonly"]))
        assert q_pub.schnorr_verify(sig, spend_msg) is True

        # Fail closed on tampered digest / wrong salt / mutated output script
        assert verify_xbt_p2c_output(
            internal_pubkey_xonly=pk_xonly,
            bundle_digest="ef" * 32,
            output_script_hex=p2c["output_script_hex"],
            salt=salt,
        )[0] is False
        assert verify_xbt_p2c_output(
            internal_pubkey_xonly=pk_xonly,
            bundle_digest=digest,
            output_script_hex=p2c["output_script_hex"],
            salt=b"\x00" * 32,
        )[0] is False

    # Embedded P2C inside validate_dual_rail_final_l1 (valid + tampered fails closed)
    p2c_rec = compute_xbt_p2c_output(
        internal_pubkey_xonly=PUB.hex(),
        bundle_digest=digest,
        salt=salt,
    )
    p2c_rec["salt_hex"] = salt.hex()
    l1_p2c = build_dual_rail_final_l1(
        btc_txid="1" * 64,
        xbt_txid="2" * 64,
        op_return_payload=b"VERITAS:FINAL",
        xbt_p2c=p2c_rec,
    )
    ok_errs, ok_notes = validate_dual_rail_final_l1(l1_p2c)
    assert ok_errs == [] and any("XBT-P2C-v1" in n for n in ok_notes)

    bad_l1 = build_dual_rail_final_l1(
        btc_txid="1" * 64,
        xbt_txid="2" * 64,
        op_return_payload=b"VERITAS:FINAL",
        xbt_p2c={**p2c_rec, "bundle_digest": "ff" * 32},
    )
    assert validate_dual_rail_final_l1(bad_l1)[0]

    # Epistemic mass parity: confirmations_xbt canonical, confirmations_xtb legacy alias, conflict rejected, dM_v/dM_i = 0
    em_xbt = compute_epistemic_mass(confirmations_btc=6, confirmations_xbt=10, dual_rail_final=True)
    em_xtb = compute_epistemic_mass(confirmations_btc=6, confirmations_xtb=10, dual_rail_final=True)
    assert em_xbt.m_irreversibility == em_xtb.m_irreversibility
    assert em_xbt.m_verifiability == "UNVERIFIED"
    irrev = em_xbt.to_dict()["m_irreversibility"]
    assert irrev["confirmations_xbt"] == 10
    assert verify_irreversibility_score(irrev) == []
    assert verify_irreversibility_score({**irrev, "confirmations_xtb": 99}) != []
