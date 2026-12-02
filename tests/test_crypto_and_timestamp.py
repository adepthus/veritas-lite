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
    l1 = build_dual_rail_final_l1(
        btc_txid="1" * 64,
        xtb_txid="2" * 64,
        op_return_payload=b"VERITAS:TEST",
    )
    errs, notes = validate_dual_rail_final_l1(l1)
    assert not errs and notes
