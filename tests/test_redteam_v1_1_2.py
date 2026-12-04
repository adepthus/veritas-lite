# -*- coding: utf-8 -*-
"""Red-team regression suite for veritas-lite v1.1.2 deep-audit security fixes."""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import math
from pathlib import Path

import pytest

from veritas_lite.audit_trail import VeritasAuditTrail
from veritas_lite.cli import main as cli_main
from veritas_lite.crypto_core import sign_schnorr, verify_schnorr, xonly_pubkey_from_privkey
from veritas_lite.timestamp_engine import (
    build_epoch_batch,
    extract_rfc3161_sha256,
    verify_epoch_batch,
)
from veritas_lite.veritas_ai_bundle import (
    build_ai_bundle,
    canonical_bundle_signing_bytes,
    compute_bundle_digest,
    write_ai_bundle,
)
from veritas_lite.veritas_ai_verify import (
    main as verify_main,
    validate_epistemic_mass_section,
    verify_bundle_dict,
)
from veritas_lite.veritas_check import check_document, check_file
from veritas_lite.veritas_iteration_loop import (
    IterationStep,
    advance,
    append_step_jsonl,
    sha256_hex,
    verify_chain,
    verify_chain_jsonl,
)
from veritas_lite.veritas_manifest import (
    build_manifest,
    compare_manifests,
    load_manifest,
    write_manifest,
)

OP_PRIV = bytes.fromhex("11" * 32)
OP_PUB = xonly_pubkey_from_privkey(OP_PRIV).hex()
A_PRIV = bytes.fromhex("22" * 32)
A_PUB = xonly_pubkey_from_privkey(A_PRIV).hex()
B_PRIV = bytes.fromhex("33" * 32)
B_PUB = xonly_pubkey_from_privkey(B_PRIV).hex()
C_PRIV = bytes.fromhex("44" * 32)
C_PUB = xonly_pubkey_from_privkey(C_PRIV).hex()


def test_p0_expected_pubkey_fails_closed_on_unsigned_flight_chain(tmp_path):
    """Passing expected_pubkey MUST reject unsigned steps even when require_signatures=False."""
    step = advance(
        [],
        hypothesis="Unsigned step",
        falsifier="Must fail expected_pubkey pinning",
        input_sha256=sha256_hex("in"),
        procedure_sha256=sha256_hex("proc"),
        output_sha256=sha256_hex("out"),
        privkey=None,
    )
    assert verify_chain([step], require_signatures=False) is True
    assert verify_chain([step], require_signatures=False, expected_pubkey=A_PUB) is False

    chain_file = tmp_path / "unsigned.jsonl"
    append_step_jsonl(
        str(chain_file),
        hypothesis="Unsigned persisted step",
        falsifier="Must fail expected_pubkey on disk",
        input_sha256=sha256_hex("in"),
        procedure_sha256=sha256_hex("proc"),
        output_sha256=sha256_hex("out"),
        privkey=None,
    )
    ok, _cnt, _msg = verify_chain_jsonl(str(chain_file), require_signatures=False, expected_pubkey=A_PUB)
    assert ok is False


def test_p0_expected_pubkey_fails_closed_on_unsigned_audit_trail(tmp_path):
    """Passing expected_pubkey MUST reject unsigned audit entries even when require_signatures=False."""
    log = tmp_path / "audit.jsonl"
    VeritasAuditTrail.append_onchain_record(
        txid="a" * 64,
        seal_id="blake2b_" + "1" * 64,
        identity_signer=None,
        log_path=str(log),
    )
    res_unsigned = VeritasAuditTrail.verify_audit_chain(str(log), require_signatures=False)
    assert res_unsigned.is_valid is True

    res_pinned = VeritasAuditTrail.verify_audit_chain(
        str(log),
        require_signatures=False,
        expected_pubkey=A_PUB,
    )
    assert res_pinned.is_valid is False


def test_iteration_step_rejects_non_string_signature_fields():
    step = advance(
        [],
        hypothesis="h",
        falsifier="f",
        input_sha256=sha256_hex("i"),
        procedure_sha256=sha256_hex("p"),
        output_sha256=sha256_hex("o"),
        privkey=A_PRIV,
    )
    rec = step.to_record()
    rec["signer_pubkey"] = 12345
    with pytest.raises(ValueError, match="signer_pubkey"):
        IterationStep.from_record(rec)

    rec2 = step.to_record()
    rec2["schnorr_signature"] = ["not-a-string"]
    with pytest.raises(ValueError, match="schnorr_signature"):
        IterationStep.from_record(rec2)


def test_canonical_bundle_signing_bytes_rejects_nan_and_infinity(tmp_path):
    sample = tmp_path / "data.bin"
    sample.write_bytes(b"hello")
    bundle = build_ai_bundle(content_path=str(sample), ai_claim="ok", sign_privkey=A_PRIV)
    bundle["seal"]["nan_val"] = float("nan")
    with pytest.raises(ValueError):
        canonical_bundle_signing_bytes(bundle)


def test_nan_inf_and_string_score_rejected_everywhere(tmp_path):
    sample = tmp_path / "data.bin"
    sample.write_bytes(b"hello")
    bundle = build_ai_bundle(content_path=str(sample), ai_claim="ok", sign_privkey=A_PRIV)

    for bad_score in (float("nan"), float("inf"), float("-inf"), "NaN", "0.0"):
        tampered_unknown = copy.deepcopy(bundle)
        tampered_unknown["epistemic_mass"]["m_irreversibility"]["params_version"] = "unknown_v99"
        tampered_unknown["epistemic_mass"]["m_irreversibility"]["score"] = bad_score
        errs, _notes = validate_epistemic_mass_section(tampered_unknown["epistemic_mass"])
        assert errs

        tampered_v1 = copy.deepcopy(bundle)
        tampered_v1["epistemic_mass"]["m_irreversibility"]["score"] = bad_score
        errs_v1, _ = validate_epistemic_mass_section(tampered_v1["epistemic_mass"])
        assert errs_v1
        ok, reason = check_document(tampered_v1)
        assert ok is False and reason == "SCHEMA"


def test_seal_hash_a_mismatch_rejected(tmp_path):
    sample = tmp_path / "data.bin"
    sample.write_bytes(b"hello")
    bundle = build_ai_bundle(content_path=str(sample), ai_claim="ok", sign_privkey=A_PRIV)
    bundle["seal"]["hash_a"] = "f" * 64
    errs, _notes = verify_bundle_dict(bundle, require_signature=False)
    assert any("seal.hash_a mismatch" in e for e in errs)


def test_strict_json_rejects_nan_and_duplicate_keys_in_loaders(tmp_path):
    dup_json = '{"schema": "veritas_ai_bundle_v1", "content_sha256": "' + ("a" * 64) + '", "content_sha256": "' + ("b" * 64) + '"}'
    dup_path = tmp_path / "dup.json"
    dup_path.write_text(dup_json, encoding="utf-8")

    ok, reason = check_file(str(dup_path))
    assert ok is False and reason == "SCHEMA"
    assert verify_main([str(dup_path)]) == 1
    with pytest.raises(ValueError, match="(?i)duplicate JSON key"):
        load_manifest(str(dup_path))

    nan_path = tmp_path / "nan.json"
    nan_path.write_text('{"score": NaN}', encoding="utf-8")
    ok2, reason2 = check_file(str(nan_path))
    assert ok2 is False and reason2 == "SCHEMA"
    assert verify_main([str(nan_path)]) == 1
    with pytest.raises(ValueError, match="(?i)non-standard JSON constant"):
        load_manifest(str(nan_path))


def test_veritas_check_rejects_non_object_identity(tmp_path):
    sample = tmp_path / "data.bin"
    sample.write_bytes(b"hello")
    bundle = build_ai_bundle(content_path=str(sample), ai_claim="ok", sign_privkey=A_PRIV)
    bundle["identity"] = "not-a-dict"
    ok, reason = check_document(bundle)
    assert ok is False and reason == "SCHEMA"


def test_manifest_file_count_and_windows_paths_hardening(tmp_path):
    d = tmp_path / "tree"
    d.mkdir()
    (d / "a.txt").write_text("alpha", encoding="utf-8")
    manifest = build_manifest(str(d))

    tampered_count = copy.deepcopy(manifest)
    tampered_count["file_count"] = 999
    diffs = compare_manifests(tampered_count, manifest)
    assert diffs and any("file_count mismatch" in x for x in diffs)

    for bad_path in ("sub\\evil.txt", "C:drive_rel.txt", "d:foo/bar"):
        m_path = tmp_path / "bad_manifest.json"
        bad = copy.deepcopy(manifest)
        bad["files"] = [{"path": bad_path, "sha256": "a" * 64, "bytes": 1}]
        m_path.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(ValueError):
            load_manifest(str(m_path))


def _der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        lenc = bytes([n])
    else:
        lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
        lenc = bytes([0x80 | len(lb)]) + lb
    return bytes([tag]) + lenc + body


def test_rfc3161_rejects_empty_signer_infos_and_epoch_proof_depth_bound():
    oid_signed_data = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02])
    oid_tst_info = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x10, 0x01, 0x04])
    oid_sha256 = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
    digest = hashlib.sha256(b"payload").digest()

    msg_imprint = _der_tlv(
        0x30,
        _der_tlv(0x30, _der_tlv(0x06, oid_sha256) + _der_tlv(0x05, b""))
        + _der_tlv(0x04, digest),
    )
    tst_info = _der_tlv(
        0x30,
        _der_tlv(0x02, b"\x01")
        + _der_tlv(0x06, b"\x2A\x03")
        + msg_imprint
        + _der_tlv(0x02, b"\x01")
        + _der_tlv(0x18, b"20261204000000Z"),
    )
    eci = _der_tlv(0x30, _der_tlv(0x06, oid_tst_info) + _der_tlv(0xA0, _der_tlv(0x04, tst_info)))
    sd_empty_signers = _der_tlv(
        0x30,
        _der_tlv(0x02, b"\x03") + _der_tlv(0x31, b"") + eci + _der_tlv(0x31, b""),
    )
    ci_empty = _der_tlv(0x30, _der_tlv(0x06, oid_signed_data) + _der_tlv(0xA0, sd_empty_signers))
    assert extract_rfc3161_sha256(ci_empty) is None

    sd_with_signer = _der_tlv(
        0x30,
        _der_tlv(0x02, b"\x03")
        + _der_tlv(0x31, b"")
        + eci
        + _der_tlv(0x31, _der_tlv(0x30, b"\x02\x01\x01")),
    )
    ci_valid = _der_tlv(0x30, _der_tlv(0x06, oid_signed_data) + _der_tlv(0xA0, sd_with_signer))
    assert extract_rfc3161_sha256(ci_valid) == digest.hex()

    batch = build_epoch_batch(leaf_digests=[digest.hex()])
    batch["leaves"][0]["proof"] = [{"side": "right", "sibling_sha256": "00" * 32}] * 65
    ok, errs = verify_epoch_batch(batch)
    assert ok is False and any("maximum depth 64" in e for e in errs)


def test_crypto_core_rejects_invalid_33_byte_pubkey_prefix():
    msg = b"veritas-prefix-test"
    sig = sign_schnorr(A_PRIV, msg)
    xonly = bytes.fromhex(A_PUB)
    assert verify_schnorr(xonly, msg, sig) is True
    assert verify_schnorr(b"\x02" + xonly, msg, sig) is True
    assert verify_schnorr(b"\x03" + xonly, msg, sig) is True
    assert verify_schnorr(b"\x04" + xonly, msg, sig) is False
    assert verify_schnorr(b"\x00" + xonly, msg, sig) is False


def test_cli_op_return_explicit_encoding_and_atomic_keygen(tmp_path, capsys):
    rc_utf8 = cli_main(["op-return", "--utf8", "CAFE"])
    assert rc_utf8 == 0
    out_utf8 = capsys.readouterr().out.strip()
    assert out_utf8 == "6a04" + b"CAFE".hex()

    rc_hex = cli_main(["op-return", "--hex", "CAFE"])
    assert rc_hex == 0
    out_hex = capsys.readouterr().out.strip()
    assert out_hex == "6a02cafe"

    rc_conflict = cli_main(["op-return", "--utf8", "--epoch-root", "ab" * 32])
    assert rc_conflict == 2
    capsys.readouterr()

    key_out = tmp_path / "keys" / "signer.json"
    rc_kg = cli_main(["keygen", "--out", str(key_out)])
    assert rc_kg == 0
    assert key_out.is_file()
    leftovers = [p for p in key_out.parent.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []


def test_robot_mesh_hardening_persistence_target_binding_and_anchor_verify(tmp_path):
    from veritas_lite.extensions.robot_mesh import (
        RobotNodeSupervisor,
        anchor_fleet_epoch_merkle,
        attach_equivocation_challenge,
        build_and_sign_roster,
        create_quarantine_vote,
        create_tip_gossip,
        export_mission_bundle,
    )

    roster = build_and_sign_roster(
        fleet_id="fleet-v112",
        operator_signer=OP_PRIV,
        members=[
            {"robot_id": "robot-a", "pubkey": A_PUB, "role": "actuator"},
            {"robot_id": "robot-b", "pubkey": B_PUB, "role": "observer"},
            {"robot_id": "robot-c", "pubkey": C_PUB, "role": "observer"},
        ],
        quorum_threshold=2,
        version=1,
    )

    # 1. verify_and_arm accepts canonical pubkey_xonly without legacy taproot_xonly
    sw_dir = tmp_path / "sw"
    sw_dir.mkdir()
    (sw_dir / "ctrl.py").write_text("print('ok')\n", encoding="utf-8")
    m = build_manifest(str(sw_dir))
    m_path = tmp_path / "boot_manifest.json"
    write_manifest(m, str(m_path))
    boot_bundle = build_ai_bundle(
        content_path=str(m_path),
        ai_claim="Signed boot",
        sign_privkey=OP_PRIV,
    )
    # Strip legacy taproot_xonly and re-sign Layer 1 envelope to prove canonical pubkey_xonly works alone
    boot_bundle["identity"].pop("taproot_xonly", None)
    assert "pubkey_xonly" in boot_bundle["identity"]
    sig_bytes = sign_schnorr(OP_PRIV, canonical_bundle_signing_bytes(boot_bundle))
    boot_bundle["signatures"]["bundle_digest"] = compute_bundle_digest(boot_bundle)
    boot_bundle["signatures"]["schnorr_hex"] = sig_bytes.hex()
    boot_path = tmp_path / "boot_bundle.json"
    write_ai_bundle(boot_bundle, str(boot_path))

    work_a = tmp_path / "work_a"
    sup_a = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(work_a),
        privkey=A_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    assert sup_a.verify_and_arm(str(sw_dir), str(boot_path)) is True

    # Commit one step and export mission bundle -> verify mission_meta.json is sealed in manifest
    sup_a.telemetry.record_sample({"t": 1, "temp": 42})
    sup_a.commit_telemetry_epoch()
    export_a = tmp_path / "export_a"
    bundle_a = export_mission_bundle(sup_a, str(export_a))
    meta_file = export_a / "artifacts" / "mission_meta.json"
    assert meta_file.is_file()
    meta_obj = json.loads(meta_file.read_text(encoding="utf-8"))
    assert meta_obj["robot_id"] == "robot-a" and meta_obj["quarantined"] is False

    # 2. Equivocation detection survives restart
    work_b = tmp_path / "work_b"
    sup_b = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(work_b),
        privkey=B_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    tip_a1 = create_tip_gossip(A_PRIV, robot_id="robot-a", step_index=1, rolling_hash="11" * 32)
    tip_a2 = create_tip_gossip(A_PRIV, robot_id="robot-a", step_index=1, rolling_hash="22" * 32)
    rec, eq, vt = sup_b.witness_peer_tip(tip_a1)
    assert rec is not None and eq is None and vt is None

    # Restart supervisor B on same work_dir
    sup_b_restarted = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(work_b),
        privkey=B_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    rec2, eq_proof, vote_b = sup_b_restarted.witness_peer_tip(tip_a2)
    assert rec2 is None and eq_proof is not None and vote_b is not None

    # 3. Quarantine state survives restart & invalid/duplicate votes do not bloat memory
    vote_c = create_quarantine_vote(
        C_PRIV,
        voter_id="robot-c",
        target_pubkey=A_PUB,
        reason="EQUIVOCATION",
        evidence_sha256=eq_proof.digest_sha256(),
    )
    bad_vote = dataclasses.replace(vote_c, sig="00" * 64)
    decision = sup_a.ingest_quarantine_votes([bad_vote, vote_b, vote_b, vote_c], target_pubkey=A_PUB)
    assert decision.quarantined is True and sup_a.quarantined is True
    assert len(sup_a._quarantine_votes) == 2

    sup_a_restarted = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(work_a),
        privkey=A_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    assert sup_a_restarted.quarantined is True

    # 4. attach_equivocation_challenge rejects cross-robot EquivocationProof
    tip_c1 = create_tip_gossip(C_PRIV, robot_id="robot-c", step_index=1, rolling_hash="aa" * 32)
    tip_c2 = create_tip_gossip(C_PRIV, robot_id="robot-c", step_index=1, rolling_hash="bb" * 32)
    sup_b_restarted.witness_peer_tip(tip_c1)
    _, eq_proof_c, _ = sup_b_restarted.witness_peer_tip(tip_c2)
    assert eq_proof_c is not None
    with pytest.raises(ValueError, match="target_pubkey"):
        attach_equivocation_challenge(bundle_a, eq_proof_c, B_PRIV)

    # 5. anchor_fleet_epoch_merkle rejects forged/unsigned bundles
    forged_bundle = copy.deepcopy(bundle_a)
    forged_bundle["ai_claim"] = "FORGED AFTER SIGNING"
    forged_path = tmp_path / "forged_bundle.json"
    write_ai_bundle(forged_bundle, str(forged_path))
    with pytest.raises(ValueError, match="Bundle verification failed"):
        anchor_fleet_epoch_merkle(
            [str(forged_path)],
            audit_log_path=str(tmp_path / "anchor.jsonl"),
            anchor_txid="ef" * 32,
            anchor_signer_privkey=OP_PRIV,
        )
