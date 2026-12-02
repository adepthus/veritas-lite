# -*- coding: utf-8 -*-
"""Adversarial test suite for Veritas Robot Mesh (`veritas_lite.extensions.robot_mesh`).

Covers:
  1. Phase 0 regressions (audit_trail signature verification on append, non-empty
     signatures dict with empty schnorr_hex fail-closed, append_step_jsonl default
     require_signatures=bool(privkey)).
  2. Secure Arming Gate (1-byte tamper in robot weights/maps blocks verify_and_arm,
     triggers Layer 0 on_safe_stop, and blocks VeritasToolGate execution; non-operator
     boot bundle signer and revoked robot key are rejected).
  3. 3-Node Offline Mesh (Robot A, B, C): VeritasToolGate + TelemetryMerkleBatcher
     (RFC 6962 inclusion proof verified with merkle_sha256) + TipGossip +
     PeerWitnessReceipt + Anti-Self-Witnessing (A -> A rejected).
  4. Zero-Oracle Equivocation Fraud Proof & M-of-N Quarantine:
     compromised Robot A signs two conflicting tips for step_index=1 -> gossip detects
     conflict -> valid EquivocationProof -> B & C vote -> 2-of-3 quorum isolates A and
     triggers on_safe_stop -> attach_equivocation_challenge promotes A's bundle to
     CHALLENGED while preserving Layer 1 author signature!
  5. Full `veritas_ai_bundle_v1` & `VeritasIntegrityGate` lifecycle:
     export_mission_bundle (strictly UNVERIFIED, OK) -> attach_fleet_quorum_settlement
     (2-of-3 independent FleetRoster keys, SETTLED_BY_ORACLE, OK) ->
     anchor_fleet_epoch_merkle (37 B OP_RETURN payload / 39 B script + VeritasAuditTrail
     verify_audit_chain strict=True OK) -> unauthorized outsider key rejected for
     witnessing, quarantine voting, and quorum settlement.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import List, Tuple

import pytest

from veritas_lite.agent_gate import PreExecutionGateError
from veritas_lite.audit_trail import AuditTrailError, VeritasAuditTrail
from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.extensions.robot_mesh import (
    BIP340SoftwareSigner,
    EquivocationProof,
    HardwareSignerStub,
    RobotNodeSupervisor,
    TelemetryMerkleBatcher,
    anchor_fleet_epoch_merkle,
    attach_equivocation_challenge,
    attach_fleet_quorum_settlement,
    build_and_sign_roster,
    compute_merkle_root,
    create_peer_witness_receipt,
    create_quarantine_vote,
    create_tip_gossip,
    evaluate_quarantine,
    export_mission_bundle,
    is_authorized_member,
    merkle_inclusion_proof,
    verify_equivocation_proof,
    verify_fleet_roster,
    verify_peer_witness_receipt,
    verify_tip_gossip,
)
from veritas_lite.timestamp_engine import merkle_sha256
from veritas_lite.veritas_ai_bundle import BUNDLE_SIG_SCHEME_V1, build_ai_bundle, write_ai_bundle
from veritas_lite.veritas_ai_verify import validate_op_return_hex, verify_bundle_dict
from veritas_lite.veritas_check import check_document
from veritas_lite.veritas_integrity_gate import main as integrity_gate_main
from veritas_lite.veritas_iteration_loop import (
    IterationLoopError,
    append_step_jsonl,
    sha256_hex,
)
from veritas_lite.veritas_manifest import (
    build_manifest,
    compare_manifests,
    load_manifest,
    write_manifest,
)

# Deterministic test private keys (test-only; never used in production)
OP_PRIV = bytes.fromhex("10" * 32)
ROBOT_A_PRIV = bytes.fromhex("21" * 32)
ROBOT_B_PRIV = bytes.fromhex("22" * 32)
ROBOT_C_PRIV = bytes.fromhex("23" * 32)
OUTSIDER_PRIV = bytes.fromhex("99" * 32)

OP_PUB = xonly_pubkey_from_privkey(OP_PRIV).hex()
ROBOT_A_PUB = xonly_pubkey_from_privkey(ROBOT_A_PRIV).hex()
ROBOT_B_PUB = xonly_pubkey_from_privkey(ROBOT_B_PRIV).hex()
ROBOT_C_PUB = xonly_pubkey_from_privkey(ROBOT_C_PRIV).hex()
OUTSIDER_PUB = xonly_pubkey_from_privkey(OUTSIDER_PRIV).hex()


def _make_fleet_roster(*, threshold: int = 2, revoked: Tuple[str, ...] = ()) -> dict:
    return build_and_sign_roster(
        fleet_id="warehouse-eu-north-1",
        operator_signer=OP_PRIV,
        members=[
            {"robot_id": "robot-a", "pubkey": ROBOT_A_PUB, "role": "mobile-manipulator"},
            {"robot_id": "robot-b", "pubkey": ROBOT_B_PUB, "role": "mobile-manipulator"},
            {"robot_id": "robot-c", "pubkey": ROBOT_C_PUB, "role": "inspector"},
        ],
        quorum_threshold=threshold,
        version=1,
        revoked_pubkeys=revoked,
    )


def _make_signed_boot_release(tmp_path: Path, *, signer_priv: bytes = OP_PRIV) -> Tuple[Path, Path]:
    sw_dir = tmp_path / "robot_software"
    sw_dir.mkdir(parents=True, exist_ok=True)
    (sw_dir / "policy_weights.bin").write_bytes(b"\x01\x02\x03veritas-robot-weights-v1")
    (sw_dir / "geofence_zones.json").write_text(
        json.dumps({"no_go": [[0, 0, 10, 10]]}, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    manifest = build_manifest(str(sw_dir))
    manifest_path = tmp_path / "boot_manifest_release.json"
    write_manifest(manifest, str(manifest_path))
    bundle = build_ai_bundle(
        content_path=str(manifest_path),
        ai_claim="Operator-approved robot OTA release v1.2",
        sign_privkey=signer_priv,
    )
    bundle_path = tmp_path / "boot_bundle_release.json"
    write_ai_bundle(bundle, str(bundle_path))
    return sw_dir, bundle_path


# =============================================================================
# 1. Phase 0 Regression Checks (Audit Trail, Incomplete Signatures, SDK Defaults)
# =============================================================================

def test_phase0_regressions_audit_trail_incomplete_sigs_and_sdk_default(tmp_path: Path):
    # 1a. Forged signature in line #1 of audit_trail.jsonl MUST block append_onchain_record
    audit_path = tmp_path / "p0_audit.jsonl"
    rec1 = VeritasAuditTrail.append_onchain_record(
        txid="aa" * 32,
        seal_id="blake2b_" + "11" * 32,
        identity_signer=OP_PRIV,
        log_path=str(audit_path),
    )
    bad_rec1 = dict(rec1)
    bad_rec1["schnorr_signature"] = "00" * 64
    audit_path.write_text(json.dumps(bad_rec1) + "\n", encoding="utf-8")
    with pytest.raises(AuditTrailError, match="invalid BIP-340 Schnorr signature"):
        VeritasAuditTrail.append_onchain_record(
            txid="bb" * 32,
            seal_id="blake2b_" + "22" * 32,
            identity_signer=OP_PRIV,
            log_path=str(audit_path),
        )

    # 1b. Non-empty signatures dict with empty schnorr_hex fails closed in BOTH verifiers
    raw_content = b"phase0 check payload\n"
    bundle = build_ai_bundle(content_bytes=raw_content, ai_claim="phase0 check")
    bundle["content_utf8"] = raw_content.decode("utf-8")
    bundle["identity"] = {"taproot_xonly": OP_PUB}
    bundle["signatures"] = {
        "scheme": BUNDLE_SIG_SCHEME_V1,
        "pubkey": OP_PUB,
        "bundle_digest": "ff" * 32,
        "schnorr_hex": "",
    }
    errs, _ = verify_bundle_dict(bundle, require_signature=False)
    assert errs and any("incomplete signature metadata" in e for e in errs)
    ok_chk, reason_chk = check_document(bundle)
    assert ok_chk is False and reason_chk == "SIGNATURE"

    # 1c. append_step_jsonl(..., privkey=PRIV) defaults require_signatures to True
    chain_path = str(tmp_path / "p0_flight.jsonl")
    append_step_jsonl(
        chain_path,
        hypothesis="step 0 unsigned",
        falsifier="fails",
        input_sha256=sha256_hex("in0"),
        procedure_sha256=sha256_hex("proc0"),
        output_sha256=sha256_hex("out0"),
        privkey=None,
    )
    with pytest.raises(IterationLoopError, match="failed integrity verification"):
        append_step_jsonl(
            chain_path,
            hypothesis="step 1 signed over stripped/unsigned step 0",
            falsifier="must refuse",
            input_sha256=sha256_hex("in1"),
            procedure_sha256=sha256_hex("proc1"),
            output_sha256=sha256_hex("out1"),
            privkey=OP_PRIV,
        )


# =============================================================================
# 2. Secure Arming Gate (OTA Manifest + Operator Root + Layer 0 Safe-Stop)
# =============================================================================

def test_secure_arming_gate_blocks_1byte_tamper_rogue_signer_and_revoked_node(tmp_path: Path):
    roster = _make_fleet_roster(threshold=2)
    ok_r, errs_r = verify_fleet_roster(roster, expected_operator_pubkey=OP_PUB)
    assert ok_r is True and not errs_r

    sw_dir, boot_bundle = _make_signed_boot_release(tmp_path, signer_priv=OP_PRIV)
    safe_stops: List[Tuple[str, str]] = []

    sup = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(tmp_path / "node_a"),
        privkey=ROBOT_A_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
        on_safe_stop=lambda reason, ev: safe_stops.append((reason, ev)),
    )

    # Disarmed robot MUST NOT execute tools
    called = []
    with pytest.raises(PreExecutionGateError, match="policy_fn"):
        sup.gate.call_tool(
            "move_arm",
            lambda: called.append("executed"),
            hypothesis="Attempt action before arming",
            falsifier="Must be blocked while disarmed",
        )
    assert called == []

    # Valid OTA release arms cleanly
    assert sup.verify_and_arm(str(sw_dir), str(boot_bundle)) is True
    assert sup.armed is True and not safe_stops

    # 1-byte tamper in weights file MUST block re-arming, invoke on_safe_stop, and lock VeritasToolGate
    weights = sw_dir / "policy_weights.bin"
    raw = bytearray(weights.read_bytes())
    raw[-1] ^= 0x01
    weights.write_bytes(bytes(raw))

    with pytest.raises(PreExecutionGateError, match="BOOT_INTEGRITY_FAILED"):
        sup.verify_and_arm(str(sw_dir), str(boot_bundle))
    assert sup.armed is False
    assert any(r == "BOOT_INTEGRITY_FAILED" for r, _ in safe_stops)

    with pytest.raises(PreExecutionGateError, match="policy_fn"):
        sup.gate.call_tool(
            "move_arm",
            lambda: called.append("executed_after_tamper"),
            hypothesis="Attempt action after failed arming",
            falsifier="Must stay blocked after tamper",
        )
    assert called == []

    # Rogue OTA bundle signed by a robot (not operator) MUST be rejected
    rogue_sw, rogue_bundle = _make_signed_boot_release(tmp_path / "rogue", signer_priv=ROBOT_B_PRIV)
    with pytest.raises(PreExecutionGateError, match="BOOT_SIGNER_NOT_OPERATOR"):
        sup.verify_and_arm(str(rogue_sw), str(rogue_bundle))
    assert sup.armed is False

    # Revoked robot key in FleetRoster MUST be rejected at arming
    revoked_roster = _make_fleet_roster(threshold=2, revoked=(ROBOT_A_PUB,))
    assert is_authorized_member(revoked_roster, ROBOT_A_PUB) is False
    revoked_sup = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(tmp_path / "node_a_revoked"),
        privkey=ROBOT_A_PRIV,
        fleet_roster=revoked_roster,
        operator_pubkey=OP_PUB,
    )
    clean_sw, clean_bundle = _make_signed_boot_release(tmp_path / "clean", signer_priv=OP_PRIV)
    with pytest.raises(PreExecutionGateError, match="NODE_REVOKED_OR_UNAUTHORIZED"):
        revoked_sup.verify_and_arm(str(clean_sw), str(clean_bundle))

    # HardwareSignerStub exposes clean NotImplementedError seam
    hw = HardwareSignerStub()
    with pytest.raises(NotImplementedError):
        hw.sign_domain("veritas/test/v1", {"a": 1})


# =============================================================================
# 3. 3-Node Offline Mesh: Telemetry Merkle, TipGossip, Cross-Witnessing
# =============================================================================

def test_three_node_offline_mesh_telemetry_merkle_and_anti_self_witnessing(tmp_path: Path):
    roster = _make_fleet_roster(threshold=2)
    sw_dir, boot_bundle = _make_signed_boot_release(tmp_path, signer_priv=OP_PRIV)

    node_a = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(tmp_path / "a"),
        privkey=BIP340SoftwareSigner(ROBOT_A_PRIV),
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    node_b = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(tmp_path / "b"),
        privkey=ROBOT_B_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    node_c = RobotNodeSupervisor(
        robot_id="robot-c",
        work_dir=str(tmp_path / "c"),
        privkey=ROBOT_C_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    for n in (node_a, node_b, node_c):
        assert n.verify_and_arm(str(sw_dir), str(boot_bundle)) is True

    # Robot A executes a mission action behind VeritasToolGate
    move_res = node_a.gate.call_tool(
        "navigate_waypoint",
        lambda x, y: {"arrived": True, "x": x, "y": y},
        12.5,
        4.0,
        hypothesis="Navigate to loading bay waypoint (12.5, 4.0)",
        falsifier="Distance to target <= 0.1 m and zero obstacle breach",
    )
    assert move_res["arrived"] is True

    # High-frequency RAM telemetry batcher -> single RFC 6962 Merkle root step
    samples = [{"t_ms": i * 10, "imu_z": 9.81, "torque_nm": 1.2 + i * 0.01} for i in range(5)]
    for s in samples:
        node_a.telemetry.record_sample(s)
    step, root_hex, count = node_a.commit_telemetry_epoch()
    assert count == 5 and step.output_sha256 == root_hex and len(node_a.telemetry) == 0

    # Verify RFC 6962 inclusion proof directly with timestamp_engine.merkle_sha256
    from veritas_lite.agent_gate import _canonical_json_bytes
    leaves = [_canonical_json_bytes(s) for s in samples]
    assert compute_merkle_root(leaves).hex() == root_hex
    proof_idx2 = merkle_inclusion_proof(leaves, 2)
    assert merkle_sha256(leaves[2], proof_idx2).hex() == root_hex

    # Robot A broadcasts TipGossip; B and C issue signed PeerWitnessReceipts
    tip_a = node_a.emit_tip_gossip()
    assert verify_tip_gossip(tip_a, roster=roster)[0] is True

    receipt_b, eq_b, vote_b = node_b.witness_peer_tip(tip_a, anchor_in_flight_recorder=True)
    receipt_c, eq_c, vote_c = node_c.witness_peer_tip(tip_a, anchor_in_flight_recorder=True)
    assert receipt_b is not None and eq_b is None and vote_b is None
    assert receipt_c is not None and eq_c is None and vote_c is None
    assert verify_peer_witness_receipt(receipt_b, roster=roster)[0] is True
    assert verify_peer_witness_receipt(receipt_c, roster=roster)[0] is True

    # Anti-Self-Witnessing: Robot A attempting to witness its own tip MUST fail closed
    with pytest.raises(ValueError, match="Anti-Self-Witnessing"):
        node_a.witness_peer_tip(tip_a)
    with pytest.raises(ValueError, match="Anti-Self-Witnessing"):
        create_peer_witness_receipt(
            ROBOT_A_PRIV,
            witness_id="robot-a",
            tip=tip_a,
            witness_local_tip=tip_a.rolling_hash,
        )


# =============================================================================
# 4. Zero-Oracle Equivocation Attack, M-of-N Quarantine & CHALLENGED Bundle
# =============================================================================

def test_equivocation_fraud_proof_quarantine_and_challenged_bundle(tmp_path: Path):
    roster = _make_fleet_roster(threshold=2)
    sw_dir, boot_bundle = _make_signed_boot_release(tmp_path, signer_priv=OP_PRIV)
    a_safe_stops: List[Tuple[str, str]] = []

    node_a = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(tmp_path / "eq_a"),
        privkey=ROBOT_A_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
        on_safe_stop=lambda reason, ev: a_safe_stops.append((reason, ev)),
    )
    node_b = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(tmp_path / "eq_b"),
        privkey=ROBOT_B_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    node_c = RobotNodeSupervisor(
        robot_id="robot-c",
        work_dir=str(tmp_path / "eq_c"),
        privkey=ROBOT_C_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    for n in (node_a, node_b, node_c):
        n.verify_and_arm(str(sw_dir), str(boot_bundle))

    # Legitimate action by A so it has a real FlightRecorder to export
    node_a.gate.call_tool(
        "pick_item",
        lambda sku: {"sku": sku, "picked": True},
        "SKU-42",
        hypothesis="Pick SKU-42 from shelf B",
        falsifier="Gripper pressure within nominal band",
    )

    # Compromised Robot A signs two conflicting TipGossips for the SAME step_index=1!
    tip_branch_1 = create_tip_gossip(
        ROBOT_A_PRIV,
        robot_id="robot-a",
        step_index=1,
        rolling_hash=sha256_hex("branch-1-honest-history"),
    )
    tip_branch_2 = create_tip_gossip(
        ROBOT_A_PRIV,
        robot_id="robot-a",
        step_index=1,
        rolling_hash=sha256_hex("branch-2-forged-history"),
    )

    # B observes branch 1 first, C observes branch 2 first
    r_b, eq_b1, _ = node_b.witness_peer_tip(tip_branch_1)
    r_c, eq_c1, _ = node_c.witness_peer_tip(tip_branch_2)
    assert r_b is not None and eq_b1 is None
    assert r_c is not None and eq_c1 is None

    # Gossip exchange: B hears branch 2, C hears branch 1 -> BOTH detect equivocation!
    r_b2, proof_b, vote_b = node_b.witness_peer_tip(tip_branch_2)
    r_c2, proof_c, vote_c = node_c.witness_peer_tip(tip_branch_1)
    assert r_b2 is None and proof_b is not None and vote_b is not None
    assert r_c2 is None and proof_c is not None and vote_c is not None
    assert verify_equivocation_proof(proof_b)[0] is True
    assert proof_b.digest_sha256() == proof_c.digest_sha256()

    # 1 vote alone is below 2-of-3 quorum
    q1, approvers1 = evaluate_quarantine([vote_b], roster, ROBOT_A_PUB, expected_operator_pubkey=OP_PUB)
    assert q1 is False and approvers1 == [ROBOT_B_PUB]

    # 2-of-3 quorum (B + C) triggers quarantine & Layer 0 SAFE_STOP on A and isolates A on B/C
    decision_a = node_a.ingest_quarantine_votes([vote_b, vote_c], target_pubkey=ROBOT_A_PUB)
    assert decision_a.quarantined is True
    assert node_a.quarantined is True and node_a.armed is False
    assert any(r == "QUARANTINE_QUORUM" for r, _ in a_safe_stops)

    decision_b = node_b.ingest_quarantine_votes([vote_b, vote_c], target_pubkey=ROBOT_A_PUB)
    assert decision_b.quarantined is True and ROBOT_A_PUB in node_b.isolated_peers

    # Quarantined Robot A is blocked from executing any further tools
    with pytest.raises(PreExecutionGateError, match="policy_fn"):
        node_a.gate.call_tool(
            "move_arm",
            lambda: "should_not_run",
            hypothesis="Attempt action after quarantine",
            falsifier="Must be blocked",
        )

    # Export A's mission bundle and attach cryptographic CHALLENGED from B's EquivocationProof
    out_dir = tmp_path / "export_a"
    bundle_a = export_mission_bundle(node_a, str(out_dir))
    assert bundle_a["epistemic_mass"]["m_verifiability"]["state"] == "UNVERIFIED"

    challenged_bundle = attach_equivocation_challenge(bundle_a, proof_b, ROBOT_B_PRIV)
    assert challenged_bundle["epistemic_mass"]["m_verifiability"]["state"] == "CHALLENGED"

    # Full fail-closed verification MUST PASS with author Layer 1 signature STILL INTACT!
    errs, _notes = verify_bundle_dict(
        challenged_bundle,
        content_path=str(out_dir / "mission_manifest.json"),
        require_signature=True,
        require_envelope_signature=True,
        require_canonical_mass=True,
    )
    assert not errs, f"Unexpected verification errors on CHALLENGED bundle: {errs}"


# =============================================================================
# 5. Full veritas_ai_bundle_v1 Lifecycle, Quorum Settlement, OP_RETURN & Outsider Block
# =============================================================================

def test_full_bundle_lifecycle_settlement_anchoring_and_outsider_rejection(tmp_path: Path):
    roster = _make_fleet_roster(threshold=2)
    sw_dir, boot_bundle = _make_signed_boot_release(tmp_path, signer_priv=OP_PRIV)

    node_a = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(tmp_path / "lc_a"),
        privkey=ROBOT_A_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    node_b = RobotNodeSupervisor(
        robot_id="robot-b",
        work_dir=str(tmp_path / "lc_b"),
        privkey=ROBOT_B_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    node_a.verify_and_arm(str(sw_dir), str(boot_bundle))
    node_b.verify_and_arm(str(sw_dir), str(boot_bundle))

    # Mission execution + cross-witnessing
    node_a.gate.call_tool(
        "inspect_valve",
        lambda vid: {"valve": vid, "pressure_bar": 3.4},
        "V-09",
        hypothesis="Read valve V-09 pressure gauge",
        falsifier="Pressure must lie in [1.0, 6.0] bar",
    )
    tip_a = node_a.emit_tip_gossip()
    receipt_b, _, _ = node_b.witness_peer_tip(tip_a)
    assert receipt_b is not None

    # 5a. Export mission -> UNVERIFIED + passes verify_bundle_dict & VeritasIntegrityGate
    export_dir = tmp_path / "mission_export_a"
    bundle = export_mission_bundle(node_a, str(export_dir))
    assert bundle["epistemic_mass"]["m_verifiability"]["state"] == "UNVERIFIED"
    manifest_file = export_dir / "mission_manifest.json"
    bundle_file = export_dir / "mission_bundle.json"

    errs_u, _ = verify_bundle_dict(
        bundle,
        content_path=str(manifest_file),
        require_signature=True,
        require_envelope_signature=True,
        require_canonical_mass=True,
    )
    assert not errs_u

    # Verify frozen artifacts directory + VeritasIntegrityGate CLI
    assert not compare_manifests(
        build_manifest(str(export_dir / "artifacts")),
        load_manifest(str(manifest_file)),
    )
    assert integrity_gate_main([
        "--bundle", str(bundle_file),
        "--content", str(manifest_file),
        "--require-signature",
        "--require-envelope-signature",
        "--require-canonical-mass",
    ]) == 0

    # 5b. Attach 2-of-3 FleetRoster quorum settlement (B + C, both independent of author A)
    with pytest.raises(ValueError, match="evidence_ref"):
        attach_fleet_quorum_settlement(
            bundle,
            roster,
            [ROBOT_B_PRIV, ROBOT_C_PRIV],
            evidence_ref="not-a-64-hex-ref",
            resolution_hash=sha256_hex("valve-V09-audit-verified-ok"),
            expected_operator_pubkey=OP_PUB,
        )

    settled = attach_fleet_quorum_settlement(
        bundle,
        roster,
        [ROBOT_B_PRIV, ROBOT_C_PRIV],
        evidence_ref=f"sha256:{sha256_hex('fleet-audit:epoch-2026-12-02-001')}",
        resolution_hash=sha256_hex("valve-V09-audit-verified-ok"),
        expected_operator_pubkey=OP_PUB,
    )
    assert settled["epistemic_mass"]["m_verifiability"]["state"] == "SETTLED_BY_ORACLE"
    assert settled["epistemic_mass"]["m_verifiability"]["mechanism"] == "multiparty_witness_quorum"

    errs_s, _ = verify_bundle_dict(
        settled,
        content_path=str(manifest_file),
        require_signature=True,
        require_envelope_signature=True,
        require_canonical_mass=True,
    )
    assert not errs_s
    settled_path = export_dir / "mission_bundle_settled.json"
    write_ai_bundle(settled, str(settled_path))

    # 5c. Anchor fleet epoch Merkle root into 37 B OP_RETURN payload (39 B script) + VeritasAuditTrail
    audit_log = tmp_path / "fleet_anchor_audit.jsonl"
    anchor_info = anchor_fleet_epoch_merkle(
        [str(settled_path)],
        audit_log_path=str(audit_log),
        anchor_txid="de" * 32,
        anchor_signer_privkey=OP_PRIV,
    )
    assert anchor_info["op_return_payload_bytes"] == 37
    assert anchor_info["op_return_script_bytes"] == 39
    assert not validate_op_return_hex(anchor_info["op_return_script_hex"])

    audit_res = VeritasAuditTrail.verify_audit_chain(
        str(audit_log),
        require_signatures=True,
        expected_pubkey=OP_PUB,
        strict=True,
    )
    assert audit_res.is_valid is True and audit_res.verified_count == 1

    # 5d. Unauthorized outsider key spoza FleetRoster MUST be rejected everywhere
    outsider_tip = create_tip_gossip(
        OUTSIDER_PRIV,
        robot_id="rogue-outsider",
        step_index=0,
        rolling_hash=sha256_hex("outsider-tip"),
    )
    with pytest.raises(ValueError, match="unauthorized"):
        node_b.witness_peer_tip(outsider_tip)

    outsider_vote = create_quarantine_vote(
        OUTSIDER_PRIV,
        voter_id="rogue-outsider",
        target_pubkey=ROBOT_A_PUB,
        reason="EQUIVOCATION",
        evidence_sha256=sha256_hex("fake-evidence"),
    )
    q_out, approvers_out = evaluate_quarantine(
        [outsider_vote], roster, ROBOT_A_PUB, expected_operator_pubkey=OP_PUB
    )
    assert q_out is False and approvers_out == []

    with pytest.raises(ValueError, match="not an active member"):
        attach_fleet_quorum_settlement(
            bundle,
            roster,
            [ROBOT_B_PRIV, OUTSIDER_PRIV],
            evidence_ref="fleet-audit:rogue",
            resolution_hash=sha256_hex("rogue"),
            expected_operator_pubkey=OP_PUB,
        )

    # Self-certification in settlement (author A trying to be one of the verifiers) MUST fail
    with pytest.raises(ValueError, match="Anti-Self-Certification"):
        attach_fleet_quorum_settlement(
            bundle,
            roster,
            [ROBOT_A_PRIV, ROBOT_B_PRIV],
            evidence_ref="fleet-audit:self-cert",
            resolution_hash=sha256_hex("self-cert"),
            expected_operator_pubkey=OP_PUB,
        )
