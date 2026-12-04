# -*- coding: utf-8 -*-
"""Red-team regression suite for veritas-lite v1.1.3 consolidation & edge-case fixes."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path

import pytest

from veritas_lite._json_strict import strict_json_load_file, strict_json_loads
from veritas_lite.audit_trail import AuditTrailError, VeritasAuditTrail
from veritas_lite.cli import main as cli_main
from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.timestamp_engine import build_epoch_batch
from veritas_lite.veritas_ai_bundle import build_ai_bundle
from veritas_lite.veritas_ai_receipt import main as receipt_main
from veritas_lite.veritas_ai_verify import verify_bundle_dict
from veritas_lite.veritas_check import check_document
from veritas_lite.veritas_iteration_loop import (
    IterationLoopError,
    load_chain_jsonl,
    verify_chain_jsonl,
)

OP_PRIV = bytes.fromhex("11" * 32)
OP_PUB = xonly_pubkey_from_privkey(OP_PRIV).hex()
A_PRIV = bytes.fromhex("22" * 32)
A_PUB = xonly_pubkey_from_privkey(A_PRIV).hex()


def test_single_strict_json_helper_and_no_raw_json_load_in_package():
    """Every JSON/JSONL loader in veritas_lite must route through _json_strict."""
    pkg_dir = Path(__file__).resolve().parent.parent / "veritas_lite"
    offenders = []
    for py_file in sorted(pkg_dir.rglob("*.py")):
        if py_file.name == "_json_strict.py":
            continue
        text = py_file.read_text(encoding="utf-8")
        if "json.load(" in text or "json.loads(" in text:
            offenders.append(py_file.relative_to(pkg_dir).as_posix())
    assert offenders == []

    with pytest.raises(ValueError, match="duplicate JSON key"):
        strict_json_loads('{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        strict_json_loads('{"x": NaN}')
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        strict_json_loads('{"x": Infinity}')


def test_strict_json_enforced_across_all_cli_jsonl_and_mesh_loaders(tmp_path, capsys):
    dup_file = tmp_path / "dup.json"
    dup_file.write_text('{"schema": "veritas_epoch_batch_v1", "leaf_count": 1, "leaf_count": 2}', encoding="utf-8")
    nan_file = tmp_path / "nan.json"
    nan_file.write_text('{"schema": "veritas_ai_bundle_v1", "x": Infinity}', encoding="utf-8")

    # 1. cli verify-batch
    assert cli_main(["verify-batch", str(dup_file)]) == 1
    assert "duplicate JSON key" in capsys.readouterr().err
    assert cli_main(["verify-batch", str(nan_file)]) == 1
    assert "non-standard JSON constant" in capsys.readouterr().err

    # 2. timestamp_engine.build_epoch_batch(bundle_paths=...)
    with pytest.raises(ValueError, match="duplicate JSON key"):
        build_epoch_batch(bundle_paths=[str(dup_file)])
    with pytest.raises(ValueError, match="non-standard JSON constant"):
        build_epoch_batch(bundle_paths=[str(nan_file)])

    # 3. veritas_ai_receipt.main
    assert receipt_main([str(dup_file)]) == 2
    assert "duplicate JSON key" in capsys.readouterr().err

    # 4. Flight Recorder JSONL (_parse_jsonl_bytes)
    chain_dup = tmp_path / "chain_dup.jsonl"
    chain_dup.write_text('{"index": 0, "index": 1}\n', encoding="utf-8")
    with pytest.raises(IterationLoopError, match="duplicate JSON key"):
        load_chain_jsonl(str(chain_dup))
    ok, _cnt, msg = verify_chain_jsonl(str(chain_dup))
    assert ok is False and "duplicate JSON key" in msg

    chain_nan = tmp_path / "chain_nan.jsonl"
    chain_nan.write_text('{"index": 0, "x": NaN}\n', encoding="utf-8")
    ok2, _cnt2, msg2 = verify_chain_jsonl(str(chain_nan))
    assert ok2 is False and "non-standard JSON constant" in msg2

    # 5. AuditTrail JSONL (_last_from_bytes & verify_audit_chain)
    audit_dup = tmp_path / "audit_dup.jsonl"
    audit_dup.write_text('{"sequence": 1, "sequence": 2}\n', encoding="utf-8")
    res_dup = VeritasAuditTrail.verify_audit_chain(str(audit_dup))
    assert res_dup.is_valid is False and "duplicate JSON key" in res_dup.message
    with pytest.raises(AuditTrailError, match="duplicate JSON key"):
        VeritasAuditTrail.append_onchain_record(
            txid="a" * 64,
            seal_id="blake2b_" + "1" * 64,
            log_path=str(audit_dup),
        )

    # 6. Robot Mesh loaders (verify_and_arm + anchor_fleet_epoch_merkle)
    from veritas_lite.agent_gate import PreExecutionGateError
    from veritas_lite.extensions.robot_mesh import (
        RobotNodeSupervisor,
        anchor_fleet_epoch_merkle,
        build_and_sign_roster,
    )

    roster = build_and_sign_roster(
        fleet_id="fleet-v113",
        operator_signer=OP_PRIV,
        members=[{"robot_id": "robot-a", "pubkey": A_PUB, "role": "actuator"}],
        quorum_threshold=1,
        version=1,
    )
    sw = tmp_path / "sw"
    sw.mkdir()
    (sw / "app.py").write_text("x = 1\n", encoding="utf-8")
    sup = RobotNodeSupervisor(
        robot_id="robot-a",
        work_dir=str(tmp_path / "work"),
        privkey=A_PRIV,
        fleet_roster=roster,
        operator_pubkey=OP_PUB,
    )
    with pytest.raises(PreExecutionGateError, match="BOOT_BUNDLE_READ_ERROR"):
        sup.verify_and_arm(str(sw), str(dup_file))

    with pytest.raises(ValueError, match="non-standard JSON constant"):
        anchor_fleet_epoch_merkle(
            [str(nan_file)],
            audit_log_path=str(tmp_path / "mesh_audit.jsonl"),
            anchor_txid="cd" * 32,
            anchor_signer_privkey=OP_PRIV,
        )


def test_in_memory_nonfinite_floats_fail_closed_without_uncaught_valueerror(tmp_path):
    """Programmatic check_document / verify_bundle_dict with NaN/Inf in seal or identity must fail closed."""
    sample = tmp_path / "artifact.bin"
    sample.write_bytes(b"veritas-v113-payload")
    bundle = build_ai_bundle(content_path=str(sample), ai_claim="ok", sign_privkey=A_PRIV)

    for section in ("seal", "identity"):
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            doc = copy.deepcopy(bundle)
            doc[section]["extra_num"] = bad_val

            ok, reason = check_document(doc)
            assert ok is False and reason == "SCHEMA"

            errs, _notes = verify_bundle_dict(
                doc,
                content_path=str(sample),
                require_signature=True,
                require_envelope_signature=True,
            )
            assert errs and any("bundle_digest" in e or "canonical" in e for e in errs)


def test_cli_keygen_out_oserror_returns_exit_1_without_traceback(tmp_path, monkeypatch, capsys):
    """OSError during keygen --out must emit FAIL keygen: ... and return 1 with no temp leftovers."""
    target_dir = tmp_path / "already_a_dir"
    target_dir.mkdir()
    rc = cli_main(["keygen", "--out", str(target_dir)])
    assert rc == 1
    captured = capsys.readouterr()
    assert "FAIL keygen:" in captured.err
    assert "Traceback" not in captured.err

    # Also test failure during os.replace cleans up temp file and exits 1
    out_file = tmp_path / "readonly_target" / "key.json"

    def _boom(_src, _dst):
        raise PermissionError("simulated read-only target")

    monkeypatch.setattr(os, "replace", _boom)
    rc2 = cli_main(["keygen", "--out", str(out_file)])
    assert rc2 == 1
    captured2 = capsys.readouterr()
    assert "FAIL keygen:" in captured2.err
    assert "simulated read-only target" in captured2.err
    leftovers = [p for p in out_file.parent.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == []
