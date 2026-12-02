# -*- coding: utf-8 -*-
"""Tests for CHECK-V1 offline auditor (international OK/FAIL + --legacy-pl-check)."""
from __future__ import annotations

import json
from pathlib import Path

from veritas_lite.veritas_check import check_file, main as check_main

VECTORS = Path(__file__).resolve().parent.parent / "test_vectors" / "check_v1"


def test_golden_vector_passes_default_and_legacy_pl(capsys):
    golden = VECTORS / "golden.json"
    ok, reason = check_file(str(golden))
    assert ok is True and reason is None

    rc = check_main([str(golden)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.out == "OK\n"
    assert captured.err == ""

    rc_pl = check_main(["--legacy-pl-check", str(golden)])
    captured_pl = capsys.readouterr()
    assert rc_pl == 0
    assert captured_pl.out == "zgodne\n"
    assert captured_pl.err == ""


def test_legacy_no_mass_and_scalar_truth_fail_closed(capsys):
    rc1 = check_main([str(VECTORS / "legacy_no_mass.json")])
    c1 = capsys.readouterr()
    assert rc1 == 1 and c1.out == "FAIL\n" and c1.err == "LEGACY_NONCANONICAL\n"

    rc2 = check_main([str(VECTORS / "scalar_truth.json")])
    c2 = capsys.readouterr()
    assert rc2 == 1 and c2.out == "FAIL\n" and c2.err == "SCALAR_TRUTH\n"

    rc2_pl = check_main(["--legacy-pl-check", str(VECTORS / "scalar_truth.json")])
    c2_pl = capsys.readouterr()
    assert rc2_pl == 1 and c2_pl.out == "niezgodne\n" and c2_pl.err == "SCALAR_TRUTH\n"


def test_self_certified_vector_returns_self_certified(tmp_path, capsys):
    doc = json.loads((VECTORS / "golden.json").read_text(encoding="utf-8"))
    pub = doc["identity"]["taproot_xonly"]
    doc["epistemic_mass"]["m_verifiability"] = {
        "state": "SETTLED_BY_ORACLE",
        "mechanism": "level0_bonded_oracle",
        "evidence_ref": "a" * 64,
        "resolution_hash": "b" * 64,
        "verifier_pubkeys": [pub],
        "notice": "self-certified",
    }
    bad = tmp_path / "self_cert.json"
    bad.write_text(json.dumps(doc), encoding="utf-8")

    rc = check_main([str(bad)])
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == "FAIL\n" and cap.err == "SELF_CERTIFIED\n"
