# -*- coding: utf-8 -*-
"""End-to-end CLI and 30-second demo tests."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "veritas_lite.cli", *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_end_to_end_flight_recorder_and_dataset_gate(tmp_path):
    chain = tmp_path / "recorder.jsonl"
    r1 = _run(
        "step",
        "--chain", str(chain),
        "--hypothesis", "H1",
        "--falsifier", "F1",
        "--input-text", "in1",
        "--procedure-text", "proc1",
        "--output-text", "out1",
    )
    assert r1.returncode == 0 and "OK step #0" in r1.stdout

    r2 = _run("verify-chain", str(chain))
    assert r2.returncode == 0 and "OK: 1 step(s) verified" in r2.stdout

    # Dataset manifest + bundle + gate
    ds = tmp_path / "ds"
    ds.mkdir()
    (ds / "sample.txt").write_text("eval=ok\n", encoding="utf-8")
    man = tmp_path / "manifest.json"
    bun = tmp_path / "manifest.bundle.json"

    assert _run("manifest", str(ds), "-o", str(man), "--print-root").returncode == 0
    assert _run("bundle", "--content", str(man), "--out", str(bun), "--claim", "v1").returncode == 0
    assert _run("gate", "--bundle", str(bun), "--content", str(man), "--require-canonical-mass").returncode == 0

    # Canonical OP_RETURN
    op = _run("op-return", "VERITAS-V1")
    assert op.returncode == 0 and op.stdout.strip().startswith("6a")


def test_30s_demo_script_runs_cleanly():
    res = subprocess.run(
        [sys.executable, str(ROOT / "examples" / "demo_30s.py")],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"Demo failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    assert "ALL 30-SECOND PROOF INVARIANTS PASSED." in res.stdout
