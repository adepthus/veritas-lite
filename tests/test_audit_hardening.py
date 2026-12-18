# -*- coding: utf-8 -*-
"""Regression tests for post-audit hardening fixes (key pinning, strict _hex64, manifest, bundle, exporter)."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from veritas_lite import stream as stream_mod
from veritas_lite.cli import main as cli_main
from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.extensions.robot_mesh.bundle_exporter import export_mission_bundle
from veritas_lite.veritas_ai_bundle import build_ai_bundle, write_ai_bundle
from veritas_lite.veritas_ai_verify import verify_bundle_dict, verify_bundle_key_pins
from veritas_lite.veritas_check import check_document, main as check_main
from veritas_lite.veritas_engine import generate_blake2b_seal_id
from veritas_lite.veritas_iteration_loop import IterationLoopError, _hex64
from veritas_lite.veritas_manifest import build_manifest, load_manifest, rel_posix, write_manifest

PRIV_A = bytes.fromhex("11" * 32)
PRIV_B = bytes.fromhex("22" * 32)
PUB_A = xonly_pubkey_from_privkey(PRIV_A).hex()
PUB_B = xonly_pubkey_from_privkey(PRIV_B).hex()


def test_key_pinning_verify_check_and_gate(tmp_path: Path, capsys):
    artifact = tmp_path / "weights.bin"
    raw = b"model-weights-v1\n"
    artifact.write_bytes(raw)
    bundle = build_ai_bundle(
        content_path=str(artifact),
        ai_claim="Pinned publisher release",
        sign_privkey=PRIV_A,
        confirmations_btc=6,
    )
    bpath = tmp_path / "bundle.json"
    write_ai_bundle(bundle, str(bpath))

    # Matching pin passes verify, gate, and check
    assert verify_bundle_key_pins(bundle, expected_pubkey=PUB_A) == []
    assert cli_main(["verify", str(bpath), "--content", str(artifact), "--expected-pubkey", PUB_A]) == 0
    assert cli_main(["gate", "--bundle", str(bpath), "--content", str(artifact), "--expected-pubkey", PUB_A]) == 0

    # Wrong pin fails closed across verify, gate, and check
    assert verify_bundle_key_pins(bundle, expected_pubkey=PUB_B)
    assert cli_main(["verify", str(bpath), "--content", str(artifact), "--expected-pubkey", PUB_B]) == 1
    assert cli_main(["gate", "--bundle", str(bpath), "--content", str(artifact), "--expected-pubkey", PUB_B]) == 1

    # Unsigned bundle fails closed under --expected-pubkey
    unsigned = build_ai_bundle(content_path=str(artifact), ai_claim="unsigned")
    assert verify_bundle_key_pins(unsigned, expected_pubkey=PUB_A)

    # CHECK-V1 pin enforcement
    c_doc = copy.deepcopy(bundle)
    sha = c_doc["content_sha256"]
    c_doc["profile"] = "CHECK-V1"
    c_doc["content_utf8"] = raw.decode("utf-8")
    c_doc["seal"] = {
        "seal_id": generate_blake2b_seal_id(0, sha, "", "pin"),
        "height_a": 0,
        "hash_a": sha,
        "glyph": "",
        "epistemic_tag": "pin",
    }
    # Re-sign after mutating seal (Layer 1)
    signed_c = build_ai_bundle(
        content_bytes=raw,
        seal=c_doc["seal"],
        ai_claim="Pinned publisher release",
        sign_privkey=PRIV_A,
        confirmations_btc=6,
    )
    signed_c["profile"] = "CHECK-V1"
    signed_c["content_utf8"] = raw.decode("utf-8")
    cpath = tmp_path / "check.json"
    cpath.write_text(json.dumps(signed_c) + "\n", encoding="utf-8")

    ok, reason = check_document(signed_c, expected_pubkey=PUB_A)
    assert ok is True and reason is None
    ok_bad, reason_bad = check_document(signed_c, expected_pubkey=PUB_B)
    assert ok_bad is False and reason_bad == "SIGNATURE"
    assert check_main([str(cpath), "--expected-pubkey", PUB_A]) == 0
    assert check_main([str(cpath), "--expected-pubkey", PUB_B]) == 1
    assert check_main([str(cpath), "--expected-pqc-pubkey", "ab" * 32]) == 1
    assert "PQC_REQUIRED_DOWNGRADE_REJECTED" in capsys.readouterr().err


def test_v2_bundle_missing_identity_pqc_fields_rejected(tmp_path: Path):
    pqc_mod = pytest.importorskip("veritas_lite.pqc_core")
    if pqc_mod.get_pqc_backend() is None:
        pytest.skip("No optional FIPS 205 PQC backend installed")
    kp = pqc_mod.generate_pqc_keypair()
    sk_pqc = bytes.fromhex(kp["pqc_privkey_hex"])
    pk_pqc = kp["pqc_pubkey"]

    artifact = tmp_path / "m.bin"
    artifact.write_bytes(b"v2-bytes\n")
    bundle = build_ai_bundle(
        content_path=str(artifact),
        ai_claim="Hybrid v2 test",
        sign_privkey=PRIV_A,
        sign_pqc_privkey=sk_pqc,
        pqc_pubkey=pk_pqc,
        confirmations_btc=3,
    )
    assert verify_bundle_key_pins(bundle, expected_pubkey=PUB_A, expected_pqc_pubkey=pk_pqc) == []
    assert verify_bundle_key_pins(bundle, expected_pqc_pubkey="cd" * 32)

    stripped = copy.deepcopy(bundle)
    stripped["identity"].pop("pqc_alg")
    stripped["identity"].pop("pqc_pubkey")
    errs, _ = verify_bundle_dict(stripped, content_path=str(artifact), require_pqc=True)
    assert any("AUTHOR_COMMITMENT_FIELDS" in e for e in errs)


def test_iteration_loop_hex64_rejects_python_int_quirks():
    good = "a" * 64
    assert _hex64(good, "h") == good
    for bad in ("0x" + "1" * 62, "11_11" + "1" * 59, "+" + "1" * 63, "-" + "1" * 63, "g" * 64):
        with pytest.raises(IterationLoopError):
            _hex64(bad, "h")


def test_manifest_load_checks_root_and_file_count_and_posix_backslash(tmp_path: Path):
    root = tmp_path / "ds"
    root.mkdir()
    (root / "a.txt").write_text("hello\n", encoding="utf-8")
    m = build_manifest(str(root))
    mp = tmp_path / "m.json"
    write_manifest(m, str(mp))
    assert load_manifest(str(mp))["root_sha256"] == m["root_sha256"]

    bad_fc = copy.deepcopy(m)
    bad_fc["file_count"] = 99
    mp_fc = tmp_path / "bad_fc.json"
    mp_fc.write_text(json.dumps(bad_fc) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="file_count"):
        load_manifest(str(mp_fc))

    bad_root = copy.deepcopy(m)
    bad_root["root_sha256"] = "0" * 64
    mp_root = tmp_path / "bad_root.json"
    mp_root.write_text(json.dumps(bad_root) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="root_sha256"):
        load_manifest(str(mp_root))

    with patch.object(os, "sep", "/"):
        with pytest.raises(ValueError, match="POSIX"):
            rel_posix("/tmp/root", "/tmp/root/a\\b.txt")


def test_build_ai_bundle_rejects_non_dict_signatures_when_signing():
    with pytest.raises(TypeError, match="signatures must be a dict"):
        build_ai_bundle(
            content_bytes=b"hello",
            signatures=[],  # type: ignore[arg-type]
            sign_privkey=PRIV_A,
        )


def test_op_return_emits_note_on_ambiguous_hex_like_payload(capsys):
    rc = cli_main(["op-return", "cafe"])
    assert rc == 0
    captured = capsys.readouterr()
    assert "NOTE op-return:" in captured.err


def test_stream_verify_prints_offline_anchor_note(tmp_path: Path, capsys):
    stream = stream_mod.VeritasStream(
        stream_id="s-anchor-note",
        privkey=PRIV_A,
        anchor_after_block_hash="ab" * 32,
    )
    stream.append(b"chunk-0")
    stream.close(anchor_before_ots="ots-pending-ref")
    doc = stream.to_dict()
    spath = tmp_path / "stream.json"
    spath.write_text(json.dumps(doc) + "\n", encoding="utf-8")
    rc = stream_mod.main(["verify", str(spath), "--expected-pubkey", PUB_A])
    assert rc == 0
    out = capsys.readouterr().out
    assert "OK veritas_stream_v1" in out
    assert "anchors not cryptographically verified" in out


def test_robot_mesh_export_refuses_non_empty_artifacts_dir(tmp_path: Path):
    import threading
    from types import SimpleNamespace

    out_dir = tmp_path / "out"
    art = out_dir / "artifacts"
    art.mkdir(parents=True)
    precious = art / "user_file.txt"
    precious.write_text("do-not-delete", encoding="utf-8")

    fake_sup = SimpleNamespace(
        _lock=threading.Lock(),
        gate=SimpleNamespace(verify=lambda: (True, 0, "ok")),
    )
    with pytest.raises(ValueError, match="non-empty artifacts directory"):
        export_mission_bundle(fake_sup, str(out_dir))
    assert precious.exists() and precious.read_text(encoding="utf-8") == "do-not-delete"
