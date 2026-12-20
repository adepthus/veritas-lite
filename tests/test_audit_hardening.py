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
from veritas_lite.crypto_core import sign_schnorr, xonly_pubkey_from_privkey
from veritas_lite.extensions.robot_mesh.bundle_exporter import export_mission_bundle
from veritas_lite.veritas_ai_bundle import (
    BUNDLE_SIG_SCHEME_V1,
    BUNDLE_SIG_SCHEME_V2,
    build_ai_bundle,
    canonical_bundle_signing_bytes,
    canonical_bundle_signing_bytes_v2,
    compute_bundle_digest,
    write_ai_bundle,
)
from veritas_lite.veritas_ai_verify import (
    validate_op_return_hex,
    verify_bundle_dict,
    verify_bundle_key_pins,
)
from veritas_lite.veritas_check import _hex64 as check_hex64, check_document, main as check_main
from veritas_lite.veritas_engine import build_op_return_script, generate_blake2b_seal_id
from veritas_lite.veritas_iteration_loop import IterationLoopError, _hex64
from veritas_lite.veritas_manifest import (
    _validate_rel_path,
    build_manifest,
    load_manifest,
    rel_posix,
    root_sha256,
    write_manifest,
)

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
    for bad in (
        "0x" + "1" * 62,
        "11_11" + "1" * 59,
        "+" + "1" * 63,
        "-" + "1" * 63,
        "g" * 64,
        good + "\n",
        good + "\r\n",
        "\t" + good,
        " " + good + " ",
        "A" * 64,
    ):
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

    with patch.object(os, "sep", "/"), patch.object(os.path, "relpath", return_value="a\\b.txt"):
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


def test_multi_entry_signatures_pin_bypass_and_v2_cosign_replay_rejected(tmp_path: Path):
    artifact = tmp_path / "payload.bin"
    raw = b"multi-sig-audit-payload\n"
    artifact.write_bytes(raw)

    # 1. [v1(PUB_A), v1(PUB_B)] with empty identity -> rejected under expected_pubkey=PUB_A
    base = build_ai_bundle(content_path=str(artifact), ai_claim="multi-sig v1", confirmations_btc=2)
    base["identity"] = {}
    bd = compute_bundle_digest(base)
    msg_v1 = canonical_bundle_signing_bytes(base)
    sig_a = sign_schnorr(PRIV_A, msg_v1).hex()
    sig_b = sign_schnorr(PRIV_B, msg_v1).hex()
    b_multi_v1 = copy.deepcopy(base)
    b_multi_v1["signatures"] = [
        {"scheme": BUNDLE_SIG_SCHEME_V1, "bundle_digest": bd, "pubkey": PUB_A, "schnorr_hex": sig_a},
        {"scheme": BUNDLE_SIG_SCHEME_V1, "bundle_digest": bd, "pubkey": PUB_B, "schnorr_hex": sig_b},
    ]
    errs_multi = verify_bundle_key_pins(b_multi_v1, expected_pubkey=PUB_A)
    assert errs_multi, "Multi-entry [PUB_A, PUB_B] bypassed expected_pubkey pin"
    bpath = tmp_path / "multi_v1.json"
    write_ai_bundle(b_multi_v1, str(bpath))
    assert cli_main(["gate", "--bundle", str(bpath), "--content", str(artifact), "--expected-pubkey", PUB_A]) == 1

    # 2. [valid_A, invalid_B] -> rejected by verify_bundle_key_pins
    b_invalid_second = copy.deepcopy(base)
    b_invalid_second["signatures"] = [
        {"scheme": BUNDLE_SIG_SCHEME_V1, "bundle_digest": bd, "pubkey": PUB_A, "schnorr_hex": sig_a},
        "not-an-object",
    ]
    errs_inv = verify_bundle_key_pins(b_invalid_second, expected_pubkey=PUB_A)
    assert any("invalid signature entry" in e for e in errs_inv), errs_inv

    # 3. [v1(PUB_A), v2(PUB_B, pk_pqc)] -> rejected under (PUB_A, pk_pqc) and under pk_pqc alone
    fake_pqc_pk = "ab" * 32
    b_mixed = copy.deepcopy(base)
    b_mixed["identity"] = {"pqc_alg": "SLH-DSA-SHA2-128s", "pqc_pubkey": fake_pqc_pk}
    b_mixed["signatures"] = [
        {"scheme": BUNDLE_SIG_SCHEME_V1, "bundle_digest": bd, "pubkey": PUB_A, "schnorr_hex": sig_a},
        {
            "scheme": BUNDLE_SIG_SCHEME_V2,
            "bundle_digest": bd,
            "pubkey": PUB_B,
            "schnorr_hex": sig_b,
            "pqc_alg": "SLH-DSA-SHA2-128s",
            "pqc_pubkey": fake_pqc_pk,
            "pqc_sig": "AA==",
        },
    ]
    errs_mix_both = verify_bundle_key_pins(b_mixed, expected_pubkey=PUB_A, expected_pqc_pubkey=fake_pqc_pk)
    assert any("expected_pubkey mismatch" in e for e in errs_mix_both), errs_mix_both
    assert any("PQC_REQUIRED_DOWNGRADE_REJECTED" in e for e in errs_mix_both), errs_mix_both

    # 4. Live v2 pqc_sig co-sign replay without identity.pubkey_xonly -> rejected by verify, check, and key pins
    pqc_mod = pytest.importorskip("veritas_lite.pqc_core")
    if pqc_mod.get_pqc_backend() is None:
        pytest.skip("No optional FIPS 205 PQC backend installed")
    kp = pqc_mod.generate_pqc_keypair()
    sk_pqc = bytes.fromhex(kp["pqc_privkey_hex"])
    pk_pqc = kp["pqc_pubkey"]

    b_v2_replay = build_ai_bundle(content_path=str(artifact), ai_claim="v2 replay test", confirmations_btc=2)
    b_v2_replay["identity"] = {"pqc_alg": pqc_mod.PQC_ALG_SLH_DSA_SHA2_128S, "pqc_pubkey": pk_pqc}
    bd_v2 = compute_bundle_digest(b_v2_replay)
    msg_v2 = canonical_bundle_signing_bytes_v2(b_v2_replay)
    pqc_sig_b64 = pqc_mod.encode_pqc_sig_b64(pqc_mod.sign_slh_dsa(sk_pqc, msg_v2))
    sig_v2_a = sign_schnorr(PRIV_A, msg_v2).hex()
    sig_v2_b = sign_schnorr(PRIV_B, msg_v2).hex()
    b_v2_replay["signatures"] = [
        {
            "scheme": BUNDLE_SIG_SCHEME_V2,
            "bundle_digest": bd_v2,
            "pubkey": PUB_A,
            "schnorr_hex": sig_v2_a,
            "pqc_alg": pqc_mod.PQC_ALG_SLH_DSA_SHA2_128S,
            "pqc_pubkey": pk_pqc,
            "pqc_sig": pqc_sig_b64,
        },
        {
            "scheme": BUNDLE_SIG_SCHEME_V2,
            "bundle_digest": bd_v2,
            "pubkey": PUB_B,
            "schnorr_hex": sig_v2_b,
            "pqc_alg": pqc_mod.PQC_ALG_SLH_DSA_SHA2_128S,
            "pqc_pubkey": pk_pqc,
            "pqc_sig": pqc_sig_b64,
        },
    ]
    errs_v2_dict, _ = verify_bundle_dict(b_v2_replay, content_path=str(artifact), require_pqc=True)
    assert any("AUTHOR_COMMITMENT_FIELDS" in e for e in errs_v2_dict), errs_v2_dict
    errs_v2_pins = verify_bundle_key_pins(b_v2_replay, expected_pubkey=PUB_A, expected_pqc_pubkey=pk_pqc)
    assert errs_v2_pins, "v2 co-sign replay bypassed verify_bundle_key_pins"

    # Single-entry v2 omitting identity.pubkey_xonly -> rejected by check_document as well
    c_v2_no_pub = copy.deepcopy(b_v2_replay)
    c_v2_no_pub["profile"] = "CHECK-V1"
    c_v2_no_pub["content_utf8"] = raw.decode("utf-8")
    c_v2_no_pub["signatures"] = c_v2_no_pub["signatures"][0]
    assert check_document(c_v2_no_pub, require_pqc=True) == (False, "SIGNATURE")


def test_pin_syntax_validation_strictness_and_error_accumulation(tmp_path: Path):
    raw = b"pin-strictness-bytes\n"
    signed_v1 = build_ai_bundle(content_bytes=raw, ai_claim="strict pins", sign_privkey=PRIV_A, confirmations_btc=2)
    signed_v1["profile"] = "CHECK-V1"
    signed_v1["content_utf8"] = raw.decode("utf-8")

    # _hex64 in veritas_check must reject trailing newline ($ vs \Z)
    assert check_hex64("a" * 64 + "\n") is None

    # Whitespace, trailing \n, uppercase, non-hex pins fail closed in both verifiers
    for bad_pub in (PUB_A + "\n", " " + PUB_A + " ", PUB_A.upper(), " " + PUB_A.upper() + " ", "BAD", 123):
        errs = verify_bundle_key_pins(signed_v1, expected_pubkey=bad_pub)  # type: ignore[arg-type]
        assert any("expected_pubkey must be" in e for e in errs), (bad_pub, errs)
        assert check_document(signed_v1, expected_pubkey=bad_pub) == (False, "USAGE")  # type: ignore[arg-type]

    for bad_pqc in ("ab" * 32 + "\n", " " + "ab" * 32, ("ab" * 32).upper(), "BAD", 456):
        errs = verify_bundle_key_pins(signed_v1, expected_pqc_pubkey=bad_pqc)  # type: ignore[arg-type]
        assert any("expected_pqc_pubkey invalid" in e for e in errs), (bad_pqc, errs)
        assert check_document(signed_v1, expected_pqc_pubkey=bad_pqc) == (False, "USAGE")  # type: ignore[arg-type]

    # check_document validates pins FIRST: USAGE even on v1 / bad-sig / bad-ident docs
    bad_sig = copy.deepcopy(signed_v1)
    bad_sig["signatures"]["schnorr_hex"] = "00" * 64
    assert check_document(bad_sig, expected_pubkey="BAD") == (False, "USAGE")

    bad_ident = copy.deepcopy(signed_v1)
    bad_ident["identity"] = "not-a-dict"
    assert check_document(bad_ident, expected_pubkey="BAD") == (False, "USAGE")
    assert check_document("not-a-dict", expected_pqc_pubkey="BAD") == (False, "USAGE")

    # verify_bundle_key_pins accumulates all errors without early return
    bad_ident_bundle = copy.deepcopy(signed_v1)
    bad_ident_bundle["identity"] = {"pubkey_xonly": "not-valid-hex"}
    accum = verify_bundle_key_pins(bad_ident_bundle, expected_pubkey="BAD", expected_pqc_pubkey="BAD")
    assert any("expected_pubkey must be" in e for e in accum), accum
    assert any("expected_pqc_pubkey invalid" in e for e in accum), accum
    assert any("pubkey_xonly" in e for e in accum), accum

    accum_nondict = verify_bundle_key_pins("not-a-dict", expected_pubkey="BAD", expected_pqc_pubkey="BAD")  # type: ignore[arg-type]
    assert any("expected_pubkey must be" in e for e in accum_nondict), accum_nondict
    assert any("expected_pqc_pubkey invalid" in e for e in accum_nondict), accum_nondict
    assert any("bundle is not a JSON object" in e for e in accum_nondict), accum_nondict


def test_check_main_legacy_pl_usage_token_and_duplicate_pin_flags(tmp_path: Path, capsys):
    raw = b"check-cli-flags\n"
    signed_c = build_ai_bundle(content_bytes=raw, ai_claim="cli flags", sign_privkey=PRIV_A, confirmations_btc=1)
    signed_c["profile"] = "CHECK-V1"
    signed_c["content_utf8"] = raw.decode("utf-8")
    cpath = tmp_path / "doc.json"
    cpath.write_text(json.dumps(signed_c) + "\n", encoding="utf-8")

    # Missing arg after --expected-pubkey with --legacy-pl-check -> niezgodne\n + USAGE\n
    rc = check_main(["--legacy-pl-check", "--expected-pubkey"])
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == "niezgodne\n" and cap.err == "USAGE\n"

    rc = check_main(["--legacy-pl-check", "--expected-pqc-pubkey"])
    cap = capsys.readouterr()
    assert rc == 1 and cap.out == "niezgodne\n" and cap.err == "USAGE\n"

    # Duplicate --expected-pubkey / --expected-pqc-pubkey rejected with USAGE
    for dup_args, exp_out in (
        ([str(cpath), "--expected-pubkey", PUB_A, "--expected-pubkey", PUB_B], "FAIL\n"),
        ([str(cpath), f"--expected-pubkey={PUB_A}", f"--expected-pubkey={PUB_B}"], "FAIL\n"),
        ([str(cpath), "--expected-pubkey", PUB_A, f"--expected-pubkey={PUB_B}"], "FAIL\n"),
        ([str(cpath), "--expected-pqc-pubkey", "ab" * 32, "--expected-pqc-pubkey", "cd" * 32], "FAIL\n"),
        ([str(cpath), f"--expected-pqc-pubkey={'ab'*32}", f"--expected-pqc-pubkey={'cd'*32}"], "FAIL\n"),
        (["--expected-pubkey", PUB_A, "--expected-pubkey", PUB_B, "--legacy-pl-check", str(cpath)], "niezgodne\n"),
    ):
        rc_dup = check_main(dup_args)
        cap_dup = capsys.readouterr()
        assert rc_dup == 1 and cap_dup.out == exp_out and cap_dup.err == "USAGE\n", (dup_args, cap_dup)


def test_manifest_strict_validation_duplicates_order_missing_fields_and_paths(tmp_path: Path):
    def _write_json(name: str, obj: dict) -> str:
        p = tmp_path / name
        p.write_text(json.dumps(obj) + "\n", encoding="utf-8")
        return str(p)

    # Duplicate paths with matching file_count and root_sha256 -> rejected
    dup_files = [{"path": "a.txt", "sha256": "11" * 32}, {"path": "a.txt", "sha256": "22" * 32}]
    dup_p = _write_json("dup.json", {
        "schema": "veritas_manifest_v1",
        "files": dup_files,
        "file_count": 2,
        "root_sha256": root_sha256(dup_files),
    })
    with pytest.raises(ValueError, match="duplicate"):
        load_manifest(dup_p)

    # Unsorted order with matching file_count and root_sha256 -> rejected
    unsorted_files = [{"path": "b.txt", "sha256": "11" * 32}, {"path": "a.txt", "sha256": "22" * 32}]
    unsorted_p = _write_json("unsorted.json", {
        "schema": "veritas_manifest_v1",
        "files": unsorted_files,
        "file_count": 2,
        "root_sha256": root_sha256(unsorted_files),
    })
    with pytest.raises(ValueError, match="sorted"):
        load_manifest(unsorted_p)

    # Missing or null schema / files / file_count / root_sha256, wrong schema, uppercase root_sha256
    valid_files = [{"path": "a.txt", "sha256": "11" * 32}]
    valid_root = root_sha256(valid_files)
    bad_manifests = [
        {"files": valid_files, "file_count": 1, "root_sha256": valid_root},
        {"schema": None, "files": valid_files, "file_count": 1, "root_sha256": valid_root},
        {"schema": "evil_schema", "files": valid_files, "file_count": 1, "root_sha256": valid_root},
        {"schema": "veritas_manifest_v1", "file_count": 1, "root_sha256": valid_root},
        {"schema": "veritas_manifest_v1", "files": None, "file_count": 1, "root_sha256": valid_root},
        {"schema": "veritas_manifest_v1", "files": valid_files, "root_sha256": valid_root},
        {"schema": "veritas_manifest_v1", "files": valid_files, "file_count": None, "root_sha256": valid_root},
        {"schema": "veritas_manifest_v1", "files": valid_files, "file_count": 1},
        {"schema": "veritas_manifest_v1", "files": valid_files, "file_count": 1, "root_sha256": None},
        {"schema": "veritas_manifest_v1", "files": valid_files, "file_count": 1, "root_sha256": valid_root.upper()},
    ]
    for idx, bad_m in enumerate(bad_manifests):
        bp = _write_json(f"bad_{idx}.json", bad_m)
        with pytest.raises(ValueError):
            load_manifest(bp)

    # Non-canonical paths rejected by _validate_rel_path and load_manifest
    for bad_rel in ("./a", "a//b", "a/./b", ".", "a/", "a/."):
        with pytest.raises(ValueError, match="non-canonical"):
            _validate_rel_path(bad_rel)
        bp = _write_json(f"bad_rel_{abs(hash(bad_rel))}.json", {
            "schema": "veritas_manifest_v1",
            "files": [{"path": bad_rel, "sha256": "11" * 32}],
            "file_count": 1,
            "root_sha256": "00" * 32,
        })
        with pytest.raises(ValueError, match="non-canonical"):
            load_manifest(bp)


def test_robot_mesh_export_rejects_symlinks_and_existing_outputs(tmp_path: Path):
    import threading
    from types import SimpleNamespace

    fake_sup = SimpleNamespace(
        _lock=threading.Lock(),
        gate=SimpleNamespace(verify=lambda: (True, 0, "ok")),
    )

    # 1. Pre-existing mission_manifest.json -> ValueError, original untouched, no artifacts/ created
    out_existing_manifest = tmp_path / "existing_manifest"
    out_existing_manifest.mkdir()
    m_file = out_existing_manifest / "mission_manifest.json"
    m_file.write_text("keep-manifest\n", encoding="utf-8")
    with pytest.raises(ValueError, match="existing manifest"):
        export_mission_bundle(fake_sup, str(out_existing_manifest))
    assert m_file.read_text(encoding="utf-8") == "keep-manifest\n"
    assert not (out_existing_manifest / "artifacts").exists()

    # 2. Pre-existing mission_bundle.json -> ValueError, original untouched, no artifacts/ created
    out_existing_bundle = tmp_path / "existing_bundle"
    out_existing_bundle.mkdir()
    b_file = out_existing_bundle / "mission_bundle.json"
    b_file.write_text("keep-bundle\n", encoding="utf-8")
    with pytest.raises(ValueError, match="existing bundle"):
        export_mission_bundle(fake_sup, str(out_existing_bundle))
    assert b_file.read_text(encoding="utf-8") == "keep-bundle\n"
    assert not (out_existing_bundle / "artifacts").exists()

    # 3. Dangling symlink and symlink-to-empty-dir at out_dir/artifacts -> ValueError
    out_dangling = tmp_path / "out_dangling"
    out_dangling.mkdir()
    dangling_link = out_dangling / "artifacts"

    out_dir_link = tmp_path / "out_dir_link"
    out_dir_link.mkdir()
    empty_target = tmp_path / "empty_target"
    empty_target.mkdir()
    dir_link = out_dir_link / "artifacts"

    symlinks_created = False
    try:
        os.symlink(str(tmp_path / "does_not_exist"), str(dangling_link))
        os.symlink(str(empty_target), str(dir_link), target_is_directory=True)
        symlinks_created = True
    except (OSError, NotImplementedError):
        symlinks_created = False

    if symlinks_created:
        with pytest.raises(ValueError, match="symlink"):
            export_mission_bundle(fake_sup, str(out_dangling))
        with pytest.raises(ValueError, match="symlink"):
            export_mission_bundle(fake_sup, str(out_dir_link))
        assert list(empty_target.iterdir()) == []
    else:
        with patch.object(os.path, "islink", side_effect=lambda p: os.path.abspath(p) == os.path.abspath(str(dangling_link))):
            with pytest.raises(ValueError, match="symlink"):
                export_mission_bundle(fake_sup, str(out_dangling))


def test_build_ai_bundle_rejects_invalid_signatures_types_when_unsigned():
    for bad_sigs in (False, True, "garbage", 123):
        with pytest.raises(TypeError, match="signatures must be a dict, list, or None"):
            build_ai_bundle(content_bytes=b"hello", signatures=bad_sigs)  # type: ignore[arg-type]

    # Empty list stays list (not coerced to {}) when unsigned
    b_list = build_ai_bundle(content_bytes=b"hello", signatures=[])  # type: ignore[arg-type]
    assert b_list["signatures"] == []


def test_key_pinning_rejects_sigless_list_entries_standalone():
    base = build_ai_bundle(content_bytes=b"sigless-list-pin", ai_claim="standalone pin", confirmations_btc=2)
    base["identity"] = {"key_type": "bip340-untweaked-xonly", "pubkey_xonly": PUB_A}
    bd = compute_bundle_digest(base)
    msg_v1 = canonical_bundle_signing_bytes(base)
    sig_a = sign_schnorr(PRIV_A, msg_v1).hex()

    b_trailing_garbage = copy.deepcopy(base)
    b_trailing_garbage["signatures"] = [
        {"scheme": BUNDLE_SIG_SCHEME_V1, "bundle_digest": bd, "pubkey": PUB_A, "schnorr_hex": sig_a},
        {"invalid": "garbage"},
    ]
    errs_garbage = verify_bundle_key_pins(b_trailing_garbage, expected_pubkey=PUB_A)
    assert any("missing schnorr_hex" in e for e in errs_garbage), errs_garbage

    b_empty_dict = copy.deepcopy(base)
    b_empty_dict["signatures"] = [{}]
    errs_empty = verify_bundle_key_pins(b_empty_dict, expected_pubkey=PUB_A)
    assert any("missing schnorr_hex" in e for e in errs_empty), errs_empty


def test_op_return_rejects_empty_payload_and_accepts_one_byte(capsys):
    with pytest.raises(ValueError, match="empty"):
        build_op_return_script(b"")

    for argv in (["op-return", ""], ["op-return", "--utf8", ""], ["op-return", "--hex", ""]):
        assert cli_main(argv) == 1
        assert "FAIL op-return:" in capsys.readouterr().err

    s1 = build_op_return_script(b"x")
    assert s1 == bytes.fromhex("6a0178")
    assert not validate_op_return_hex(s1.hex())
