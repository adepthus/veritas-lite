# -*- coding: utf-8 -*-
"""Hostile & property tests for VERITAS-STREAM-V1, RFC 6962 proofs, and EQUIVOCATION_PROOF."""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from veritas_lite import pqc_core
from veritas_lite._stream_merkle import (
    compute_merkle_root,
    merkle_consistency_proof,
    merkle_inclusion_proof,
    verify_merkle_consistency_proof,
    verify_merkle_inclusion_proof,
)
from veritas_lite.cli import main as cli_main
from veritas_lite.pqc_core import PQC_BACKEND_UNAVAILABLE, PQC_REQUIRED_DOWNGRADE_REJECTED, generate_pqc_keypair
from veritas_lite.stream import (
    ERR_EQUIVOCATION_INCONSISTENT_HISTORY,
    ERR_EQUIVOCATION_POST_EOS,
    ERR_EQUIVOCATION_SAME_SEQ,
    ERR_TRUNCATED_STREAM,
    StreamError,
    VeritasStream,
    detect_equivocation,
    main as stream_cli_main,
    verify_checkpoint,
    verify_equivocation_proof,
    verify_stream,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
VECTORS_DIR = REPO_ROOT / "test_vectors" / "stream_v1"


def _load_vec(name: str) -> Dict[str, Any]:
    return json.loads((VECTORS_DIR / name).read_text(encoding="utf-8"))


def _require_pqc_or_skip():
    backend = pqc_core.get_pqc_backend()
    if backend is None:
        if os.environ.get("VERITAS_REQUIRE_PQC_TESTS") == "1":
            pytest.fail("VERITAS_REQUIRE_PQC_TESTS=1 is set but no PQC backend is installed")
        pytest.skip("Optional [pqc] backend not installed")
    return backend


def test_rfc6962_inclusion_and_consistency_exhaustive_1_to_16():
    leaves = [f"leaf-{i}".encode("utf-8") for i in range(16)]
    for n in range(1, 17):
        root_n = compute_merkle_root(leaves[:n])
        for idx in range(n):
            inc = merkle_inclusion_proof(leaves[:n], idx)
            assert verify_merkle_inclusion_proof(leaves[idx], inc, root_n) is True
            assert verify_merkle_inclusion_proof(leaves[idx] + b"X", inc, root_n) is False

    for m in range(1, 17):
        root_m = compute_merkle_root(leaves[:m])
        for n in range(m, 17):
            root_n = compute_merkle_root(leaves[:n])
            proof = merkle_consistency_proof(leaves, m, n)
            assert verify_merkle_consistency_proof(m, n, root_m, root_n, proof) is True
            if m < n:
                assert verify_merkle_consistency_proof(m, n, root_m, bytes([root_n[0] ^ 1]) + root_n[1:], proof) is False
                assert verify_merkle_consistency_proof(m, n, bytes([root_m[0] ^ 1]) + root_m[1:], root_n, proof) is False
                assert verify_merkle_consistency_proof(m, n, root_m, root_n, proof[:-1]) is False


def test_stream_vectors_pass_and_convict():
    stream_doc = _load_vec("valid_stream_v1.json")
    ok, errs = verify_stream(stream_doc, require_eos=True)
    assert ok is True and errs == []

    for vec_name, expected_viol in (
        ("equivocation_same_seq.json", ERR_EQUIVOCATION_SAME_SEQ),
        ("equivocation_post_eos.json", ERR_EQUIVOCATION_POST_EOS),
    ):
        proof_doc = _load_vec(vec_name)
        assert proof_doc["violation"] == expected_viol
        ok_eq, errs_eq = verify_equivocation_proof(proof_doc)
        assert ok_eq is True, f"{vec_name}: {errs_eq}"


def test_stream_integrity_attacks_and_eos_truncation():
    sk = bytes.fromhex("66" * 32)
    s = VeritasStream("stream-alpha", privkey=sk, checkpoint_interval=2, anchor_after_block_hash="aa" * 32)
    payloads = [b"c0", b"c1", b"c2", b"c3"]
    for p in payloads[:3]:
        s.append(p, witness_roots={"peer-1": "bb" * 32})

    # Uncheckpointed trailing chunk (seq=2) must fail closed even with require_eos=False
    uncheckpointed_doc = s.to_dict()
    ok_u, errs_u = verify_stream(uncheckpointed_doc, payloads=payloads[:3], require_eos=False)
    assert ok_u is False and any(ERR_TRUNCATED_STREAM in e for e in errs_u)

    # Checkpoint tip (without EOS) -> ok with require_eos=False, TRUNCATED_STREAM with require_eos=True
    s.checkpoint(is_eos=False)
    open_doc = s.to_dict()
    assert verify_stream(open_doc, payloads=payloads[:3], require_eos=False)[0] is True
    ok_t, errs_t = verify_stream(open_doc, payloads=payloads[:3], require_eos=True)
    assert ok_t is False and any(ERR_TRUNCATED_STREAM in e for e in errs_t)

    # Append final chunk and seal EOS
    s.append(payloads[3])
    s.close(anchor_before_ots="sha256:" + ("cc" * 32))
    closed_doc = s.to_dict()
    assert verify_stream(closed_doc, payloads=payloads, require_eos=True)[0] is True

    # Appending after EOS raises fail-closed StreamError
    with pytest.raises(StreamError, match=ERR_EQUIVOCATION_POST_EOS):
        s.append(b"c4-post-eos")

    # Attack 1: Drop chunk from the middle -> seq / prev_chunk_hash discontinuity
    dropped = copy.deepcopy(closed_doc)
    dropped["chunks"].pop(1)
    assert verify_stream(dropped, require_eos=True)[0] is False

    # Attack 2: 1-bit flip in payload against sealed hashes
    mutated_payloads = list(payloads)
    mutated_payloads[2] = b"C2"
    assert verify_stream(closed_doc, payloads=mutated_payloads, require_eos=True)[0] is False

    # Attack 3: 1-bit flip in chunk hash
    bad_hash = copy.deepcopy(closed_doc)
    ch1 = bad_hash["chunks"][1]["chunk_sha256"]
    bad_hash["chunks"][1]["chunk_sha256"] = ("0" if ch1[0] != "0" else "1") + ch1[1:]
    assert verify_stream(bad_hash, require_eos=True)[0] is False

    # Attack 4: Invalid Time-Sandwich / witness metadata on checkpoint
    bad_meta = copy.deepcopy(closed_doc)
    bad_meta["checkpoints"][0]["anchor_after_block_hash"] = "INVALID_UPPERCASE"
    assert verify_checkpoint(bad_meta["checkpoints"][0])[0] is False


def test_equivocation_inconsistent_history_and_anti_framing():
    sk_curator = bytes.fromhex("77" * 32)
    sk_other = bytes.fromhex("88" * 32)

    # Branch A: curator commits [a0, a1, a2] and signs cp_a at seq=2
    s_a = VeritasStream("forked-log", privkey=sk_curator, checkpoint_interval=10)
    for msg in (b"a0", b"a1", b"a2"):
        s_a.append(msg)
    cp_a = s_a.checkpoint(is_eos=False)

    # Branch B: same curator silently rewrites chunk 0 and signs cp_b at seq=3
    s_b = VeritasStream("forked-log", privkey=sk_curator, checkpoint_interval=10)
    for msg in (b"a0-REWRITTEN", b"a1", b"a2", b"a3"):
        s_b.append(msg)
    cp_b = s_b.close()
    doc_b = s_b.to_dict()

    # Honest extension produces None (no equivocation):
    assert detect_equivocation(s_a.checkpoints[0], s_a.checkpoints[0]) is None
    assert detect_equivocation(cp_a, VeritasStream("different", privkey=sk_curator).checkpoint() if False else cp_a) is None

    honest_ext = VeritasStream("forked-log", privkey=sk_curator, checkpoint_interval=10)
    for msg in (b"a0", b"a1", b"a2"):
        honest_ext.append(msg)
    honest_cp0 = honest_ext.checkpoint(is_eos=False)
    honest_ext.append(b"a3")
    honest_cp1 = honest_ext.close()
    assert detect_equivocation(honest_cp0, honest_cp1, stream_b=honest_ext.to_dict()) is None

    # Forked history IS caught & proven self-verifiably in O(log N):
    proof = detect_equivocation(cp_a, cp_b, stream_b=doc_b)
    assert proof is not None and proof["violation"] == ERR_EQUIVOCATION_INCONSISTENT_HISTORY
    assert "second_leaf_hashes" not in proof and "actual_prefix_root" in proof
    assert verify_equivocation_proof(proof) == (True, [])

    # Anti-framing 1: Forged signature on cp_b -> REJECTED fail-closed
    forged_sig_proof = copy.deepcopy(proof)
    shex = forged_sig_proof["checkpoint_b"]["schnorr_hex"]
    forged_sig_proof["checkpoint_b"]["schnorr_hex"] = shex[:-1] + ("0" if shex[-1] != "0" else "1")
    ok_f1, errs_f1 = verify_equivocation_proof(forged_sig_proof)
    assert ok_f1 is False and any("anti-framing" in e for e in errs_f1)

    # Anti-framing 2: Different curator key -> REJECTED
    s_other = VeritasStream("forked-log", privkey=sk_other, checkpoint_interval=10)
    s_other.append(b"other")
    cp_other = s_other.checkpoint()
    assert detect_equivocation(cp_a, cp_other) is None

    # Anti-framing 3: Honest pair wrapped as fake INCONSISTENT_HISTORY -> REJECTED
    fake_acc = {
        "schema": "veritas_equivocation_proof_v1",
        "violation": ERR_EQUIVOCATION_INCONSISTENT_HISTORY,
        "stream_id": "forked-log",
        "checkpoint_a": honest_cp0,
        "checkpoint_b": honest_cp1,
        "actual_prefix_root": honest_cp0["tree_root"],
        "consistency_proof": honest_ext.consistency_proof(2, 3)["proof"],
    }
    assert verify_equivocation_proof(fake_acc)[0] is False


def test_stream_hybrid_v2_pqc_and_downgrade_guards(monkeypatch):
    _require_pqc_or_skip()

    sk_bip = bytes.fromhex("99" * 32)
    pqc_kp = generate_pqc_keypair()
    sk_pqc = bytes.fromhex(pqc_kp["pqc_privkey_hex"])

    s_v2 = VeritasStream("pqc-stream", privkey=sk_bip, pqc_privkey=sk_pqc, checkpoint_interval=1)
    s_v2.append(b"telemetry-0")
    s_v2.close()
    doc_v2 = s_v2.to_dict()

    assert verify_stream(doc_v2, require_eos=True, require_pqc=True) == (True, [])

    # Equivocation matching ONLY on PQC pubkey (attacker rotates BIP-340 key on fork!)
    sk_bip_alt = bytes.fromhex("aa" * 32)
    s_v2_alt = VeritasStream("pqc-stream", privkey=sk_bip_alt, pqc_privkey=sk_pqc, checkpoint_interval=10)
    s_v2_alt.append(b"telemetry-0-ALT")
    cp_alt = s_v2_alt.checkpoint(is_eos=False)  # same seq=0, same PQC key, different BIP-340 key & root!
    eq_pqc = detect_equivocation(doc_v2["checkpoints"][0], cp_alt, require_pqc=True)
    assert eq_pqc is not None and eq_pqc["violation"] == ERR_EQUIVOCATION_SAME_SEQ
    assert verify_equivocation_proof(eq_pqc, require_pqc=True) == (True, [])

    # v1 stream rejected with PQC_REQUIRED_DOWNGRADE_REJECTED when require_pqc=True
    v1_doc = _load_vec("valid_stream_v1.json")
    ok_down, errs_down = verify_stream(v1_doc, require_pqc=True)
    assert ok_down is False and any(PQC_REQUIRED_DOWNGRADE_REJECTED in e for e in errs_down)

    # Simulated absent backend -> v2 FAILS closed with PQC_BACKEND_UNAVAILABLE (no silent fallback!)
    monkeypatch.setattr(pqc_core, "get_pqc_backend", lambda preferred=None: None)
    ok_no, errs_no = verify_stream(doc_v2, require_pqc=False)
    assert ok_no is False and any(PQC_BACKEND_UNAVAILABLE in e for e in errs_no)


def test_stream_cli_and_examples_e2e(tmp_path):
    stream_file = tmp_path / "stream.json"
    stream_file.write_text((VECTORS_DIR / "valid_stream_v1.json").read_text(encoding="utf-8"), encoding="utf-8")
    eq_file = tmp_path / "eq.json"
    eq_file.write_text((VECTORS_DIR / "equivocation_same_seq.json").read_text(encoding="utf-8"), encoding="utf-8")

    assert stream_cli_main(["verify", str(stream_file)]) == 0
    assert cli_main(["stream", "verify", str(stream_file)]) == 0
    assert stream_cli_main(["verify-equivocation", str(eq_file)]) == 0
    assert cli_main(["stream", "verify-equivocation", str(eq_file)]) == 0

    for demo_rel in ("examples/mcp_tool_gate_demo.py", "examples/stream_equivocation_demo.py"):
        res = subprocess.run(
            [sys.executable, str(REPO_ROOT / demo_rel)],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, f"{demo_rel} failed:\nSTDOUT:{res.stdout}\nSTDERR:{res.stderr}"
