# -*- coding: utf-8 -*-
"""Tests for the persistent Agent Flight Recorder (veritas_iteration_loop)."""
from __future__ import annotations

import pytest

from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.veritas_iteration_loop import (
    AnteriorIterationLoop,
    IterationLoopError,
    append_step_jsonl,
    load_chain_jsonl,
    sha256_hex,
    transition_verifiability,
    verify_chain,
    verify_chain_jsonl,
)

PRIV = bytes.fromhex("22" * 32)
PUB = xonly_pubkey_from_privkey(PRIV).hex()


def test_persistent_flight_recorder_signed_and_tamper_detection(tmp_path):
    chain_file = tmp_path / "agent.jsonl"
    s0 = append_step_jsonl(
        str(chain_file),
        hypothesis="Run unit tests before deploy",
        falsifier="Any failing test halts deploy",
        input_sha256=sha256_hex("commit_abc"),
        procedure_sha256=sha256_hex("pytest"),
        output_sha256=sha256_hex("100_passed"),
        privkey=PRIV,
    )
    s1 = append_step_jsonl(
        str(chain_file),
        hypothesis="Publish release candidate",
        falsifier="Human veto cancels release",
        input_sha256=s0.rolling_hash,
        procedure_sha256=sha256_hex("release_script"),
        output_sha256=sha256_hex("rc_ready"),
        privkey=PRIV,
    )
    assert s1.parent_rolling_hash == s0.rolling_hash
    assert s1.verifiability == "UNVERIFIED"

    ok, count, msg = verify_chain_jsonl(str(chain_file), require_signatures=True, expected_pubkey=PUB)
    assert ok and count == 2 and "OK" in msg

    # Wrong expected pubkey fails closed
    ok_bad_pk, _, _ = verify_chain_jsonl(str(chain_file), require_signatures=True, expected_pubkey="33" * 32)
    assert not ok_bad_pk

    # Tamper 1 byte -> verify fails AND subsequent append fails closed
    text = chain_file.read_text(encoding="utf-8")
    chain_file.write_text(text.replace("Publish", "publish", 1), encoding="utf-8")
    ok_tamper, _, _ = verify_chain_jsonl(str(chain_file), require_signatures=True)
    assert not ok_tamper

    with pytest.raises(IterationLoopError):
        append_step_jsonl(
            str(chain_file),
            hypothesis="Keep going after tamper",
            falsifier="Must fail closed",
            input_sha256=sha256_hex("a"),
            procedure_sha256=sha256_hex("b"),
            output_sha256=sha256_hex("c"),
        )


def test_challenged_annotation_preserves_chain_while_self_settlement_refused():
    loop = AnteriorIterationLoop()
    s0 = loop.advance(
        hypothesis="H0",
        falsifier="F0",
        input_sha256=sha256_hex("in0"),
        procedure_sha256=sha256_hex("p0"),
        output_sha256=sha256_hex("out0"),
    )
    s1 = loop.advance(
        hypothesis="H1",
        falsifier="F1",
        input_sha256=sha256_hex("in1"),
        procedure_sha256=sha256_hex("p1"),
        output_sha256=sha256_hex("out1"),
    )
    challenged_s0 = transition_verifiability(s0, "CHALLENGED", challenge_ref="ext_dispute_001")
    assert verify_chain([challenged_s0, s1]) is True

    with pytest.raises(IterationLoopError):
        transition_verifiability(s0, "CHALLENGED", challenge_ref=s0.rolling_hash)

    with pytest.raises(IterationLoopError):
        transition_verifiability(s0, "SETTLED_BY_ORACLE")

    with pytest.raises(IterationLoopError):
        transition_verifiability(s0, "SETTLED_BY_CONSENSUS")
