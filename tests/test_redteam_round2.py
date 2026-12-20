# -*- coding: utf-8 -*-
"""Red-Team Round 2 adversarial regression tests for `veritas-lite` v1.1.0.

Proves fail-closed behavior for all 10 Round-2 security findings (#1-#10):
  #1  Anti-Self-Certification bypass via empty `identity={}`, mismatched
      `identity.taproot_xonly` vs `signatures.pubkey`, anonymous unsigned
      bundles claiming SETTLED_*/CHALLENGED, and injected `claimant_pubkey`
      inside Layer-2 `m_verifiability` (both `veritas_ai_verify` & `veritas_check`).
  #2  Passenger pubkeys in `verifier_pubkeys` and `quorum_pubkeys` rejected.
  #3  Mutating `window_blocks` invalidates `SETTLED_BY_CONSENSUS` `quorum_sigs`;
      control chars (`\\n`, `\\r`, `\\x00`) rejected in `counter_seal_id` /
      `challenge_txid` / `evidence_ref`.
  #4  Stripping `signer_pubkey`/`schnorr_signature` from step #0 in a signed
      `VeritasToolGate` chain blocks step #1 with `PreExecutionGateError` (0 side effects).
  #5  Deterministic `_normalize_for_json` / `_canonical_json_bytes` for
      `bytes`/`set`/`tuple`/`Path`/custom objects (no memory addresses);
      `call_tool_async` `asyncio.CancelledError` records `[POST:...:CANCELLED]`
      and re-raises; `record_outcome` errors wrapped in `PreExecutionGateError`.
  #6  Non-bool `"dual_rail_final": "false"` rejected; `veritas_ai_verify.main()`
      on missing/corrupt JSON returns exit 1 cleanly; list-form `signatures`
      `bundle_digest` mismatch rejected; non-scalar `truth_score: [1.0]` at
      top-level and inside `bundle["extra"]` rejected (both verifiers).
  #7  Sidecar `.lock` allows concurrent reads of flight-recorder JSONL;
      `audit_trail.py` fails closed on corrupt JSON line, catches signer/scheme
      stripping via `HASH_MISMATCH`, and verifies domain-separated
      `veritas/flight-step/v1` and `veritas/audit-entry/v1` (+ legacy fallback).
  #8  `merkle_sha256` `0x00`/`0x01` leaf-vs-internal second-preimage resistance;
      ASN.1 DER parser in `extract_rfc3161_sha256` rejects decoy OID bytes while
      parsing valid DER `MessageImprint`; `verify_ots_file` per-attestation
      height/merkle-root verification (fails closed on multi-height proof with
      a single header).
  #9  `veritas_manifest.py` includes `dist/` files and rejects `\\t`/`\\n`/`\\r`/`\\x00`
      control characters in paths with `ValueError`.
  #10 `derive_bip86_receive` exposes distinct `internal_xonly` (P) and tweaked
      `output_xonly` (Q) alongside backward-compatible `xonly`.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict

import pytest

from veritas_lite.agent_gate import (
    PreExecutionGateError,
    VeritasToolGate,
    _canonical_json_bytes,
    _normalize_for_json,
)
from veritas_lite.audit_trail import AuditTrailError, VeritasAuditTrail
from veritas_lite.crypto_core import (
    derive_bip86_receive,
    sign_schnorr,
    sign_schnorr_digest,
    xonly_pubkey_from_privkey,
)
from veritas_lite.timestamp_engine import (
    build_rfc3161_timestamp_req,
    extract_rfc3161_sha256,
    merkle_sha256,
    verify_ots_file,
)
from veritas_lite.veritas_ai_bundle import (
    BUNDLE_SIG_SCHEME_V1,
    build_ai_bundle,
    build_epistemic_mass_section,
    canonical_bundle_signing_bytes,
    compute_bundle_digest,
)
from veritas_lite.veritas_ai_verify import main as ai_verify_main, verify_bundle_dict
from veritas_lite.veritas_check import check_document
from veritas_lite.veritas_engine import (
    sign_challenge_evidence,
    sign_settlement_evidence,
    validate_verifiability_evidence,
    verify_irreversibility_score,
)
from veritas_lite.veritas_iteration_loop import (
    STEP_SIG_SCHEME_V1,
    IterationLoopError,
    IterationStep,
    _sidecar_file_lock,
    advance,
    append_step_jsonl,
    load_chain_jsonl,
    sha256_hex,
    verify_chain,
    verify_chain_jsonl,
)
from veritas_lite.veritas_manifest import build_manifest, load_manifest, root_sha256

ATTACKER_PRIV = bytes.fromhex("11" * 32)
VERIFIER_1_PRIV = bytes.fromhex("22" * 32)
VERIFIER_2_PRIV = bytes.fromhex("33" * 32)
DUMMY_PRIV = bytes.fromhex("44" * 32)

ATTACKER_PUB = xonly_pubkey_from_privkey(ATTACKER_PRIV).hex()
VERIFIER_1_PUB = xonly_pubkey_from_privkey(VERIFIER_1_PRIV).hex()
VERIFIER_2_PUB = xonly_pubkey_from_privkey(VERIFIER_2_PRIV).hex()
DUMMY_PUB = xonly_pubkey_from_privkey(DUMMY_PRIV).hex()


def _make_checkable_bundle(tmp_path: Path, *, sign_privkey=ATTACKER_PRIV) -> Dict[str, Any]:
    """Build a valid bundle that also carries `content_utf8` for `veritas_check.check_document`."""
    content_text = '{"dataset":"redteam-round2"}\n'
    artifact = tmp_path / "artifact.json"
    artifact.write_bytes(content_text.encode("utf-8"))
    bundle = build_ai_bundle(
        content_path=str(artifact),
        ai_claim="Red-team round-2 claim",
        sign_privkey=sign_privkey,
        confirmations_btc=6,
    )
    bundle["content_utf8"] = content_text
    # Re-sign envelope if signed (content_utf8 is not in AUTHOR_COMMITMENT_FIELDS, so digest is unchanged)
    return bundle


def _attach_oracle_settlement(bundle: Dict[str, Any], signer_privkeys) -> Dict[str, Any]:
    b_digest = compute_bundle_digest(bundle)
    ev = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        bundle_digest=b_digest,
        mechanism="bitvm_fraud_proof",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=signer_privkeys,
    )
    bundle["epistemic_mass"] = build_epistemic_mass_section(confirmations_btc=6)
    bundle["epistemic_mass"]["m_verifiability"] = {
        "state": "SETTLED_BY_ORACLE",
        "notice": "forged oracle settlement",
        **ev,
    }
    return bundle


# =============================================================================
# CRITICAL #1: Anti-Self-Certification bypasses
# =============================================================================

def test_rt1_empty_identity_self_settlement_rejected_both_verifiers(tmp_path: Path):
    bundle = _make_checkable_bundle(tmp_path, sign_privkey=None)
    bundle["identity"] = {}
    b_digest = compute_bundle_digest(bundle)
    # Attacker signs bundle with explicit signatures.pubkey while leaving identity={}
    bundle["signatures"] = {
        "scheme": BUNDLE_SIG_SCHEME_V1,
        "pubkey": ATTACKER_PUB,
        "bundle_digest": b_digest,
        "schnorr_hex": sign_schnorr(ATTACKER_PRIV, canonical_bundle_signing_bytes(bundle)).hex(),
    }
    _attach_oracle_settlement(bundle, [ATTACKER_PRIV])

    errs, _ = verify_bundle_dict(bundle)
    assert any("Anti-Self-Certification" in e for e in errs), f"Expected Anti-Self-Certification error, got: {errs}"

    ok, reason = check_document(bundle)
    assert ok is False and reason == "SELF_CERTIFIED"


def test_rt1_mismatched_identity_vs_signature_pubkey_rejected(tmp_path: Path):
    bundle = _make_checkable_bundle(tmp_path, sign_privkey=None)
    bundle["identity"] = {"taproot_xonly": DUMMY_PUB}
    b_digest = compute_bundle_digest(bundle)
    bundle["signatures"] = {
        "scheme": BUNDLE_SIG_SCHEME_V1,
        "pubkey": ATTACKER_PUB,
        "bundle_digest": b_digest,
        "schnorr_hex": sign_schnorr(ATTACKER_PRIV, canonical_bundle_signing_bytes(bundle)).hex(),
    }
    # Attacker tries to self-settle as ATTACKER_PUB while hiding behind identity=DUMMY_PUB
    _attach_oracle_settlement(bundle, [ATTACKER_PRIV])

    errs, _ = verify_bundle_dict(bundle)
    assert any("pubkey mismatch" in e for e in errs), f"Expected pubkey mismatch error, got: {errs}"
    assert any("Anti-Self-Certification" in e for e in errs), f"Expected Anti-Self-Certification error, got: {errs}"

    ok, reason = check_document(bundle)
    assert ok is False and reason in ("SELF_CERTIFIED", "SIGNATURE")


def test_rt1_anonymous_unsigned_settled_and_challenged_rejected(tmp_path: Path):
    # Completely anonymous unsigned bundle (identity={}, signatures={})
    for state in ("SETTLED_BY_ORACLE", "SETTLED_BY_CONSENSUS", "CHALLENGED"):
        bundle = _make_checkable_bundle(tmp_path, sign_privkey=None)
        bundle["identity"] = {}
        bundle["signatures"] = {}
        b_digest = compute_bundle_digest(bundle)

        if state == "SETTLED_BY_ORACLE":
            ev = sign_settlement_evidence(
                "SETTLED_BY_ORACLE",
                bundle_digest=b_digest,
                mechanism="bitvm_fraud_proof",
                evidence_ref="aa" * 32,
                resolution_hash="bb" * 32,
                signer_privkeys=[VERIFIER_1_PRIV],
            )
        elif state == "SETTLED_BY_CONSENSUS":
            ev = sign_settlement_evidence(
                "SETTLED_BY_CONSENSUS",
                bundle_digest=b_digest,
                mechanism="voice_power_kuhnian_window",
                evidence_ref="aa" * 32,
                window_blocks=144,
                signer_privkeys=[VERIFIER_1_PRIV, VERIFIER_2_PRIV],
            )
        else:
            ev = sign_challenge_evidence(
                VERIFIER_1_PRIV,
                bundle_digest=b_digest,
                challenge_txid="cc" * 32,
            )

        # Builder without claimant_pubkey must demote fail-closed to UNVERIFIED
        demoted_anon = build_epistemic_mass_section(
            confirmations_btc=6,
            verifiability_state=state,
            verifiability_evidence=ev,
        )
        assert demoted_anon["m_verifiability"]["state"] == "UNVERIFIED"

        # Forged anonymous bundle JSON carrying claimed SETTLED_*/CHALLENGED directly -> MUST FAIL CLOSED
        bundle["epistemic_mass"] = build_epistemic_mass_section(confirmations_btc=6)
        bundle["epistemic_mass"]["m_verifiability"] = {
            "state": state,
            "notice": "forged anonymous claim",
            **ev,
        }

        errs, _ = verify_bundle_dict(bundle)
        assert any("Anti-Self-Certification" in e for e in errs), f"{state}: expected Anti-Self-Certification, got {errs}"

        ok, reason = check_document(bundle)
        assert ok is False and reason == "SELF_CERTIFIED", f"{state}: got ok={ok}, reason={reason}"

        # Regression: injecting a fake throwaway claimant_pubkey inside Layer-2 m_verifiability MUST NOT bypass!
        bundle_injected = copy.deepcopy(bundle)
        bundle_injected["epistemic_mass"]["m_verifiability"]["claimant_pubkey"] = "de" * 32
        errs_inj, _ = verify_bundle_dict(bundle_injected)
        assert any("Anti-Self-Certification" in e for e in errs_inj), (
            f"{state}: Layer-2 injected claimant_pubkey bypassed anonymous Anti-Self-Certification! errs={errs_inj}"
        )


# =============================================================================
# CRITICAL #2: Passenger pubkeys in verifier_pubkeys and quorum_pubkeys
# =============================================================================

def test_rt2_passenger_pubkeys_rejected_oracle_and_consensus(tmp_path: Path):
    # 1) Oracle with 1 signed verifier + 2 unsigned "passenger" institutional pubkeys -> FAIL CLOSED
    b_oracle = _make_checkable_bundle(tmp_path, sign_privkey=ATTACKER_PRIV)
    b_digest = compute_bundle_digest(b_oracle)
    ev_oracle = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        bundle_digest=b_digest,
        mechanism="bitvm_fraud_proof",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[VERIFIER_1_PRIV],
    )
    # Builder itself must refuse to promote passenger-pubkey evidence (demotes to UNVERIFIED)
    ev_oracle_bad = copy.deepcopy(ev_oracle)
    ev_oracle_bad["verifier_pubkeys"] = [VERIFIER_1_PUB, VERIFIER_2_PUB, DUMMY_PUB]
    demoted = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=ev_oracle_bad,
        claimant_pubkey=ATTACKER_PUB,
        bundle_digest=b_digest,
    )
    assert demoted["m_verifiability"]["state"] == "UNVERIFIED"

    # Forged bundle JSON with passenger pubkeys injected after construction -> verifier MUST FAIL CLOSED
    b_oracle["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=ev_oracle,
        claimant_pubkey=ATTACKER_PUB,
        bundle_digest=b_digest,
    )
    assert b_oracle["epistemic_mass"]["m_verifiability"]["state"] == "SETTLED_BY_ORACLE"
    b_oracle["epistemic_mass"]["m_verifiability"]["verifier_pubkeys"] = [VERIFIER_1_PUB, VERIFIER_2_PUB, DUMMY_PUB]
    errs, _ = verify_bundle_dict(b_oracle)
    assert any("passenger" in e.lower() or "missing" in e.lower() for e in errs), f"Expected passenger rejection: {errs}"

    # 2) Consensus with 2 signed quorum members + 1 unsigned passenger pubkey -> FAIL CLOSED
    b_cons = _make_checkable_bundle(tmp_path, sign_privkey=ATTACKER_PRIV)
    b_digest_c = compute_bundle_digest(b_cons)
    ev_cons = sign_settlement_evidence(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=b_digest_c,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="aa" * 32,
        window_blocks=144,
        signer_privkeys=[VERIFIER_1_PRIV, VERIFIER_2_PRIV],
    )
    b_cons["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_CONSENSUS",
        verifiability_evidence=ev_cons,
        claimant_pubkey=ATTACKER_PUB,
        bundle_digest=b_digest_c,
    )
    assert b_cons["epistemic_mass"]["m_verifiability"]["state"] == "SETTLED_BY_CONSENSUS"
    b_cons["epistemic_mass"]["m_verifiability"]["quorum_pubkeys"] = [VERIFIER_1_PUB, VERIFIER_2_PUB, DUMMY_PUB]
    errs_c, _ = verify_bundle_dict(b_cons)
    assert any("passenger" in e.lower() or "missing" in e.lower() for e in errs_c), f"Expected quorum passenger rejection: {errs_c}"


# =============================================================================
# HIGH #3: Unsigned window_blocks & control-char injection
# =============================================================================

def test_rt3_window_blocks_bound_in_quorum_sigs_and_control_chars_rejected(tmp_path: Path):
    bundle = _make_checkable_bundle(tmp_path, sign_privkey=ATTACKER_PRIV)
    b_digest = compute_bundle_digest(bundle)
    ev = sign_settlement_evidence(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=b_digest,
        mechanism="voice_power_kuhnian_window",
        evidence_ref="aa" * 32,
        window_blocks=144,
        signer_privkeys=[VERIFIER_1_PRIV, VERIFIER_2_PRIV],
    )
    bundle["epistemic_mass"] = build_epistemic_mass_section(
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_CONSENSUS",
        verifiability_evidence=ev,
        claimant_pubkey=ATTACKER_PUB,
        bundle_digest=b_digest,
    )
    assert bundle["epistemic_mass"]["m_verifiability"]["state"] == "SETTLED_BY_CONSENSUS"
    errs_ok, _ = verify_bundle_dict(bundle)
    assert errs_ok == []

    # Mutate window_blocks (144 -> 52560) without re-signing quorum_sigs -> MUST FAIL CLOSED
    mutated = copy.deepcopy(bundle)
    mutated["epistemic_mass"]["m_verifiability"]["window_blocks"] = 52560
    errs_mut, _ = verify_bundle_dict(mutated)
    assert any("INVALID" in e for e in errs_mut), f"Expected signature invalidation on window_blocks tamper: {errs_mut}"

    # Control chars (\n, \r, \x00) rejected in counter_seal_id / challenge_txid / evidence_ref
    for bad_ch in ("\n", "\r", "\x00"):
        with pytest.raises(ValueError, match="control"):
            sign_challenge_evidence(VERIFIER_1_PRIV, bundle_digest=b_digest, counter_seal_id=f"seal{bad_ch}inject")
        with pytest.raises(ValueError, match="control"):
            sign_settlement_evidence(
                "SETTLED_BY_ORACLE",
                bundle_digest=b_digest,
                mechanism="bitvm_fraud_proof",
                evidence_ref=f"{'aa'*16}{bad_ch}{'aa'*16}",
                resolution_hash="bb" * 32,
                signer_privkeys=[VERIFIER_1_PRIV],
            )
        val_errs = validate_verifiability_evidence(
            "CHALLENGED",
            {
                "counter_seal_id": f"seal{bad_ch}evil",
                "challenger_pubkey": VERIFIER_1_PUB,
                "challenger_sig": "00" * 64,
            },
            claimant_pubkeys=[ATTACKER_PUB],
            bundle_digest=b_digest,
        )
        assert any("control" in e.lower() for e in val_errs)


# =============================================================================
# HIGH #4: Signature stripping on step #0 blocks step #1 in VeritasToolGate
# =============================================================================

def test_rt4_stripping_signature_from_step0_blocks_step1_zero_side_effects(tmp_path: Path):
    chain_file = tmp_path / "flight.jsonl"
    gate = VeritasToolGate(str(chain_file), privkey=ATTACKER_PRIV, require_signed_precommit=True)

    side_effects = []

    def tool_fn(x: int) -> int:
        side_effects.append(x)
        return x * 2

    assert gate.call_tool("calc", tool_fn, 5, hypothesis="compute 2*5", falsifier="result != 10") == 10
    assert side_effects == [5]

    # Strip signer_pubkey, schnorr_signature, and sig_scheme from step #0 on disk
    lines = chain_file.read_text(encoding="utf-8").splitlines()
    rec0 = json.loads(lines[0])
    rec0.pop("signer_pubkey", None)
    rec0.pop("schnorr_signature", None)
    rec0.pop("sig_scheme", None)
    lines[0] = json.dumps(rec0)
    chain_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # Next tool call MUST fail closed with PreExecutionGateError and ZERO side effects!
    with pytest.raises(PreExecutionGateError):
        gate.call_tool("calc", tool_fn, 99, hypothesis="compute 2*99", falsifier="result != 198")
    assert side_effects == [5], "Tool side effect ran despite stripped signature on step #0!"


# =============================================================================
# HIGH #5: Deterministic JSON normalization, async cancel, audit error wrapping
# =============================================================================

def test_rt5_canonical_json_determinism_and_no_memory_addresses():
    class _CustomObj:
        def __init__(self, a, b):
            self.a = a
            self.b = b

    class _SlotsObj:
        __slots__ = ("x", "y")

        def __init__(self, x, y):
            self.x = x
            self.y = y

    payload1 = {
        "raw": b"\x00\x01\xff",
        "tags": {"z", "a", "m"},
        "pair": (1, 2),
        "path": Path("a/b/c.txt"),
        "obj": _CustomObj(1, [b"hi"]),
        "slotted": _SlotsObj("k", {3, 1}),
    }
    payload2 = {
        "slotted": _SlotsObj("k", {1, 3}),
        "obj": _CustomObj(1, [b"hi"]),
        "path": Path("a/b/c.txt"),
        "pair": (1, 2),
        "tags": {"m", "z", "a"},
        "raw": bytearray(b"\x00\x01\xff"),
    }

    b1 = _canonical_json_bytes(payload1)
    b2 = _canonical_json_bytes(payload2)
    assert b1 == b2, "Two structurally identical payloads produced different canonical JSON!"
    assert b"0x" not in b1 and b" at 0x" not in b1
    assert _normalize_for_json(b"abc") == {"__type__": "bytes_b64", "v": "YWJj"}


def test_rt5_async_cancelled_error_recorded_and_audit_failure_wrapped(tmp_path: Path, monkeypatch):
    chain_file = tmp_path / "async_flight.jsonl"
    gate = VeritasToolGate(str(chain_file), privkey=ATTACKER_PRIV, require_signed_precommit=True)

    async def run_cancel():
        started = asyncio.Event()

        async def slow_tool():
            started.set()
            await asyncio.sleep(10)

        task = asyncio.create_task(
            gate.call_tool_async("slow_op", slow_tool, hypothesis="test cancel", falsifier="completes")
        )
        # Wait deterministically until precommit finished and slow_tool entered execution
        await asyncio.wait_for(started.wait(), timeout=5.0)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run_cancel())

    steps = load_chain_jsonl(str(chain_file))
    assert len(steps) == 2
    assert "[PRE:slow_op]" in steps[0].hypothesis
    assert "[POST:slow_op:CANCELLED]" in steps[1].hypothesis
    ok, count, _ = gate.verify()
    assert ok is True and count == 2

    # Post-execution audit commit failure MUST be wrapped into PreExecutionGateError (sync & async)
    monkeypatch.setattr(gate, "record_outcome", lambda *a, **kw: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(PreExecutionGateError, match="post-execution audit commit failed"):
        gate.call_tool("ok_op", lambda: 42, hypothesis="test wrap", falsifier="!= 42")

    async def _async_ok():
        return 42

    with pytest.raises(PreExecutionGateError, match="post-execution audit commit failed"):
        asyncio.run(gate.call_tool_async("ok_op", _async_ok, hypothesis="test wrap", falsifier="!= 42"))


# =============================================================================
# HIGH #6: dual_rail_final bool, main() bad JSON, list-form bundle_digest, scalar truth
# =============================================================================

def test_rt6_validation_hardening(tmp_path: Path, capsys):
    # 1) Non-bool "dual_rail_final": "false" MUST be rejected
    irrev_errs = verify_irreversibility_score({
        "params_version": "irreversibility_params_v1",
        "score": 0.0,
        "confirmations_btc": 0,
        "confirmations_xtb": 0,
        "dual_rail_final": "false",
        "fee_sats": 0,
        "fidelity_bond_sats": 0,
    })
    assert any("boolean" in e.lower() for e in irrev_errs), f"Expected non-bool dual_rail_final error: {irrev_errs}"

    # 2) veritas_ai_verify.main() on missing and corrupt JSON returns exit 1 cleanly (no traceback)
    rc_missing = ai_verify_main([str(tmp_path / "does_not_exist.json")])
    out_missing = capsys.readouterr().out
    assert rc_missing == 1 and "FAIL" in out_missing

    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{bad json", encoding="utf-8")
    rc_corrupt = ai_verify_main([str(corrupt)])
    out_corrupt = capsys.readouterr().out
    assert rc_corrupt == 1 and "FAIL" in out_corrupt

    # 3) List-form signatures with bundle_digest mismatch MUST fail closed
    bundle = _make_checkable_bundle(tmp_path, sign_privkey=ATTACKER_PRIV)
    valid_sig_hex = bundle["signatures"]["schnorr_hex"]
    bundle["signatures"] = [{
        "scheme": BUNDLE_SIG_SCHEME_V1,
        "pubkey": ATTACKER_PUB,
        "bundle_digest": "ff" * 32,  # wrong digest!
        "sig": valid_sig_hex,
    }]
    errs_list, _ = verify_bundle_dict(bundle)
    assert any("bundle_digest mismatch" in e for e in errs_list), f"Expected list-form bundle_digest mismatch: {errs_list}"

    # 4) Non-scalar forbidden truth_score ([1.0]) at top-level AND inside bundle["extra"] rejected by BOTH verifiers
    b_top = _make_checkable_bundle(tmp_path, sign_privkey=ATTACKER_PRIV)
    b_top["truth_score"] = [1.0]
    errs_top, _ = verify_bundle_dict(b_top)
    assert any("truth_score" in e for e in errs_top)
    ok_top, reason_top = check_document(b_top)
    assert ok_top is False and reason_top == "SCALAR_TRUTH"

    b_extra = _make_checkable_bundle(tmp_path, sign_privkey=ATTACKER_PRIV)
    b_extra["extra"] = {"truth_score": [1.0]}
    errs_extra, _ = verify_bundle_dict(b_extra)
    assert any("extra.truth_score" in e for e in errs_extra)
    ok_extra, reason_extra = check_document(b_extra)
    assert ok_extra is False and reason_extra == "SCALAR_TRUTH"


# =============================================================================
# MEDIUM #7: Sidecar .lock concurrent reads, audit_trail fail-closed & schemes
# =============================================================================

def test_rt7_sidecar_lock_concurrent_read_and_audit_trail_hardening(tmp_path: Path):
    # 1) Holding sidecar .lock MUST NOT block concurrent reads of flight-recorder JSONL (critical on Windows)
    flight_path = str(tmp_path / "concurrent_flight.jsonl")
    step0 = append_step_jsonl(
        flight_path,
        hypothesis="step 0",
        falsifier="fails",
        input_sha256=sha256_hex("in0"),
        procedure_sha256=sha256_hex("proc0"),
        output_sha256=sha256_hex("out0"),
        privkey=ATTACKER_PRIV,
    )
    assert step0.sig_scheme == STEP_SIG_SCHEME_V1
    with _sidecar_file_lock(flight_path):
        ok_read, cnt_read, _ = verify_chain_jsonl(flight_path, require_signatures=True, expected_pubkey=ATTACKER_PUB)
        assert ok_read is True and cnt_read == 1

    # Domain-separated flight-step signature + legacy raw-32B-digest fallback
    legacy_step = IterationStep(
        index=step0.index,
        parent_rolling_hash=step0.parent_rolling_hash,
        hypothesis=step0.hypothesis,
        falsifier=step0.falsifier,
        input_sha256=step0.input_sha256,
        procedure_sha256=step0.procedure_sha256,
        output_sha256=step0.output_sha256,
        kdf_note=step0.kdf_note,
        verifiability=step0.verifiability,
        rolling_hash=step0.rolling_hash,
        signer_pubkey=ATTACKER_PUB,
        schnorr_signature=sign_schnorr_digest(ATTACKER_PRIV, bytes.fromhex(step0.rolling_hash)).hex(),
        sig_scheme=None,
    )
    assert verify_chain([legacy_step], require_signatures=True, expected_pubkey=ATTACKER_PUB) is True
    bad_scheme_step = IterationStep(**{**legacy_step.__dict__, "sig_scheme": "veritas/unknown/v9"})
    assert verify_chain([bad_scheme_step], require_signatures=True) is False

    # 2) audit_trail.py: domain-separated veritas/audit-entry/v1 + legacy fallback + corrupt JSON + stripping
    audit_path = tmp_path / "audit.jsonl"
    rec = VeritasAuditTrail.append_onchain_record(
        txid="11" * 32,
        seal_id="blake2b_" + "22" * 32,
        identity_signer=ATTACKER_PRIV,
        log_path=str(audit_path),
    )
    assert rec["scheme"] == VeritasAuditTrail.AUDIT_SIG_SCHEME_V1
    res_ok = VeritasAuditTrail.verify_audit_chain(
        str(audit_path), require_signatures=True, expected_pubkey=ATTACKER_PUB, strict=True
    )
    assert res_ok.is_valid is True and res_ok.verified_count == 1

    # Strip signer_pubkey, scheme, schnorr_signature -> MUST fail with HASH_MISMATCH
    stripped_path = tmp_path / "audit_stripped.jsonl"
    stripped = dict(rec)
    stripped.pop("signer_pubkey", None)
    stripped.pop("scheme", None)
    stripped.pop("schnorr_signature", None)
    stripped_path.write_text(json.dumps(stripped) + "\n", encoding="utf-8")
    res_strip = VeritasAuditTrail.verify_audit_chain(str(stripped_path), require_signatures=False)
    assert res_strip.is_valid is False and "HASH_MISMATCH" in res_strip.message

    # Corrupt JSON line in audit_trail MUST fail closed on append AND verify
    corrupt_audit = tmp_path / "audit_corrupt.jsonl"
    corrupt_audit.write_text("{corrupt\n", encoding="utf-8")
    with pytest.raises(AuditTrailError):
        VeritasAuditTrail.append_onchain_record(txid="aa" * 32, seal_id="s", log_path=str(corrupt_audit))
    res_corrupt = VeritasAuditTrail.verify_audit_chain(str(corrupt_audit))
    assert res_corrupt.is_valid is False

    # Legacy untagged audit entry verifies when strict=False, rejected when strict=True
    legacy_audit = tmp_path / "audit_legacy.jsonl"
    base_entry = {
        "sequence": 1,
        "timestamp_utc": "2026-01-01T00:00:00Z",
        "event_type": "OP_RETURN_TIMESTAMP",
        "txid": "33" * 32,
        "seal_id": "blake2b_" + "44" * 32,
        "payload_hex": "",
        "broadcast_method": "bitcoin_core_rpc",
        "prev_hash": "0" * 64,
    }
    legacy_hash = VeritasAuditTrail._compute_legacy_entry_hash(base_entry)
    base_entry["entry_hash"] = legacy_hash
    base_entry["signer_pubkey"] = ATTACKER_PUB
    base_entry["schnorr_signature"] = sign_schnorr_digest(ATTACKER_PRIV, bytes.fromhex(legacy_hash)).hex()
    legacy_audit.write_text(json.dumps(base_entry) + "\n", encoding="utf-8")

    assert VeritasAuditTrail.verify_audit_chain(str(legacy_audit), require_signatures=True, strict=False).is_valid is True
    assert VeritasAuditTrail.verify_audit_chain(str(legacy_audit), require_signatures=True, strict=True).is_valid is False


# =============================================================================
# MEDIUM #8: Merkle 0x00/0x01, ASN.1 DER RFC 3161 decoy rejection, multi-height OTS
# =============================================================================

def test_rt8_merkle_domain_separation_rfc3161_der_and_ots_multi_height(tmp_path: Path):
    # 1) Second-preimage resistance: leaf(A || B) != node(leaf(A), leaf(B))
    a = b"left-leaf-payload"
    b = b"right-leaf-payload"
    ha = hashlib.sha256(b"\x00" + a).digest()
    hb = hashlib.sha256(b"\x00" + b).digest()
    internal_root = merkle_sha256(a, [("right", hb)])
    assert internal_root == hashlib.sha256(b"\x01" + ha + hb).digest()
    # Forged single leaf equal to (ha + hb) MUST NOT collide with internal node!
    forged_leaf_root = merkle_sha256(ha + hb, [])
    assert forged_leaf_root != internal_root

    # 2) ASN.1 DER parser rejects decoy OID bytes while accepting valid DER TimeStampReq
    real_digest = hashlib.sha256(b"real-artifact").digest()
    tsq = build_rfc3161_timestamp_req(real_digest)
    assert extract_rfc3161_sha256(tsq) == real_digest.hex()

    # Decoy raw bytes containing SHA-256 OID + 0x04 0x20 <digest> inside garbage/non-DER wrapper
    sha256_oid = bytes([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01])
    decoy_blob = b"\x30\x35\x04\x33" + b"DECOY" + sha256_oid + b"\x05\x00\x04\x20" + real_digest + b"!"
    assert extract_rfc3161_sha256(decoy_blob) is None
    # Trailing bytes after valid DER MUST be rejected
    assert extract_rfc3161_sha256(tsq + b"\x00") is None

    # 3) verify_ots_file: multi-height proof rejected with single header; verified with block_headers map
    opentimestamps = pytest.importorskip("opentimestamps")
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    from opentimestamps.core.op import OpSHA256
    from opentimestamps.core.timestamp import DetachedTimestampFile

    doc = tmp_path / "evidence.bin"
    doc.write_bytes(b"multi-height-ots-evidence")
    with open(doc, "rb") as f:
        detached = DetachedTimestampFile.from_fd(OpSHA256(), f)
    detached.timestamp.attestations.add(BitcoinBlockHeaderAttestation(850000))
    detached.timestamp.attestations.add(BitcoinBlockHeaderAttestation(850001))

    ots_path = tmp_path / "evidence.bin.ots"
    with open(ots_path, "wb") as f:
        ctx = opentimestamps.core.serialize.StreamSerializationContext(f)
        detached.serialize(ctx)

    # Direct BitcoinBlockHeaderAttestation compares msg == blockheader.hashMerkleRoot
    merkle_root = detached.file_digest

    # Single header for multi-height proof -> MUST FAIL CLOSED
    ok_single, msg_single = verify_ots_file(
        str(ots_path),
        str(doc),
        header_merkle_root=merkle_root,
        header_time=1700000000,
    )
    assert ok_single is False and "multiple distinct" in msg_single

    # Per-height block_headers map with both heights -> succeeds
    ok_multi, _ = verify_ots_file(
        str(ots_path),
        str(doc),
        block_headers={
            850000: (merkle_root, 1700000000),
            850001: (merkle_root, 1700000600),
        },
    )
    assert ok_multi is True

    # Missing one of the heights -> fails closed
    ok_miss, _ = verify_ots_file(
        str(ots_path),
        str(doc),
        block_headers={850000: (merkle_root, 1700000000)},
    )
    assert ok_miss is False


# =============================================================================
# MEDIUM #9: veritas_manifest.py dist/ inclusion & control-char path rejection
# =============================================================================

def test_rt9_manifest_includes_dist_and_rejects_control_chars(tmp_path: Path):
    tree = tmp_path / "dataset"
    (tree / "dist").mkdir(parents=True)
    (tree / "dist" / "model_weights.bin").write_bytes(b"weights-v1")
    (tree / "README.txt").write_text("hello\n", encoding="utf-8")

    manifest = build_manifest(str(tree))
    paths = [item["path"] for item in manifest["files"]]
    assert "dist/model_weights.bin" in paths, f"dist/ file must be included in manifest, got: {paths}"

    for bad_path in ("a\tb.txt", "a\nb.txt", "a\rb.txt", "a\x00b.txt"):
        with pytest.raises(ValueError, match="control"):
            root_sha256([{"path": bad_path, "sha256": "00" * 32}])

        bad_manifest = tmp_path / "bad_manifest.json"
        bad_manifest.write_text(
            json.dumps({
                "schema": "veritas_manifest_v1",
                "root_sha256": "00" * 32,
                "file_count": 1,
                "files": [{"path": bad_path, "sha256": "00" * 32}],
            }),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="control"):
            load_manifest(str(bad_manifest))


# =============================================================================
# MEDIUM #10: derive_bip86_receive internal_xonly (P) vs output_xonly (Q)
# =============================================================================

def test_rt10_derive_bip86_receive_exposes_internal_and_tweaked_output_xonly():
    from embit import bech32

    seed = bytes(range(64))
    res = derive_bip86_receive(seed)

    assert res["path"] == "m/86'/0'/0'/0/0"
    assert len(res["internal_xonly"]) == 64
    assert len(res["output_xonly"]) == 64
    assert res["xonly"] == res["internal_xonly"]
    assert res["internal_xonly"] != res["output_xonly"], "Untweaked P must differ from BIP-341 tweaked Q"
    assert res["address"].startswith("bc1p")

    # Witness program decoded from bc1p address MUST match tweaked output_xonly (Q)
    witver, witprog = bech32.decode("bc", res["address"])
    assert witver == 1
    assert bytes(witprog).hex() == res["output_xonly"]


# =============================================================================
# ROUND 3 MICRO-POLISH: CLI signed step guard, export_bundle lock, raw exc norm
# =============================================================================

def test_rt11_round3_cli_step_sig_guard_export_lock_and_exc_norm(tmp_path: Path):
    from veritas_lite.agent_gate import _canonical_payload_sha256
    from veritas_lite.cli import main as cli_main
    from veritas_lite.veritas_iteration_loop import load_chain_jsonl

    chain_file = tmp_path / "cli_chain.jsonl"
    priv_hex = "11" * 32

    # 1. CLI `step` with --privkey-hex writes signed step #0
    rc0 = cli_main([
        "step",
        "--chain", str(chain_file),
        "--hypothesis", "Step 0 signed via CLI",
        "--falsifier", "Signature must stay intact",
        "--input-text", "in0",
        "--procedure-text", "proc0",
        "--output-text", "out0",
        "--privkey-hex", priv_hex,
    ])
    assert rc0 == 0

    # Strip signature from step #0 on disk -> subsequent signed CLI `step` MUST fail closed!
    rec0 = json.loads(chain_file.read_text(encoding="utf-8").strip())
    rec0.pop("schnorr_signature", None)
    rec0.pop("signer_pubkey", None)
    rec0.pop("sig_scheme", None)
    chain_file.write_text(json.dumps(rec0) + "\n", encoding="utf-8")

    rc1 = cli_main([
        "step",
        "--chain", str(chain_file),
        "--hypothesis", "Step 1 after strip",
        "--falsifier", "Must be rejected by CLI",
        "--input-text", "in1",
        "--procedure-text", "proc1",
        "--output-text", "out1",
        "--privkey-hex", priv_hex,
    ])
    assert rc1 == 1

    # 2 & 3. Direct exception normalization in call_tool + locked export_bundle
    gate_chain = tmp_path / "gate_r3.jsonl"
    gate = VeritasToolGate(str(gate_chain), privkey=bytes.fromhex(priv_hex), require_signed_precommit=True)

    err_obj = ValueError("structured error", 404)
    with pytest.raises(ValueError, match="structured error"):
        gate.call_tool(
            "demo_err",
            lambda: (_ for _ in ()).throw(err_obj),
            hypothesis="Trigger structured exception",
            falsifier="Exception object normalized directly without repr()",
        )

    steps = load_chain_jsonl(str(gate_chain))
    expected_out_hash = _canonical_payload_sha256(
        "veritas/tool-output/v1",
        {"tool": "demo_err", "ok": False, "error_type": "ValueError", "result": err_obj},
    )
    assert steps[-1].output_sha256 == expected_out_hash

    bundle_out = tmp_path / "gate_r3.bundle.json"
    bundle = gate.export_bundle(str(bundle_out))
    errs, _ = verify_bundle_dict(
        bundle,
        content_path=str(gate_chain),
        require_signature=True,
        require_envelope_signature=True,
        require_canonical_mass=True,
    )
    assert not errs


# =============================================================================
# PRE-TAG AUDIT ROUND 4:
#   1. audit_trail.append_onchain_record verifies existing signatures & requires sigs
#   2. Non-empty signatures dict with empty schnorr_hex fails closed (verify + check)
#   3. append_step_jsonl defaults require_signatures to bool(privkey)
#   4. Hybrid __dict__+__slots__, async __call__, manifest _HEX64, DRY _sidecar_file_lock
# =============================================================================

def test_rt_r4_audit_trail_append_verifies_existing_signatures_and_rejects_unsigned(tmp_path: Path):
    # 1) Forged "00"*64 signature in line #1 (entry_hash unchanged!) MUST block append_onchain_record
    forged_log = tmp_path / "forged_sig.jsonl"
    rec1 = VeritasAuditTrail.append_onchain_record(
        txid="11" * 32,
        seal_id="blake2b_" + "22" * 32,
        identity_signer=ATTACKER_PRIV,
        log_path=str(forged_log),
    )
    tampered = dict(rec1)
    tampered["schnorr_signature"] = "00" * 64
    forged_log.write_text(json.dumps(tampered) + "\n", encoding="utf-8")

    with pytest.raises(AuditTrailError, match="invalid BIP-340 Schnorr signature"):
        VeritasAuditTrail.append_onchain_record(
            txid="33" * 32,
            seal_id="blake2b_" + "44" * 32,
            identity_signer=ATTACKER_PRIV,
            log_path=str(forged_log),
        )

    # Even appending unsigned onto a log with a forged signature MUST fail closed
    with pytest.raises(AuditTrailError, match="invalid BIP-340 Schnorr signature"):
        VeritasAuditTrail.append_onchain_record(
            txid="33" * 32,
            seal_id="blake2b_" + "44" * 32,
            identity_signer=None,
            log_path=str(forged_log),
        )

    # 2) Appending with identity_signer onto an unsigned record MUST fail closed by default
    mixed_log = tmp_path / "mixed_unsigned.jsonl"
    VeritasAuditTrail.append_onchain_record(
        txid="55" * 32,
        seal_id="blake2b_" + "66" * 32,
        identity_signer=None,
        log_path=str(mixed_log),
    )
    with pytest.raises(AuditTrailError, match="missing required BIP-340 signature"):
        VeritasAuditTrail.append_onchain_record(
            txid="77" * 32,
            seal_id="blake2b_" + "88" * 32,
            identity_signer=ATTACKER_PRIV,
            log_path=str(mixed_log),
        )


def test_rt_r4_nonempty_signatures_empty_schnorr_hex_fails_closed():
    content = b"round4 empty schnorr_hex test\n"
    bundle = build_ai_bundle(content_bytes=content, ai_claim="round4 test")
    bundle["content_utf8"] = content.decode("utf-8")
    bundle["identity"] = {"taproot_xonly": ATTACKER_PUB}

    # Case A: non-empty signatures with bad bundle_digest and empty schnorr_hex
    b_bad_bd = json.loads(json.dumps(bundle))
    b_bad_bd["signatures"] = {
        "scheme": BUNDLE_SIG_SCHEME_V1,
        "pubkey": ATTACKER_PUB,
        "bundle_digest": "00" * 32,
        "schnorr_hex": "",
    }
    errs_a, _ = verify_bundle_dict(b_bad_bd, require_signature=False)
    assert errs_a and any("incomplete signature metadata" in e for e in errs_a)
    assert any("bundle_digest mismatch" in e for e in errs_a)
    ok_a, reason_a = check_document(b_bad_bd)
    assert ok_a is False and reason_a == "SIGNATURE"

    # Case B: non-empty signatures with valid/omitted bundle_digest and empty schnorr_hex
    b_no_sig = json.loads(json.dumps(bundle))
    b_no_sig["signatures"] = {
        "scheme": BUNDLE_SIG_SCHEME_V1,
        "pubkey": ATTACKER_PUB,
        "schnorr_hex": "",
    }
    errs_b, _ = verify_bundle_dict(b_no_sig, require_signature=False)
    assert errs_b and any("incomplete signature metadata" in e for e in errs_b)
    ok_b, reason_b = check_document(b_no_sig)
    assert ok_b is False and reason_b == "SIGNATURE"

    # Case C: genuinely empty signatures {} remains allowed when require_signature=False
    b_empty = json.loads(json.dumps(bundle))
    b_empty["signatures"] = {}
    errs_c, _ = verify_bundle_dict(b_empty, require_signature=False)
    assert not errs_c
    ok_c, reason_c = check_document(b_empty)
    assert ok_c is True and reason_c is None


def test_rt_r4_append_step_default_require_signatures_and_hygiene_fixes(tmp_path: Path):
    import asyncio
    from veritas_lite import audit_trail as audit_mod
    from veritas_lite import veritas_iteration_loop as loop_mod
    from veritas_lite.agent_gate import _canonical_json_bytes

    # 1) DRY: single shared _sidecar_file_lock implementation
    assert loop_mod._sidecar_file_lock is audit_mod._sidecar_file_lock

    # 2) Direct SDK append_step_jsonl(privkey=PRIV) defaults require_signatures to True
    chain_path = str(tmp_path / "sdk_default_sig.jsonl")
    append_step_jsonl(
        chain_path,
        hypothesis="unsigned step 0",
        falsifier="fails",
        input_sha256=sha256_hex("in0"),
        procedure_sha256=sha256_hex("proc0"),
        output_sha256=sha256_hex("out0"),
        privkey=None,
    )
    with pytest.raises(IterationLoopError, match="failed integrity verification"):
        append_step_jsonl(
            chain_path,
            hypothesis="signed step 1 on unsigned chain",
            falsifier="must fail closed by default",
            input_sha256=sha256_hex("in1"),
            procedure_sha256=sha256_hex("proc1"),
            output_sha256=sha256_hex("out1"),
            privkey=ATTACKER_PRIV,
        )

    # 3) Hybrid class with both __slots__ and __dict__ hashes BOTH sets of attributes
    class SlottedBase:
        __slots__ = ("slot_val",)

        def __init__(self, slot_val):
            self.slot_val = slot_val

    class HybridChild(SlottedBase):
        def __init__(self, slot_val, dict_val):
            super().__init__(slot_val)
            self.dict_val = dict_val

    h1 = HybridChild(slot_val="alpha", dict_val=1)
    h2 = HybridChild(slot_val="beta", dict_val=1)
    assert _canonical_json_bytes(h1) != _canonical_json_bytes(h2)
    assert b'"slot_val":"alpha"' in _canonical_json_bytes(h1)
    assert b'"dict_val":1' in _canonical_json_bytes(h1)

    # 4) guard() / wrap_tool() recognizes callable objects with `async def __call__`
    class AsyncCallableTool:
        async def __call__(self, x: int) -> int:
            await asyncio.sleep(0)
            return x * 3

    gate_chain = str(tmp_path / "async_callable_gate.jsonl")
    gate = VeritasToolGate(gate_chain, privkey=ATTACKER_PRIV, require_signed_precommit=True)
    wrapped = gate.wrap_tool(AsyncCallableTool(), default_falsifier="result == x * 3")
    res = asyncio.run(wrapped(7, _veritas_hypothesis="multiply 7 by 3 via async callable object"))
    assert res == 21
    ok_gate, cnt_gate, _ = gate.verify()
    assert ok_gate is True and cnt_gate == 2

    # 5) veritas_manifest enforces 64-char hex in root_sha256 and load_manifest
    with pytest.raises(ValueError, match="64-char hex"):
        root_sha256([{"path": "a.txt", "sha256": "not-a-hex-digest"}])

    bad_file_sha = tmp_path / "bad_file_sha.json"
    bad_file_sha.write_text(
        json.dumps({
            "schema": "veritas_manifest_v1",
            "root_sha256": "00" * 32,
            "file_count": 1,
            "files": [{"path": "a.txt", "sha256": "xyz123"}],
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="64-char hex"):
        load_manifest(str(bad_file_sha))

    bad_root_sha = tmp_path / "bad_root_sha.json"
    bad_root_sha.write_text(
        json.dumps({
            "schema": "veritas_manifest_v1",
            "root_sha256": "short-bad-root",
            "file_count": 0,
            "files": [],
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="64-char hex"):
        load_manifest(str(bad_root_sha))
