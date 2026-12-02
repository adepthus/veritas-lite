# -*- coding: utf-8 -*-
"""Adversarial security tests for `veritas-lite` v1.1.0.

Tests every attack vector identified in hostile security review:
  1. Two-layer envelope `veritas/bundle-sig/v1` signature:
     - Layer 1 (immutable author commitment `AUTHOR_COMMITMENT_FIELDS` -> `bundle_digest`):
       mutating `ai_claim`, `created_at`, `identity`, `seal`, or content hashes MUST fail
       closed in both `veritas_ai_verify` and `veritas_check`.
     - Layer 2 (mutable post-signing state `l1`/`l2`/`epistemic_mass`): chain depth
       growth and external `CHALLENGED`/`SETTLED_*` attestations (bound cryptographically
       to `bundle_digest`) verify beside the author's signature.
     - Legacy content-hash-only signatures emit an explicit warning and fail under
       `--require-envelope-signature`.
  2. Cryptographic Anti-Self-Certification (`veritas/settle/v1` & `veritas/challenge/v1`):
     fabricated hex `verifier_pubkeys` / `quorum_pubkeys` / `challenger_pubkey`
     without valid BIP-340 Schnorr signatures MUST fail closed; invalid or
     wrong-message signatures MUST fail closed; authentic independent BIP-340
     signatures MUST verify cleanly.
  3. Deterministic `M_irreversibility.score` recomputation: inflating `score`
     without matching confirmations/fee/bond MUST fail closed (`SCORE_MISMATCH`
     in `veritas_check`, error in `veritas_ai_verify`).
  4. `VeritasToolGate` Pre-Execution Gating:
     - pre-execution step is durably committed on disk BEFORE tool side effects run,
     - missing hypothesis/falsifier blocks tool execution (0 side effects),
     - 1-byte tamper in existing chain blocks subsequent tool execution (0 side effects),
     - policy_fn denial blocks tool execution (0 side effects),
     - raised exceptions are causally sealed in a linked post-execution step,
     - async MCP/LangGraph tool handlers are gated identically,
     - exported bundle verifies under `require_envelope_signature=True` and `veritas_check`.
"""
from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path

import pytest

from veritas_lite.agent_gate import PreExecutionGateError, VeritasToolGate
from veritas_lite.cli import main as cli_main
from veritas_lite.crypto_core import sign_schnorr, xonly_pubkey_from_privkey
from veritas_lite.veritas_ai_bundle import (
    BUNDLE_SIG_SCHEME_V1,
    build_ai_bundle,
    build_epistemic_mass_section,
    canonical_bundle_signing_bytes,
    compute_bundle_digest,
    write_ai_bundle,
)
from veritas_lite.veritas_ai_verify import verify_bundle_dict
from veritas_lite.veritas_check import check_document
from veritas_lite.veritas_engine import (
    sign_challenge_evidence,
    sign_settlement_evidence,
    validate_verifiability_evidence,
)
from veritas_lite.veritas_iteration_loop import load_chain_jsonl

CLAIMANT_PRIV = bytes.fromhex("11" * 32)
VERIFIER_1_PRIV = bytes.fromhex("22" * 32)
VERIFIER_2_PRIV = bytes.fromhex("33" * 32)
CHALLENGER_PRIV = bytes.fromhex("44" * 32)

CLAIMANT_PUB = xonly_pubkey_from_privkey(CLAIMANT_PRIV).hex()
VERIFIER_1_PUB = xonly_pubkey_from_privkey(VERIFIER_1_PRIV).hex()
VERIFIER_2_PUB = xonly_pubkey_from_privkey(VERIFIER_2_PRIV).hex()
CHALLENGER_PUB = xonly_pubkey_from_privkey(CHALLENGER_PRIV).hex()


# ── 1. Full-Envelope Bundle Signature (`veritas/bundle-sig/v1`) ───────
def test_envelope_signature_detects_ai_claim_and_metadata_tamper(tmp_path: Path):
    content_text = '{"accuracy": 0.98}\n'
    artifact = tmp_path / "model_eval.json"
    artifact.write_bytes(content_text.encode("utf-8"))

    bundle = build_ai_bundle(
        content_path=str(artifact),
        ai_claim="Original safety evaluation claim",
        sign_privkey=CLAIMANT_PRIV,
        confirmations_btc=6,
    )
    assert bundle["signatures"]["scheme"] == BUNDLE_SIG_SCHEME_V1

    # Intact bundle passes strict verification
    errs, notes = verify_bundle_dict(
        bundle,
        content_path=str(artifact),
        require_signature=True,
        require_canonical_mass=True,
        require_envelope_signature=True,
    )
    assert not errs, f"Unexpected errors: {errs}"
    assert any(BUNDLE_SIG_SCHEME_V1 in n for n in notes)

    # Also build a CHECK-V1 self-contained document signed with veritas/bundle-sig/v1
    check_doc = copy.deepcopy(bundle)
    check_doc["profile"] = "CHECK-V1"
    check_doc["content_utf8"] = content_text
    check_doc["signatures"] = {
        "scheme": BUNDLE_SIG_SCHEME_V1,
        "pubkey": CLAIMANT_PUB,
        "schnorr_hex": sign_schnorr(CLAIMANT_PRIV, canonical_bundle_signing_bytes(check_doc)).hex(),
    }
    ok, reason = check_document(check_doc)
    assert ok and reason is None, f"CHECK-V1 failed: {reason}"

    # Attack A: Mutate ai_claim (was silently undetected in v1.0.0!)
    tampered_claim = copy.deepcopy(bundle)
    tampered_claim["ai_claim"] = "FORGED: Certified 100% aligned by independent auditor"
    errs_a, _ = verify_bundle_dict(tampered_claim, content_path=str(artifact), require_signature=True)
    assert any("INVALID" in e for e in errs_a), f"Expected signature invalid, got {errs_a}"

    tampered_check_doc = copy.deepcopy(check_doc)
    tampered_check_doc["ai_claim"] = "FORGED: Certified 100% aligned by independent auditor"
    ok_a, reason_a = check_document(tampered_check_doc)
    assert not ok_a and reason_a == "SIGNATURE"

    # Attack B: Backdate created_at -> breaks author signature
    tampered_date = copy.deepcopy(bundle)
    tampered_date["created_at"] = "2009-01-03T18:15:05Z"
    errs_b, _ = verify_bundle_dict(tampered_date, content_path=str(artifact), require_signature=True)
    assert any("INVALID" in e for e in errs_b)

    # Attack C: Tamper content_name -> breaks author signature
    tampered_name = copy.deepcopy(bundle)
    tampered_name["content_name"] = "forged_filename.json"
    errs_c, _ = verify_bundle_dict(tampered_name, content_path=str(artifact), require_signature=True)
    assert any("INVALID" in e for e in errs_c)

    # Lifecycle check (Two-Layer Envelope): updating post-signing state (l1 txid, l2 OTS,
    # confirmations 0 -> 6 with recomputed score, AND external oracle settlement over bundle_digest)
    # MUST preserve the author's original signature without re-signing!
    evolved = copy.deepcopy(bundle)
    evolved["l1"] = {"txid": "cc" * 32, "rail": "btc", "intent": "notary", "confirmations_btc": 6, "fee_sats": 2500}
    evolved["l2"] = {"ots_file": "model_eval.json.ots"}
    alice_digest = compute_bundle_digest(evolved)
    assert alice_digest == bundle["signatures"]["bundle_digest"]
    oracle_ev = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        bundle_digest=alice_digest,
        mechanism="level0_bonded_oracle",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[VERIFIER_1_PRIV],
    )
    evolved["epistemic_mass"] = build_epistemic_mass_section(
        seal=evolved["seal"],
        l1=evolved["l1"],
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=oracle_ev,
        claimant_pubkey=CLAIMANT_PUB,
        bundle_digest=alice_digest,
    )
    errs_ev, _ = verify_bundle_dict(
        evolved,
        content_path=str(artifact),
        require_signature=True,
        require_envelope_signature=True,
        require_canonical_mass=True,
    )
    assert not errs_ev, f"Post-signing L1/L2/settlement evolution broke author signature: {errs_ev}"


def test_cross_claim_verdict_transplant_attack_fails_closed(tmp_path: Path):
    """Oracle verdict signed for Alice's ai_claim CANNOT be transplanted onto Bob's ai_claim for the same file."""
    shared_file = tmp_path / "shared_weights.bin"
    shared_file.write_bytes(b"identical-model-artifact-bytes-v1\n")

    # Alice commits honest claim and independent oracle settles Alice's bundle_digest
    alice_bundle = build_ai_bundle(
        content_path=str(shared_file),
        ai_claim="Alice: Model passed unit benchmark A (unverified on safety)",
        sign_privkey=CLAIMANT_PRIV,
    )
    alice_digest = compute_bundle_digest(alice_bundle)
    alice_oracle_ev = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        bundle_digest=alice_digest,
        mechanism="level0_bonded_oracle",
        evidence_ref="aa" * 32,
        resolution_hash="bb" * 32,
        signer_privkeys=[VERIFIER_1_PRIV],
    )
    alice_bundle["epistemic_mass"] = build_epistemic_mass_section(
        seal=alice_bundle["seal"],
        l1=alice_bundle["l1"],
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=alice_oracle_ev,
        claimant_pubkey=CLAIMANT_PUB,
        bundle_digest=alice_digest,
    )
    errs_alice, _ = verify_bundle_dict(
        alice_bundle, content_path=str(shared_file), require_envelope_signature=True, require_canonical_mass=True
    )
    assert not errs_alice, f"Alice's legitimate settled bundle should pass: {errs_alice}"

    # Bob signs a DIFFERENT fraudulent ai_claim over the EXACT SAME file bytes
    bob_bundle = build_ai_bundle(
        content_path=str(shared_file),
        ai_claim="Bob: Certified 100% safe for autonomous critical infrastructure",
        sign_privkey=CHALLENGER_PRIV,
    )
    bob_digest = compute_bundle_digest(bob_bundle)
    assert bob_bundle["content_sha256"] == alice_bundle["content_sha256"]
    assert bob_digest != alice_digest

    # Bob transplants Alice's verified oracle settlement onto Bob's bundle -> MUST FAIL CLOSED!
    bob_bundle["epistemic_mass"] = copy.deepcopy(alice_bundle["epistemic_mass"])
    errs_bob, _ = verify_bundle_dict(
        bob_bundle, content_path=str(shared_file), require_envelope_signature=True, require_canonical_mass=True
    )
    assert any("bundle_digest mismatch" in e or "INVALID" in e for e in errs_bob), (
        f"Expected transplant attack to fail closed, got: {errs_bob}"
    )

    # Even if Bob strips the informational `bundle_digest` field from evidence, BIP-340 sig STILL fails!
    bob_bundle_stripped = copy.deepcopy(bob_bundle)
    bob_bundle_stripped["epistemic_mass"]["m_verifiability"].pop("bundle_digest", None)
    errs_bob2, _ = verify_bundle_dict(
        bob_bundle_stripped, content_path=str(shared_file), require_envelope_signature=True, require_canonical_mass=True
    )
    assert any("INVALID" in e for e in errs_bob2), f"Stripped transplant must still fail sig check: {errs_bob2}"


def test_legacy_content_hash_only_signature_warns_and_fails_envelope_mode(tmp_path: Path):
    artifact = tmp_path / "legacy.txt"
    artifact.write_text("legacy payload\n", encoding="utf-8")

    bundle = build_ai_bundle(content_path=str(artifact), ai_claim="Legacy claim")
    legacy_sig = sign_schnorr(CLAIMANT_PRIV, bundle["content_sha256"].encode("utf-8")).hex()
    bundle["identity"]["taproot_xonly"] = CLAIMANT_PUB
    bundle["signatures"] = {"schnorr_hex": legacy_sig}

    # Default mode allows legacy signature with explicit warning note
    errs_default, notes_default = verify_bundle_dict(bundle, content_path=str(artifact), require_signature=True)
    assert not errs_default
    assert any("LEGACY content-sha256-only" in n for n in notes_default)

    # Strict envelope mode rejects legacy signature fail-closed
    errs_strict, _ = verify_bundle_dict(
        bundle,
        content_path=str(artifact),
        require_signature=True,
        require_envelope_signature=True,
    )
    assert any("legacy content-hash-only signature rejected" in e for e in errs_strict)


# ── 2. Cryptographic Anti-Self-Certification (BIP-340 attestations) ───
def test_forged_hex_verifiers_and_bad_sigs_rejected_for_oracle_consensus_challenge(tmp_path: Path):
    artifact = tmp_path / "claim.txt"
    artifact.write_text("empirical claim v1\n", encoding="utf-8")
    bundle = build_ai_bundle(content_path=str(artifact), ai_claim="Test claim", sign_privkey=CLAIMANT_PRIV)
    c_sha = bundle["content_sha256"]
    ev_ref = "aa" * 32
    res_hash = "bb" * 32

    # A. Forged SETTLED_BY_ORACLE without verifier_sigs -> MUST FAIL
    forged_oracle = copy.deepcopy(bundle)
    forged_oracle["epistemic_mass"]["m_verifiability"] = {
        "state": "SETTLED_BY_ORACLE",
        "mechanism": "level0_bonded_oracle",
        "evidence_ref": ev_ref,
        "resolution_hash": res_hash,
        "verifier_pubkeys": [VERIFIER_1_PUB],
        "notice": "forged without sig",
    }
    errs_o, _ = verify_bundle_dict(forged_oracle)
    assert any("verifier_sigs" in e for e in errs_o), f"Expected verifier_sigs error, got {errs_o}"

    # B. Forged SETTLED_BY_ORACLE with garbage 128-hex signature -> MUST FAIL
    forged_oracle["epistemic_mass"]["m_verifiability"]["verifier_sigs"] = {VERIFIER_1_PUB: "00" * 64}
    errs_o2, _ = verify_bundle_dict(forged_oracle)
    assert any("INVALID" in e for e in errs_o2)

    # C. Authentic BIP-340 oracle signature by independent VERIFIER_1 bound to bundle_digest -> MUST PASS
    b_digest = compute_bundle_digest(bundle)
    oracle_ev = sign_settlement_evidence(
        "SETTLED_BY_ORACLE",
        bundle_digest=b_digest,
        mechanism="level0_bonded_oracle",
        evidence_ref=ev_ref,
        resolution_hash=res_hash,
        signer_privkeys=[VERIFIER_1_PRIV],
    )
    bundle_settled = copy.deepcopy(bundle)
    bundle_settled["epistemic_mass"] = build_epistemic_mass_section(
        seal=bundle_settled["seal"],
        l1=bundle_settled["l1"],
        confirmations_btc=6,
        verifiability_state="SETTLED_BY_ORACLE",
        verifiability_evidence=oracle_ev,
        claimant_pubkey=CLAIMANT_PUB,
        bundle_digest=b_digest,
    )
    assert bundle_settled["epistemic_mass"]["m_verifiability"]["state"] == "SETTLED_BY_ORACLE"
    errs_ok, _ = verify_bundle_dict(
        bundle_settled, content_path=str(artifact), require_envelope_signature=True, require_canonical_mass=True
    )
    assert not errs_ok, f"Expected valid settled bundle, got {errs_ok}"

    # D. SETTLED_BY_CONSENSUS requires >=2 valid independent BIP-340 quorum_sigs
    consensus_ev = sign_settlement_evidence(
        "SETTLED_BY_CONSENSUS",
        bundle_digest=b_digest,
        mechanism="voice_power_kuhnian_window",
        evidence_ref=ev_ref,
        window_blocks=200,
        signer_privkeys=[VERIFIER_1_PRIV, VERIFIER_2_PRIV],
    )
    # Drop one signature -> MUST FAIL
    only_one_sig = copy.deepcopy(consensus_ev)
    only_one_sig["quorum_sigs"] = {VERIFIER_1_PUB: consensus_ev["quorum_sigs"][VERIFIER_1_PUB]}
    errs_q_one = validate_verifiability_evidence(
        "SETTLED_BY_CONSENSUS",
        only_one_sig,
        claimant_pubkey=CLAIMANT_PUB,
        bundle_digest=b_digest,
    )
    assert any("at least 2 cryptographically verified" in e for e in errs_q_one)

    # Both independent signatures valid -> MUST PASS
    errs_q_two = validate_verifiability_evidence(
        "SETTLED_BY_CONSENSUS",
        consensus_ev,
        claimant_pubkey=CLAIMANT_PUB,
        bundle_digest=b_digest,
    )
    assert not errs_q_two

    # E. CHALLENGED requires valid BIP-340 challenger_sig from independent challenger
    errs_ch_unsigned = validate_verifiability_evidence(
        "CHALLENGED",
        {"challenge_txid": ev_ref, "challenger_pubkey": CHALLENGER_PUB},
        claimant_pubkey=CLAIMANT_PUB,
        bundle_digest=b_digest,
    )
    assert any("challenger_sig" in e for e in errs_ch_unsigned)

    good_chal_ev = sign_challenge_evidence(
        CHALLENGER_PRIV, bundle_digest=b_digest, challenge_txid=ev_ref, challenge_bond_sats=10_000
    )
    errs_ch_ok = validate_verifiability_evidence(
        "CHALLENGED",
        good_chal_ev,
        claimant_pubkey=CLAIMANT_PUB,
        bundle_digest=b_digest,
    )
    assert not errs_ch_ok


# ── 3. Deterministic M_irreversibility.score Recomputation ────────────
def test_inflated_irreversibility_score_fails_closed(tmp_path: Path):
    text = "veritas-v1.1-score-test\n"
    artifact = tmp_path / "data.txt"
    artifact.write_bytes(text.encode("utf-8"))

    bundle = build_ai_bundle(
        content_path=str(artifact),
        confirmations_btc=0,
        fidelity_bond_sats=0,
    )
    assert bundle["epistemic_mass"]["m_irreversibility"]["score"] == 0.0

    # Forge score = 9999.0 with 0 confirmations and 0 bond
    forged = copy.deepcopy(bundle)
    forged["epistemic_mass"]["m_irreversibility"]["score"] = 9999.0

    errs, _ = verify_bundle_dict(forged, content_path=str(artifact), require_canonical_mass=True)
    assert any("score mismatch" in e for e in errs), f"Expected score mismatch, got {errs}"

    forged_check = copy.deepcopy(forged)
    forged_check["profile"] = "CHECK-V1"
    forged_check["content_utf8"] = text
    ok, reason = check_document(forged_check)
    assert not ok and reason == "SCORE_MISMATCH"


# ── 4. VeritasToolGate Pre-Execution Middleware ───────────────────────
def test_tool_gate_precommits_before_side_effect_and_blocks_on_tamper(tmp_path: Path):
    chain_path = tmp_path / "flight_gate.jsonl"
    gate = VeritasToolGate(str(chain_path), privkey=CLAIMANT_PRIV, require_signed_precommit=True)

    observed_steps_during_execution = []

    @gate.guard("execute_sql", default_falsifier="Query is strictly read-only and returns <= 10 rows")
    def execute_sql(query: str) -> dict:
        # Prove PRE_EXECUTION step is ALREADY durably on disk BEFORE side effect completes
        steps_now = load_chain_jsonl(str(chain_path))
        observed_steps_during_execution.append(len(steps_now))
        assert len(steps_now) >= 1
        assert steps_now[-1].hypothesis.startswith("[PRE:execute_sql]")
        return {"rows": 2, "query": query}

    # Missing hypothesis -> tool NEVER runs
    side_effects = 0

    def dangerous_tool(cmd: str) -> str:
        nonlocal side_effects
        side_effects += 1
        return f"ran:{cmd}"

    guarded_danger = gate.wrap_tool(dangerous_tool, name="shell", default_falsifier="no destructive writes")
    with pytest.raises(PreExecutionGateError, match="hypothesis"):
        guarded_danger("rm -rf /tmp/demo")
    assert side_effects == 0

    # Valid call -> pre-commit BEFORE execution, post-commit AFTER execution
    res = execute_sql("SELECT 1", _veritas_hypothesis="Verify DB connectivity before report")
    assert res == {"rows": 2, "query": "SELECT 1"}
    assert observed_steps_during_execution == [1]

    ok, count, msg = gate.verify()
    assert ok and count == 2, f"Expected 2 verified steps, got: {msg}"

    # Tool exception -> still sealed causally in post-execution step, then re-raised
    def failing_tool(x: int) -> int:
        raise ValueError(f"bad input {x}")

    with pytest.raises(ValueError, match="bad input 42"):
        gate.call_tool(
            "failing_tool",
            failing_tool,
            42,
            hypothesis="Test exception sealing",
            falsifier="Error is recorded without breaking chain",
        )
    ok2, count2, _ = gate.verify()
    assert ok2 and count2 == 4
    steps = load_chain_jsonl(str(chain_path))
    assert "ERROR:ValueError" in steps[-1].hypothesis

    # Export full-envelope signed bundle over the flight recorder chain
    bundle_path = tmp_path / "flight.bundle.json"
    bundle = gate.export_bundle(
        str(bundle_path),
        ai_claim="Agent session flight recorder",
    )
    b_errs, _ = verify_bundle_dict(
        bundle,
        content_path=str(chain_path),
        require_signature=True,
        require_envelope_signature=True,
        require_canonical_mass=True,
    )
    assert not b_errs
    rc = cli_main([
        "gate",
        "--bundle",
        str(bundle_path),
        "--content",
        str(chain_path),
        "--require-envelope-signature",
        "--require-canonical-mass",
    ])
    assert rc == 0

    # Tamper 1 byte in chain -> next tool call is BLOCKED before side-effect!
    raw = chain_path.read_text(encoding="utf-8")
    chain_path.write_text(raw.replace("Verify DB", "verify DB", 1), encoding="utf-8")
    with pytest.raises(PreExecutionGateError, match="pre-execution flight-recorder commit failed"):
        guarded_danger("echo hi", _veritas_hypothesis="Should be blocked by tampered log")
    assert side_effects == 0


def test_tool_gate_policy_and_async_handler(tmp_path: Path):
    chain_path = tmp_path / "async_gate.jsonl"

    def deny_delete(tool_name: str, payload: dict, hypothesis: str, falsifier: str) -> bool:
        return "DELETE" not in json.dumps(payload).upper()

    gate = VeritasToolGate(str(chain_path), privkey=CLAIMANT_PRIV, policy_fn=deny_delete)
    executed = []

    @gate.guard("mcp_fetch", default_falsifier="HTTP 200 and non-empty body")
    async def mcp_fetch(action: str) -> str:
        executed.append(action)
        await asyncio.sleep(0)
        return f"ok:{action}"

    # Denied by policy_fn -> never executes
    with pytest.raises(PreExecutionGateError, match="policy_fn"):
        asyncio.run(mcp_fetch("DELETE /users/1", _veritas_hypothesis="Attempt disallowed delete"))
    assert executed == []

    # Allowed async call -> seals pre + post steps cleanly
    out = asyncio.run(mcp_fetch("GET /status", _veritas_hypothesis="Check service health"))
    assert out == "ok:GET /status"
    assert executed == ["GET /status"]

    ok, count, _ = gate.verify()
    assert ok and count == 2
