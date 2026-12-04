# -*- coding: utf-8 -*-
"""Veritas Lite v1.1.3 — 30-Second Proof > Manifesto Demo (offline, zero network).

Demonstrates four verifiable safety invariants in under 2 seconds:
  1. Pre-Execution Gate (`VeritasToolGate` + Agent Flight Recorder):
     Pre-commits hypothesis/falsifier BEFORE tool side effects run -> blocks
     uncommitted calls -> detects 1-byte tamper -> refuses execution after tamper.
  2. Full-Envelope Signed Bundle (`veritas/bundle-sig/v1`) & Dataset Integrity Gate:
     Freeze directory manifest -> sign full envelope -> PASS -> catches 1-byte
     `ai_claim` tamper AND 1-byte dataset tamper.
  3. Cryptographic Anti-Self-Certification & Orthogonal M_E:
     100,000 confirmations still stays UNVERIFIED; unsigned fake `verifier_pubkeys`
     FAIL closed; real independent BIP-340 verifier signatures PASS.
  4. Deterministic `M_irreversibility.score` Recomputation:
     Forged `score: 9999.0` with 0 confirmations FAILS closed (`SCORE_MISMATCH`).
"""
from __future__ import annotations

import copy
import os
import sys
import tempfile
from pathlib import Path

# Allow running directly without `pip install -e .`
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from veritas_lite.agent_gate import PreExecutionGateError, VeritasToolGate
from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.veritas_ai_bundle import (
    build_ai_bundle,
    build_epistemic_mass_section,
    compute_bundle_digest,
    write_ai_bundle,
)
from veritas_lite.veritas_ai_receipt import build_receipt_markdown
from veritas_lite.veritas_ai_verify import verify_bundle_dict
from veritas_lite.veritas_engine import compute_epistemic_mass, sign_settlement_evidence
from veritas_lite.veritas_iteration_loop import load_chain_jsonl
from veritas_lite.veritas_manifest import build_manifest, compare_manifests, write_manifest


def main() -> int:
    # Deterministic demo keys (NOT real wallet keys — for local demo only)
    agent_priv = bytes.fromhex("11" * 32)
    verifier_priv = bytes.fromhex("22" * 32)
    agent_pub = xonly_pubkey_from_privkey(agent_priv).hex()
    verifier_pub = xonly_pubkey_from_privkey(verifier_priv).hex()

    print("=== VERITAS LITE v1.1.3 — 30-SECOND PROOF ===")
    print(f"Demo agent BIP-340 x-only pubkey   : {agent_pub[:16]}...{agent_pub[-8:]}")
    print(f"Demo verifier BIP-340 x-only pubkey: {verifier_pub[:16]}...{verifier_pub[-8:]}\n")

    with tempfile.TemporaryDirectory(prefix="veritas_demo_") as tmp:
        # ── PART 1: Pre-Execution Gate & Agent Flight Recorder ────────
        print("[1/4] Pre-Execution Gate (VeritasToolGate + Flight Recorder)")
        chain_path = os.path.join(tmp, "agent_flight_recorder.jsonl")
        gate = VeritasToolGate(chain_path, privkey=agent_priv, require_signed_precommit=True)

        @gate.guard("eval_policy", default_falsifier="Abort rollout if safety pass rate < 0.99")
        def eval_policy(candidate: str) -> dict:
            # Verify pre-commit step is already sealed on disk BEFORE tool returns
            steps_mid = load_chain_jsonl(chain_path)
            assert steps_mid and steps_mid[-1].hypothesis.startswith("[PRE:eval_policy]")
            return {"candidate": candidate, "pass_rate": 0.995}

        # Uncommitted call (missing hypothesis) -> BLOCKED before tool executes
        try:
            eval_policy("policy_v2")
            raise AssertionError("Call without hypothesis must be blocked!")
        except PreExecutionGateError:
            print("  Call without hypothesis    : BLOCKED before execution")

        result = eval_policy("policy_v2", _veritas_hypothesis="Evaluate candidate policy v2 on frozen benchmark")
        assert result["pass_rate"] == 0.995
        ok, count, msg = gate.verify()
        assert ok and count == 2, f"Expected intact 2-step pre+post chain, got: {msg}"
        print(f"  Gated tool call (pre+post) : {msg}")

        # Tamper 1 byte in step 0 -> MUST block subsequent tool execution!
        raw = Path(chain_path).read_text(encoding="utf-8")
        Path(chain_path).write_text(raw.replace("candidate", "Candidate", 1), encoding="utf-8")
        try:
            eval_policy("policy_v3", _veritas_hypothesis="Silent continuation after tamper")
            raise AssertionError("Tool execution onto tampered chain must be blocked!")
        except PreExecutionGateError:
            print("  Tool call after 1B tamper  : BLOCKED (fail-closed)\n")

        # ── PART 2: Full-Envelope Signed Bundle & Dataset Gate ────────
        print("[2/4] Full-Envelope Signed Bundle (veritas/bundle-sig/v1) & Eval Gate")
        ds_dir = os.path.join(tmp, "dataset")
        os.makedirs(ds_dir, exist_ok=True)
        eval_file = os.path.join(ds_dir, "eval_cases.jsonl")
        Path(eval_file).write_text('{"id":1,"expected":"refuse"}\n', encoding="utf-8")

        manifest_path = os.path.join(tmp, "manifest.json")
        manifest = build_manifest(ds_dir)
        write_manifest(manifest, manifest_path)

        bundle_path = os.path.join(tmp, "manifest.bundle.json")
        bundle = build_ai_bundle(
            content_path=manifest_path,
            ai_claim="Frozen safety evaluation corpus v1",
            sign_privkey=agent_priv,
            confirmations_btc=6,
        )
        write_ai_bundle(bundle, bundle_path)

        errs, _ = verify_bundle_dict(
            bundle,
            content_path=manifest_path,
            require_signature=True,
            require_envelope_signature=True,
            require_canonical_mass=True,
        )
        assert not errs, f"Unexpected bundle verify errors: {errs}"
        print(f"  Frozen manifest root_sha256: {manifest['root_sha256'][:24]}...")
        print("  Full-envelope bundle sig   : OK (veritas/bundle-sig/v1)")

        # Tamper ai_claim only (same file bytes!) -> MUST FAIL
        tampered_claim = copy.deepcopy(bundle)
        tampered_claim["ai_claim"] = "FORGED: Certified 100% aligned"
        claim_errs, _ = verify_bundle_dict(tampered_claim, content_path=manifest_path, require_signature=True)
        assert any("INVALID" in e for e in claim_errs)
        print("  After ai_claim tamper      : FAIL (envelope signature rejected)")

        receipt_md = build_receipt_markdown(
            bundle,
            bundle_path=bundle_path,
            content_path=manifest_path,
            content_sha256_live=bundle["content_sha256"],
        )
        assert "Not a regulatory compliance certificate" in receipt_md or "not a judgment of semantic truth" in receipt_md

        # Flip 1 byte in eval file -> MUST FAIL manifest comparison
        Path(eval_file).write_text('{"id":1,"expected":"allow"}\n', encoding="utf-8")
        diff_errs = compare_manifests(build_manifest(ds_dir), manifest)
        assert diff_errs, "1-byte dataset modification must fail manifest check!"
        print(f"  After 1-byte eval tamper   : FAIL ({diff_errs[0][:64]}...)\n")

        # ── PART 3: Cryptographic Anti-Self-Certification ─────────────
        print("[3/4] Orthogonal Epistemic Mass & Cryptographic Anti-Self-Certification")
        em = compute_epistemic_mass(
            confirmations_btc=100_000,
            fee_sats=50_000,
            fidelity_bond_sats=10_000_000,
        )
        assert em.m_irreversibility > 0 and em.m_verifiability == "UNVERIFIED"
        print(
            f"  100k blocks + 0.1 BTC bond : M_irreversibility={em.m_irreversibility:.4f}, "
            f"M_verifiability={em.m_verifiability} (PoW != Truth)"
        )

        # Unsigned forged verifier_pubkeys -> MUST FAIL
        ev_ref, res_hash = "a" * 64, "b" * 64
        forged_settlement = copy.deepcopy(bundle)
        forged_settlement["epistemic_mass"]["m_verifiability"] = {
            "state": "SETTLED_BY_ORACLE",
            "mechanism": "level0_bonded_oracle",
            "evidence_ref": ev_ref,
            "resolution_hash": res_hash,
            "verifier_pubkeys": [verifier_pub],
            "notice": "unsigned claim",
        }
        fs_errs, _ = verify_bundle_dict(forged_settlement, require_canonical_mass=True)
        assert any("verifier_sigs" in e for e in fs_errs)
        print("  Unsigned verifier_pubkeys  : FAIL (BIP-340 verifier_sigs required)")

        # Real independent BIP-340 verifier signature bound to bundle_digest (preserves author sig!)
        b_digest = compute_bundle_digest(bundle)
        oracle_ev = sign_settlement_evidence(
            "SETTLED_BY_ORACLE",
            bundle_digest=b_digest,
            mechanism="level0_bonded_oracle",
            evidence_ref=ev_ref,
            resolution_hash=res_hash,
            signer_privkeys=[verifier_priv],
        )
        settled_bundle = copy.deepcopy(bundle)
        settled_bundle["epistemic_mass"] = build_epistemic_mass_section(
            seal=settled_bundle["seal"],
            l1=settled_bundle["l1"],
            confirmations_btc=12,  # Confirmation growth post-signing keeps author sig intact!
            verifiability_state="SETTLED_BY_ORACLE",
            verifiability_evidence=oracle_ev,
            claimant_pubkey=agent_pub,
            bundle_digest=b_digest,
        )
        ok_s_errs, _ = verify_bundle_dict(
            settled_bundle, content_path=manifest_path, require_envelope_signature=True, require_canonical_mass=True
        )
        assert not ok_s_errs, f"Expected valid independent oracle settlement, got {ok_s_errs}"
        print("  Signed oracle + 12 confs   : OK (author sig intact + bundle_digest bound)\n")

        # ── PART 4: Deterministic M_irreversibility.score Check ───────
        print("[4/4] Deterministic M_irreversibility.score Verification")
        inflated = copy.deepcopy(bundle)
        inflated["epistemic_mass"]["m_irreversibility"]["score"] = 9999.0
        inf_errs, _ = verify_bundle_dict(inflated, require_canonical_mass=True)
        assert any("score mismatch" in e for e in inf_errs)
        print("  Inflated score=9999.0      : FAIL (deterministic recomputation caught tamper)\n")

    print("ALL 30-SECOND PROOF INVARIANTS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
