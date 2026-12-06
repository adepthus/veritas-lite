# -*- coding: utf-8 -*-
"""Zero-mock offline demo: gating an MCP-style tool call via `VeritasToolGate`.

Demonstrates:
  1. Calling a guarded tool without pre-committed hypothesis -> BLOCKED (`PreExecutionGateError`).
  2. Calling with `_veritas_hypothesis` -> durable `fsync` pre-commit BEFORE execution + linked outcome.
  3. Tampering 1 byte in the flight recorder -> subsequent tool call BLOCKED fail-closed.
  4. Exporting a signed `veritas_ai_bundle_v1` envelope verified via `verify_bundle_dict`.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from veritas_lite.agent_gate import PreExecutionGateError, VeritasToolGate
from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.veritas_ai_verify import verify_bundle_dict


def main() -> int:
    privkey = bytes.fromhex("33" * 32)
    pubkey = xonly_pubkey_from_privkey(privkey).hex()
    print("=== VERITAS LITE — MCP PRE-EXECUTION TOOL GATE DEMO ===")
    print(f"Tool-agent BIP-340 x-only pubkey: {pubkey[:16]}...{pubkey[-8:]}")

    with tempfile.TemporaryDirectory(prefix="veritas_mcp_demo_") as tmp:
        chain_path = os.path.join(tmp, "mcp_flight.jsonl")
        bundle_path = os.path.join(tmp, "mcp_flight.bundle.json")

        def policy(tool: str, payload: dict, hyp: str, fal: str) -> bool:
            args = payload.get("kwargs") or {}
            return "DROP" not in str(args).upper()

        gate = VeritasToolGate(
            chain_path,
            privkey=privkey,
            require_signed_precommit=True,
            policy_fn=policy,
        )

        @gate.guard("mcp_read_ledger", default_falsifier="Row count <= 100 and read-only SQL")
        def mcp_read_ledger(*, query: str) -> dict:
            return {"rows": [{"tx": "00" * 32, "sats": 1000}], "query": query}

        # 1. Uncommitted call -> BLOCKED
        try:
            mcp_read_ledger(query="SELECT * FROM anchors LIMIT 1")
            raise AssertionError("Uncommitted call must fail closed!")
        except PreExecutionGateError:
            print("[1/4] Uncommitted MCP call         : BLOCKED before execution")

        # 2. Policy violation -> BLOCKED
        try:
            mcp_read_ledger(
                query="DROP TABLE anchors",
                _veritas_hypothesis="Attempt disallowed destructive statement",
            )
            raise AssertionError("Policy violation must fail closed!")
        except PreExecutionGateError:
            print("[2/4] Disallowed policy SQL        : BLOCKED before execution")

        # 3. Valid pre-committed execution + export signed bundle
        out = mcp_read_ledger(
            query="SELECT * FROM anchors LIMIT 1",
            _veritas_hypothesis="Read latest Bitcoin anchor commitment",
        )
        assert len(out["rows"]) == 1
        ok, count, msg = gate.verify()
        assert ok and count == 2, msg
        print(f"[3/4] Signed pre+post MCP trace    : {msg}")

        bundle = gate.export_bundle(bundle_path, ai_claim="Verified offline MCP tool trace")
        errs, _ = verify_bundle_dict(
            bundle,
            content_path=chain_path,
            require_signature=True,
            require_envelope_signature=True,
            require_canonical_mass=True,
        )
        assert not errs, errs
        print("[4/4] Signed flight-recorder bundle: OK (veritas/bundle-sig/v1)")

        # 4. 1-byte tamper refuses future execution
        raw = Path(chain_path).read_text(encoding="utf-8")
        Path(chain_path).write_text(raw.replace("Bitcoin", "bitcoin", 1), encoding="utf-8")
        try:
            mcp_read_ledger(
                query="SELECT * FROM anchors LIMIT 1",
                _veritas_hypothesis="Continue on tampered chain",
            )
            raise AssertionError("Tampered flight recorder must block tool execution!")
        except PreExecutionGateError:
            print("[5/4] Post-tamper tool execution   : BLOCKED (fail-closed)")

    print("ALL MCP TOOL GATE CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
