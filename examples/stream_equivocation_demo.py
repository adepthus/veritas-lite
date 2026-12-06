# -*- coding: utf-8 -*-
"""Zero-mock 30-second demo: VERITAS-STREAM-V1 + Time-Sandwich + EQUIVOCATION_PROOF.

Demonstrates:
  1. Honest append-only dual-hash stream with RFC 6962 inclusion/consistency proofs,
     Time-Sandwich (`anchor_after_block_hash` + `anchor_before_ots`), Cross-Witnessing, and `EOS`.
  2. Truncation without `EOS` rejected (`TRUNCATED_STREAM`).
  3. Corrupt curator issuing conflicting signed checkpoints at `seq=1` caught and
     mathematically convicted offline by `detect_equivocation` + `verify_equivocation_proof`.
  4. Anti-framing check: forging a checkpoint signature inside an accusation FAILS closed.
"""
from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from veritas_lite.crypto_core import xonly_pubkey_from_privkey
from veritas_lite.stream import (
    ERR_EQUIVOCATION_SAME_SEQ,
    ERR_TRUNCATED_STREAM,
    VeritasStream,
    detect_equivocation,
    verify_equivocation_proof,
    verify_stream,
)


def main() -> int:
    curator_priv = bytes.fromhex("44" * 32)
    curator_pub = xonly_pubkey_from_privkey(curator_priv).hex()
    block_start_hash = "000000000000000000024bead8df69990852c202db0e0097c1a12ea637d7e96d"
    peer_stream_root = "aa" * 32

    print("=== VERITAS LITE — VERITAS-STREAM-V1 & EQUIVOCATION DEMO ===")
    print(f"Curator BIP-340 x-only pubkey: {curator_pub[:16]}...{curator_pub[-8:]}")

    stream = VeritasStream(
        "agent-token-stream-001",
        privkey=curator_priv,
        checkpoint_interval=2,
        anchor_after_block_hash=block_start_hash,
    )
    payloads = [b"chunk-0: init", b"chunk-1: infer", b"chunk-2: done"]
    stream.append(payloads[0], witness_roots={"sensor-mesh-alpha": peer_stream_root})
    stream.append(payloads[1])  # triggers interval checkpoint at seq=1

    # Detecting silent tail truncation before EOS:
    open_doc = stream.to_dict()
    ok_trunc, errs_trunc = verify_stream(open_doc, payloads=payloads[:2], require_eos=True)
    assert not ok_trunc and any(ERR_TRUNCATED_STREAM in e for e in errs_trunc)
    print(f"[1/4] Stream before EOS            : FAIL ({ERR_TRUNCATED_STREAM})")

    stream.append(payloads[2])
    stream.close(
        anchor_after_block_hash=block_start_hash,
        anchor_before_ots="sha256:" + ("bb" * 32),
        witness_roots={"sensor-mesh-alpha": peer_stream_root},
    )
    doc = stream.to_dict()
    ok_full, errs_full = verify_stream(doc, payloads=payloads, require_eos=True)
    assert ok_full, errs_full
    cproof = stream.consistency_proof(1, 2)
    assert len(cproof["proof"]) >= 1
    print(f"[2/4] Closed EOS stream + RFC 6962 : OK ({len(doc['chunks'])} chunks, {len(doc['checkpoints'])} checkpoints)")

    # Corrupt curator forks at seq=1 on a shadow stream with the same key!
    fork_stream = VeritasStream(
        "agent-token-stream-001",
        privkey=curator_priv,
        checkpoint_interval=10,
        anchor_after_block_hash=block_start_hash,
    )
    fork_stream.append(payloads[0], witness_roots={"sensor-mesh-alpha": peer_stream_root})
    fork_stream.append(b"chunk-1: SILENTLY_ALTERED")
    fork_cp = fork_stream.checkpoint(is_eos=False)

    honest_cp_1 = doc["checkpoints"][0]
    eq_proof = detect_equivocation(honest_cp_1, fork_cp)
    assert eq_proof is not None and eq_proof["violation"] == ERR_EQUIVOCATION_SAME_SEQ
    ok_eq, errs_eq = verify_equivocation_proof(eq_proof)
    assert ok_eq, errs_eq
    print(f"[3/4] Corrupt curator equivocation : CONVICTED ({eq_proof['violation']})")

    # Anti-framing: forged signature inside EQUIVOCATION_PROOF must fail closed!
    forged_accusation = copy.deepcopy(eq_proof)
    sig_b = forged_accusation["checkpoint_b"]["schnorr_hex"]
    forged_accusation["checkpoint_b"]["schnorr_hex"] = sig_b[:-1] + ("0" if sig_b[-1] != "0" else "1")
    ok_frame, _ = verify_equivocation_proof(forged_accusation)
    assert not ok_frame
    print("[4/4] Forged accusation anti-frame : REJECTED (invalid checkpoint signature)")

    print("ALL VERITAS-STREAM-V1 & EQUIVOCATION CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
