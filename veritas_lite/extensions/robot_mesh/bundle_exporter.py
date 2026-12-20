# -*- coding: utf-8 -*-
"""Canonical `veritas_ai_bundle_v1` integration & Timechain anchoring for Robot Mesh.

License: Apache-2.0 (see LICENSE and NOTICE).

Freezes a robot mission epoch (FleetRoster, FlightRecorder, PeerWitnessReceipts,
optional BootManifest / EquivocationProofs / QuarantineLog) into a deterministic
`veritas_manifest_v1` and wraps it in a two-layer signed `veritas_ai_bundle_v1`:
  - Layer 1 (author commitment, `veritas/bundle-sig/v1` -> `bundle_digest`):
    immutable author declaration starting strictly at `UNVERIFIED`.
  - Layer 2 (`epistemic_mass`, `l1`, `l2`):
    * `attach_equivocation_challenge`: promotes to `CHALLENGED` bound to `bundle_digest`
      without invalidating the author's Layer 1 signature.
    * `attach_fleet_quorum_settlement`: promotes to `SETTLED_BY_ORACLE`
      (`mechanism="multiparty_witness_quorum"`) using >= max(2, M) independent active
      FleetRoster keys bound to `bundle_digest`.
    * `anchor_fleet_epoch_merkle`: folds fleet `bundle_digest`s into one RFC 6962
      Merkle root (`0x00`/`0x01`), builds canonical `OP_RETURN` (`VRM1:` + 32 B = 37 B),
      and appends a signed record to `VeritasAuditTrail`.
"""
from __future__ import annotations

import copy
import json
import os
import shutil
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Union

from ..._json_strict import strict_json_load_file
from ...agent_gate import PreExecutionGateError
from ...audit_trail import VeritasAuditTrail
from ...crypto_core import xonly_pubkey_from_privkey
from ...veritas_ai_bundle import (
    build_ai_bundle,
    build_epistemic_mass_section,
    compute_bundle_digest,
    validate_ai_bundle_structure,
    write_ai_bundle,
)
from ...veritas_ai_verify import resolve_identity_pubkey, verify_bundle_dict
from ...veritas_engine import (
    VerifiabilityState,
    build_op_return_script,
    generate_blake2b_seal_id,
    sign_challenge_evidence,
    sign_settlement_evidence,
)
from ...veritas_manifest import build_manifest, write_manifest
from .fleet_roster import is_authorized_member, verify_fleet_roster
from .mesh_protocol import EquivocationProof, verify_equivocation_proof
from .robot_supervisor import RobotNodeSupervisor, compute_merkle_root
from .signer_backend import BIP340SoftwareSigner, normalize_hex64


def _extract_privkey_bytes(key: Union[bytes, bytearray, BIP340SoftwareSigner]) -> bytes:
    if isinstance(key, BIP340SoftwareSigner):
        return key.raw_privkey_bytes()
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        return bytes(key)
    raise TypeError("Expected 32-byte private key or BIP340SoftwareSigner")


def _extract_bundle_author_pubkeys(bundle: Mapping[str, Any]) -> Set[str]:
    pks: Set[str] = set()
    ident = bundle.get("identity")
    if isinstance(ident, Mapping):
        pk_opt, ident_errs = resolve_identity_pubkey(ident)
        if not ident_errs and pk_opt and len(pk_opt) == 64:
            pks.add(pk_opt.lower())
    sigs = bundle.get("signatures")
    if isinstance(sigs, Mapping):
        pk = str(sigs.get("pubkey") or "").strip().lower()
        if len(pk) == 64:
            pks.add(pk)
    return pks


def _existing_irrev_params(bundle: Mapping[str, Any]) -> Dict[str, Any]:
    em = bundle.get("epistemic_mass")
    irrev = em.get("m_irreversibility") if isinstance(em, Mapping) else None
    l1 = bundle.get("l1") if isinstance(bundle.get("l1"), Mapping) else {}
    if isinstance(irrev, Mapping):
        confirmations_btc = int(irrev.get("confirmations_btc") or 0)
        fee_sats = int(irrev.get("fee_sats") or 0)
        bond_sats = int(irrev.get("fidelity_bond_sats") or 0)
    else:
        confirmations_btc = int(l1.get("confirmations_btc") or 0)
        fee_sats = int(l1.get("fee_sats") or 0)
        bond_sats = int(l1.get("fidelity_bond_sats") or 0)
    l1_eff = dict(l1)
    l1_eff["fee_sats"] = fee_sats
    l1_eff["confirmations_btc"] = confirmations_btc
    return {
        "l1": l1_eff,
        "confirmations_btc": confirmations_btc,
        "fidelity_bond_sats": bond_sats,
    }


def _count_jsonl_lines(path: str) -> int:
    if not os.path.isfile(path):
        return 0
    with open(path, "r", encoding="utf-8") as f:
        return sum(1 for line in f if line.strip())


def export_mission_bundle(
    supervisor: RobotNodeSupervisor,
    out_dir: str,
    *,
    ai_claim: str = "",
    l1: Optional[Dict[str, Any]] = None,
    l2: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Freeze a robot mission epoch into `veritas_manifest_v1` + signed `veritas_ai_bundle_v1`.

    Fail-closed: verifies `supervisor.gate.verify()` before exporting.
    The exported bundle ALWAYS starts strictly at `m_verifiability.state == "UNVERIFIED"`
    (cross-witnessing proves history consistency, never semantic truth).
    """
    with supervisor._lock:
        ok, step_count, msg = supervisor.gate.verify()
        if not ok:
            raise PreExecutionGateError(f"Refusing to export mission bundle for invalid chain: {msg}")

        out_abs = os.path.abspath(out_dir)
        artifacts_dir = os.path.join(out_abs, "artifacts")
        manifest_path = os.path.join(out_abs, "mission_manifest.json")
        bundle_path = os.path.join(out_abs, "mission_bundle.json")

        if os.path.islink(out_abs):
            raise ValueError(f"Refusing symlink path: {out_abs}")
        if os.path.lexists(out_abs) and not os.path.isdir(out_abs):
            raise ValueError(f"Refusing non-directory output path: {out_abs}")
        if os.path.islink(artifacts_dir):
            raise ValueError(f"Refusing symlink path: {artifacts_dir}")
        if os.path.lexists(manifest_path):
            raise ValueError(f"Refusing to overwrite existing manifest path: {manifest_path}")
        if os.path.lexists(bundle_path):
            raise ValueError(f"Refusing to overwrite existing bundle path: {bundle_path}")

        if os.path.lexists(artifacts_dir):
            if not os.path.isdir(artifacts_dir):
                raise ValueError(f"Refusing to overwrite non-directory path: {artifacts_dir}")
            if os.listdir(artifacts_dir):
                raise ValueError(
                    f"Refusing to clear non-empty artifacts directory: {artifacts_dir} "
                    "(use a fresh output directory)"
                )
        else:
            try:
                os.makedirs(artifacts_dir, exist_ok=False)
            except FileExistsError as exc:
                raise ValueError(
                    f"Artifacts directory appeared concurrently during export: {artifacts_dir}"
                ) from exc

        # 1. Snapshot FleetRoster & FlightRecorder (mandatory)
        roster_out = os.path.join(artifacts_dir, "fleet_roster.json")
        with open(roster_out, "w", encoding="utf-8") as f:
            json.dump(supervisor.fleet_roster, f, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
            f.write("\n")

        shutil.copy2(
            supervisor.flight_recorder_path,
            os.path.join(artifacts_dir, "flight_recorder.jsonl"),
        )

        # 2. Copy optional peer receipts, boot manifest, equivocation proofs, quarantine log
        optional_files = (
            (supervisor.peer_receipts_path, "peer_receipts.jsonl"),
            (supervisor.boot_manifest_path, "boot_manifest.json"),
            (supervisor.equivocation_proofs_path, "equivocation_proofs.jsonl"),
            (supervisor.quarantine_log_path, "quarantine_log.jsonl"),
        )
        for src_path, dst_name in optional_files:
            if os.path.isfile(src_path):
                shutil.copy2(src_path, os.path.join(artifacts_dir, dst_name))

        receipts_count = _count_jsonl_lines(supervisor.peer_receipts_path)
        equiv_count = _count_jsonl_lines(supervisor.equivocation_proofs_path)

        # 2b. Seal mission security metadata inside artifacts_dir so it is cryptographically
        # bound into veritas_manifest_v1 and content_sha256 (Layer 1 signed commitment).
        signed_mission_meta: Dict[str, Any] = {
            "robot_id": supervisor.robot_id,
            "fleet_id": str(supervisor.fleet_roster.get("fleet_id") or ""),
            "flight_steps": step_count,
            "peer_receipts_count": receipts_count,
            "equivocation_proofs_count": equiv_count,
            "quarantined": bool(supervisor.quarantined),
            "functional_safety_boundary": "cyber_trust_only_layer0_estop_external",
        }
        with open(os.path.join(artifacts_dir, "mission_meta.json"), "w", encoding="utf-8") as f:
            json.dump(signed_mission_meta, f, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
            f.write("\n")

        # 3. Freeze epoch artifacts directory via veritas_manifest_v1
        manifest = build_manifest(artifacts_dir)
        write_manifest(manifest, manifest_path)

        # 4. Build canonical two-layer signed veritas_ai_bundle_v1 (strictly UNVERIFIED)
        extra_meta: Dict[str, Any] = {
            **signed_mission_meta,
            "mission_manifest_root_sha256": manifest["root_sha256"],
        }
        claim_text = ai_claim or (
            f"Veritas Robot Mesh mission epoch for {supervisor.robot_id} "
            f"({step_count} flight steps, {receipts_count} peer receipts, "
            f"equivocations={equiv_count}, quarantined={bool(supervisor.quarantined)})"
        )
        bundle = build_ai_bundle(
            content_path=manifest_path,
            ai_claim=claim_text,
            l1=l1,
            l2=l2,
            sign_privkey=supervisor._privkey,
            extra=extra_meta,
        )
        if bundle["epistemic_mass"]["m_verifiability"]["state"] != VerifiabilityState.UNVERIFIED.value:
            raise RuntimeError("Invariant breach: freshly exported mission bundle must be UNVERIFIED")

        write_ai_bundle(bundle, bundle_path)
        return bundle


def attach_equivocation_challenge(
    bundle: Mapping[str, Any],
    equivocation_proof: EquivocationProof,
    challenger_privkey: Union[bytes, bytearray, BIP340SoftwareSigner],
) -> Dict[str, Any]:
    """Attach a BIP-340 signed `CHALLENGED` Layer 2 state bound to `bundle_digest`.

    Does NOT touch Layer 1 fields or `signatures`, keeping the author's original
    `veritas/bundle-sig/v1` envelope signature intact.
    """
    ok_proof, proof_msg = verify_equivocation_proof(equivocation_proof)
    if not ok_proof:
        raise ValueError(f"Refusing to attach invalid EquivocationProof: {proof_msg}")

    updated = copy.deepcopy(dict(bundle))
    struct_errs = validate_ai_bundle_structure(updated)
    if struct_errs:
        raise ValueError(f"Invalid bundle structure: {'; '.join(struct_errs)}")

    chal_priv = _extract_privkey_bytes(challenger_privkey)
    chal_pub = xonly_pubkey_from_privkey(chal_priv).hex()
    author_pks = _extract_bundle_author_pubkeys(updated)
    if not author_pks:
        raise ValueError("Cannot attach CHALLENGED to an anonymous bundle without author pubkey")
    if chal_pub in author_pks:
        raise ValueError("Anti-Self-Certification violation: challenger cannot be the bundle author")
    target_pk = equivocation_proof.target_pubkey.strip().lower()
    if target_pk not in author_pks:
        raise ValueError(
            "Equivocation target mismatch: proof target_pubkey does not match bundle author"
        )

    b_digest = compute_bundle_digest(updated)
    proof_hash = equivocation_proof.digest_sha256()
    evidence = sign_challenge_evidence(
        chal_priv,
        bundle_digest=b_digest,
        counter_seal_id=f"equiv:{proof_hash}",
    )

    irrev_args = _existing_irrev_params(updated)
    updated["epistemic_mass"] = build_epistemic_mass_section(
        seal=updated.get("seal") if isinstance(updated.get("seal"), dict) else None,
        l1=irrev_args["l1"],
        confirmations_btc=irrev_args["confirmations_btc"],
        fidelity_bond_sats=irrev_args["fidelity_bond_sats"],
        verifiability_state=VerifiabilityState.CHALLENGED.value,
        verifiability_evidence=evidence,
        claimant_pubkey=sorted(author_pks)[0],
        bundle_digest=b_digest,
        content_sha256=str(updated.get("content_sha256") or "").lower() or None,
    )
    if updated["epistemic_mass"]["m_verifiability"]["state"] != VerifiabilityState.CHALLENGED.value:
        raise ValueError("Failed to attach valid CHALLENGED verifiability evidence (fail-closed)")
    return updated


def attach_fleet_quorum_settlement(
    bundle: Mapping[str, Any],
    roster: Mapping[str, Any],
    verifier_privkeys: Sequence[Union[bytes, bytearray, BIP340SoftwareSigner]],
    *,
    evidence_ref: str,
    resolution_hash: str,
    expected_operator_pubkey: Optional[str] = None,
) -> Dict[str, Any]:
    """Attach a `SETTLED_BY_ORACLE` (`multiparty_witness_quorum`) Layer 2 settlement bound to `bundle_digest`.

    Enforces:
      - Optional full `verify_fleet_roster` when `expected_operator_pubkey` is supplied,
      - Every verifier key belongs to an active (non-revoked) member in `roster`,
      - Anti-Self-Certification: NO verifier key matches the bundle author's pubkey(s),
      - Unique independent verifier count >= `max(2, roster["quorum_threshold"])`.
    """
    if expected_operator_pubkey is not None:
        ok_r, r_errs = verify_fleet_roster(roster, expected_operator_pubkey=expected_operator_pubkey)
        if not ok_r:
            raise ValueError(f"Fleet roster verification failed: {'; '.join(r_errs)}")

    threshold = roster.get("quorum_threshold")
    if type(threshold) is not int or threshold < 1:
        raise ValueError("Invalid fleet roster quorum_threshold")
    required_signers = max(2, threshold)

    updated = copy.deepcopy(dict(bundle))
    struct_errs = validate_ai_bundle_structure(updated)
    if struct_errs:
        raise ValueError(f"Invalid bundle structure: {'; '.join(struct_errs)}")

    author_pks = _extract_bundle_author_pubkeys(updated)
    if not author_pks:
        raise ValueError("Cannot settle an anonymous bundle without author pubkey")

    unique_privs: List[bytes] = []
    seen_pubs: Set[str] = set()
    for raw_key in verifier_privkeys:
        pk_bytes = _extract_privkey_bytes(raw_key)
        pub_hex = xonly_pubkey_from_privkey(pk_bytes).hex()
        if not is_authorized_member(roster, pub_hex):
            raise ValueError(f"Verifier pubkey {pub_hex[:16]}... is not an active member of fleet_roster")
        if pub_hex in author_pks:
            raise ValueError(
                f"Anti-Self-Certification violation: verifier {pub_hex[:16]}... matches bundle author"
            )
        if pub_hex not in seen_pubs:
            seen_pubs.add(pub_hex)
            unique_privs.append(pk_bytes)

    if len(unique_privs) < required_signers:
        raise ValueError(
            f"Insufficient independent fleet verifiers: got {len(unique_privs)}, "
            f"requires >= {required_signers}"
        )

    res_hash = normalize_hex64(resolution_hash, "resolution_hash")
    b_digest = compute_bundle_digest(updated)
    evidence = sign_settlement_evidence(
        VerifiabilityState.SETTLED_BY_ORACLE.value,
        bundle_digest=b_digest,
        mechanism="multiparty_witness_quorum",
        evidence_ref=evidence_ref,
        signer_privkeys=unique_privs,
        resolution_hash=res_hash,
    )

    irrev_args = _existing_irrev_params(updated)
    updated["epistemic_mass"] = build_epistemic_mass_section(
        seal=updated.get("seal") if isinstance(updated.get("seal"), dict) else None,
        l1=irrev_args["l1"],
        confirmations_btc=irrev_args["confirmations_btc"],
        fidelity_bond_sats=irrev_args["fidelity_bond_sats"],
        verifiability_state=VerifiabilityState.SETTLED_BY_ORACLE.value,
        verifiability_evidence=evidence,
        claimant_pubkey=sorted(author_pks)[0],
        bundle_digest=b_digest,
        content_sha256=str(updated.get("content_sha256") or "").lower() or None,
    )
    if updated["epistemic_mass"]["m_verifiability"]["state"] != VerifiabilityState.SETTLED_BY_ORACLE.value:
        raise ValueError(
            "Failed to attach valid SETTLED_BY_ORACLE evidence "
            "(ensure evidence_ref is a 64-hex txid/sha256 reference and resolution_hash is 64-hex)"
        )
    return updated


def anchor_fleet_epoch_merkle(
    bundle_paths: Sequence[str],
    *,
    audit_log_path: str,
    anchor_txid: str,
    anchor_signer_privkey: Union[bytes, bytearray, BIP340SoftwareSigner],
    broadcast_method: str = "bitcoin_core_rpc",
) -> Dict[str, Any]:
    """Fold fleet mission `bundle_digest`s into one RFC 6962 Merkle root, OP_RETURN (37 B), and AuditTrail."""
    if not bundle_paths:
        raise ValueError("bundle_paths must contain at least one mission bundle path")
    txid = normalize_hex64(anchor_txid, "anchor_txid")
    signer_bytes = _extract_privkey_bytes(anchor_signer_privkey)

    digests: List[str] = []
    for path in bundle_paths:
        bundle = strict_json_load_file(path)
        errs, _notes = verify_bundle_dict(
            bundle,
            require_signature=True,
            require_envelope_signature=True,
            require_canonical_mass=True,
        )
        if errs:
            raise ValueError(f"Bundle verification failed at {path!r}: {'; '.join(errs)}")
        digests.append(compute_bundle_digest(bundle))

    root_bytes = compute_merkle_root([bytes.fromhex(d) for d in digests])
    root_hex = root_bytes.hex()

    op_return_payload = b"VRM1:" + root_bytes  # 5 + 32 = 37 bytes <= 80 B
    op_return_script = build_op_return_script(op_return_payload)  # 39 bytes <= 83 B
    seal_id = generate_blake2b_seal_id(0, root_hex, "", "VERITAS-ROBOT-MESH-V1")

    audit_record = VeritasAuditTrail.append_onchain_record(
        txid=txid,
        seal_id=seal_id,
        payload_hex=op_return_script.hex(),
        broadcast_method=broadcast_method,
        event_type="ROBOT_MESH_EPOCH_ANCHOR",
        identity_signer=signer_bytes,
        log_path=audit_log_path,
    )
    return {
        "merkle_root_hex": root_hex,
        "bundle_digests": digests,
        "op_return_payload_hex": op_return_payload.hex(),
        "op_return_script_hex": op_return_script.hex(),
        "op_return_payload_bytes": len(op_return_payload),
        "op_return_script_bytes": len(op_return_script),
        "seal_id": seal_id,
        "audit_record": audit_record,
    }
