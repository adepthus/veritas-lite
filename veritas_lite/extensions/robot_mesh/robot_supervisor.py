# -*- coding: utf-8 -*-
"""Robot Node Supervisor: Secure Arming Gate, Telemetry Merkle Batcher & Mission Gate.

License: Apache-2.0 (see LICENSE and NOTICE).

Functional Safety Boundary:
  Layer 0 hardware safety (physical E-Stop, Safety PLC / RTOS < 10 ms torque/speed
  limits, LiDAR safety zones) lives strictly OUTSIDE Veritas / Python. This module
  governs only the Cyber-Trust & Mission Accountability plane:
    - Secure Arming Gate (`verify_and_arm`),
    - Pre-Execution Mission Gate (`VeritasToolGate` + `policy_fn`),
    - Offline Peer Cross-Witnessing & Equivocation Detection (`witness_peer_tip`),
    - M-of-N Quarantine Quorum (`ingest_quarantine_votes` -> `on_safe_stop` callback).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import sys
import tempfile
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from ..._file_lock import (
    _sidecar_file_lock,
    open_append_no_symlink,
    open_read_no_symlink,
    reject_symlink_path,
)
from ..._json_strict import strict_json_load_file, strict_json_loads
from ...agent_gate import PreExecutionGateError, VeritasToolGate, _canonical_json_bytes
from ...timestamp_engine import (
    MERKLE_LEAF_PREFIX,
    MERKLE_NODE_PREFIX,
    compute_merkle_root,
    merkle_inclusion_proof,
    merkle_sha256,
)
from ...veritas_ai_verify import resolve_identity_pubkey, verify_bundle_dict
from ...veritas_iteration_loop import (
    GENESIS_PARENT_HASH,
    IterationStep,
    append_step_jsonl,
    load_chain_jsonl,
    sha256_hex,
)
from ...veritas_manifest import build_manifest, manifest_bytes, write_manifest
from .fleet_roster import is_authorized_member, verify_fleet_roster
from .mesh_protocol import (
    EquivocationProof,
    PeerWitnessReceipt,
    QuarantineDecision,
    QuarantineVote,
    TipGossip,
    create_peer_witness_receipt,
    create_quarantine_vote,
    create_tip_gossip,
    evaluate_quarantine_decision,
    verify_equivocation_proof,
    verify_quarantine_vote,
    verify_tip_gossip,
)
from .signer_backend import BIP340SoftwareSigner, normalize_hex64


class TelemetryMerkleBatcher:
    """In-RAM high-frequency telemetry batcher rolling samples into one RFC 6962 Merkle root."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._leaves: List[bytes] = []

    def __len__(self) -> int:
        with self._lock:
            return len(self._leaves)

    def record_sample(self, sample_dict: Mapping[str, Any]) -> int:
        """Buffer one canonicalized telemetry sample in RAM (zero disk I/O)."""
        if not isinstance(sample_dict, Mapping):
            raise TypeError("sample_dict must be a mapping")
        encoded = _canonical_json_bytes(dict(sample_dict))
        with self._lock:
            self._leaves.append(encoded)
            return len(self._leaves)

    def flush_root(self) -> Tuple[str, int]:
        """Compute the 64-hex RFC 6962 Merkle root over buffered samples and clear the buffer."""
        with self._lock:
            if not self._leaves:
                raise ValueError("TelemetryMerkleBatcher has no buffered samples to flush")
            leaves = list(self._leaves)
            self._leaves.clear()
        root_hex = compute_merkle_root(leaves).hex()
        return root_hex, len(leaves)


def _append_jsonl_locked(path: str, record: Mapping[str, Any]) -> None:
    reject_symlink_path(path)
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    line = (json.dumps(dict(record), ensure_ascii=False, sort_keys=True, allow_nan=False) + "\n").encode("utf-8")
    with _sidecar_file_lock(path):
        with open_append_no_symlink(path) as f:
            f.seek(0, os.SEEK_END)
            f.write(line)
            f.flush()
            os.fsync(f.fileno())


class RobotNodeSupervisor:
    """Cyber-trust supervisor for a single autonomous robot node in a Veritas Robot Mesh."""

    def __init__(
        self,
        *,
        robot_id: str,
        work_dir: str,
        privkey: Union[bytes, bytearray, BIP340SoftwareSigner],
        fleet_roster: Mapping[str, Any],
        operator_pubkey: str,
        on_safe_stop: Optional[Callable[[str, str], None]] = None,
        extra_policy_fn: Optional[Callable[[str, Dict[str, Any], str, str], bool]] = None,
    ) -> None:
        if not isinstance(robot_id, str) or not robot_id.strip():
            raise ValueError("robot_id must be a non-empty string")
        if not isinstance(work_dir, str) or not work_dir.strip():
            raise ValueError("work_dir must be a non-empty directory path")

        self.robot_id = robot_id.strip()
        self.work_dir = os.path.abspath(work_dir)
        os.makedirs(self.work_dir, exist_ok=True)

        if isinstance(privkey, BIP340SoftwareSigner):
            self.signer = privkey
        elif isinstance(privkey, (bytes, bytearray)):
            self.signer = BIP340SoftwareSigner(bytes(privkey))
        else:
            raise TypeError("privkey must be 32-byte bytes or BIP340SoftwareSigner")
        self._privkey = self.signer.raw_privkey_bytes()
        self.pubkey_hex = self.signer.pubkey_hex()

        self.fleet_roster: Dict[str, Any] = strict_json_loads(
            json.dumps(dict(fleet_roster), allow_nan=False)
        )
        self.operator_pubkey = normalize_hex64(operator_pubkey, "operator_pubkey")
        self.on_safe_stop = on_safe_stop
        self._extra_policy_fn = extra_policy_fn

        self.armed: bool = False
        self.quarantined: bool = False
        self.isolated_peers: Set[str] = set()
        self._lock = threading.RLock()
        self._observed_tips: Dict[Tuple[str, int], TipGossip] = {}
        self._quarantine_votes: List[QuarantineVote] = []
        self._seen_vote_keys: Set[Tuple[str, str, str]] = set()
        self.telemetry = TelemetryMerkleBatcher()

        self.flight_recorder_path = os.path.join(self.work_dir, "flight_recorder.jsonl")
        self.peer_receipts_path = os.path.join(self.work_dir, "peer_receipts.jsonl")
        self.observed_tips_path = os.path.join(self.work_dir, "observed_tips.jsonl")
        self.equivocation_proofs_path = os.path.join(self.work_dir, "equivocation_proofs.jsonl")
        self.quarantine_log_path = os.path.join(self.work_dir, "quarantine_log.jsonl")
        self.boot_manifest_path = os.path.join(self.work_dir, "boot_manifest.json")

        self._load_persisted_state()

        self.gate = VeritasToolGate(
            self.flight_recorder_path,
            privkey=self._privkey,
            require_signed_precommit=True,
            policy_fn=self._mission_policy,
        )

    def _vote_dedup_key(self, vote: QuarantineVote) -> Tuple[str, str, str]:
        return (
            vote.voter_pubkey.strip().lower(),
            vote.target_pubkey.strip().lower(),
            vote.evidence_sha256.strip().lower(),
        )

    def _register_valid_vote(self, vote: QuarantineVote) -> bool:
        """Verify and deduplicate a QuarantineVote before storing it in memory."""
        ok_v, _ = verify_quarantine_vote(vote, roster=self.fleet_roster)
        if not ok_v:
            return False
        key = self._vote_dedup_key(vote)
        if key in self._seen_vote_keys:
            return False
        self._seen_vote_keys.add(key)
        self._quarantine_votes.append(vote)
        return True

    def _load_persisted_state(self) -> None:
        """Rehydrate cryptographically verified peer tips and quarantine votes across restarts (fail-closed)."""
        if os.path.islink(self.observed_tips_path):
            raise PreExecutionGateError(f"Refusing symlink persisted observed_tips_path: {self.observed_tips_path}")
        if os.path.isfile(self.observed_tips_path):
            try:
                with open_read_no_symlink(self.observed_tips_path) as bf:
                    with io.TextIOWrapper(bf, encoding="utf-8") as f:
                        for line_no, raw_line in enumerate(f, start=1):
                            line = raw_line.strip()
                            if not line:
                                continue
                            try:
                                rec = strict_json_loads(line)
                                tip = TipGossip.from_dict(rec)
                            except (ValueError, TypeError, json.JSONDecodeError) as exc:
                                raise PreExecutionGateError(
                                    f"Corrupt persisted TipGossip at {self.observed_tips_path}:{line_no}: {exc}"
                                ) from exc
                            # Historical persisted tips only verify cryptographic signature integrity;
                            # active roster/revocation checks apply to live gossip & quorum evaluation.
                            ok_tip, tip_err = verify_tip_gossip(tip, roster=None)
                            if not ok_tip:
                                raise PreExecutionGateError(
                                    f"Invalid persisted TipGossip at {self.observed_tips_path}:{line_no}: {tip_err}"
                                )
                            key = (tip.pubkey.strip().lower(), tip.step_index)
                            self._observed_tips.setdefault(key, tip)
            except (OSError, UnicodeDecodeError) as exc:
                raise PreExecutionGateError(
                    f"Cannot read persisted observed_tips_path {self.observed_tips_path}: {exc}"
                ) from exc

        if os.path.islink(self.quarantine_log_path):
            raise PreExecutionGateError(f"Refusing symlink persisted quarantine_log_path: {self.quarantine_log_path}")
        if os.path.isfile(self.quarantine_log_path):
            targets: Set[str] = set()
            summary_keys = {"target_pubkey", "quarantined", "approving_pubkeys", "triggered_by_operator"}
            try:
                with open_read_no_symlink(self.quarantine_log_path) as bf:
                    with io.TextIOWrapper(bf, encoding="utf-8") as f:
                        for line_no, raw_line in enumerate(f, start=1):
                            line = raw_line.strip()
                            if not line:
                                continue
                            try:
                                rec = strict_json_loads(line)
                            except (ValueError, json.JSONDecodeError) as exc:
                                raise PreExecutionGateError(
                                    f"Corrupt JSON in persisted quarantine_log at {self.quarantine_log_path}:{line_no}: {exc}"
                                ) from exc
                            if not isinstance(rec, dict):
                                raise PreExecutionGateError(
                                    f"Invalid non-object record in {self.quarantine_log_path}:{line_no}"
                                )
                            if "voter_pubkey" in rec or "sig" in rec:
                                try:
                                    vote = QuarantineVote.from_dict(rec)
                                except (ValueError, TypeError) as exc:
                                    raise PreExecutionGateError(
                                        f"Malformed QuarantineVote at {self.quarantine_log_path}:{line_no}: {exc}"
                                    ) from exc
                                # Historical votes check signature integrity; live roster/revocation
                                # membership is enforced when evaluate_quarantine_decision runs.
                                ok_v, v_err = verify_quarantine_vote(vote, roster=None)
                                if not ok_v:
                                    raise PreExecutionGateError(
                                        f"Invalid QuarantineVote signature at {self.quarantine_log_path}:{line_no}: {v_err}"
                                    )
                                key = self._vote_dedup_key(vote)
                                if key not in self._seen_vote_keys:
                                    self._seen_vote_keys.add(key)
                                    self._quarantine_votes.append(vote)
                                targets.add(vote.target_pubkey.strip().lower())
                            elif set(rec.keys()) == summary_keys:
                                try:
                                    normalize_hex64(rec["target_pubkey"], "target_pubkey")
                                    if not isinstance(rec["quarantined"], bool) or not isinstance(
                                        rec["triggered_by_operator"], bool
                                    ):
                                        raise ValueError("summary flags must be booleans")
                                    approvers = rec["approving_pubkeys"]
                                    if not isinstance(approvers, list):
                                        raise ValueError("approving_pubkeys must be a list")
                                    for ap in approvers:
                                        normalize_hex64(ap, "approving_pubkey")
                                except ValueError as exc:
                                    raise PreExecutionGateError(
                                        f"Malformed quarantine decision summary at {self.quarantine_log_path}:{line_no}: {exc}"
                                    ) from exc
                            else:
                                raise PreExecutionGateError(
                                    f"Unknown record schema in {self.quarantine_log_path}:{line_no}"
                                )
            except (OSError, UnicodeDecodeError) as exc:
                raise PreExecutionGateError(
                    f"Cannot read persisted quarantine_log_path {self.quarantine_log_path}: {exc}"
                ) from exc

            for t_pub in sorted(targets):
                decision = evaluate_quarantine_decision(
                    self._quarantine_votes,
                    self.fleet_roster,
                    t_pub,
                    expected_operator_pubkey=self.operator_pubkey,
                )
                if decision.quarantined:
                    if t_pub == self.pubkey_hex:
                        self.quarantined = True
                    else:
                        self.isolated_peers.add(t_pub)

    def _trigger_safe_stop(self, reason: str, evidence_hash: str) -> None:
        if self.on_safe_stop is not None:
            self.on_safe_stop(reason, evidence_hash)

    def _mission_policy(
        self,
        tool_name: str,
        args_payload: Dict[str, Any],
        hypothesis: str,
        falsifier: str,
    ) -> bool:
        with self._lock:
            if not self.armed or self.quarantined:
                return False
        if self._extra_policy_fn is not None:
            return bool(self._extra_policy_fn(tool_name, args_payload, hypothesis, falsifier))
        return True

    def verify_and_arm(self, software_dir: str, boot_bundle_path: str) -> bool:
        """Secure Arming Gate: verify FleetRoster + live software manifest against operator bundle.

        Fail-closed: ANY mismatch, revoked key, invalid signature, or non-operator signer
        disarms the node, calls `on_safe_stop`, and raises `PreExecutionGateError`.
        """
        with self._lock:
            self.armed = False

            def _halt(reason: str, detail: str, ev_seed: str) -> None:
                self.armed = False
                ev_hash = sha256_hex(f"{reason}:{ev_seed}")
                self._trigger_safe_stop(reason, ev_hash)
                raise PreExecutionGateError(f"Arming refused ({reason}): {detail}")

            if self.quarantined:
                _halt("ARMING_QUARANTINED", "node is quarantined", self.pubkey_hex)

            ok_roster, roster_errs = verify_fleet_roster(
                self.fleet_roster, expected_operator_pubkey=self.operator_pubkey
            )
            if not ok_roster:
                _halt("ROSTER_INVALID", "; ".join(roster_errs), json.dumps(roster_errs, allow_nan=False))

            if not is_authorized_member(self.fleet_roster, self.pubkey_hex):
                _halt("NODE_REVOKED_OR_UNAUTHORIZED", "robot pubkey not active in fleet_roster", self.pubkey_hex)

            try:
                live_manifest = build_manifest(software_dir)
                live_raw = manifest_bytes(live_manifest)
            except Exception as exc:
                _halt("BOOT_MANIFEST_ERROR", str(exc), str(software_dir))

            try:
                boot_bundle = strict_json_load_file(boot_bundle_path)
            except Exception as exc:
                _halt("BOOT_BUNDLE_READ_ERROR", str(exc), str(boot_bundle_path))

            tmp_manifest_path: Optional[str] = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    suffix=".manifest.json",
                    dir=self.work_dir,
                    delete=False,
                ) as tf:
                    tf.write(live_raw)
                    tmp_manifest_path = tf.name

                errs, _notes = verify_bundle_dict(
                    boot_bundle,
                    content_path=tmp_manifest_path,
                    require_signature=True,
                    require_envelope_signature=True,
                    require_canonical_mass=True,
                )
            finally:
                if tmp_manifest_path and os.path.exists(tmp_manifest_path):
                    try:
                        os.unlink(tmp_manifest_path)
                    except OSError:
                        pass

            if errs:
                _halt(
                    "BOOT_INTEGRITY_FAILED",
                    "; ".join(errs),
                    sha256_hex(live_raw),
                )

            ident = boot_bundle.get("identity") if isinstance(boot_bundle.get("identity"), dict) else {}
            sigs = boot_bundle.get("signatures") if isinstance(boot_bundle.get("signatures"), dict) else {}
            ident_pub_opt, ident_errs = resolve_identity_pubkey(ident)
            if ident_errs or not ident_pub_opt:
                _halt(
                    "BOOT_SIGNER_NOT_OPERATOR",
                    f"boot bundle identity invalid: {'; '.join(ident_errs) or 'missing pubkey'}",
                    "invalid_identity",
                )
            ident_pub = ident_pub_opt.strip().lower()
            sig_pub = str(sigs.get("pubkey") or ident_pub).strip().lower()
            if ident_pub != self.operator_pubkey or sig_pub != self.operator_pubkey:
                _halt(
                    "BOOT_SIGNER_NOT_OPERATOR",
                    f"boot bundle signer {sig_pub[:16]}... != operator_pubkey {self.operator_pubkey[:16]}...",
                    sig_pub or "missing",
                )

            write_manifest(live_manifest, self.boot_manifest_path)
            self.armed = True
            return True

    def commit_telemetry_epoch(
        self,
        *,
        hypothesis: str = "Commit buffered high-frequency telemetry Merkle root",
        falsifier: str = "Merkle root must match buffered telemetry leaves",
    ) -> Tuple[IterationStep, str, int]:
        """Flush buffered RAM telemetry into one signed Flight Recorder step."""
        with self._lock:
            if not self.armed or self.quarantined:
                raise PreExecutionGateError("Cannot commit telemetry while disarmed or quarantined")
            root_hex, count = self.telemetry.flush_root()
            in_hash = sha256_hex(f"veritas/telemetry-epoch/v1:{self.robot_id}:{count}")
            proc_hash = sha256_hex("veritas/telemetry-merkle-flush/v1")
            step = append_step_jsonl(
                self.flight_recorder_path,
                hypothesis=hypothesis,
                falsifier=falsifier,
                input_sha256=in_hash,
                procedure_sha256=proc_hash,
                output_sha256=root_hex,
                privkey=self._privkey,
                require_signatures=True,
                expected_pubkey=self.pubkey_hex,
            )
            return step, root_hex, count

    def latest_tip(self) -> Tuple[int, str]:
        """Return `(step_index, rolling_hash)` of the latest local Flight Recorder step."""
        steps = load_chain_jsonl(self.flight_recorder_path)
        if not steps:
            return 0, GENESIS_PARENT_HASH
        last = steps[-1]
        return last.index, last.rolling_hash

    def emit_tip_gossip(self) -> TipGossip:
        """Broadcast a signed `TipGossip` for the node's latest Flight Recorder step."""
        with self._lock:
            steps = load_chain_jsonl(self.flight_recorder_path)
            if not steps:
                raise PreExecutionGateError("Cannot emit TipGossip: flight recorder has no sealed steps")
            last = steps[-1]
            return create_tip_gossip(
                self.signer,
                robot_id=self.robot_id,
                step_index=last.index,
                rolling_hash=last.rolling_hash,
            )

    def witness_peer_tip(
        self,
        tip: TipGossip,
        *,
        anchor_in_flight_recorder: bool = False,
    ) -> Tuple[Optional[PeerWitnessReceipt], Optional[EquivocationProof], Optional[QuarantineVote]]:
        """Process a peer's `TipGossip`: verify roster/signature, detect equivocation, or issue receipt.

        Returns `(receipt, equivocation_proof, quarantine_vote)`.
        - Unauthorized, revoked, isolated, self-witnessed, or badly signed tips raise `ValueError`.
        - Conflicting valid tips at the same `(pubkey, step_index)` return `(None, proof, vote)`.
        - Valid non-conflicting tips return `(receipt, None, None)`.
        """
        with self._lock:
            ok_tip, msg_tip = verify_tip_gossip(tip, roster=self.fleet_roster)
            if not ok_tip:
                raise ValueError(f"Rejected peer TipGossip: {msg_tip}")

            peer_pk = tip.pubkey.strip().lower()
            if peer_pk == self.pubkey_hex:
                raise ValueError("Anti-Self-Witnessing violation: cannot witness own TipGossip")
            if peer_pk in self.isolated_peers:
                raise ValueError(f"Rejected TipGossip from quarantined/isolated peer {peer_pk[:16]}...")

            key = (peer_pk, tip.step_index)
            prev = self._observed_tips.get(key)
            if prev is not None and prev.rolling_hash.strip().lower() != tip.rolling_hash.strip().lower():
                proof = EquivocationProof(
                    target_pubkey=peer_pk,
                    step_index=tip.step_index,
                    tip_a=prev,
                    tip_b=tip,
                )
                ok_proof, proof_msg = verify_equivocation_proof(proof)
                if not ok_proof:
                    raise ValueError(f"Internal equivocation proof error: {proof_msg}")
                _append_jsonl_locked(self.equivocation_proofs_path, proof.to_dict())

                vote = create_quarantine_vote(
                    self.signer,
                    voter_id=self.robot_id,
                    target_pubkey=peer_pk,
                    reason="EQUIVOCATION",
                    evidence_sha256=proof.digest_sha256(),
                )
                if self._register_valid_vote(vote):
                    _append_jsonl_locked(self.quarantine_log_path, vote.to_dict())
                decision = evaluate_quarantine_decision(
                    self._quarantine_votes,
                    self.fleet_roster,
                    peer_pk,
                    expected_operator_pubkey=self.operator_pubkey,
                )
                if decision.quarantined:
                    _append_jsonl_locked(
                        self.quarantine_log_path,
                        {
                            "target_pubkey": decision.target_pubkey,
                            "quarantined": decision.quarantined,
                            "approving_pubkeys": decision.approving_pubkeys,
                            "triggered_by_operator": decision.triggered_by_operator,
                        },
                    )
                    self.isolated_peers.add(peer_pk)
                return None, proof, vote

            if key not in self._observed_tips:
                self._observed_tips[key] = tip
                _append_jsonl_locked(self.observed_tips_path, tip.to_dict())
            _, local_tip = self.latest_tip()
            receipt = create_peer_witness_receipt(
                self.signer,
                witness_id=self.robot_id,
                tip=tip,
                witness_local_tip=local_tip,
            )
            _append_jsonl_locked(self.peer_receipts_path, receipt.to_dict())

            if anchor_in_flight_recorder and self.armed and not self.quarantined:
                append_step_jsonl(
                    self.flight_recorder_path,
                    hypothesis=f"[WITNESS:{tip.robot_id}#{tip.step_index}] cross-witnessed peer rolling_hash",
                    falsifier="peer must not equivocate at this step_index",
                    input_sha256=tip.rolling_hash,
                    procedure_sha256=sha256_hex("veritas/mesh-witness-anchor/v1"),
                    output_sha256=sha256_hex(json.dumps(receipt.to_dict(), sort_keys=True, allow_nan=False)),
                    privkey=self._privkey,
                    require_signatures=True,
                    expected_pubkey=self.pubkey_hex,
                )

            return receipt, None, None

    def ingest_quarantine_votes(
        self,
        votes: Sequence[QuarantineVote],
        *,
        target_pubkey: Optional[str] = None,
    ) -> QuarantineDecision:
        """Ingest M-of-N quarantine votes and enforce isolation / Layer 0 SAFE_STOP on quorum."""
        with self._lock:
            resolved_target = target_pubkey
            if resolved_target is None:
                for v in votes:
                    if isinstance(v, QuarantineVote) and v.target_pubkey:
                        resolved_target = v.target_pubkey
                        break
            if not resolved_target:
                raise ValueError("target_pubkey is required when votes list is empty")
            t_pub = normalize_hex64(resolved_target, "target_pubkey")

            for v in votes:
                if isinstance(v, QuarantineVote) and self._register_valid_vote(v):
                    _append_jsonl_locked(self.quarantine_log_path, v.to_dict())

            decision = evaluate_quarantine_decision(
                self._quarantine_votes,
                self.fleet_roster,
                t_pub,
                expected_operator_pubkey=self.operator_pubkey,
            )
            _append_jsonl_locked(
                self.quarantine_log_path,
                {
                    "target_pubkey": decision.target_pubkey,
                    "quarantined": decision.quarantined,
                    "approving_pubkeys": decision.approving_pubkeys,
                    "triggered_by_operator": decision.triggered_by_operator,
                },
            )

            if decision.quarantined:
                ev_seed = sha256_hex(
                    json.dumps(
                        {
                            "target": t_pub,
                            "approvers": decision.approving_pubkeys,
                        },
                        sort_keys=True,
                        allow_nan=False,
                    )
                )
                if t_pub == self.pubkey_hex:
                    self.quarantined = True
                    self.armed = False
                    self._trigger_safe_stop("QUARANTINE_QUORUM", ev_seed)
                else:
                    self.isolated_peers.add(t_pub)
            return decision
