# -*- coding: utf-8 -*-
"""Veritas Robot Mesh extension (`veritas_lite.extensions.robot_mesh`).

License: Apache-2.0 (see LICENSE and NOTICE).

Optional, strictly isolated Cyber-Trust & Mission Accountability layer for
distributed autonomous robot fleets built on `veritas-lite`:
  - Operator-signed `FleetRoster` (`veritas_fleet_roster_v1`) + `SignerBackend`,
  - Secure Arming Gate (`verify_and_arm`) over `veritas_manifest_v1` + `veritas_ai_bundle_v1`,
  - Pre-Execution Mission Gate (`VeritasToolGate`) + RAM `TelemetryMerkleBatcher`,
  - Offline Peer Cross-Witnessing (`TipGossip`, `PeerWitnessReceipt`),
  - Zero-Oracle Fraud Proofs (`EquivocationProof`) & M-of-N `QuarantineVote`,
  - Full export to two-layer `veritas_ai_bundle_v1` + RFC 6962 epoch anchoring.

Functional Safety Boundary:
  Layer 0 hardware safety (physical E-Stop, Safety PLC / RTOS < 10 ms limits)
  remains strictly outside Veritas.
"""
from __future__ import annotations

from .bundle_exporter import (
    anchor_fleet_epoch_merkle,
    attach_equivocation_challenge,
    attach_fleet_quorum_settlement,
    export_mission_bundle,
)
from .fleet_roster import (
    FLEET_ROSTER_DOMAIN,
    FLEET_ROSTER_SCHEMA,
    active_member_pubkeys,
    build_and_sign_roster,
    get_member_by_pubkey,
    is_authorized_member,
    verify_fleet_roster,
)
from .mesh_protocol import (
    EQUIVOCATION_DOMAIN,
    PEER_WITNESS_DOMAIN,
    QUARANTINE_VOTE_DOMAIN,
    TIP_GOSSIP_DOMAIN,
    VALID_QUARANTINE_REASONS,
    EquivocationProof,
    PeerWitnessReceipt,
    QuarantineDecision,
    QuarantineVote,
    TipGossip,
    create_peer_witness_receipt,
    create_quarantine_vote,
    create_tip_gossip,
    evaluate_quarantine,
    evaluate_quarantine_decision,
    verify_equivocation_proof,
    verify_peer_witness_receipt,
    verify_quarantine_vote,
    verify_tip_gossip,
)
from .robot_supervisor import (
    RobotNodeSupervisor,
    TelemetryMerkleBatcher,
    compute_merkle_root,
    merkle_inclusion_proof,
)
from .signer_backend import (
    BIP340SoftwareSigner,
    HardwareSignerStub,
    SignerBackend,
    canonical_domain_bytes,
    coerce_signer,
    verify_bip340_domain,
)

__all__ = [
    "BIP340SoftwareSigner",
    "EQUIVOCATION_DOMAIN",
    "EquivocationProof",
    "FLEET_ROSTER_DOMAIN",
    "FLEET_ROSTER_SCHEMA",
    "HardwareSignerStub",
    "PEER_WITNESS_DOMAIN",
    "PeerWitnessReceipt",
    "QUARANTINE_VOTE_DOMAIN",
    "QuarantineDecision",
    "QuarantineVote",
    "RobotNodeSupervisor",
    "SignerBackend",
    "TIP_GOSSIP_DOMAIN",
    "TelemetryMerkleBatcher",
    "TipGossip",
    "VALID_QUARANTINE_REASONS",
    "active_member_pubkeys",
    "anchor_fleet_epoch_merkle",
    "attach_equivocation_challenge",
    "attach_fleet_quorum_settlement",
    "build_and_sign_roster",
    "canonical_domain_bytes",
    "coerce_signer",
    "compute_merkle_root",
    "create_peer_witness_receipt",
    "create_quarantine_vote",
    "create_tip_gossip",
    "evaluate_quarantine",
    "evaluate_quarantine_decision",
    "export_mission_bundle",
    "get_member_by_pubkey",
    "is_authorized_member",
    "merkle_inclusion_proof",
    "verify_bip340_domain",
    "verify_equivocation_proof",
    "verify_fleet_roster",
    "verify_peer_witness_receipt",
    "verify_quarantine_vote",
    "verify_tip_gossip",
]
