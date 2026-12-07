# -*- coding: utf-8 -*-
"""Offline peer cross-witnessing, equivocation fraud proofs, and M-of-N quarantine.

License: Apache-2.0 (see LICENSE and NOTICE).

Defines 4 deterministic, domain-separated, BIP-340-signed message frames:
  1. `TipGossip` (`veritas/mesh-tip/v1`)
  2. `PeerWitnessReceipt` (`veritas/mesh-witness/v1`) — with Anti-Self-Witnessing
  3. `EquivocationProof` (`veritas/mesh-equivocation/v1`) — zero-oracle fraud proof
  4. `QuarantineVote` & `QuarantineDecision` (`veritas/mesh-quarantine/v1`)
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from .fleet_roster import (
    get_member_by_pubkey,
    is_authorized_member,
    verify_fleet_roster,
)
from .signer_backend import (
    SignerBackend,
    canonical_domain_bytes,
    coerce_signer,
    normalize_hex64,
    normalize_hex128,
    verify_bip340_domain,
)

TIP_GOSSIP_DOMAIN = "veritas/mesh-tip/v1"
PEER_WITNESS_DOMAIN = "veritas/mesh-witness/v1"
EQUIVOCATION_DOMAIN = "veritas/mesh-equivocation/v1"
QUARANTINE_VOTE_DOMAIN = "veritas/mesh-quarantine/v1"

VALID_QUARANTINE_REASONS = frozenset({
    "EQUIVOCATION",
    "FALSIFIER_BREACH",
    "OPERATOR_REVOKE",
})


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _nonempty_str(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a non-empty string")
    return value.strip()


def _nonneg_int(value: Any, field: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


@dataclass(frozen=True)
class TipGossip:
    """Signed broadcast of a robot node's Flight Recorder step tip."""

    robot_id: str
    pubkey: str
    step_index: int
    rolling_hash: str
    timestamp_utc: str
    sig: str

    def signing_payload(self) -> Dict[str, Any]:
        return {
            "robot_id": self.robot_id,
            "pubkey": self.pubkey,
            "step_index": self.step_index,
            "rolling_hash": self.rolling_hash,
            "timestamp_utc": self.timestamp_utc,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {**self.signing_payload(), "sig": self.sig}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "TipGossip":
        if not isinstance(data, Mapping):
            raise ValueError("TipGossip must be a mapping")
        return cls(
            robot_id=_nonempty_str(data.get("robot_id"), "robot_id"),
            pubkey=normalize_hex64(data.get("pubkey"), "pubkey"),
            step_index=_nonneg_int(data.get("step_index"), "step_index"),
            rolling_hash=normalize_hex64(data.get("rolling_hash"), "rolling_hash"),
            timestamp_utc=_nonempty_str(data.get("timestamp_utc"), "timestamp_utc"),
            sig=normalize_hex128(data.get("sig"), "sig"),
        )


def create_tip_gossip(
    signer: Union[SignerBackend, bytes, bytearray],
    *,
    robot_id: str,
    step_index: int,
    rolling_hash: str,
    timestamp_utc: Optional[str] = None,
) -> TipGossip:
    s = coerce_signer(signer)
    rid = _nonempty_str(robot_id, "robot_id")
    idx = _nonneg_int(step_index, "step_index")
    rh = normalize_hex64(rolling_hash, "rolling_hash")
    ts = _nonempty_str(timestamp_utc or _utc_now(), "timestamp_utc")
    pk = normalize_hex64(s.pubkey_hex(), "pubkey")
    payload = {
        "robot_id": rid,
        "pubkey": pk,
        "step_index": idx,
        "rolling_hash": rh,
        "timestamp_utc": ts,
    }
    sig = s.sign_domain(TIP_GOSSIP_DOMAIN, payload)
    return TipGossip(
        robot_id=rid,
        pubkey=pk,
        step_index=idx,
        rolling_hash=rh,
        timestamp_utc=ts,
        sig=sig,
    )


def verify_tip_gossip(
    tip: TipGossip,
    *,
    roster: Optional[Mapping[str, Any]] = None,
) -> Tuple[bool, str]:
    if not isinstance(tip, TipGossip):
        return False, "expected TipGossip instance"
    try:
        rid = _nonempty_str(tip.robot_id, "robot_id")
        pk = normalize_hex64(tip.pubkey, "pubkey")
        _nonneg_int(tip.step_index, "step_index")
        normalize_hex64(tip.rolling_hash, "rolling_hash")
        _nonempty_str(tip.timestamp_utc, "timestamp_utc")
        sig = normalize_hex128(tip.sig, "sig")
    except ValueError as exc:
        return False, str(exc)

    if roster is not None:
        member = get_member_by_pubkey(roster, pk)
        if member is None:
            return False, f"unauthorized or revoked pubkey {pk[:16]}..."
        if member["robot_id"] != rid:
            return False, f"robot_id mismatch for pubkey {pk[:16]}... (got {rid!r}, expected {member['robot_id']!r})"

    if not verify_bip340_domain(pk, TIP_GOSSIP_DOMAIN, tip.signing_payload(), sig):
        return False, "TipGossip BIP-340 signature INVALID"
    return True, "OK"


@dataclass(frozen=True)
class PeerWitnessReceipt:
    """Offline cryptographic cross-witness receipt issued by a neighbor robot."""

    witness_id: str
    witness_pubkey: str
    peer_id: str
    peer_pubkey: str
    peer_step_index: int
    peer_rolling_hash: str
    witness_local_tip: str
    timestamp_utc: str
    sig: str

    def signing_payload(self) -> Dict[str, Any]:
        return {
            "witness_id": self.witness_id,
            "witness_pubkey": self.witness_pubkey,
            "peer_id": self.peer_id,
            "peer_pubkey": self.peer_pubkey,
            "peer_step_index": self.peer_step_index,
            "peer_rolling_hash": self.peer_rolling_hash,
            "witness_local_tip": self.witness_local_tip,
            "timestamp_utc": self.timestamp_utc,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {**self.signing_payload(), "sig": self.sig}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PeerWitnessReceipt":
        if not isinstance(data, Mapping):
            raise ValueError("PeerWitnessReceipt must be a mapping")
        return cls(
            witness_id=_nonempty_str(data.get("witness_id"), "witness_id"),
            witness_pubkey=normalize_hex64(data.get("witness_pubkey"), "witness_pubkey"),
            peer_id=_nonempty_str(data.get("peer_id"), "peer_id"),
            peer_pubkey=normalize_hex64(data.get("peer_pubkey"), "peer_pubkey"),
            peer_step_index=_nonneg_int(data.get("peer_step_index"), "peer_step_index"),
            peer_rolling_hash=normalize_hex64(data.get("peer_rolling_hash"), "peer_rolling_hash"),
            witness_local_tip=normalize_hex64(data.get("witness_local_tip"), "witness_local_tip"),
            timestamp_utc=_nonempty_str(data.get("timestamp_utc"), "timestamp_utc"),
            sig=normalize_hex128(data.get("sig"), "sig"),
        )


def create_peer_witness_receipt(
    witness_signer: Union[SignerBackend, bytes, bytearray],
    *,
    witness_id: str,
    tip: TipGossip,
    witness_local_tip: str,
    timestamp_utc: Optional[str] = None,
) -> PeerWitnessReceipt:
    """Issue a signed `PeerWitnessReceipt` for a peer's `TipGossip` (enforces Anti-Self-Witnessing)."""
    s = coerce_signer(witness_signer)
    w_pub = normalize_hex64(s.pubkey_hex(), "witness_pubkey")
    p_pub = normalize_hex64(tip.pubkey, "peer_pubkey")
    if w_pub == p_pub:
        raise ValueError("Anti-Self-Witnessing violation: robot cannot witness its own tip")
    w_id = _nonempty_str(witness_id, "witness_id")
    p_id = _nonempty_str(tip.robot_id, "peer_id")
    idx = _nonneg_int(tip.step_index, "peer_step_index")
    p_rh = normalize_hex64(tip.rolling_hash, "peer_rolling_hash")
    w_tip = normalize_hex64(witness_local_tip, "witness_local_tip")
    ts = _nonempty_str(timestamp_utc or _utc_now(), "timestamp_utc")
    payload = {
        "witness_id": w_id,
        "witness_pubkey": w_pub,
        "peer_id": p_id,
        "peer_pubkey": p_pub,
        "peer_step_index": idx,
        "peer_rolling_hash": p_rh,
        "witness_local_tip": w_tip,
        "timestamp_utc": ts,
    }
    sig = s.sign_domain(PEER_WITNESS_DOMAIN, payload)
    return PeerWitnessReceipt(
        witness_id=w_id,
        witness_pubkey=w_pub,
        peer_id=p_id,
        peer_pubkey=p_pub,
        peer_step_index=idx,
        peer_rolling_hash=p_rh,
        witness_local_tip=w_tip,
        timestamp_utc=ts,
        sig=sig,
    )


def verify_peer_witness_receipt(
    receipt: PeerWitnessReceipt,
    *,
    roster: Optional[Mapping[str, Any]] = None,
) -> Tuple[bool, str]:
    if not isinstance(receipt, PeerWitnessReceipt):
        return False, "expected PeerWitnessReceipt instance"
    try:
        w_id = _nonempty_str(receipt.witness_id, "witness_id")
        w_pub = normalize_hex64(receipt.witness_pubkey, "witness_pubkey")
        p_id = _nonempty_str(receipt.peer_id, "peer_id")
        p_pub = normalize_hex64(receipt.peer_pubkey, "peer_pubkey")
        _nonneg_int(receipt.peer_step_index, "peer_step_index")
        normalize_hex64(receipt.peer_rolling_hash, "peer_rolling_hash")
        normalize_hex64(receipt.witness_local_tip, "witness_local_tip")
        _nonempty_str(receipt.timestamp_utc, "timestamp_utc")
        sig = normalize_hex128(receipt.sig, "sig")
    except ValueError as exc:
        return False, str(exc)

    if w_pub == p_pub:
        return False, "Anti-Self-Witnessing violation: witness_pubkey == peer_pubkey"

    if roster is not None:
        w_mem = get_member_by_pubkey(roster, w_pub)
        if w_mem is None:
            return False, f"unauthorized or revoked witness_pubkey {w_pub[:16]}..."
        if w_mem["robot_id"] != w_id:
            return False, "witness_id does not match fleet roster"
        p_mem = get_member_by_pubkey(roster, p_pub)
        if p_mem is None:
            return False, f"unauthorized or revoked peer_pubkey {p_pub[:16]}..."
        if p_mem["robot_id"] != p_id:
            return False, "peer_id does not match fleet roster"

    if not verify_bip340_domain(w_pub, PEER_WITNESS_DOMAIN, receipt.signing_payload(), sig):
        return False, "PeerWitnessReceipt BIP-340 signature INVALID"
    return True, "OK"


@dataclass(frozen=True)
class EquivocationProof:
    """Zero-oracle cryptographic fraud proof: two conflicting signed tips at the same step_index."""

    target_pubkey: str
    step_index: int
    tip_a: TipGossip
    tip_b: TipGossip

    def to_dict(self) -> Dict[str, Any]:
        # Canonical ordering by rolling_hash ensures deterministic digest regardless of observation order.
        ordered = sorted((self.tip_a, self.tip_b), key=lambda t: (t.rolling_hash, t.sig))
        return {
            "domain": EQUIVOCATION_DOMAIN,
            "target_pubkey": self.target_pubkey,
            "step_index": self.step_index,
            "tip_a": ordered[0].to_dict(),
            "tip_b": ordered[1].to_dict(),
        }

    def digest_sha256(self) -> str:
        raw = canonical_domain_bytes(EQUIVOCATION_DOMAIN, self.to_dict())
        return hashlib.sha256(raw).hexdigest()

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "EquivocationProof":
        if not isinstance(data, Mapping):
            raise ValueError("EquivocationProof must be a mapping")
        return cls(
            target_pubkey=normalize_hex64(data.get("target_pubkey"), "target_pubkey"),
            step_index=_nonneg_int(data.get("step_index"), "step_index"),
            tip_a=TipGossip.from_dict(data.get("tip_a") or {}),
            tip_b=TipGossip.from_dict(data.get("tip_b") or {}),
        )


def verify_equivocation_proof(proof: EquivocationProof) -> Tuple[bool, str]:
    """Verify a zero-oracle equivocation fraud proof (fail-closed)."""
    if not isinstance(proof, EquivocationProof):
        return False, "expected EquivocationProof instance"
    try:
        target_pk = normalize_hex64(proof.target_pubkey, "target_pubkey")
        step_idx = _nonneg_int(proof.step_index, "step_index")
    except ValueError as exc:
        return False, str(exc)

    if not isinstance(proof.tip_a, TipGossip) or not isinstance(proof.tip_b, TipGossip):
        return False, "tip_a and tip_b must be TipGossip instances"

    ok_a, msg_a = verify_tip_gossip(proof.tip_a)
    if not ok_a:
        return False, f"tip_a invalid: {msg_a}"
    ok_b, msg_b = verify_tip_gossip(proof.tip_b)
    if not ok_b:
        return False, f"tip_b invalid: {msg_b}"

    pk_a = proof.tip_a.pubkey.strip().lower()
    pk_b = proof.tip_b.pubkey.strip().lower()
    if pk_a != target_pk or pk_b != target_pk:
        return False, "tip pubkeys do not match target_pubkey"
    if proof.tip_a.step_index != step_idx or proof.tip_b.step_index != step_idx:
        return False, "tip step_index does not match proof step_index"
    if proof.tip_a.rolling_hash.strip().lower() == proof.tip_b.rolling_hash.strip().lower():
        return False, "tip_a and tip_b have identical rolling_hash (no equivocation)"
    return True, "OK"


@dataclass(frozen=True)
class QuarantineVote:
    """Signed vote by an active fleet member (or operator) to isolate a compromised node."""

    voter_id: str
    voter_pubkey: str
    target_pubkey: str
    reason: str
    evidence_sha256: str
    timestamp_utc: str
    sig: str

    def signing_payload(self) -> Dict[str, Any]:
        return {
            "voter_id": self.voter_id,
            "voter_pubkey": self.voter_pubkey,
            "target_pubkey": self.target_pubkey,
            "reason": self.reason,
            "evidence_sha256": self.evidence_sha256,
            "timestamp_utc": self.timestamp_utc,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {**self.signing_payload(), "sig": self.sig}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "QuarantineVote":
        if not isinstance(data, Mapping):
            raise ValueError("QuarantineVote must be a mapping")
        reason = _nonempty_str(data.get("reason"), "reason").upper()
        if reason not in VALID_QUARANTINE_REASONS:
            raise ValueError(f"Unsupported quarantine reason: {reason!r}")
        return cls(
            voter_id=_nonempty_str(data.get("voter_id"), "voter_id"),
            voter_pubkey=normalize_hex64(data.get("voter_pubkey"), "voter_pubkey"),
            target_pubkey=normalize_hex64(data.get("target_pubkey"), "target_pubkey"),
            reason=reason,
            evidence_sha256=normalize_hex64(data.get("evidence_sha256"), "evidence_sha256"),
            timestamp_utc=_nonempty_str(data.get("timestamp_utc"), "timestamp_utc"),
            sig=normalize_hex128(data.get("sig"), "sig"),
        )


@dataclass(frozen=True)
class QuarantineDecision:
    """Structured outcome of evaluating M-of-N quarantine votes for a target robot."""

    quarantined: bool
    target_pubkey: str
    approving_pubkeys: List[str]
    triggered_by_operator: bool
    errors: List[str]


def create_quarantine_vote(
    voter_signer: Union[SignerBackend, bytes, bytearray],
    *,
    voter_id: str,
    target_pubkey: str,
    reason: str,
    evidence_sha256: str,
    timestamp_utc: Optional[str] = None,
) -> QuarantineVote:
    s = coerce_signer(voter_signer)
    v_pub = normalize_hex64(s.pubkey_hex(), "voter_pubkey")
    t_pub = normalize_hex64(target_pubkey, "target_pubkey")
    if v_pub == t_pub:
        raise ValueError("voter_pubkey cannot equal target_pubkey")
    v_id = _nonempty_str(voter_id, "voter_id")
    rsn = _nonempty_str(reason, "reason").upper()
    if rsn not in VALID_QUARANTINE_REASONS:
        raise ValueError(f"Unsupported quarantine reason {rsn!r}; expected one of {sorted(VALID_QUARANTINE_REASONS)}")
    ev_hash = normalize_hex64(evidence_sha256, "evidence_sha256")
    ts = _nonempty_str(timestamp_utc or _utc_now(), "timestamp_utc")
    payload = {
        "voter_id": v_id,
        "voter_pubkey": v_pub,
        "target_pubkey": t_pub,
        "reason": rsn,
        "evidence_sha256": ev_hash,
        "timestamp_utc": ts,
    }
    sig = s.sign_domain(QUARANTINE_VOTE_DOMAIN, payload)
    return QuarantineVote(
        voter_id=v_id,
        voter_pubkey=v_pub,
        target_pubkey=t_pub,
        reason=rsn,
        evidence_sha256=ev_hash,
        timestamp_utc=ts,
        sig=sig,
    )


def verify_quarantine_vote(
    vote: QuarantineVote,
    *,
    roster: Optional[Mapping[str, Any]] = None,
) -> Tuple[bool, str]:
    if not isinstance(vote, QuarantineVote):
        return False, "expected QuarantineVote instance"
    try:
        v_id = _nonempty_str(vote.voter_id, "voter_id")
        v_pub = normalize_hex64(vote.voter_pubkey, "voter_pubkey")
        t_pub = normalize_hex64(vote.target_pubkey, "target_pubkey")
        rsn = _nonempty_str(vote.reason, "reason").upper()
        normalize_hex64(vote.evidence_sha256, "evidence_sha256")
        _nonempty_str(vote.timestamp_utc, "timestamp_utc")
        sig = normalize_hex128(vote.sig, "sig")
    except ValueError as exc:
        return False, str(exc)

    if rsn not in VALID_QUARANTINE_REASONS:
        return False, f"unsupported quarantine reason {rsn!r}"
    if v_pub == t_pub:
        return False, "self-voting on quarantine is forbidden"

    if roster is not None:
        op_pub = str(roster.get("operator_pubkey") or "").strip().lower()
        is_op = bool(op_pub and v_pub == op_pub)
        if not is_op:
            member = get_member_by_pubkey(roster, v_pub)
            if member is None:
                return False, f"unauthorized or revoked voter_pubkey {v_pub[:16]}..."
            if member["robot_id"] != v_id:
                return False, "voter_id does not match fleet roster"

    if not verify_bip340_domain(v_pub, QUARANTINE_VOTE_DOMAIN, vote.signing_payload(), sig):
        return False, "QuarantineVote BIP-340 signature INVALID"
    return True, "OK"


def evaluate_quarantine(
    votes: Sequence[QuarantineVote],
    roster: Mapping[str, Any],
    target_pubkey: str,
    *,
    expected_operator_pubkey: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    """Evaluate M-of-N quarantine votes for `target_pubkey`.

    Returns `(quarantined, sorted_approving_pubkeys)`.
    Triggers when valid unique active fleet member votes (excluding target) reach
    `roster['quorum_threshold']`, OR upon a single valid vote signed by `operator_pubkey`.
    """
    decision = evaluate_quarantine_decision(
        votes,
        roster,
        target_pubkey,
        expected_operator_pubkey=expected_operator_pubkey,
    )
    return decision.quarantined, decision.approving_pubkeys


def evaluate_quarantine_decision(
    votes: Sequence[QuarantineVote],
    roster: Mapping[str, Any],
    target_pubkey: str,
    *,
    expected_operator_pubkey: Optional[str] = None,
) -> QuarantineDecision:
    """Detailed variant of `evaluate_quarantine` returning a `QuarantineDecision`."""
    try:
        t_pub = normalize_hex64(target_pubkey, "target_pubkey")
    except ValueError as exc:
        return QuarantineDecision(False, "", [], False, [str(exc)])

    if expected_operator_pubkey is not None:
        ok_r, r_errs = verify_fleet_roster(roster, expected_operator_pubkey=expected_operator_pubkey)
        if not ok_r:
            return QuarantineDecision(False, t_pub, [], False, r_errs)

    threshold = roster.get("quorum_threshold")
    if type(threshold) is not int or threshold < 1:
        return QuarantineDecision(False, t_pub, [], False, ["invalid roster quorum_threshold"])

    op_pub = str(roster.get("operator_pubkey") or "").strip().lower()
    member_voters: Set[str] = set()
    operator_approved = False
    errs: List[str] = []

    for vote in votes:
        if not isinstance(vote, QuarantineVote):
            errs.append("non-QuarantineVote object ignored")
            continue
        if str(vote.target_pubkey or "").strip().lower() != t_pub:
            continue
        ok_v, msg_v = verify_quarantine_vote(vote, roster=roster)
        if not ok_v:
            errs.append(msg_v)
            continue
        v_pub = vote.voter_pubkey.strip().lower()
        if op_pub and v_pub == op_pub:
            operator_approved = True
        elif is_authorized_member(roster, v_pub) and v_pub != t_pub:
            member_voters.add(v_pub)

    approvers = sorted(member_voters | ({op_pub} if operator_approved else set()))
    quarantined = operator_approved or (len(member_voters) >= threshold)
    return QuarantineDecision(
        quarantined=quarantined,
        target_pubkey=t_pub,
        approving_pubkeys=approvers,
        triggered_by_operator=operator_approved,
        errors=errs,
    )
