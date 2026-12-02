# -*- coding: utf-8 -*-
"""Operator-signed Fleet Roster & Revocation List (`veritas_fleet_roster_v1`).

License: Apache-2.0 (see LICENSE and NOTICE).

Establishes the human-signed root of trust for a robot fleet without any CA or
cloud dependency: authorizes active robot public keys, defines the M-of-N
quorum threshold, and publishes revoked public keys.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

from .signer_backend import (
    SignerBackend,
    coerce_signer,
    normalize_hex64,
    verify_bip340_domain,
)

FLEET_ROSTER_SCHEMA = "veritas_fleet_roster_v1"
FLEET_ROSTER_DOMAIN = "veritas/fleet-roster/v1"


def _roster_signing_payload(roster: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "schema": roster.get("schema"),
        "fleet_id": roster.get("fleet_id"),
        "version": roster.get("version"),
        "updated_at": roster.get("updated_at"),
        "operator_pubkey": roster.get("operator_pubkey"),
        "quorum_threshold": roster.get("quorum_threshold"),
        "members": roster.get("members"),
        "revoked_pubkeys": roster.get("revoked_pubkeys"),
    }


def _normalize_member(member: Mapping[str, Any]) -> Dict[str, str]:
    if not isinstance(member, Mapping):
        raise ValueError("Each fleet roster member must be a dict")
    robot_id = str(member.get("robot_id") or "").strip()
    role = str(member.get("role") or "worker").strip()
    if not robot_id:
        raise ValueError("Fleet roster member requires a non-empty 'robot_id'")
    if not role:
        raise ValueError(f"Fleet roster member {robot_id!r} requires a non-empty 'role'")
    pubkey = normalize_hex64(member.get("pubkey"), f"member[{robot_id}].pubkey")
    return {"robot_id": robot_id, "pubkey": pubkey, "role": role}


def build_and_sign_roster(
    *,
    fleet_id: str,
    operator_signer: Union[SignerBackend, bytes, bytearray],
    members: Sequence[Mapping[str, Any]],
    quorum_threshold: int = 1,
    version: int = 1,
    revoked_pubkeys: Sequence[str] = (),
    updated_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Build and operator-sign a canonical `veritas_fleet_roster_v1` document."""
    fid = str(fleet_id or "").strip()
    if not fid:
        raise ValueError("fleet_id must be a non-empty string")
    if type(version) is not int or version < 1:
        raise ValueError("version must be a positive integer")
    if type(quorum_threshold) is not int or quorum_threshold < 1:
        raise ValueError("quorum_threshold must be a positive integer")

    signer = coerce_signer(operator_signer)
    op_pub = normalize_hex64(signer.pubkey_hex(), "operator_pubkey")

    norm_members: List[Dict[str, str]] = []
    seen_pks: Set[str] = set()
    seen_ids: Set[str] = set()
    for raw_m in members:
        m = _normalize_member(raw_m)
        if m["pubkey"] in seen_pks:
            raise ValueError(f"Duplicate member pubkey in roster: {m['pubkey']}")
        if m["robot_id"] in seen_ids:
            raise ValueError(f"Duplicate robot_id in roster: {m['robot_id']!r}")
        seen_pks.add(m["pubkey"])
        seen_ids.add(m["robot_id"])
        norm_members.append(m)
    norm_members.sort(key=lambda item: (item["robot_id"], item["pubkey"]))

    norm_revoked = sorted({normalize_hex64(pk, "revoked_pubkeys[]") for pk in revoked_pubkeys})
    if op_pub in norm_revoked:
        raise ValueError("operator_pubkey cannot appear in revoked_pubkeys")

    active_count = sum(1 for m in norm_members if m["pubkey"] not in norm_revoked)
    if active_count < 1:
        raise ValueError("Fleet roster must contain at least one active (non-revoked) member")
    if quorum_threshold > active_count:
        raise ValueError(
            f"quorum_threshold ({quorum_threshold}) exceeds active member count ({active_count})"
        )

    roster: Dict[str, Any] = {
        "schema": FLEET_ROSTER_SCHEMA,
        "fleet_id": fid,
        "version": version,
        "updated_at": updated_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "operator_pubkey": op_pub,
        "quorum_threshold": quorum_threshold,
        "members": norm_members,
        "revoked_pubkeys": norm_revoked,
    }
    roster["operator_signature"] = signer.sign_domain(
        FLEET_ROSTER_DOMAIN, _roster_signing_payload(roster)
    )
    return roster


def verify_fleet_roster(
    roster: Any,
    *,
    expected_operator_pubkey: str,
) -> Tuple[bool, List[str]]:
    """Fail-closed verification of a `veritas_fleet_roster_v1` dict."""
    errs: List[str] = []
    try:
        exp_op = normalize_hex64(expected_operator_pubkey, "expected_operator_pubkey")
    except ValueError as exc:
        return False, [str(exc)]

    if not isinstance(roster, Mapping):
        return False, ["fleet_roster must be a JSON object"]

    if roster.get("schema") != FLEET_ROSTER_SCHEMA:
        errs.append(f"schema != {FLEET_ROSTER_SCHEMA}")

    fid = roster.get("fleet_id")
    if not isinstance(fid, str) or not fid.strip():
        errs.append("fleet_id must be a non-empty string")

    ver = roster.get("version")
    if type(ver) is not int or ver < 1:
        errs.append("version must be a positive integer")

    updated = roster.get("updated_at")
    if not isinstance(updated, str) or not updated.strip():
        errs.append("updated_at must be a non-empty timestamp string")

    try:
        op_pub = normalize_hex64(roster.get("operator_pubkey"), "operator_pubkey")
    except ValueError as exc:
        errs.append(str(exc))
        op_pub = ""
    else:
        if op_pub != exp_op:
            errs.append("operator_pubkey does not match expected_operator_pubkey")

    raw_revoked = roster.get("revoked_pubkeys")
    revoked_set: Set[str] = set()
    if not isinstance(raw_revoked, list):
        errs.append("revoked_pubkeys must be a list")
    else:
        for idx, pk in enumerate(raw_revoked):
            try:
                norm_pk = normalize_hex64(pk, f"revoked_pubkeys[{idx}]")
            except ValueError as exc:
                errs.append(str(exc))
            else:
                revoked_set.add(norm_pk)
        if exp_op in revoked_set:
            errs.append("operator_pubkey cannot appear in revoked_pubkeys")

    raw_members = roster.get("members")
    seen_pks: Set[str] = set()
    seen_ids: Set[str] = set()
    active_count = 0
    if not isinstance(raw_members, list) or not raw_members:
        errs.append("members must be a non-empty list")
    else:
        for idx, item in enumerate(raw_members):
            if not isinstance(item, Mapping):
                errs.append(f"members[{idx}] must be an object")
                continue
            rid = item.get("robot_id")
            role = item.get("role")
            if not isinstance(rid, str) or not rid.strip():
                errs.append(f"members[{idx}].robot_id must be a non-empty string")
                continue
            if not isinstance(role, str) or not role.strip():
                errs.append(f"members[{idx}].role must be a non-empty string")
                continue
            try:
                pk = normalize_hex64(item.get("pubkey"), f"members[{idx}].pubkey")
            except ValueError as exc:
                errs.append(str(exc))
                continue
            if pk in seen_pks:
                errs.append(f"duplicate member pubkey {pk}")
            if rid.strip() in seen_ids:
                errs.append(f"duplicate member robot_id {rid!r}")
            seen_pks.add(pk)
            seen_ids.add(rid.strip())
            if pk not in revoked_set:
                active_count += 1

    threshold = roster.get("quorum_threshold")
    if type(threshold) is not int or threshold < 1:
        errs.append("quorum_threshold must be a positive integer")
    elif active_count < 1:
        errs.append("fleet roster has zero active members")
    elif threshold > active_count:
        errs.append(
            f"quorum_threshold ({threshold}) exceeds active member count ({active_count})"
        )

    sig_hex = roster.get("operator_signature")
    if not isinstance(sig_hex, str) or not sig_hex.strip():
        errs.append("missing operator_signature")
    elif not errs:
        if not verify_bip340_domain(
            exp_op,
            FLEET_ROSTER_DOMAIN,
            _roster_signing_payload(roster),
            sig_hex,
        ):
            errs.append("operator_signature BIP-340 verification FAILED")

    return (len(errs) == 0), errs


def active_member_pubkeys(roster: Mapping[str, Any]) -> Set[str]:
    """Return the set of active (non-revoked) lowercase 64-hex member pubkeys."""
    if not isinstance(roster, Mapping):
        return set()
    revoked = {
        str(pk).strip().lower()
        for pk in (roster.get("revoked_pubkeys") or [])
        if isinstance(pk, str)
    }
    active: Set[str] = set()
    for item in roster.get("members") or []:
        if not isinstance(item, Mapping):
            continue
        pk = str(item.get("pubkey") or "").strip().lower()
        if len(pk) == 64 and pk not in revoked:
            active.add(pk)
    return active


def is_authorized_member(roster: Mapping[str, Any], pubkey: str) -> bool:
    """Return True iff `pubkey` is in `roster['members']` and not in `revoked_pubkeys`."""
    try:
        pk = normalize_hex64(pubkey, "pubkey")
    except ValueError:
        return False
    return pk in active_member_pubkeys(roster)


def get_member_by_pubkey(
    roster: Mapping[str, Any],
    pubkey: str,
) -> Optional[Dict[str, str]]:
    """Look up an active member entry by its 64-hex pubkey (returns None if revoked/absent)."""
    try:
        pk = normalize_hex64(pubkey, "pubkey")
    except ValueError:
        return None
    if pk not in active_member_pubkeys(roster):
        return None
    for item in roster.get("members") or []:
        if isinstance(item, Mapping) and str(item.get("pubkey") or "").strip().lower() == pk:
            return {
                "robot_id": str(item.get("robot_id") or "").strip(),
                "pubkey": pk,
                "role": str(item.get("role") or "").strip(),
            }
    return None
