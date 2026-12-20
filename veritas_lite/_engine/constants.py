# -*- coding: utf-8 -*-
"""Canonical constants, verifiability states, and primitive validators for the Veritas Core Engine."""
from __future__ import annotations

import enum
import re
from typing import Any, Optional

# ─── Canonical Constants ──────────────────────────────────────────────
OPRETURN_MAX_BYTES_DEFAULT = 80
OPRETURN_HARD_LIMIT = 80        # Maximum raw data payload bytes
OPRETURN_MAX_SCRIPT_BYTES = 83  # OP_RETURN + OP_PUSHDATA1 + len + 80 B
_OP_RETURN = 0x6A
_OP_PUSHDATA1 = 0x4C
_MAX_DIRECT_PUSH = 75

EPOCH_OPRETURN_MAGIC = b"VRT1"
EPOCH_FLAG_SHA256_MERKLE = 0x01
EPOCH_FLAG_DUAL_COMBINER = 0x02
EPOCH_OPRETURN_PAYLOAD_LEN = 37

SEAL_ID_HEX_LENGTH = 16
SEAL_ID_BLAKE2B_PREFIX = "blake2b_"
SEAL_ID_BLAKE2B_HEX_LENGTH = 64
SEAL_ID_BLAKE2B_FULL_LENGTH = len(SEAL_ID_BLAKE2B_PREFIX) + SEAL_ID_BLAKE2B_HEX_LENGTH
SEAL_ID_SHA256_PREFIX = "sha256_"
SEAL_ID_SHA256_HEX_LENGTH = 64
SEAL_ID_SHA256_FULL_LENGTH = len(SEAL_ID_SHA256_PREFIX) + SEAL_ID_SHA256_HEX_LENGTH

UNVERIFIED_CONTENT_NOTICE = (
    "UNVERIFIED CONTENT: PoW anchor proves commitment irreversibility only, not semantic truth."
)

EXTERNAL_TRUST_NOTICE = (
    "EXTERNAL TRUST: settlement depends on external mechanism {mechanism}. "
    "verifiability_evidence checks syntax and claimant key-equality anti-self-certification only; "
    "it does not authorize verifiers, prevent single-actor Sybil keys without caller-supplied "
    "verifier allowlists (expected_verifier_pubkeys / expected_verifier_pqc_pubkeys), "
    "or prevent collusion between non-claimant parties."
)

VERIFIABILITY_EVIDENCE_SCHEMA_V1 = "verifiability_evidence_v1"
CHALLENGE_ATTESTATION_SCHEME = "veritas/challenge/v1"
SETTLEMENT_ATTESTATION_SCHEME = "veritas/settle/v1"

ALLOWED_ORACLE_MECHANISMS = frozenset({
    "bitvm_fraud_proof",
    "multiparty_witness_quorum",
    "level0_bonded_oracle",
})

ALLOWED_CONSENSUS_MECHANISMS = frozenset({
    "voice_power_kuhnian_window",
})

MIN_CONSENSUS_WINDOW_BLOCKS = 144
MIN_QUORUM_INDEPENDENT_SIGNERS = 2
MAX_VERIFIER_PUBKEYS = 64
MAX_COUNTER_SEAL_ID_LEN = 256

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-fA-F]{128}$")

_FORBIDDEN_SELF_DERIVED_MECHANISMS = frozenset({
    "pow",
    "proof_of_work",
    "block_height",
    "confirmations",
    "dual_rail_final",
    "final_version_dual_rail",
    "fidelity_bond",
    "op_return",
    "ots",
    "opentimestamps",
})

DEPTH_CONVENTION = "delta_h = max(0, h_tip - h_anchor)"

_EVIDENCE_EXTRA_KEYS = (
    "verifier_pubkeys",
    "verifier_sigs",
    "resolution_hash",
    "window_blocks",
    "quorum_pubkeys",
    "quorum_sigs",
    "challenge_txid",
    "counter_seal_id",
    "challenger_pubkey",
    "challenger_sig",
    "challenge_bond_sats",
    "bundle_digest",
    "content_sha256",
    "attestation_scheme",
    "pqc_alg",
    "verifier_pqc_pubkeys",
    "verifier_pqc_sigs",
    "quorum_pqc_pubkeys",
    "quorum_pqc_sigs",
    "challenger_pqc_pubkey",
    "challenger_pqc_sig",
)


def external_trust_notice(mechanism: Optional[str]) -> str:
    return EXTERNAL_TRUST_NOTICE.format(mechanism=mechanism or "unspecified")


class VerifiabilityState(str, enum.Enum):
    """Discrete verifiability states V for the second component of M_E."""

    UNVERIFIED = "UNVERIFIED"
    CHALLENGED = "CHALLENGED"
    SETTLED_BY_ORACLE = "SETTLED_BY_ORACLE"
    SETTLED_BY_CONSENSUS = "SETTLED_BY_CONSENSUS"


VALID_VERIFIABILITY_STATES = frozenset(s.value for s in VerifiabilityState)
SETTLED_VERIFIABILITY_STATES = frozenset({
    VerifiabilityState.SETTLED_BY_ORACLE.value,
    VerifiabilityState.SETTLED_BY_CONSENSUS.value,
})


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val.strip()))


def _is_hex64_ref(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    s = val.strip()
    for prefix in ("txid:", "sha256:", "0x"):
        if s.lower().startswith(prefix):
            s = s[len(prefix):]
            break
    return bool(_HEX64_RE.match(s))


def _is_hex128(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX128_RE.match(val.strip()))


def _has_control_chars(val: Any) -> bool:
    if not isinstance(val, str):
        return False
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val)
