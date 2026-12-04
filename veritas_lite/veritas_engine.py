# -*- coding: utf-8 -*-
"""Veritas Core Engine — Orthogonal Epistemic Mass, Seal IDs, and OP_RETURN.

License: Apache-2.0 (see LICENSE and NOTICE).

Core invariants:
  1. Proof-of-Work anchoring establishes commitment irreversibility and ordering
     only. It never establishes semantic truth.
  2. Epistemic Mass is strictly two-component:
         M_E = (M_irreversibility, M_verifiability) in [0, inf) x V
     Reducing M_E to a single scalar labeled "truth" is forbidden.
  3. Anti-Self-Certification Rule: a claimant (claimant_pubkey) can never
     unilaterally settle its own commitment into SETTLED_BY_ORACLE or
     SETTLED_BY_CONSENSUS.
  4. Canonical OP_RETURN scripts strictly obey Bitcoin Core standardness
     (at most 80 payload bytes / 83 script bytes; never silently truncated).
"""
from __future__ import annotations

from ._engine.attestation import (
    _verify_independent_sigs,
    canonical_challenge_message,
    canonical_settlement_message,
    sign_challenge_evidence,
    sign_settlement_evidence,
)
from ._engine.constants import (
    ALLOWED_CONSENSUS_MECHANISMS,
    ALLOWED_ORACLE_MECHANISMS,
    CHALLENGE_ATTESTATION_SCHEME,
    DEPTH_CONVENTION,
    EPOCH_FLAG_DUAL_COMBINER,
    EPOCH_FLAG_SHA256_MERKLE,
    EPOCH_OPRETURN_MAGIC,
    EPOCH_OPRETURN_PAYLOAD_LEN,
    EXTERNAL_TRUST_NOTICE,
    MIN_CONSENSUS_WINDOW_BLOCKS,
    MIN_QUORUM_INDEPENDENT_SIGNERS,
    OPRETURN_HARD_LIMIT,
    OPRETURN_MAX_BYTES_DEFAULT,
    OPRETURN_MAX_SCRIPT_BYTES,
    SEAL_ID_BLAKE2B_FULL_LENGTH,
    SEAL_ID_BLAKE2B_HEX_LENGTH,
    SEAL_ID_BLAKE2B_PREFIX,
    SEAL_ID_HEX_LENGTH,
    SEAL_ID_SHA256_FULL_LENGTH,
    SEAL_ID_SHA256_HEX_LENGTH,
    SEAL_ID_SHA256_PREFIX,
    SETTLED_VERIFIABILITY_STATES,
    SETTLEMENT_ATTESTATION_SCHEME,
    UNVERIFIED_CONTENT_NOTICE,
    VALID_VERIFIABILITY_STATES,
    VERIFIABILITY_EVIDENCE_SCHEMA_V1,
    VerifiabilityState,
    _EVIDENCE_EXTRA_KEYS,
    _FORBIDDEN_SELF_DERIVED_MECHANISMS,
    _HEX128_RE,
    _HEX64_RE,
    _MAX_DIRECT_PUSH,
    _OP_PUSHDATA1,
    _OP_RETURN,
    _has_control_chars,
    _is_hex128,
    _is_hex64,
    _is_hex64_ref,
    external_trust_notice,
)
from ._engine.mass import (
    IRREVERSIBILITY_PARAMS_BY_VERSION,
    IRREVERSIBILITY_PARAMS_V1,
    EpistemicMass,
    IrreversibilityParams,
    compute_epistemic_mass,
    compute_irreversibility_mass,
    format_epistemic_mass_report,
    verify_irreversibility_score,
)
from ._engine.op_return import (
    _coerce_root32,
    build_epoch_op_return_payload,
    build_epoch_op_return_script,
    build_op_return_script,
    parse_epoch_op_return_hex,
)
from ._engine.seals import (
    _blake2b256_hex,
    _dual_seal_preimage,
    _seal_preimage,
    _sha256_hex,
    generate_blake2b_seal_id,
    generate_deterministic_seal_id,
    generate_dual_blake2b_seal_id,
    generate_dual_seal_id,
    generate_dual_sha256_seal_id,
    generate_sha256_seal_id,
)
from ._engine.verifiability import (
    resolve_verifiability_state,
    validate_verifiability_evidence,
)

__all__ = [
    "ALLOWED_CONSENSUS_MECHANISMS",
    "ALLOWED_ORACLE_MECHANISMS",
    "CHALLENGE_ATTESTATION_SCHEME",
    "DEPTH_CONVENTION",
    "EPOCH_FLAG_DUAL_COMBINER",
    "EPOCH_FLAG_SHA256_MERKLE",
    "EPOCH_OPRETURN_MAGIC",
    "EPOCH_OPRETURN_PAYLOAD_LEN",
    "EXTERNAL_TRUST_NOTICE",
    "EpistemicMass",
    "IRREVERSIBILITY_PARAMS_BY_VERSION",
    "IRREVERSIBILITY_PARAMS_V1",
    "IrreversibilityParams",
    "MIN_CONSENSUS_WINDOW_BLOCKS",
    "MIN_QUORUM_INDEPENDENT_SIGNERS",
    "OPRETURN_HARD_LIMIT",
    "OPRETURN_MAX_BYTES_DEFAULT",
    "OPRETURN_MAX_SCRIPT_BYTES",
    "SEAL_ID_BLAKE2B_FULL_LENGTH",
    "SEAL_ID_BLAKE2B_HEX_LENGTH",
    "SEAL_ID_BLAKE2B_PREFIX",
    "SEAL_ID_HEX_LENGTH",
    "SEAL_ID_SHA256_FULL_LENGTH",
    "SEAL_ID_SHA256_HEX_LENGTH",
    "SEAL_ID_SHA256_PREFIX",
    "SETTLED_VERIFIABILITY_STATES",
    "SETTLEMENT_ATTESTATION_SCHEME",
    "UNVERIFIED_CONTENT_NOTICE",
    "VALID_VERIFIABILITY_STATES",
    "VERIFIABILITY_EVIDENCE_SCHEMA_V1",
    "VerifiabilityState",
    "_EVIDENCE_EXTRA_KEYS",
    "_FORBIDDEN_SELF_DERIVED_MECHANISMS",
    "_HEX128_RE",
    "_HEX64_RE",
    "_MAX_DIRECT_PUSH",
    "_OP_PUSHDATA1",
    "_OP_RETURN",
    "_blake2b256_hex",
    "_coerce_root32",
    "_dual_seal_preimage",
    "_has_control_chars",
    "_is_hex128",
    "_is_hex64",
    "_is_hex64_ref",
    "_seal_preimage",
    "_sha256_hex",
    "_verify_independent_sigs",
    "build_epoch_op_return_payload",
    "build_epoch_op_return_script",
    "build_op_return_script",
    "canonical_challenge_message",
    "canonical_settlement_message",
    "compute_epistemic_mass",
    "compute_irreversibility_mass",
    "external_trust_notice",
    "format_epistemic_mass_report",
    "generate_blake2b_seal_id",
    "generate_deterministic_seal_id",
    "generate_dual_blake2b_seal_id",
    "generate_dual_seal_id",
    "generate_dual_sha256_seal_id",
    "generate_sha256_seal_id",
    "parse_epoch_op_return_hex",
    "resolve_verifiability_state",
    "sign_challenge_evidence",
    "sign_settlement_evidence",
    "validate_verifiability_evidence",
    "verify_irreversibility_score",
]
