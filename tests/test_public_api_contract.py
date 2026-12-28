# -*- coding: utf-8 -*-
"""Frozen public surface of veritas-lite 1.2.2 and the symbols the desktop bridge imports.

Parameter shape is kind:name:r|d (required or defaulted). Default values are not frozen,
so a repr change cannot silently rewrite the contract. Renaming, reordering, or dropping
a parameter fails this test.
"""
from __future__ import annotations

import ast
import enum
import importlib
import inspect
from pathlib import Path

import veritas_lite

ROOT = Path(__file__).resolve().parent.parent
DESKTOP = ROOT.parent / "veritas-notary-desktop"
VERSION = "1.2.2"

PUBLIC_ALL = (
    '__version__',
    'AUTHOR_COMMITMENT_FIELDS',
    'AnteriorIterationLoop',
    'BUNDLE_SCHEMA',
    'BUNDLE_SIG_SCHEME_V1',
    'CHALLENGE_ATTESTATION_SCHEME',
    'EPISTEMIC_MASS_STATUS_CANONICAL',
    'EPISTEMIC_MASS_STATUS_INVALID',
    'EPISTEMIC_MASS_STATUS_LEGACY',
    'EpistemicMass',
    'GENESIS_PARENT_HASH',
    'IRREVERSIBILITY_PARAMS_V1',
    'IterationLoopError',
    'IterationStep',
    'MANIFEST_SCHEMA',
    'PRE_EXECUTION_OUTPUT_SENTINEL',
    'PreExecutionGateError',
    'SETTLEMENT_ATTESTATION_SCHEME',
    'UNVERIFIED_CONTENT_NOTICE',
    'VerifiabilityState',
    'VeritasToolGate',
    'advance',
    'append_step_jsonl',
    'build_ai_bundle',
    'build_epistemic_mass_section',
    'build_manifest',
    'build_op_return_script',
    'canonical_bundle_signing_bytes',
    'canonical_challenge_message',
    'canonical_settlement_message',
    'classify_epistemic_mass',
    'compare_manifests',
    'compute_bundle_digest',
    'compute_epistemic_mass',
    'compute_irreversibility_mass',
    'generate_blake2b_seal_id',
    'generate_deterministic_seal_id',
    'generate_sha256_seal_id',
    'load_chain_jsonl',
    'load_manifest',
    'resolve_verifiability_state',
    'root_sha256',
    'sha256_hex',
    'sign_challenge_evidence',
    'sign_settlement_evidence',
    'transition_verifiability',
    'validate_ai_bundle_structure',
    'validate_epistemic_mass_section',
    'validate_verifiability_evidence',
    'verify_bundle_dict',
    'verify_chain',
    'verify_chain_jsonl',
    'verify_irreversibility_score',
    'write_ai_bundle',
    'write_manifest',
)

CALL_SHAPES = {
    'AnteriorIterationLoop': '()',
    'EpistemicMass': '(POSITIONAL_OR_KEYWORD:m_irreversibility:r,POSITIONAL_OR_KEYWORD:m_verifiability:d,POSITIONAL_OR_KEYWORD:components:d,POSITIONAL_OR_KEYWORD:warning_unverified:d)',
    'IterationLoopError': None,
    'IterationStep': '(POSITIONAL_OR_KEYWORD:index:r,POSITIONAL_OR_KEYWORD:parent_rolling_hash:r,POSITIONAL_OR_KEYWORD:hypothesis:r,POSITIONAL_OR_KEYWORD:falsifier:r,POSITIONAL_OR_KEYWORD:input_sha256:r,POSITIONAL_OR_KEYWORD:procedure_sha256:r,POSITIONAL_OR_KEYWORD:output_sha256:r,POSITIONAL_OR_KEYWORD:kdf_note:r,POSITIONAL_OR_KEYWORD:verifiability:r,POSITIONAL_OR_KEYWORD:rolling_hash:r,POSITIONAL_OR_KEYWORD:challenge_ref:d,POSITIONAL_OR_KEYWORD:recorded_at:d,POSITIONAL_OR_KEYWORD:signer_pubkey:d,POSITIONAL_OR_KEYWORD:schnorr_signature:d,POSITIONAL_OR_KEYWORD:sig_scheme:d)',
    'PreExecutionGateError': None,
    'VerifiabilityState': 'ENUM:UNVERIFIED,CHALLENGED,SETTLED_BY_ORACLE,SETTLED_BY_CONSENSUS',
    'VeritasToolGate': '(POSITIONAL_OR_KEYWORD:chain_path:r,KEYWORD_ONLY:privkey:d,KEYWORD_ONLY:require_signed_precommit:d,KEYWORD_ONLY:policy_fn:d)',
    'advance': '(POSITIONAL_OR_KEYWORD:steps:r,KEYWORD_ONLY:hypothesis:r,KEYWORD_ONLY:falsifier:r,KEYWORD_ONLY:input_sha256:r,KEYWORD_ONLY:procedure_sha256:r,KEYWORD_ONLY:output_sha256:r,KEYWORD_ONLY:parent_rolling_hash:d,KEYWORD_ONLY:privkey:d,KEYWORD_ONLY:recorded_at:d)',
    'append_step_jsonl': '(POSITIONAL_OR_KEYWORD:path:r,KEYWORD_ONLY:hypothesis:r,KEYWORD_ONLY:falsifier:r,KEYWORD_ONLY:input_sha256:r,KEYWORD_ONLY:procedure_sha256:r,KEYWORD_ONLY:output_sha256:r,KEYWORD_ONLY:privkey:d,KEYWORD_ONLY:require_signatures:d,KEYWORD_ONLY:expected_pubkey:d)',
    'build_ai_bundle': '(KEYWORD_ONLY:content_path:d,KEYWORD_ONLY:content_bytes:d,KEYWORD_ONLY:content_sha256:d,KEYWORD_ONLY:content_blake2b:d,KEYWORD_ONLY:created_at:d,KEYWORD_ONLY:identity:d,KEYWORD_ONLY:seal:d,KEYWORD_ONLY:l2:d,KEYWORD_ONLY:l1:d,KEYWORD_ONLY:signatures:d,KEYWORD_ONLY:ai_claim:d,KEYWORD_ONLY:epistemic_mass:d,KEYWORD_ONLY:confirmations_btc:d,KEYWORD_ONLY:fidelity_bond_sats:d,KEYWORD_ONLY:verifiability_state:d,KEYWORD_ONLY:verifiability_evidence:d,KEYWORD_ONLY:sign_privkey:d,KEYWORD_ONLY:extra:d,KEYWORD_ONLY:sign_pqc_privkey:d,KEYWORD_ONLY:pqc_pubkey:d)',
    'build_epistemic_mass_section': '(KEYWORD_ONLY:seal:d,KEYWORD_ONLY:l1:d,KEYWORD_ONLY:confirmations_btc:d,KEYWORD_ONLY:tip_height_btc:d,KEYWORD_ONLY:fidelity_bond_sats:d,KEYWORD_ONLY:verifiability_state:d,KEYWORD_ONLY:verifiability_evidence:d,KEYWORD_ONLY:claimant_pubkey:d,KEYWORD_ONLY:bundle_digest:d,KEYWORD_ONLY:content_sha256:d,KEYWORD_ONLY:claimant_pqc_pubkeys:d)',
    'build_manifest': '(POSITIONAL_OR_KEYWORD:root:r,POSITIONAL_OR_KEYWORD:exclude_abs:d,POSITIONAL_OR_KEYWORD:exclude_paths:d,KEYWORD_ONLY:reject_symlinks:d,KEYWORD_ONLY:strict_no_bytecode:d)',
    'build_op_return_script': '(POSITIONAL_OR_KEYWORD:payload_bytes:r)',
    'canonical_bundle_signing_bytes': '(POSITIONAL_OR_KEYWORD:bundle:r)',
    'canonical_challenge_message': '(POSITIONAL_OR_KEYWORD:target_digest:r,POSITIONAL_OR_KEYWORD:challenge_ref:r)',
    'canonical_settlement_message': '(POSITIONAL_OR_KEYWORD:state:r,POSITIONAL_OR_KEYWORD:target_digest:r,POSITIONAL_OR_KEYWORD:mechanism:r,POSITIONAL_OR_KEYWORD:evidence_ref:r,POSITIONAL_OR_KEYWORD:resolution_hash:d,POSITIONAL_OR_KEYWORD:window_blocks:d)',
    'classify_epistemic_mass': '(POSITIONAL_OR_KEYWORD:bundle:r)',
    'compare_manifests': '(POSITIONAL_OR_KEYWORD:built:r,POSITIONAL_OR_KEYWORD:stored:r)',
    'compute_bundle_digest': '(POSITIONAL_OR_KEYWORD:bundle:r)',
    'compute_epistemic_mass': '(KEYWORD_ONLY:confirmations_btc:d,KEYWORD_ONLY:confirmations_xbt:d,KEYWORD_ONLY:anchor_height_btc:d,KEYWORD_ONLY:tip_height_btc:d,KEYWORD_ONLY:anchor_height_xbt:d,KEYWORD_ONLY:tip_height_xbt:d,KEYWORD_ONLY:dual_rail_final:d,KEYWORD_ONLY:fee_sats:d,KEYWORD_ONLY:fidelity_bond_sats:d,KEYWORD_ONLY:verifiability_state:d,KEYWORD_ONLY:verifiability_evidence:d,KEYWORD_ONLY:claimant_pubkey:d,KEYWORD_ONLY:claimant_pubkeys:d,KEYWORD_ONLY:bundle_digest:d,KEYWORD_ONLY:content_sha256:d,KEYWORD_ONLY:claimant_pqc_pubkeys:d,KEYWORD_ONLY:require_pqc:d,KEYWORD_ONLY:confirmations_xtb:d,KEYWORD_ONLY:anchor_height_xtb:d,KEYWORD_ONLY:tip_height_xtb:d)',
    'compute_irreversibility_mass': '(KEYWORD_ONLY:confirmations_btc:d,KEYWORD_ONLY:confirmations_xbt:d,KEYWORD_ONLY:anchor_height_btc:d,KEYWORD_ONLY:tip_height_btc:d,KEYWORD_ONLY:anchor_height_xbt:d,KEYWORD_ONLY:tip_height_xbt:d,KEYWORD_ONLY:dual_rail_final:d,KEYWORD_ONLY:fee_sats:d,KEYWORD_ONLY:fidelity_bond_sats:d,KEYWORD_ONLY:params:d,KEYWORD_ONLY:confirmations_xtb:d,KEYWORD_ONLY:anchor_height_xtb:d,KEYWORD_ONLY:tip_height_xtb:d)',
    'generate_blake2b_seal_id': '(POSITIONAL_OR_KEYWORD:blockheight:r,POSITIONAL_OR_KEYWORD:hash_full:r,POSITIONAL_OR_KEYWORD:glyph:d,POSITIONAL_OR_KEYWORD:epistemic_tag:d)',
    'generate_deterministic_seal_id': '(POSITIONAL_OR_KEYWORD:blockheight:r,POSITIONAL_OR_KEYWORD:hash_full:r,POSITIONAL_OR_KEYWORD:glyph:d,POSITIONAL_OR_KEYWORD:epistemic_tag:d)',
    'generate_sha256_seal_id': '(POSITIONAL_OR_KEYWORD:blockheight:r,POSITIONAL_OR_KEYWORD:hash_full:r,POSITIONAL_OR_KEYWORD:glyph:d,POSITIONAL_OR_KEYWORD:epistemic_tag:d)',
    'load_chain_jsonl': '(POSITIONAL_OR_KEYWORD:path:r)',
    'load_manifest': '(POSITIONAL_OR_KEYWORD:path:r)',
    'resolve_verifiability_state': '(POSITIONAL_OR_KEYWORD:verifiability_state:d,POSITIONAL_OR_KEYWORD:verifiability_evidence:d,KEYWORD_ONLY:claimant_pubkey:d,KEYWORD_ONLY:claimant_pubkeys:d,KEYWORD_ONLY:bundle_digest:d,KEYWORD_ONLY:content_sha256:d,KEYWORD_ONLY:claimant_pqc_pubkeys:d,KEYWORD_ONLY:require_pqc:d)',
    'root_sha256': '(POSITIONAL_OR_KEYWORD:files:r)',
    'sha256_hex': '(POSITIONAL_OR_KEYWORD:data:r)',
    'sign_challenge_evidence': '(POSITIONAL_OR_KEYWORD:challenger_privkey:r,KEYWORD_ONLY:bundle_digest:d,KEYWORD_ONLY:content_sha256:d,KEYWORD_ONLY:challenge_txid:d,KEYWORD_ONLY:counter_seal_id:d,KEYWORD_ONLY:challenge_bond_sats:d)',
    'sign_settlement_evidence': '(POSITIONAL_OR_KEYWORD:state:r,KEYWORD_ONLY:bundle_digest:d,KEYWORD_ONLY:content_sha256:d,KEYWORD_ONLY:mechanism:r,KEYWORD_ONLY:evidence_ref:r,KEYWORD_ONLY:signer_privkeys:r,KEYWORD_ONLY:resolution_hash:d,KEYWORD_ONLY:window_blocks:d)',
    'transition_verifiability': '(POSITIONAL_OR_KEYWORD:step:r,POSITIONAL_OR_KEYWORD:state:r,KEYWORD_ONLY:challenge_ref:d)',
    'validate_ai_bundle_structure': '(POSITIONAL_OR_KEYWORD:bundle:r)',
    'validate_epistemic_mass_section': '(POSITIONAL_OR_KEYWORD:epistemic_mass:r,KEYWORD_ONLY:seal:d,KEYWORD_ONLY:l1:d,KEYWORD_ONLY:identity:d,KEYWORD_ONLY:claimant_pubkey:d,KEYWORD_ONLY:claimant_pubkeys:d,KEYWORD_ONLY:bundle_digest:d,KEYWORD_ONLY:content_sha256:d,KEYWORD_ONLY:claimant_pqc_pubkeys:d,KEYWORD_ONLY:require_pqc:d)',
    'validate_verifiability_evidence': '(POSITIONAL_OR_KEYWORD:target_state:r,POSITIONAL_OR_KEYWORD:verifiability_evidence:d,KEYWORD_ONLY:claimant_pubkey:d,KEYWORD_ONLY:claimant_pubkeys:d,KEYWORD_ONLY:bundle_digest:d,KEYWORD_ONLY:content_sha256:d)',
    'verify_bundle_dict': '(POSITIONAL_OR_KEYWORD:bundle:r,POSITIONAL_OR_KEYWORD:content_path:d,POSITIONAL_OR_KEYWORD:require_signature:d,POSITIONAL_OR_KEYWORD:require_canonical_mass:d,POSITIONAL_OR_KEYWORD:require_envelope_signature:d,POSITIONAL_OR_KEYWORD:require_pqc:d,KEYWORD_ONLY:expected_verifier_pubkeys:d,KEYWORD_ONLY:expected_verifier_pqc_pubkeys:d)',
    'verify_chain': '(POSITIONAL_OR_KEYWORD:steps:r,KEYWORD_ONLY:require_signatures:d,KEYWORD_ONLY:expected_pubkey:d)',
    'verify_chain_jsonl': '(POSITIONAL_OR_KEYWORD:path:r,KEYWORD_ONLY:require_signatures:d,KEYWORD_ONLY:expected_pubkey:d)',
    'verify_irreversibility_score': '(POSITIONAL_OR_KEYWORD:irrev:r,KEYWORD_ONLY:tolerance:d)',
    'write_ai_bundle': '(POSITIONAL_OR_KEYWORD:bundle:r,POSITIONAL_OR_KEYWORD:out_path:r)',
    'write_manifest': '(POSITIONAL_OR_KEYWORD:manifest:r,POSITIONAL_OR_KEYWORD:out_path:r)',
}

DESKTOP_IMPORTS = {
    'veritas_lite.audit_trail': (
        'AUDIT_SIG_SCHEME_V1',
        'GENESIS_PREV_HASH',
        'AuditTrailError',
        'VeritasAuditTrail',
        '_sidecar_file_lock',
    ),
    'veritas_lite.extensions.dual_rail': (
        'FINAL_DUAL_RAIL_INTENT',
        'FINAL_DUAL_RAIL_TARGET',
        'PSBT_IN_TAP_MERKLE_ROOT_TYPE',
        'XBT_P2C_COMMIT_DOMAIN',
        'XBT_P2C_SCHEMA',
        'build_dual_rail_final_l1',
        'compute_xbt_p2c_commitment',
        'compute_xbt_p2c_output',
        'tweak_xbt_p2c_privkey',
        'tweak_xbt_p2c_privkey_from_commitment',
        'validate_dual_rail_final_l1',
        'verify_xbt_p2c_output',
    ),
    'veritas_lite.timestamp_engine': (
        'build_rfc3161_timestamp_req',
        'compute_file_sha256',
        'extract_rfc3161_sha256',
        'merkle_sha256',
        'verify_ots_file',
        'verify_rfc3161_digest',
    ),
    'veritas_lite.veritas_ai_bundle': (
        'AUTHOR_COMMITMENT_FIELDS',
        'BUNDLE_SIG_SCHEME_V1',
        'SCHEMA',
        'build_ai_bundle',
        'canonical_bundle_signing_bytes',
        'compute_bundle_digest',
        'validate_ai_bundle_structure',
        'write_ai_bundle',
    ),
    'veritas_lite.veritas_ai_receipt': (
        'build_receipt_markdown',
        'main',
        'write_receipt',
    ),
    'veritas_lite.veritas_ai_verify': (
        'EPISTEMIC_MASS_STATUS_CANONICAL',
        'EPISTEMIC_MASS_STATUS_INVALID',
        'EPISTEMIC_MASS_STATUS_LEGACY',
        'LEGACY_NONCANONICAL_NOTE',
        'classify_epistemic_mass',
        'validate_epistemic_mass_section',
        'validate_op_return_hex',
        'verify_bundle_dict',
    ),
    'veritas_lite.veritas_check': (
        'PARAMS_VERSION',
        'PROFILE',
        'SCHEMA',
        'UNVERIFIED_NOTICE',
        'check_document',
    ),
    'veritas_lite.veritas_engine': (
        'ALLOWED_CONSENSUS_MECHANISMS',
        'ALLOWED_ORACLE_MECHANISMS',
        'CHALLENGE_ATTESTATION_SCHEME',
        'DEPTH_CONVENTION',
        'EXTERNAL_TRUST_NOTICE',
        'IRREVERSIBILITY_PARAMS_BY_VERSION',
        'IRREVERSIBILITY_PARAMS_V1',
        'MIN_CONSENSUS_WINDOW_BLOCKS',
        'MIN_QUORUM_INDEPENDENT_SIGNERS',
        'OPRETURN_HARD_LIMIT',
        'OPRETURN_MAX_SCRIPT_BYTES',
        'SEAL_ID_BLAKE2B_FULL_LENGTH',
        'SEAL_ID_BLAKE2B_HEX_LENGTH',
        'SEAL_ID_BLAKE2B_PREFIX',
        'SEAL_ID_HEX_LENGTH',
        'SEAL_ID_SHA256_FULL_LENGTH',
        'SEAL_ID_SHA256_HEX_LENGTH',
        'SEAL_ID_SHA256_PREFIX',
        'SETTLED_VERIFIABILITY_STATES',
        'SETTLEMENT_ATTESTATION_SCHEME',
        'UNVERIFIED_CONTENT_NOTICE',
        'VALID_VERIFIABILITY_STATES',
        'VERIFIABILITY_EVIDENCE_SCHEMA_V1',
        'EpistemicMass',
        'IrreversibilityParams',
        'VerifiabilityState',
        '_blake2b256_hex',
        '_dual_seal_preimage',
        '_is_hex128',
        '_is_hex64',
        '_is_hex64_ref',
        '_seal_preimage',
        '_sha256_hex',
        'build_op_return_script',
        'canonical_challenge_message',
        'canonical_settlement_message',
        'compute_epistemic_mass',
        'compute_irreversibility_mass',
        'external_trust_notice',
        'format_epistemic_mass_report',
        'generate_blake2b_seal_id',
        'generate_deterministic_seal_id',
        'generate_dual_blake2b_seal_id',
        'generate_dual_seal_id',
        'generate_dual_sha256_seal_id',
        'generate_sha256_seal_id',
        'resolve_verifiability_state',
        'sign_challenge_evidence',
        'sign_settlement_evidence',
        'validate_verifiability_evidence',
        'verify_irreversibility_score',
    ),
    'veritas_lite.veritas_integrity_gate': (
        '_BANNER_FAIL',
        '_BANNER_OK',
        'main',
    ),
    'veritas_lite.veritas_iteration_loop': (
        'FLIGHT_RECORDER_SCHEMA',
        'GENESIS_PARENT_HASH',
        'KDF_NOTE',
        'SETTLED_VERIFIABILITY_STATES',
        'STEP_SIG_SCHEME_V1',
        'VERIFIABILITY_CHALLENGED',
        'VERIFIABILITY_UNVERIFIED',
        'AnteriorIterationLoop',
        'IterationLoopError',
        'IterationStep',
        'advance',
        'append_step_jsonl',
        'canonical_seal_bytes',
        'load_chain_jsonl',
        'sha256_hex',
        'transition_verifiability',
        'verify_chain',
        'verify_chain_jsonl',
    ),
    'veritas_lite.veritas_manifest': (
        'SCHEMA',
        'SKIP_DIR_NAMES',
        'build_manifest',
        'compare_manifests',
        'iter_manifest_files',
        'load_manifest',
        'main',
        'manifest_bytes',
        'rel_posix',
        'root_sha256',
        'write_manifest',
    ),
}


def _shape(obj):
    if isinstance(obj, type) and issubclass(obj, enum.Enum):
        return 'ENUM:' + ','.join(m.name for m in obj)
    try:
        sig = inspect.signature(obj)
    except (TypeError, ValueError):
        return None
    parts = []
    for name, param in sig.parameters.items():
        flag = 'd' if param.default is not inspect.Parameter.empty else 'r'
        parts.append(f'{param.kind.name}:{name}:{flag}')
    return '(' + ','.join(parts) + ')'


def test_version_is_consistent_across_package_pyproject_and_docs():
    assert veritas_lite.__version__ == VERSION
    text = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')
    assert f'version = "{VERSION}"' in text
    spec = (ROOT / 'docs' / 'SPECIFICATION.md').read_text(encoding='utf-8')
    assert f'veritas-lite` v{VERSION}' in spec
    readme = (ROOT / 'README.md').read_text(encoding='utf-8')
    assert f'`veritas-lite` v{VERSION}' in readme


def test_public_all_matches_frozen_export_list():
    assert tuple(veritas_lite.__all__) == PUBLIC_ALL
    for name in PUBLIC_ALL:
        assert hasattr(veritas_lite, name), name


def test_public_callable_parameter_shapes_are_frozen():
    for name, expected in CALL_SHAPES.items():
        got = _shape(getattr(veritas_lite, name))
        assert got == expected, f'{name}: {got} != {expected}'


def test_write_receipt_persists_builder_output(tmp_path):
    from veritas_lite.veritas_ai_receipt import build_receipt_markdown, write_receipt

    bundle = {"ai_claim": "beta-1.1.1", "content_sha256": "ab" * 32}
    expected = build_receipt_markdown(bundle, bundle_path="bundle.json")
    out = tmp_path / "receipt.md"
    written = write_receipt(bundle, str(out), bundle_path="bundle.json")
    assert written == str(out)
    assert out.read_text(encoding="utf-8") == expected
    assert "beta-1.1.1" in expected
    for module_name, names in DESKTOP_IMPORTS.items():
        module = importlib.import_module(module_name)
        for name in names:
            assert hasattr(module, name), f'{module_name}.{name} missing'


def _imported_names(tree: ast.AST, module_name: str) -> set[str]:
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == module_name:
            for alias in node.names:
                if alias.name != '*':
                    found.add(alias.name)
    return found


def test_frozen_desktop_map_matches_live_shim_imports_when_desktop_is_present():
    if (DESKTOP / "src" / "veritas_desktop" / "notary" / "_veritas_lite_bridge.py").is_file():
        shim_files = (
            DESKTOP / "src" / "veritas_desktop" / "notary" / "audit_trail.py",
            DESKTOP / "src" / "veritas_desktop" / "notary" / "timestamp_engine.py",
            DESKTOP / "src" / "veritas_desktop" / "ai" / "veritas_ai_bundle.py",
            DESKTOP / "src" / "veritas_desktop" / "ai" / "veritas_ai_receipt.py",
            DESKTOP / "src" / "veritas_desktop" / "ai" / "veritas_ai_verify.py",
            DESKTOP / "src" / "veritas_desktop" / "ai" / "veritas_check.py",
            DESKTOP / "src" / "veritas_desktop" / "notary" / "veritas_engine.py",
            DESKTOP / "src" / "veritas_desktop" / "ai" / "veritas_iteration_loop.py",
            DESKTOP / "src" / "veritas_desktop" / "notary" / "veritas_manifest.py",
            DESKTOP / "scripts" / "veritas_integrity_gate.py",
        )
    elif (DESKTOP / "_veritas_lite_bridge.py").is_file():
        shim_files = (
            DESKTOP / "audit_trail.py",
            DESKTOP / "timestamp_engine.py",
            DESKTOP / "veritas_ai_bundle.py",
            DESKTOP / "veritas_ai_receipt.py",
            DESKTOP / "veritas_ai_verify.py",
            DESKTOP / "veritas_check.py",
            DESKTOP / "veritas_engine.py",
            DESKTOP / "veritas_iteration_loop.py",
            DESKTOP / "veritas_manifest.py",
            DESKTOP / "skrypty" / "veritas_integrity_gate.py",
        )
    else:
        return
    live = {module: set() for module in DESKTOP_IMPORTS}
    for path in shim_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for module in live:
            live[module].update(_imported_names(tree, module))
    for module, names in DESKTOP_IMPORTS.items():
        assert live[module] == set(names), (
            f"{module} drift live-only={sorted(live[module] - set(names))} "
            f"frozen-only={sorted(set(names) - live[module])}"
        )

