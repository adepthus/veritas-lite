# -*- coding: utf-8 -*-
"""Regression tests for the 4 Red-Team hardenings:
  1. Key Domain Separation (`m/8374'` / CSPRNG raw untweaked BIP-340 vs `m/86'` Taproot bonds)
  2. Identity Alias & TapTweak Confusion Guard (`resolve_identity_pubkey`)
  3. RFC 6962 Epoch Merkle Batching & 37 B VRT1 OP_RETURN + CLI (`keygen`, `batch`, `verify-batch`, `op-return`)
  4. 32 B Dual-Hash Combiner (`extensions/dual_rail.py`)
"""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

import pytest

from veritas_lite.cli import build_parser, main as cli_main
from veritas_lite.crypto_core import (
    KEY_TYPE_BIP340_UNTWEAKED,
    VERITAS_DEFAULT_SIGNING_PATH,
    VERITAS_SIGNING_PURPOSE,
    derive_bip86_receive,
    derive_veritas_signing_key,
    generate_signing_keypair,
    sign_schnorr,
    verify_schnorr,
    xonly_pubkey_from_privkey,
)
from veritas_lite.extensions.dual_rail import (
    DUAL_HASH_COMBINER_DOMAIN,
    build_dual_hash_epoch_op_return_hex,
    compute_dual_hash_commitment,
)
from veritas_lite.timestamp_engine import (
    EPOCH_BATCH_SCHEMA,
    build_epoch_batch,
    compute_merkle_root,
    merkle_inclusion_proof,
    merkle_sha256,
    verify_epoch_batch,
)
from veritas_lite.veritas_ai_bundle import build_ai_bundle, compute_bundle_digest
from veritas_lite.veritas_ai_verify import (
    resolve_identity_pubkey,
    validate_epistemic_mass_section,
    verify_bundle_dict,
)
from veritas_lite.veritas_check import check_document, check_file
from veritas_lite.veritas_engine import (
    EPOCH_FLAG_DUAL_COMBINER,
    EPOCH_FLAG_SHA256_MERKLE,
    EPOCH_OPRETURN_MAGIC,
    EPOCH_OPRETURN_PAYLOAD_LEN,
    build_epoch_op_return_payload,
    build_epoch_op_return_script,
    parse_epoch_op_return_hex,
)
from veritas_lite.veritas_iteration_loop import append_step_jsonl, sha256_hex


# ---------------------------------------------------------------------------
# 1. Key Domain Separation (crypto_core.py)
# ---------------------------------------------------------------------------

def test_generate_signing_keypair_and_domain_separated_m8374():
    assert VERITAS_SIGNING_PURPOSE == 8374
    assert VERITAS_DEFAULT_SIGNING_PATH == "m/8374'/0'/0'/0/0"
    assert KEY_TYPE_BIP340_UNTWEAKED == "bip340-untweaked-xonly"

    kp1 = generate_signing_keypair()
    kp2 = generate_signing_keypair()
    assert kp1["schema"] == "veritas_signing_key_v1"
    assert kp1["key_type"] == KEY_TYPE_BIP340_UNTWEAKED
    assert kp1["origin"] == "csprng-32b"
    assert len(kp1["pubkey_xonly"]) == 64
    assert len(kp1["privkey_hex"]) == 64
    assert kp1["pubkey_xonly"] != kp2["pubkey_xonly"]

    priv_b = bytes.fromhex(kp1["privkey_hex"])
    pub_b = bytes.fromhex(kp1["pubkey_xonly"])
    assert xonly_pubkey_from_privkey(priv_b) == pub_b
    sig = sign_schnorr(priv_b, b"veritas-keygen-test")
    assert verify_schnorr(pub_b, b"veritas-keygen-test", sig) is True

    seed = bytes(range(32))
    d0 = derive_veritas_signing_key(seed)
    assert d0["path"] == VERITAS_DEFAULT_SIGNING_PATH
    assert d0["key_type"] == KEY_TYPE_BIP340_UNTWEAKED
    assert "privkey_hex" not in d0

    d0_sec = derive_veritas_signing_key(seed, include_secret=True)
    assert d0_sec["pubkey_xonly"] == d0["pubkey_xonly"]
    assert xonly_pubkey_from_privkey(bytes.fromhex(d0_sec["privkey_hex"])).hex() == d0["pubkey_xonly"]

    # Domain separation vs BIP-86 m/86' (both untweaked P and tweaked Q differ)
    bip86 = derive_bip86_receive(seed)
    assert d0["pubkey_xonly"] != bip86["internal_xonly"]
    assert d0["pubkey_xonly"] != bip86["output_xonly"]

    # Distinct roles & bounds validation
    d1 = derive_veritas_signing_key(seed, role=1, index=5)
    d2 = derive_veritas_signing_key(seed, role=2, index=5)
    assert d1["path"] == "m/8374'/0'/0'/1/5"
    assert d2["path"] == "m/8374'/0'/0'/2/5"
    assert len({d0["pubkey_xonly"], d1["pubkey_xonly"], d2["pubkey_xonly"]}) == 3

    for bad_kw in (
        {"role": -1},
        {"role": 3},
        {"role": True},
        {"account": -1},
        {"account": 1 << 31},
        {"account": False},
        {"index": -1},
        {"index": 1 << 31},
    ):
        with pytest.raises(ValueError):
            derive_veritas_signing_key(seed, **bad_kw)

    with pytest.raises(ValueError):
        derive_veritas_signing_key(b"\x01" * 15)


# ---------------------------------------------------------------------------
# 2. Identity Alias & TapTweak Confusion Guard
# ---------------------------------------------------------------------------

def test_identity_alias_and_key_type_guard(tmp_path: Path):
    kp = generate_signing_keypair()
    priv = bytes.fromhex(kp["privkey_hex"])
    pub = kp["pubkey_xonly"]
    other_pub = generate_signing_keypair()["pubkey_xonly"]

    artifact = tmp_path / "payload.txt"
    artifact.write_text("redteam-identity-guard\n", encoding="utf-8")

    # Signed bundle sets pubkey_xonly, taproot_xonly, and key_type cleanly
    signed_bundle = build_ai_bundle(
        content_path=str(artifact),
        ai_claim="Signed claim",
        sign_privkey=priv,
    )
    assert signed_bundle["identity"]["pubkey_xonly"] == pub
    assert signed_bundle["identity"]["taproot_xonly"] == pub
    assert signed_bundle["identity"]["key_type"] == KEY_TYPE_BIP340_UNTWEAKED
    errs_ok, _ = verify_bundle_dict(
        signed_bundle, content_path=str(artifact), require_signature=True, require_envelope_signature=True
    )
    assert not errs_ok

    # Unsigned bundle does NOT inject keys; CHECK-V1 golden vector remains 100% intact
    unsigned_bundle = build_ai_bundle(content_path=str(artifact), ai_claim="Unsigned")
    assert unsigned_bundle["identity"] == {}
    golden = Path(__file__).resolve().parent.parent / "test_vectors" / "check_v1" / "golden.json"
    ok_g, reason_g = check_file(str(golden))
    assert ok_g is True and reason_g is None

    # resolve_identity_pubkey unit cases
    res_pk, res_errs = resolve_identity_pubkey({"pubkey_xonly": pub.upper(), "taproot_xonly": pub})
    assert res_pk == pub and res_errs == []

    bad_pk, bad_errs = resolve_identity_pubkey({"pubkey_xonly": pub, "taproot_xonly": other_pub})
    assert bad_pk is None
    assert "identity: pubkey_xonly != taproot_xonly (alias mismatch)" in bad_errs

    kt_pk, kt_errs = resolve_identity_pubkey({"pubkey_xonly": pub, "key_type": "bip341-tweaked-xonly"})
    assert kt_pk is None
    assert any("key_type" in e for e in kt_errs)

    # Alias mismatch fails closed in verify_bundle_dict, validate_epistemic_mass_section, and veritas_check
    alias_tampered = copy.deepcopy(signed_bundle)
    alias_tampered["identity"]["taproot_xonly"] = other_pub
    errs_alias, _ = verify_bundle_dict(alias_tampered)
    assert any("alias mismatch" in e for e in errs_alias)

    em_errs, _ = validate_epistemic_mass_section(
        alias_tampered["epistemic_mass"], identity=alias_tampered["identity"]
    )
    assert any("alias mismatch" in e for e in em_errs)

    check_doc = copy.deepcopy(alias_tampered)
    check_doc["content_utf8"] = "redteam-identity-guard\n"
    ok_c, reason_c = check_document(check_doc)
    assert ok_c is False and reason_c == "SIGNATURE"

    # Bad key_type fails closed in both verifiers (even on unsigned documents)
    bad_kt_doc = copy.deepcopy(unsigned_bundle)
    bad_kt_doc["identity"] = {"pubkey_xonly": pub, "key_type": "bip341-tweaked-xonly"}
    bad_kt_doc["content_utf8"] = "redteam-identity-guard\n"
    errs_kt, _ = verify_bundle_dict(bad_kt_doc)
    assert any("key_type" in e for e in errs_kt)
    ok_kt, reason_kt = check_document(bad_kt_doc)
    assert ok_kt is False and reason_kt == "SIGNATURE"


# ---------------------------------------------------------------------------
# 3. Epoch Merkle Batching, 37 B VRT1 OP_RETURN, & CLI
# ---------------------------------------------------------------------------

def test_epoch_op_return_and_merkle_batch_roundtrip_and_tamper(tmp_path: Path, capsys):
    assert EPOCH_OPRETURN_MAGIC == b"VRT1"
    assert EPOCH_FLAG_SHA256_MERKLE == 0x01
    assert EPOCH_FLAG_DUAL_COMBINER == 0x02
    assert EPOCH_OPRETURN_PAYLOAD_LEN == 37

    root_hex = "ab" * 32
    payload = build_epoch_op_return_payload(root_hex)
    assert len(payload) == 37
    assert payload[:4] == b"VRT1"
    assert payload[4] == EPOCH_FLAG_SHA256_MERKLE
    assert payload[5:] == bytes.fromhex(root_hex)

    script = build_epoch_op_return_script(root_hex)
    assert len(script) == 39
    assert script.hex().startswith("6a255652543101")
    parsed = parse_epoch_op_return_hex(script.hex())
    assert parsed["magic"] == "VRT1"
    assert parsed["flags"] == EPOCH_FLAG_SHA256_MERKLE
    assert parsed["dual_combiner"] is False
    assert parsed["merkle_root_sha256"] == root_hex

    script_dual = build_epoch_op_return_script(root_hex, dual_combiner=True)
    parsed_dual = parse_epoch_op_return_hex(script_dual.hex())
    assert parsed_dual["flags"] == EPOCH_FLAG_DUAL_COMBINER
    assert parsed_dual["dual_combiner"] is True

    with pytest.raises(ValueError):
        parse_epoch_op_return_hex("6a25" + b"NOPE".hex() + "01" + root_hex)
    with pytest.raises(ValueError):
        parse_epoch_op_return_hex("6a25" + b"VRT1".hex() + "99" + root_hex)

    # RFC 6962 odd-count Merkle root & proof verification
    for n in (1, 2, 3, 5, 7):
        leaves = [hashlib.sha256(f"leaf-{i}".encode()).digest() for i in range(n)]
        r = compute_merkle_root(leaves)
        for idx, leaf in enumerate(leaves):
            proof = merkle_inclusion_proof(leaves, idx)
            assert merkle_sha256(leaf, proof) == r

    with pytest.raises(ValueError):
        compute_merkle_root([])

    # Build a real signed flight recorder chain + signed bundle + extra raw digest
    kp = generate_signing_keypair()
    priv = bytes.fromhex(kp["privkey_hex"])
    chain_path = tmp_path / "flight.jsonl"
    s0 = append_step_jsonl(
        str(chain_path),
        hypothesis="H0",
        falsifier="F0",
        input_sha256=sha256_hex("in0"),
        procedure_sha256=sha256_hex("p0"),
        output_sha256=sha256_hex("out0"),
        privkey=priv,
    )
    s1 = append_step_jsonl(
        str(chain_path),
        hypothesis="H1",
        falsifier="F1",
        input_sha256=sha256_hex("in1"),
        procedure_sha256=sha256_hex("p1"),
        output_sha256=sha256_hex("out1"),
        privkey=priv,
    )

    artifact = tmp_path / "weights.bin"
    artifact.write_bytes(b"weights-epoch-v1")
    bundle_path = tmp_path / "weights.bundle.json"
    bundle_doc = build_ai_bundle(content_path=str(artifact), ai_claim="Epoch test", sign_privkey=priv)
    bundle_path.write_text(json.dumps(bundle_doc), encoding="utf-8")
    b_digest = compute_bundle_digest(bundle_doc)

    extra_digest = "cd" * 32
    batch = build_epoch_batch(
        chain_path=str(chain_path),
        bundle_paths=[str(bundle_path)],
        leaf_digests=[extra_digest],
        epoch_label="epoch-001",
    )
    assert batch["schema"] == EPOCH_BATCH_SCHEMA
    assert batch["leaf_count"] == 4
    assert batch["ots_target_digest_sha256"] == batch["merkle_root_sha256"]
    assert batch["sovereign_op_return_hex"].startswith("6a255652543101")

    ok_b, errs_b = verify_epoch_batch(batch, expected_leaf_sha256=b_digest)
    assert ok_b is True and errs_b == []
    ok_s0, _ = verify_epoch_batch(batch, expected_leaf_sha256=s0.rolling_hash)
    assert ok_s0 is True
    ok_miss, errs_miss = verify_epoch_batch(batch, expected_leaf_sha256="ff" * 32)
    assert ok_miss is False and errs_miss

    # Tampering any field in batch fails closed
    bad_root = copy.deepcopy(batch)
    bad_root["merkle_root_sha256"] = "00" * 32
    assert verify_epoch_batch(bad_root)[0] is False

    bad_leaf = copy.deepcopy(batch)
    bad_leaf["leaves"][1]["leaf_sha256"] = "11" * 32
    assert verify_epoch_batch(bad_leaf)[0] is False

    bad_opr = copy.deepcopy(batch)
    bad_opr["sovereign_op_return_hex"] = "6a255652543101" + ("00" * 32)
    assert verify_epoch_batch(bad_opr)[0] is False

    # Tampered flight recorder chain MUST refuse batching
    tampered_chain = tmp_path / "tampered.jsonl"
    tampered_chain.write_text(chain_path.read_text(encoding="utf-8").replace("H1", "H9", 1), encoding="utf-8")
    with pytest.raises(ValueError, match="chain verification failed"):
        build_epoch_batch(chain_path=str(tampered_chain))

    # CLI tests: parser description, keygen, batch, verify-batch, op-return
    assert "m/86'" not in (build_parser().description or "")

    key_out = tmp_path / "agent_key.json"
    assert cli_main(["keygen", "--out", str(key_out), "--json"]) == 0
    out_kg = capsys.readouterr().out
    kg_stdout = json.loads(out_kg)
    assert "privkey_hex" not in kg_stdout
    kg_file = json.loads(key_out.read_text(encoding="utf-8"))
    assert len(kg_file["privkey_hex"]) == 64

    seed_hex = "02" * 32
    assert cli_main(["keygen", "--derive-from-seed-hex", seed_hex, "--role", "1", "--index", "2", "--json"]) == 0
    derived_cli = json.loads(capsys.readouterr().out)
    expected_derived = derive_veritas_signing_key(bytes.fromhex(seed_hex), role=1, index=2, include_secret=True)
    assert derived_cli["pubkey_xonly"] == expected_derived["pubkey_xonly"]
    assert derived_cli["privkey_hex"] == expected_derived["privkey_hex"]

    batch_out = tmp_path / "epoch.json"
    assert cli_main([
        "batch",
        "--chain", str(chain_path),
        "--bundle", str(bundle_path),
        "--digest", extra_digest,
        "--label", "cli-epoch",
        "-o", str(batch_out),
    ]) == 0
    capsys.readouterr()
    assert cli_main(["verify-batch", str(batch_out), "--leaf", s1.rolling_hash]) == 0
    capsys.readouterr()
    assert cli_main(["verify-batch", str(batch_out), "--leaf", "ee" * 32]) == 1
    capsys.readouterr()

    assert cli_main(["op-return", "--epoch-root", root_hex]) == 0
    assert capsys.readouterr().out.strip() == script.hex()
    assert cli_main(["op-return", "--epoch-root", root_hex, "--dual-combiner"]) == 0
    assert capsys.readouterr().out.strip() == script_dual.hex()
    assert cli_main(["op-return", "abc", "--epoch-root", root_hex]) == 2
    capsys.readouterr()
    assert cli_main(["op-return"]) == 2
    capsys.readouterr()


# ---------------------------------------------------------------------------
# 4. 32 B Dual-Hash Combiner (extensions/dual_rail.py)
# ---------------------------------------------------------------------------

def test_dual_hash_combiner_32b_and_epoch_op_return():
    assert DUAL_HASH_COMBINER_DOMAIN == b"veritas/dual-hash/v1\x00"
    sha_r = hashlib.sha256(b"epoch-sha256").digest()
    b2b_r = hashlib.blake2b(b"epoch-blake2b", digest_size=32).digest()

    expected = hashlib.sha256(DUAL_HASH_COMBINER_DOMAIN + sha_r + b2b_r).hexdigest()
    assert compute_dual_hash_commitment(sha_r, b2b_r) == expected
    assert compute_dual_hash_commitment(sha_r.hex(), b2b_r.hex()) == expected

    opr_hex = build_dual_hash_epoch_op_return_hex(sha_r.hex(), b2b_r.hex())
    assert len(opr_hex) == 78  # 39 B script
    parsed = parse_epoch_op_return_hex(opr_hex)
    assert parsed["flags"] == EPOCH_FLAG_DUAL_COMBINER
    assert parsed["dual_combiner"] is True
    assert parsed["merkle_root_sha256"] == expected


# ---------------------------------------------------------------------------
# 5. Audit Hardening Regressions (F-03, F-04, F-05, F-07, F-08, F-09)
# ---------------------------------------------------------------------------

def test_missing_content_path_fails_closed(tmp_path, capsys):
    missing = tmp_path / "does_not_exist.bin"
    with pytest.raises(FileNotFoundError, match="Content file not found"):
        build_ai_bundle(content_path=str(missing), ai_claim="claim")

    out_bundle = tmp_path / "out.bundle.json"
    rc = cli_main(["bundle", "--content", str(missing), "--out", str(out_bundle)])
    assert rc == 1
    assert not out_bundle.exists()
    assert "FAIL bundle:" in capsys.readouterr().err


def test_verify_epoch_batch_rejects_bad_merkle_spec_and_dual_flag():
    digest = hashlib.sha256(b"leaf-a").hexdigest()
    batch = build_epoch_batch(leaf_digests=[digest], epoch_label="parity-check")
    ok, errs = verify_epoch_batch(batch)
    assert ok is True and errs == []

    bad_spec = copy.deepcopy(batch)
    bad_spec["merkle_spec"] = "sha256-untagged-v0"
    ok_spec, errs_spec = verify_epoch_batch(bad_spec)
    assert ok_spec is False
    assert any("merkle_spec" in e for e in errs_spec)

    bad_flag = copy.deepcopy(batch)
    bad_flag["sovereign_op_return_hex"] = build_epoch_op_return_script(
        bytes.fromhex(batch["merkle_root_sha256"]),
        dual_combiner=True,
    ).hex()
    ok_flag, errs_flag = verify_epoch_batch(bad_flag)
    assert ok_flag is False
    assert any("0x01" in e for e in errs_flag)


def test_non_object_bundle_sections_fail_closed_without_crash():
    from veritas_lite.veritas_ai_bundle import validate_ai_bundle_structure

    base = build_ai_bundle(content_bytes=b"payload", ai_claim="ok")

    for field, bad_val in (("seal", "not-a-dict"), ("identity", ["bad"]), ("l1", 123)):
        mutated = copy.deepcopy(base)
        mutated[field] = bad_val
        struct_errs = validate_ai_bundle_structure(mutated)
        assert any(f"{field} must be a JSON object" in e for e in struct_errs)
        v_errs, _ = verify_bundle_dict(mutated)
        assert any(f"{field} must be a JSON object" in e for e in v_errs)


def test_batch_signature_and_canonical_mass_policy_flags(tmp_path, capsys):
    content = tmp_path / "artifact.txt"
    content.write_bytes(b"unsigned-artifact")
    unsigned_bundle_path = tmp_path / "unsigned.bundle.json"
    unsigned_bundle = build_ai_bundle(content_path=str(content), ai_claim="unsigned")
    unsigned_bundle_path.write_text(json.dumps(unsigned_bundle), encoding="utf-8")

    # Default batch accepts structurally valid unsigned bundle
    b_default = build_epoch_batch(bundle_paths=[str(unsigned_bundle_path)])
    assert b_default["leaf_count"] == 1

    # Strict flags fail closed on unsigned bundle
    with pytest.raises(ValueError, match="Bundle verification failed"):
        build_epoch_batch(bundle_paths=[str(unsigned_bundle_path)], require_signatures=True)
    with pytest.raises(ValueError, match="Bundle verification failed"):
        build_epoch_batch(bundle_paths=[str(unsigned_bundle_path)], require_envelope_signature=True)

    assert cli_main(["batch", "--bundle", str(unsigned_bundle_path), "--require-signatures"]) == 1
    assert "FAIL batch:" in capsys.readouterr().err

    # Signed bundle passes all strict flags
    kp = generate_signing_keypair()
    signed_bundle_path = tmp_path / "signed.bundle.json"
    signed_bundle = build_ai_bundle(
        content_path=str(content),
        ai_claim="signed",
        sign_privkey=bytes.fromhex(kp["privkey_hex"]),
    )
    signed_bundle_path.write_text(json.dumps(signed_bundle), encoding="utf-8")
    batch_out = tmp_path / "strict_epoch.json"
    assert cli_main([
        "batch",
        "--bundle", str(signed_bundle_path),
        "--require-signatures",
        "--require-envelope-signature",
        "--require-canonical-mass",
        "-o", str(batch_out),
    ]) == 0
    capsys.readouterr()
    ok, errs = verify_epoch_batch(json.loads(batch_out.read_text(encoding="utf-8")))
    assert ok is True and errs == []


def test_human_receipt_includes_pubkey_xonly_and_key_type():
    from veritas_lite.veritas_ai_receipt import build_receipt_markdown

    kp = generate_signing_keypair()
    bundle = build_ai_bundle(
        content_bytes=b"receipt-data",
        ai_claim="receipt claim",
        sign_privkey=bytes.fromhex(kp["privkey_hex"]),
    )
    md = build_receipt_markdown(bundle, bundle_path="test.bundle.json")
    assert kp["pubkey_xonly"] in md
    assert "bip340-untweaked-xonly" in md


def test_cli_invalid_hex_fails_closed_without_traceback(tmp_path, capsys):
    content = tmp_path / "f.bin"
    content.write_bytes(b"data")

    assert cli_main(["bundle", "--content", str(content), "--privkey-hex", "zzzz", "--out", str(tmp_path / "b.json")]) == 1
    assert "FAIL bundle:" in capsys.readouterr().err

    assert cli_main([
        "step",
        "--hypothesis", "H",
        "--falsifier", "F",
        "--input-text", "in",
        "--procedure-text", "proc",
        "--output-text", "out",
        "--privkey-hex", "not-hex",
    ]) == 1
    assert "FAIL step:" in capsys.readouterr().err

    assert cli_main(["op-return", "0xZZZZ"]) == 1
    assert "FAIL op-return:" in capsys.readouterr().err

