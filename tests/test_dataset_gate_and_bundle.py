# -*- coding: utf-8 -*-
"""Tests for directory manifest freezing, signed bundles, Human Receipts, and Integrity Gate."""
from __future__ import annotations

from veritas_lite.veritas_ai_bundle import build_ai_bundle, write_ai_bundle
from veritas_lite.veritas_ai_receipt import build_receipt_markdown
from veritas_lite.veritas_ai_verify import verify_bundle_dict
from veritas_lite.veritas_integrity_gate import main as gate_main
from veritas_lite.veritas_manifest import build_manifest, compare_manifests, load_manifest, write_manifest

PRIV = bytes.fromhex("44" * 32)


def test_dataset_manifest_bundle_gate_and_tamper_detection(tmp_path):
    ds = tmp_path / "corpus"
    ds.mkdir()
    f1 = ds / "prompts.jsonl"
    f1.write_text('{"id": 1, "text": "hello"}\n', encoding="utf-8")
    (ds / "notes.txt").write_text("v1\n", encoding="utf-8")

    m_path = tmp_path / "manifest.json"
    built = build_manifest(str(ds))
    assert built["file_count"] == 2
    write_manifest(built, str(m_path))

    b_path = tmp_path / "manifest.bundle.json"
    bundle = build_ai_bundle(
        content_path=str(m_path),
        ai_claim="Frozen eval dataset v1",
        sign_privkey=PRIV,
        confirmations_btc=12,
    )
    write_ai_bundle(bundle, str(b_path))

    errs, _ = verify_bundle_dict(
        bundle, content_path=str(m_path), require_signature=True, require_canonical_mass=True
    )
    assert not errs
    assert gate_main(["--bundle", str(b_path), "--content", str(m_path), "--require-signature", "--require-canonical-mass"]) == 0

    receipt = build_receipt_markdown(
        bundle, bundle_path=str(b_path), content_path=str(m_path), content_sha256_live=bundle["content_sha256"]
    )
    assert "MATCH" in receipt
    assert "Markov-blanket" not in receipt

    # Tamper 1 byte in dataset -> manifest check fails
    f1.write_text('{"id": 1, "text": "Hello"}\n', encoding="utf-8")
    rebuilt = build_manifest(str(ds))
    assert compare_manifests(rebuilt, load_manifest(str(m_path)))

    # Tamper 1 byte in manifest.json -> gate fails closed
    m_path.write_text(m_path.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert gate_main(["--bundle", str(b_path), "--content", str(m_path)]) == 1
