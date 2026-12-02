# -*- coding: utf-8 -*-
"""Architectural purity guards enforced in CI on every commit.

Guarantees:
  1. Zero GUI / media / audio imports inside veritas_lite/.
  2. Zero legacy v10.3 Qualia / THI / ASMP / Markov-blanket contamination.
  3. Zero custom conflicting license headers (VSL / CAL / AGPL) inside veritas_lite/.
  4. Chain-neutral core: no core module imports `extensions.dual_rail` or `xtb_protect`.
"""
from __future__ import annotations

import ast
from pathlib import Path

PKG_DIR = Path(__file__).resolve().parent.parent / "veritas_lite"

FORBIDDEN_IMPORTS = frozenset({
    "PyQt5",
    "PyQt6",
    "PySide6",
    "tkinter",
    "OpenGL",
    "cv2",
    "PIL",
    "pygame",
    "sounddevice",
    "pynput",
    "reportlab",
    "pikepdf",
})

FORBIDDEN_LEGACY_TOKENS = (
    "compute_q_score",
    "QUALIA_IGNITION",
    "compute_thi_friction",
    "THIResult",
    "AdaptiveSymbolicMassController",
    "EpistemicEmergenceVector",
    "Markov-blanket",
    "VSL v1.3",
    "CAL v1.3",
    "AGPL-3.0",
)


def _core_py_files():
    return [
        p for p in sorted(PKG_DIR.rglob("*.py"))
        if "extensions" not in p.parts
    ]


def test_zero_gui_or_media_imports():
    for path in sorted(PKG_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top not in FORBIDDEN_IMPORTS, f"Forbidden import {top!r} in {path.name}"
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                assert top not in FORBIDDEN_IMPORTS, f"Forbidden import {top!r} in {path.name}"


def test_zero_legacy_v103_or_custom_license_contamination():
    for path in sorted(PKG_DIR.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for token in FORBIDDEN_LEGACY_TOKENS:
            assert token not in text, f"Forbidden legacy token {token!r} found in {path.name}"


def test_core_is_chain_neutral_and_never_imports_dual_rail_extension():
    for path in _core_py_files():
        text = path.read_text(encoding="utf-8")
        assert "dual_rail" not in text.lower() or path.name == "veritas_engine.py", (
            f"Core module {path.name} must not couple to optional dual_rail extension"
        )
        tree = ast.parse(text, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and "extensions" in node.module:
                raise AssertionError(f"Core module {path.name} imports optional extension {node.module}")


_REPO_ROOT = Path(__file__).resolve().parent.parent

# Fail-closed OpSec denylist for the public veritas-lite docs surface.
# These strings are internal audit leftovers, not protocol terms.
_OPSEC_DOC_TOKENS = (
    "PUBLIC_CLEANUP_CHECKLIST",
    "RUNWAY_24M",
    "OdAIdoAdepthus",
    "PROMPT_CURSOR",
    "PROMPT_AGENT_DEV",
    "Przeczytałem cały dostarczony kod",
    "VSL v1.3",
    "AGPL-3.0",
)


def test_no_internal_opsec_or_chat_leaks_in_docs():
    """README, ORIGIN, and docs/ must not carry internal chat paste or scrubbed filenames."""
    docs_dir = _REPO_ROOT / "docs"
    assert docs_dir.is_dir(), "docs/ directory missing"
    assert not (docs_dir / "PUBLIC_CLEANUP_CHECKLIST.md").exists()

    targets = [
        _REPO_ROOT / "README.md",
        _REPO_ROOT / "ORIGIN.md",
        *sorted(p for p in docs_dir.rglob("*") if p.is_file()),
    ]
    scanned = 0
    for path in targets:
        assert path.is_file(), f"required public doc missing: {path.name}"
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeError as exc:
            raise AssertionError(f"{path.name} is not valid UTF-8: {exc}") from exc
        scanned += 1
        rel = path.relative_to(_REPO_ROOT).as_posix()
        for token in _OPSEC_DOC_TOKENS:
            assert token not in text, f"OpSec token {token!r} leaked in {rel}"
    assert scanned >= 3, f"expected README, ORIGIN, and at least one docs file, scanned {scanned}"
