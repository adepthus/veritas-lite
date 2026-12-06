# -*- coding: utf-8 -*-
"""Architectural purity guards enforced in CI on every commit.

Guarantees:
  1. Zero GUI / media / audio imports inside veritas_lite/.
  2. Zero legacy v10.3 Qualia / THI / ASMP / Markov-blanket contamination.
  3. Zero custom conflicting license headers (VSL / CAL / AGPL) inside veritas_lite/.
  4. Chain-neutral core: no core module imports `extensions`, `robot_mesh`, or `dual_rail`.
  5. Runtime sys.modules isolation & thin-facade / bounded-submodule auditability budget.
"""
from __future__ import annotations

import ast
import subprocess
import sys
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


_ALLOWED_DUAL_RAIL_TOKEN_CORE_FILES = frozenset({
    "veritas_engine.py",
    "_engine/constants.py",
    "_engine/verifiability.py",
    "_engine/mass.py",
})

_FORBIDDEN_EXTENSION_SEGMENTS = frozenset({
    "extensions",
    "robot_mesh",
    "dual_rail",
})


def _check_forbidden_extension_ref(target: str, rel_path: str) -> None:
    parts = [part for part in target.replace("/", ".").split(".") if part]
    if (
        "veritas_lite.extensions" in target
        or any(seg in parts for seg in _FORBIDDEN_EXTENSION_SEGMENTS)
        or "robot_mesh" in target
        or "dual_rail" in target
    ):
        raise AssertionError(
            f"Core module {rel_path} must not import or reference extension target {target!r}"
        )


def _extract_string_literals(node: ast.AST) -> list[str]:
    return [
        sub.value
        for sub in ast.walk(node)
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str)
    ]


def test_core_is_chain_neutral_and_never_imports_dual_rail_extension():
    for path in _core_py_files():
        rel = path.relative_to(PKG_DIR).as_posix()
        text = path.read_text(encoding="utf-8")
        assert "dual_rail" not in text.lower() or rel in _ALLOWED_DUAL_RAIL_TOKEN_CORE_FILES, (
            f"Core module {rel} must not couple to optional dual_rail extension"
        )
        tree = ast.parse(text, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if "extensions" in alias.name:
                        raise AssertionError(
                            f"Core module {rel} imports optional extension {alias.name}"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module and "extensions" in node.module:
                raise AssertionError(
                    f"Core module {rel} imports optional extension {node.module}"
                )


def test_core_never_imports_extensions_ast():
    """Core modules (veritas_lite/*.py and veritas_lite/_engine/*.py) must never import extensions."""
    top_core = sorted(PKG_DIR.glob("*.py"))
    engine_core = sorted((PKG_DIR / "_engine").glob("*.py"))
    assert top_core, "Missing top-level core modules in veritas_lite/"
    assert engine_core, "Missing _engine submodules in veritas_lite/_engine/"

    targets = sorted(set(top_core) | set(engine_core) | set(_core_py_files()))
    for path in targets:
        rel = path.relative_to(PKG_DIR).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    _check_forbidden_extension_ref(alias.name, rel)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    _check_forbidden_extension_ref(node.module, rel)
                for alias in node.names:
                    _check_forbidden_extension_ref(alias.name, rel)
            elif isinstance(node, ast.Call):
                is_dynamic_import = (
                    (isinstance(node.func, ast.Name) and node.func.id in {"__import__", "import_module"})
                    or (
                        isinstance(node.func, ast.Attribute)
                        and node.func.attr in {"import_module", "__import__"}
                    )
                )
                if is_dynamic_import:
                    arg_nodes = list(node.args) + [kw.value for kw in node.keywords]
                    for arg_node in arg_nodes:
                        for literal in _extract_string_literals(arg_node):
                            _check_forbidden_extension_ref(literal, rel)


def test_importing_core_does_not_load_extensions_or_robot_mesh():
    """Importing core entrypoints in a fresh subprocess must not load extensions/robot_mesh/dual_rail/pqc backends."""
    probe = (
        "import importlib, pathlib, sys\n"
        "for mod in ('veritas_lite', 'veritas_lite.veritas_engine', 'veritas_lite.cli', 'veritas_lite.pqc_core', 'veritas_lite.stream'):\n"
        "    importlib.import_module(mod)\n"
        "pkg_dir = pathlib.Path(sys.modules['veritas_lite'].__file__).resolve().parent\n"
        f"expected_dir = pathlib.Path({str(PKG_DIR)!r}).resolve()\n"
        "assert pkg_dir == expected_dir, f'Unexpected veritas_lite origin: {pkg_dir} != {expected_dir}'\n"
        "leaked = sorted(\n"
        "    m for m in sys.modules\n"
        "    if m == 'veritas_lite.extensions'\n"
        "    or m.startswith('veritas_lite.extensions.')\n"
        "    or 'robot_mesh' in m\n"
        "    or 'dual_rail' in m\n"
        "    or m == 'pqcrypto'\n"
        "    or m.startswith('pqcrypto.')\n"
        "    or m == 'Crypto'\n"
        "    or m.startswith('Crypto.')\n"
        ")\n"
        "assert not leaked, f'Optional extensions/PQC backends loaded during core import: {leaked}'\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(_REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, f"Core import isolation failed:\nSTDOUT:{res.stdout}\nSTDERR:{res.stderr}"


def test_veritas_engine_is_thin_facade_and_submodules_bounded():
    """veritas_engine.py must stay a thin facade (<=220 lines, 0 top-level defs/classes) over bounded _engine/ DAG."""
    facade_path = PKG_DIR / "veritas_engine.py"
    facade_text = facade_path.read_text(encoding="utf-8")
    facade_lines = facade_text.splitlines()
    assert len(facade_lines) <= 220, (
        f"veritas_engine.py exceeded 220-line facade budget ({len(facade_lines)} lines)"
    )

    facade_tree = ast.parse(facade_text, filename=str(facade_path))
    top_level_defs = [
        node for node in facade_tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    ]
    assert not top_level_defs, (
        "veritas_engine.py must remain a thin facade with zero top-level functions/classes; "
        f"found {[getattr(n, 'name', type(n).__name__) for n in top_level_defs]}"
    )

    engine_dir = PKG_DIR / "_engine"
    assert engine_dir.is_dir(), "veritas_lite/_engine/ directory missing"
    expected_submodules = (
        "constants.py",
        "seals.py",
        "op_return.py",
        "attestation.py",
        "verifiability.py",
        "mass.py",
    )
    for fname in expected_submodules:
        assert (engine_dir / fname).is_file(), f"Missing expected _engine submodule: {fname}"

    all_engine_py = sorted(engine_dir.glob("*.py"))
    non_init_submodules = [p for p in all_engine_py if p.name != "__init__.py"]
    assert len(non_init_submodules) >= 5, (
        f"Expected at least 5 submodules in _engine/, found {len(non_init_submodules)}"
    )

    for py_path in all_engine_py:
        line_count = len(py_path.read_text(encoding="utf-8").splitlines())
        assert line_count <= 400, (
            f"_engine/{py_path.name} exceeded 400-line auditability budget ({line_count} lines)"
        )

    for py_path in non_init_submodules:
        mod_name = f"veritas_lite._engine.{py_path.stem}"
        res = subprocess.run(
            [sys.executable, "-c", f"import {mod_name}"],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert res.returncode == 0, (
            f"Isolated import of {mod_name} failed (possible circular import):\n"
            f"STDOUT:{res.stdout}\nSTDERR:{res.stderr}"
        )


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
