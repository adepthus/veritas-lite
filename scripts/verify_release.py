# -*- coding: utf-8 -*-
"""Deterministic fail-closed release verification and SHA256SUMS generator.

License: Apache-2.0 (see LICENSE and NOTICE).
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent

EXCLUDED_DIR_NAMES = frozenset({
    ".cache",
    ".git",
    ".lake",
    "__pycache__",
    ".pytest_cache",
    "build",
    ".venv",
    "dist",
})

EXCLUDED_FILE_SUFFIXES = (".pyc", ".pyo", ".zip")
LF_ENFORCED_SUFFIXES = (".py", ".md", ".json", ".jsonl", ".toml", ".yml", ".yaml", ".lean", ".sh", ".txt")
_SHA256_LINE_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")


def _read_pyproject_version(pyproject_path: Path) -> str:
    if not pyproject_path.is_file():
        raise RuntimeError(f"Missing pyproject.toml at {pyproject_path}")
    text = pyproject_path.read_text(encoding="utf-8")

    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:
        tomllib = None

    if tomllib is not None:
        data = tomllib.loads(text)
        project = data.get("project")
        if not isinstance(project, dict) or not isinstance(project.get("version"), str):
            raise RuntimeError("pyproject.toml missing [project].version string")
        version = project["version"].strip()
    else:
        in_project = False
        version = ""
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                in_project = line == "[project]"
                continue
            if in_project:
                m = re.match(r'^version\s*=\s*"([^"]+)"\s*$', line)
                if m:
                    version = m.group(1).strip()
                    break
        if not version:
            raise RuntimeError("pyproject.toml missing [project].version string")

    if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+([a-zA-Z0-9.-]*)?$", version):
        raise RuntimeError(f"Unexpected pyproject.toml version format: {version!r}")
    return version


def verify_version_consistency(repo_root: Path) -> str:
    """Verify expected version from pyproject.toml matches package, docs, demo, tests, and CHANGELOG."""
    version = _read_pyproject_version(repo_root / "pyproject.toml")

    checks: List[Tuple[str, Path, str]] = []

    init_path = repo_root / "veritas_lite" / "__init__.py"
    init_text = init_path.read_text(encoding="utf-8")
    m_init = re.search(r'^__version__\s*=\s*"([^"]+)"\s*$', init_text, flags=re.MULTILINE)
    if not m_init or m_init.group(1) != version:
        got = m_init.group(1) if m_init else "<missing>"
        raise RuntimeError(f"Version mismatch in {init_path}: expected {version!r}, got {got!r}")

    checks.extend([
        ("README.md banner", repo_root / "README.md", f"`veritas-lite` v{version}"),
        ("docs/SPECIFICATION.md implementation", repo_root / "docs" / "SPECIFICATION.md", f"`veritas-lite` v{version}"),
        ("veritas_lite/cli.py docstring", repo_root / "veritas_lite" / "cli.py", f"`veritas-lite` v{version}"),
        ("examples/demo_30s.py docstring", repo_root / "examples" / "demo_30s.py", f"Veritas Lite v{version}"),
        ("examples/demo_30s.py banner", repo_root / "examples" / "demo_30s.py", f"VERITAS LITE v{version}"),
        ("tests/test_public_api_contract.py VERSION", repo_root / "tests" / "test_public_api_contract.py", f'VERSION = "{version}"'),
        ("tests/test_public_api_contract.py docstring", repo_root / "tests" / "test_public_api_contract.py", f"veritas-lite {version}"),
    ])

    for label, path, needle in checks:
        if not path.is_file():
            raise RuntimeError(f"Missing required file for {label}: {path}")
        content = path.read_text(encoding="utf-8")
        if needle not in content:
            raise RuntimeError(f"Version check failed for {label} ({path}): missing {needle!r}")

    changelog_path = repo_root / "CHANGELOG.md"
    if not changelog_path.is_file():
        raise RuntimeError(f"Missing CHANGELOG.md at {changelog_path}")
    changelog_text = changelog_path.read_text(encoding="utf-8")
    if f"[{version}]" not in changelog_text and f"v{version}" not in changelog_text:
        raise RuntimeError(f"Version check failed for CHANGELOG.md: missing [{version}] or v{version}")

    return version


def verify_core_import_isolation(repo_root: Path) -> None:
    """Verify in a clean subprocess that core imports never load extensions or PQC backends."""
    probe = (
        "import importlib, sys\n"
        "for mod in ('veritas_lite', 'veritas_lite.veritas_engine', 'veritas_lite.cli', 'veritas_lite.pqc_core', 'veritas_lite.stream'):\n"
        "    importlib.import_module(mod)\n"
        "leaked = sorted(\n"
        "    m for m in sys.modules\n"
        "    if m == 'veritas_lite.extensions'\n"
        "    or m.startswith('veritas_lite.extensions.')\n"
        "    or m == 'pqcrypto'\n"
        "    or m.startswith('pqcrypto.')\n"
        "    or m == 'Crypto'\n"
        "    or m.startswith('Crypto.')\n"
        ")\n"
        "if leaked:\n"
        "    raise SystemExit(f'Core import loaded optional extensions or PQC backends: {leaked}')\n"
    )
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{existing_pp}" if existing_pp else str(repo_root)

    proc = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=str(repo_root),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "Core/extensions import isolation check failed:\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )


def run_pytest_and_demo(repo_root: Path) -> None:
    """Run full pytest suite (without cacheprovider) and 30-second demo script."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(repo_root) + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    pytest_proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q"],
        cwd=str(repo_root),
        env=env,
        check=False,
    )
    if pytest_proc.returncode != 0:
        raise RuntimeError(f"pytest failed with exit code {pytest_proc.returncode}")

    demo_proc = subprocess.run(
        [sys.executable, str(repo_root / "examples" / "demo_30s.py")],
        cwd=str(repo_root),
        env=env,
        check=False,
    )
    if demo_proc.returncode != 0:
        raise RuntimeError(f"examples/demo_30s.py failed with exit code {demo_proc.returncode}")


def _is_excluded_dir(name: str) -> bool:
    return name in EXCLUDED_DIR_NAMES or name.endswith(".egg-info")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def collect_release_files(repo_root: Path, output_path: Optional[Path] = None) -> List[Tuple[str, Path]]:
    """Collect sorted (posix_rel_path, abs_path) entries for deterministic SHA256SUMS."""
    root_resolved = repo_root.resolve()
    excluded_abs = {(root_resolved / "SHA256SUMS").resolve()}
    if output_path is not None:
        excluded_abs.add(output_path.resolve())

    entries: Dict[str, Path] = {}

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        current_dir = Path(dirpath)
        dirnames[:] = sorted(
            d for d in dirnames
            if not _is_excluded_dir(d) and not (current_dir / d).is_symlink()
        )
        for name in sorted(filenames):
            if name.endswith(EXCLUDED_FILE_SUFFIXES):
                continue
            full = current_dir / name
            if full.is_symlink() or not full.is_file():
                continue
            if full.resolve() in excluded_abs:
                continue
            rel_posix = full.relative_to(root_resolved).as_posix()
            entries[rel_posix] = full

    dist_dir = root_resolved / "dist"
    if dist_dir.is_dir() and not dist_dir.is_symlink():
        for artifact in sorted(dist_dir.iterdir(), key=lambda p: p.name):
            if artifact.is_symlink() or not artifact.is_file():
                continue
            if artifact.name.endswith(".tar.gz") or artifact.name.endswith(".whl"):
                if artifact.resolve() not in excluded_abs:
                    rel_posix = artifact.relative_to(root_resolved).as_posix()
                    entries[rel_posix] = artifact

    return sorted(entries.items(), key=lambda item: item[0])


def verify_sha256sums(repo_root: Path, sums_path: Path) -> int:
    """Fail-closed verification of SHA256SUMS entries and completeness against disk."""
    if not sums_path.is_file():
        raise RuntimeError(f"SHA256SUMS file does not exist: {sums_path}")

    raw_bytes = sums_path.read_bytes()
    if b"\r\n" in raw_bytes:
        raise RuntimeError(f"SHA256SUMS must use LF endings, found CRLF in {sums_path}")
    text = raw_bytes.decode("utf-8")
    lines = text.splitlines()
    if not lines:
        raise RuntimeError(f"SHA256SUMS is empty: {sums_path}")

    parsed: Dict[str, str] = {}
    ordered_rels: List[str] = []
    for lineno, line in enumerate(lines, start=1):
        match = _SHA256_LINE_RE.match(line)
        if not match:
            raise RuntimeError(f"Malformed SHA256SUMS line {lineno}: {line!r}")
        digest, rel_posix = match.group(1), match.group(2)
        if rel_posix.startswith("/") or "\\" in rel_posix or ".." in Path(rel_posix).parts:
            raise RuntimeError(f"Unsafe or non-POSIX path in SHA256SUMS line {lineno}: {rel_posix!r}")
        if rel_posix in parsed:
            raise RuntimeError(f"Duplicate path in SHA256SUMS: {rel_posix!r}")
        parsed[rel_posix] = digest
        ordered_rels.append(rel_posix)

    if ordered_rels != sorted(ordered_rels):
        raise RuntimeError(f"SHA256SUMS entries are not sorted lexicographically in {sums_path}")

    expected_files = dict(collect_release_files(repo_root, output_path=sums_path))
    missing_from_sums = sorted(set(expected_files) - set(parsed))
    extra_in_sums = sorted(set(parsed) - set(expected_files))
    if missing_from_sums:
        raise RuntimeError(f"Files missing from SHA256SUMS: {missing_from_sums[:10]}")
    if extra_in_sums:
        raise RuntimeError(f"Unexpected/missing-on-disk files in SHA256SUMS: {extra_in_sums[:10]}")

    for rel_posix, expected_digest in parsed.items():
        actual_digest = _sha256_file(expected_files[rel_posix])
        if actual_digest != expected_digest:
            raise RuntimeError(
                f"SHA256 mismatch for {rel_posix}: expected {expected_digest}, got {actual_digest}"
            )

    return len(parsed)


def write_sha256sums(repo_root: Path, output_path: Path) -> int:
    """Write deterministic LF SHA256SUMS and re-verify every entry on disk."""
    files = collect_release_files(repo_root, output_path=output_path)
    if not files:
        raise RuntimeError(f"No release files found under {repo_root}")

    crlf_files = [
        rel_posix
        for rel_posix, full_path in files
        if rel_posix.endswith(LF_ENFORCED_SUFFIXES) and b"\r\n" in full_path.read_bytes()
    ]
    if crlf_files:
        raise RuntimeError(
            f"CRLF line endings found in release text files (normalize to LF per .gitattributes): {crlf_files[:10]}"
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8", newline="\n") as handle:
        for rel_posix, full_path in files:
            digest = _sha256_file(full_path)
            handle.write(f"{digest}  {rel_posix}\n")

    return verify_sha256sums(repo_root, output_path)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Fail-closed Veritas Lite release verification and deterministic SHA256SUMS generator."
    )
    parser.add_argument(
        "--output",
        default=str(REPO_ROOT / "SHA256SUMS"),
        help="Destination path for SHA256SUMS (default: <repo_root>/SHA256SUMS)",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Verify existing SHA256SUMS without rewriting it",
    )
    args = parser.parse_args(argv)
    output_path = Path(args.output)

    try:
        version = verify_version_consistency(REPO_ROOT)
        print(f"OK version consistency: v{version}")

        verify_core_import_isolation(REPO_ROOT)
        print("OK core import isolation: extensions, pqcrypto, and Crypto not loaded")

        run_pytest_and_demo(REPO_ROOT)
        print("OK pytest suite and examples/demo_30s.py")

        if args.check_only:
            count = verify_sha256sums(REPO_ROOT, output_path)
            print(f"OK SHA256SUMS check-only verified {count} entries at {output_path}")
        else:
            count = write_sha256sums(REPO_ROOT, output_path)
            print(f"OK SHA256SUMS wrote and re-verified {count} entries at {output_path}")
    except RuntimeError as exc:
        print(f"FAIL verify_release: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
