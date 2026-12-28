# -*- coding: utf-8 -*-
"""Deterministic directory tree freezing (`veritas_manifest_v1`).

License: Apache-2.0 (see LICENSE and NOTICE).

Freezes relative POSIX file paths + SHA-256 digests + canonical `root_sha256`
(independent of JSON formatting). Proves byte integrity of a dataset/eval tree,
never semantic truth.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
from typing import Dict, Iterable, List, Optional, Tuple

from ._file_lock import reject_symlink_path
from ._json_strict import strict_json_load_file

SCHEMA = "veritas_manifest_v1"
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}\Z")
_LOWER_HEX64 = re.compile(r"^[0-9a-f]{64}\Z")

SKIP_DIR_NAMES = frozenset({
    ".git",
    ".venv",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
})


def _validate_rel_path(rel: str) -> str:
    """Reject empty paths, backslashes, Windows drive prefixes, root escapes, and ASCII control chars."""
    if not isinstance(rel, str) or not rel:
        raise ValueError("Manifest relative path must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in rel):
        raise ValueError(f"Manifest relative path contains forbidden control character: {rel!r}")
    if "\\" in rel:
        raise ValueError(f"Manifest relative path must use POSIX '/' separators: {rel!r}")
    if len(rel) >= 2 and rel[1] == ":" and rel[0].isalpha():
        raise ValueError(f"Manifest relative path must not include a drive prefix: {rel!r}")
    if (
        rel == ".."
        or rel.startswith("../")
        or "/../" in rel
        or rel.endswith("/..")
        or rel.startswith("/")
        or os.path.isabs(rel)
    ):
        raise ValueError(f"Path escapes manifest root: {rel!r}")
    if (
        rel == "."
        or rel.startswith("./")
        or "/./" in rel
        or rel.endswith("/.")
        or "//" in rel
        or rel.endswith("/")
    ):
        raise ValueError(f"Manifest relative path is non-canonical: {rel!r}")
    return rel


def _validate_digest_field(digest: str) -> str:
    """Reject non-string, empty, control-character-bearing, or non-64-hex SHA-256 fields."""
    if not isinstance(digest, str) or not digest:
        raise ValueError("Manifest sha256 field must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in digest):
        raise ValueError(f"Manifest sha256 field contains forbidden control character: {digest!r}")
    if not _HEX64.match(digest):
        raise ValueError(f"Manifest sha256 field must be a 64-char hex digest: {digest!r}")
    return digest.lower()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _skip_file_name(name: str) -> bool:
    low = name.lower()
    return low.endswith(".pyc") or low.endswith(".pyo")


def _is_symlink_or_reparse(path: str) -> bool:
    if os.path.islink(path):
        return True
    try:
        st = os.lstat(path)
    except OSError:
        return False
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (attrs & reparse_flag))


def iter_manifest_files(
    root: str,
    exclude_abs: Optional[str] = None,
    exclude_paths: Optional[Iterable[str]] = None,
    *,
    reject_symlinks: bool = True,
    strict_no_bytecode: bool = False,
) -> Iterable[str]:
    """Yield regular files under root (fail-closed on symlinks by default).

    When ``reject_symlinks=True`` (default), any symlink or Windows reparse point
    discovered inside ``root`` — checked before skip-name filters so symlinks named
    ``*.pyc``, ``__pycache__``, or ``.git`` cannot bypass detection — raises
    ``ValueError`` instead of being silently skipped.
    When ``strict_no_bytecode=True`` (CLI ``--strict-tree``), ``.pyc``/``.pyo``
    files, ``__pycache__`` directories, and non-regular files also fail closed.
    """
    if reject_symlinks and _is_symlink_or_reparse(root):
        raise ValueError(f"Symlink root forbidden for manifest: {root!r}")
    root_abs = os.path.abspath(root)
    excluded = set()
    if exclude_abs:
        excluded.add(os.path.abspath(exclude_abs))
    if exclude_paths:
        for p in exclude_paths:
            if p:
                excluded.add(os.path.abspath(p))

    for dirpath, dirnames, filenames in os.walk(root_abs, followlinks=False):
        kept_dirs: List[str] = []
        for d in sorted(dirnames):
            d_full = os.path.join(dirpath, d)
            if os.path.abspath(d_full) in excluded:
                continue
            if _is_symlink_or_reparse(d_full):
                if reject_symlinks:
                    raise ValueError(f"Symlink directory forbidden inside manifest root: {d_full!r}")
                continue
            if d == "__pycache__":
                if strict_no_bytecode:
                    raise ValueError(f"Bytecode cache directory forbidden in strict manifest mode: {d_full!r}")
                continue
            if d in SKIP_DIR_NAMES:
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if os.path.abspath(full) in excluded:
                continue
            if _is_symlink_or_reparse(full):
                if reject_symlinks:
                    raise ValueError(f"Symlink file forbidden inside manifest root: {full!r}")
                continue
            if _skip_file_name(name):
                if strict_no_bytecode:
                    raise ValueError(f"Bytecode file forbidden in strict manifest mode: {full!r}")
                continue
            st = os.lstat(full)
            if not stat.S_ISREG(st.st_mode):
                if strict_no_bytecode or reject_symlinks:
                    raise ValueError(f"Non-regular file forbidden inside manifest root: {full!r}")
                continue
            yield full


def rel_posix(root: str, path: str) -> str:
    rel = os.path.relpath(os.path.abspath(path), os.path.abspath(root))
    if os.sep == "\\":
        rel = rel.replace("\\", "/")
    if rel.startswith("./"):
        rel = rel[2:]
    return _validate_rel_path(rel)


def root_sha256(files: List[Dict[str, str]]) -> str:
    """SHA-256 over canonical `path<TAB>sha256\\n` lines (JSON-format independent)."""
    h = hashlib.sha256()
    for item in files:
        if not isinstance(item, dict) or "path" not in item or "sha256" not in item:
            raise ValueError("Manifest file entry must be a dict with 'path' and 'sha256'")
        rel = _validate_rel_path(item["path"])
        digest = _validate_digest_field(item["sha256"])
        h.update(f"{rel}\t{digest}\n".encode("utf-8"))
    return h.hexdigest()


def build_manifest(
    root: str,
    exclude_abs: Optional[str] = None,
    exclude_paths: Optional[Iterable[str]] = None,
    *,
    reject_symlinks: bool = True,
    strict_no_bytecode: bool = False,
) -> Dict:
    if reject_symlinks and _is_symlink_or_reparse(root):
        raise ValueError(f"Symlink root forbidden for manifest: {root!r}")
    if not os.path.isdir(root):
        raise NotADirectoryError(root)
    rows: List[Tuple[str, str]] = []
    for full in iter_manifest_files(
        root,
        exclude_abs=exclude_abs,
        exclude_paths=exclude_paths,
        reject_symlinks=reject_symlinks,
        strict_no_bytecode=strict_no_bytecode,
    ):
        rows.append((rel_posix(root, full), _sha256_file(full)))
    rows.sort(key=lambda r: r[0])
    files = [{"path": p, "sha256": digest} for p, digest in rows]
    return {
        "schema": SCHEMA,
        "root_sha256": root_sha256(files),
        "file_count": len(files),
        "files": files,
    }


def manifest_bytes(manifest: Dict) -> bytes:
    text = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
    if not text.endswith("\n"):
        text += "\n"
    return text.encode("utf-8")


def write_manifest(manifest: Dict, out_path: str) -> str:
    safe_out = reject_symlink_path(out_path)
    parent = os.path.dirname(os.path.abspath(safe_out))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(safe_out, "wb") as f:
        f.write(manifest_bytes(manifest))
    return safe_out


def load_manifest(path: str) -> Dict:
    data = strict_json_load_file(path)
    if not isinstance(data, dict):
        raise ValueError("Manifest JSON must be an object")
    if data.get("schema") != SCHEMA:
        raise ValueError(f"Manifest schema must be {SCHEMA!r}, got {data.get('schema')!r}")
    if "root_sha256" not in data or not isinstance(data["root_sha256"], str):
        raise ValueError("Manifest missing required string 'root_sha256'")
    _validate_digest_field(data["root_sha256"])
    if not _LOWER_HEX64.fullmatch(data["root_sha256"]):
        raise ValueError(f"Manifest root_sha256 must be lowercase 64-char hex: {data['root_sha256']!r}")
    if "files" not in data or not isinstance(data["files"], list):
        raise ValueError("Manifest 'files' field must be a list")
    files = data["files"]
    prev_path: Optional[str] = None
    for item in files:
        if not isinstance(item, dict) or "path" not in item or "sha256" not in item:
            raise ValueError("Manifest file entry must be a dict with 'path' and 'sha256'")
        rel = _validate_rel_path(item["path"])
        _validate_digest_field(item["sha256"])
        if prev_path is not None:
            if rel == prev_path:
                raise ValueError(f"Manifest contains duplicate path: {rel!r}")
            if rel < prev_path:
                raise ValueError(
                    f"Manifest 'files' entries must be strictly sorted by path ({rel!r} after {prev_path!r})"
                )
        prev_path = rel
    if "file_count" not in data or type(data["file_count"]) is not int or data["file_count"] != len(files):
        raise ValueError(
            f"Manifest file_count mismatch: file_count={data.get('file_count')!r} len(files)={len(files)}"
        )
    recomputed = root_sha256(files)
    if data["root_sha256"] != recomputed:
        raise ValueError(
            f"Manifest root_sha256 mismatch: stored={data['root_sha256']} recomputed={recomputed}"
        )
    return data


def compare_manifests(built: Dict, stored: Dict) -> List[str]:
    errs: List[str] = []
    if not isinstance(stored, dict):
        return ["stored manifest must be a JSON object"]
    if stored.get("schema") != SCHEMA:
        errs.append(f"schema != {SCHEMA}")
    if stored.get("root_sha256") != built.get("root_sha256"):
        errs.append(
            f"root_sha256 mismatch: tree={built.get('root_sha256')} file={stored.get('root_sha256')}"
        )
    stored_files = stored.get("files")
    if not isinstance(stored_files, list):
        errs.append("stored manifest 'files' must be a list")
        return errs
    stored_fc = stored.get("file_count")
    built_fc = built.get("file_count")
    if type(stored_fc) is not int or stored_fc != built_fc:
        errs.append(f"file_count mismatch: tree={built_fc} file={stored_fc!r}")
    got = [(x.get("path"), x.get("sha256")) for x in built.get("files") or []]
    exp = [
        (x.get("path"), x.get("sha256")) if isinstance(x, dict) else (None, None)
        for x in stored_files
    ]
    if got != exp:
        errs.append(f"file list differs (tree={len(got)} file={len(exp)})")
    return errs


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        description="Build or check veritas_manifest_v1 (relative paths + SHA-256 + root_sha256)."
    )
    p.add_argument("directory", help="Directory to freeze or check")
    p.add_argument("-o", "--output", help="Write manifest.json here")
    p.add_argument("--print-root", action="store_true", help="Print root_sha256 to stdout")
    p.add_argument("--check", metavar="MANIFEST", help="Verify directory tree against existing manifest")
    p.add_argument("--exclude", action="append", default=[], help="Extra file path(s) to exclude")
    p.add_argument("--allow-symlinks", action="store_true", help="Skip symlinks instead of failing closed")
    p.add_argument("--strict-tree", action="store_true", help="Also fail closed on .pyc/.pyo files and __pycache__ dirs")
    args = p.parse_args(argv)

    if not args.output and not args.check:
        p.error("Provide -o manifest.json or --check manifest.json")

    excludes = list(args.exclude or [])
    if args.output:
        excludes.append(args.output)
    if args.check:
        excludes.append(args.check)

    try:
        built = build_manifest(
            args.directory,
            exclude_paths=excludes,
            reject_symlinks=not args.allow_symlinks,
            strict_no_bytecode=bool(args.strict_tree),
        )
    except NotADirectoryError:
        print("FAIL", args.directory)
        print(" - not a directory")
        return 1
    except (OSError, ValueError) as exc:
        print("FAIL", args.directory)
        print(" -", exc)
        return 1

    if args.check:
        try:
            stored = load_manifest(args.check)
        except (OSError, ValueError) as exc:
            print("FAIL", args.check)
            print(" -", exc)
            return 1
        errs = compare_manifests(built, stored)
        if errs:
            print("FAIL", args.check)
            for e in errs:
                print(" -", e)
            return 1
        print("OK", SCHEMA, args.check)
        print(" root_sha256:", built["root_sha256"])
        print(" file_count:", built["file_count"])
        return 0

    try:
        write_manifest(built, args.output)
    except OSError as exc:
        print("FAIL", args.output)
        print(" -", exc)
        return 1

    print("OK", SCHEMA, args.output)
    print(" file_count:", built["file_count"])
    if args.print_root:
        print(" root_sha256:", built["root_sha256"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
