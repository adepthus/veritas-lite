# -*- coding: utf-8 -*-
"""Strict JSON loader rejecting NaN/Infinity constants and duplicate object keys.

License: Apache-2.0 (see LICENSE and NOTICE).
"""
from __future__ import annotations

import json
import math
import os
import stat
from typing import Any, Dict, List, Tuple, Union

MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_JSON_DEPTH = 64
MAX_JSON_INT_DIGITS = 4300


def _reject_duplicate_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_nonstandard_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant forbidden: {token!r}")


def _parse_strict_float(token: str) -> float:
    val = float(token)
    if not math.isfinite(val):
        raise ValueError(f"non-finite JSON float forbidden: {token!r}")
    if val == 0.0 and math.copysign(1.0, val) < 0:
        raise ValueError("negative zero (-0.0) forbidden in strict JSON")
    return val


def _parse_strict_int(token: str) -> int:
    digits = token[1:] if token.startswith("-") else token
    if len(digits) > MAX_JSON_INT_DIGITS:
        raise ValueError(f"JSON integer exceeds maximum of {MAX_JSON_INT_DIGITS} digits")
    return int(token)


def _has_surrogate(text: str) -> bool:
    for ch in text:
        if 0xD800 <= ord(ch) <= 0xDFFF:
            return True
    return False


def _check_json_depth_and_raw_surrogates(raw: str, *, max_depth: int) -> None:
    in_string = False
    escaped = False
    depth = 0
    for ch in raw:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise ValueError("lone UTF-16 surrogate forbidden in strict JSON")
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise ValueError(f"JSON nesting depth exceeds maximum of {max_depth}")
        elif ch in "}]":
            if depth > 0:
                depth -= 1


def _reject_decoded_surrogates(obj: Any) -> None:
    stack: List[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            if _has_surrogate(cur):
                raise ValueError("lone UTF-16 surrogate forbidden in strict JSON")
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and _has_surrogate(k):
                    raise ValueError("lone UTF-16 surrogate forbidden in strict JSON")
                stack.append(v)


def strict_json_loads(
    raw: str,
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Parse JSON strictly, rejecting NaN/Infinity/-Infinity, -0.0, surrogates, depth > max_depth, and duplicate keys."""
    if not isinstance(raw, str):
        raise ValueError("JSON input must be a str")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError("max_depth must be a positive integer")
    if len(raw) > max_bytes:
        raise ValueError(f"JSON input exceeds maximum size of {max_bytes} bytes")
    _check_json_depth_and_raw_surrogates(raw, max_depth=max_depth)
    if len(raw.encode("utf-8")) > max_bytes:
        raise ValueError(f"JSON input exceeds maximum size of {max_bytes} bytes")
    parsed = json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_pairs,
        parse_constant=_reject_nonstandard_constant,
        parse_float=_parse_strict_float,
        parse_int=_parse_strict_int,
    )
    _reject_decoded_surrogates(parsed)
    return parsed


def strict_json_load_file(
    path: Union[str, os.PathLike],
    *,
    max_bytes: int = MAX_JSON_BYTES,
    max_depth: int = MAX_JSON_DEPTH,
) -> Any:
    """Read a regular UTF-8 JSON file (bounded by max_bytes) and parse it strictly."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError("max_depth must be a positive integer")
    st_pre = os.stat(path)
    if not stat.S_ISREG(st_pre.st_mode):
        raise ValueError(f"JSON path must be a regular file: {path!r}")
    with open(path, "rb") as handle:
        st_open = os.fstat(handle.fileno())
        if not stat.S_ISREG(st_open.st_mode):
            raise ValueError(f"JSON path must be a regular file: {path!r}")
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"JSON file exceeds maximum size of {max_bytes} bytes")
    try:
        raw = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"invalid UTF-8 JSON file: {exc}") from exc
    return strict_json_loads(raw, max_bytes=max_bytes, max_depth=max_depth)
