# -*- coding: utf-8 -*-
"""Strict JSON loader rejecting NaN/Infinity constants and duplicate object keys.

License: Apache-2.0 (see LICENSE and NOTICE).
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Tuple, Union


def _reject_duplicate_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_nonstandard_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant forbidden: {token!r}")


def strict_json_loads(raw: str) -> Any:
    """Parse JSON strictly, rejecting NaN/Infinity/-Infinity and duplicate object keys."""
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_pairs,
        parse_constant=_reject_nonstandard_constant,
    )


def strict_json_load_file(path: Union[str, os.PathLike]) -> Any:
    """Read a UTF-8 JSON file and parse it strictly."""
    with open(path, "r", encoding="utf-8") as handle:
        return strict_json_loads(handle.read())
