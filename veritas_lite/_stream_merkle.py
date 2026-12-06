# -*- coding: utf-8 -*-
"""RFC 6962 Merkle inclusion and consistency proofs reusing `timestamp_engine` primitives.

License: Apache-2.0 (see LICENSE and NOTICE).

Prefix invariant (enforced via `.timestamp_engine`):
  - Leaf hash:     SHA256(0x00 || leaf)
  - Internal node: SHA256(0x01 || left || right)
"""
from __future__ import annotations

from typing import List, Sequence, Tuple

from .timestamp_engine import (
    _merkle_hash_node,
    compute_merkle_root,
    merkle_inclusion_proof,
    merkle_sha256,
)

__all__ = [
    "compute_merkle_root",
    "largest_power_of_two_less_than",
    "merkle_consistency_proof",
    "merkle_inclusion_proof",
    "verify_merkle_consistency_proof",
    "verify_merkle_inclusion_proof",
]


def largest_power_of_two_less_than(n: int) -> int:
    """Return largest power of two strictly less than `n` (for `n >= 2`)."""
    if isinstance(n, bool) or not isinstance(n, int) or n < 2:
        raise ValueError(f"n must be an integer >= 2 (got {n!r})")
    return 1 << ((n - 1).bit_length() - 1)


def verify_merkle_inclusion_proof(
    leaf: bytes,
    steps: Sequence[Tuple[str, bytes]],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof returned by `merkle_inclusion_proof`."""
    if not isinstance(expected_root, (bytes, bytearray, memoryview)) or len(expected_root) != 32:
        return False
    try:
        computed = merkle_sha256(leaf, steps)
    except (TypeError, ValueError):
        return False
    return computed == bytes(expected_root)


def _subproof(m: int, leaves: Sequence[bytes], start_from_known: bool) -> List[bytes]:
    n = len(leaves)
    if m == n:
        return [] if start_from_known else [compute_merkle_root(leaves)]
    k = largest_power_of_two_less_than(n)
    if m <= k:
        return _subproof(m, leaves[:k], start_from_known) + [compute_merkle_root(leaves[k:])]
    return _subproof(m - k, leaves[k:], False) + [compute_merkle_root(leaves[:k])]


def merkle_consistency_proof(
    leaves: Sequence[bytes],
    first_size: int,
    second_size: int,
) -> List[bytes]:
    """Build RFC 6962 Section 2.1.2 Merkle consistency proof for `1 <= first_size <= second_size <= len(leaves)`."""
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (first_size, second_size)):
        raise ValueError("Tree sizes must be integers")
    if first_size <= 0 or first_size > second_size or second_size > len(leaves):
        raise ValueError(
            f"Invalid tree sizes: first_size={first_size}, second_size={second_size}, len(leaves)={len(leaves)}"
        )
    return _subproof(first_size, leaves[:second_size], True)


def verify_merkle_consistency_proof(
    first_size: int,
    second_size: int,
    first_root: bytes,
    second_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify an RFC 6962 Section 2.1.2 consistency proof between two tree sizes (fail-closed)."""
    if any(isinstance(x, bool) or not isinstance(x, int) for x in (first_size, second_size)):
        return False
    if first_size <= 0 or second_size <= 0 or first_size > second_size:
        return False
    if not isinstance(first_root, (bytes, bytearray, memoryview)) or len(first_root) != 32:
        return False
    if not isinstance(second_root, (bytes, bytearray, memoryview)) or len(second_root) != 32:
        return False

    r1 = bytes(first_root)
    r2 = bytes(second_root)
    proof_nodes: List[bytes] = []
    for p in proof:
        if not isinstance(p, (bytes, bytearray, memoryview)) or len(p) != 32:
            return False
        proof_nodes.append(bytes(p))

    if first_size == second_size:
        return len(proof_nodes) == 0 and r1 == r2

    if not proof_nodes:
        return False

    node = first_size - 1
    last_node = second_size - 1
    while (node & 1) == 1:
        node >>= 1
        last_node >>= 1

    if node != 0:
        fn = proof_nodes[0]
        sn = proof_nodes[0]
        idx = 1
    else:
        fn = r1
        sn = r1
        idx = 0

    for step in proof_nodes[idx:]:
        if last_node == 0:
            return False
        if (node & 1) == 1 or node == last_node:
            fn = _merkle_hash_node(step, fn)
            sn = _merkle_hash_node(step, sn)
            while node != 0 and (node & 1) == 0:
                node >>= 1
                last_node >>= 1
        else:
            sn = _merkle_hash_node(sn, step)
        node >>= 1
        last_node >>= 1

    return last_node == 0 and fn == r1 and sn == r2
