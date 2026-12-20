# -*- coding: utf-8 -*-
"""CI Integrity Gate wrapper over `veritas_ai_verify`.

License: Apache-2.0 (see LICENSE and NOTICE).

Exits 0 iff the bundle passes fail-closed verification against the content bytes.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .veritas_ai_verify import main as verify_main

_BANNER_OK = (
    "Integrity Gate: PASS — byte integrity and provenance bundle verified. "
    "Not a compliance certificate or semantic-truth verdict."
)
_BANNER_FAIL = (
    "Integrity Gate: FAIL — integrity or provenance verification failed."
)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="CI Integrity Gate: exits 0 iff bundle verifies fail-closed against content bytes."
    )
    parser.add_argument("--bundle", required=True, help="Path to veritas_ai_bundle_v1 JSON")
    parser.add_argument("--content", required=True, help="Path to content file")
    parser.add_argument("--require-signature", action="store_true", help="Require valid BIP-340 Schnorr signature")
    parser.add_argument(
        "--require-envelope-signature",
        action="store_true",
        help="Require full-envelope veritas/bundle-sig/v1 signature (reject legacy content-hash-only signatures)",
    )
    parser.add_argument("--require-canonical-mass", action="store_true", help="Require canonical two-component M_E")
    parser.add_argument(
        "--require-pqc",
        action="store_true",
        help="Require hybrid post-quantum veritas/bundle-sig/v2 (reject v1 downgrade)",
    )
    parser.add_argument(
        "--expected-pubkey",
        default=None,
        help="Pin publisher BIP-340 x-only pubkey (64 hex chars)",
    )
    parser.add_argument(
        "--expected-pqc-pubkey",
        default=None,
        help="Pin publisher NIST FIPS 205 SLH-DSA-SHA2-128s pubkey (64 lowercase hex chars; implies v2)",
    )
    parser.add_argument(
        "--expected-verifier-pubkey",
        action="append",
        default=None,
        help="Pin allowlisted external verifier/challenger BIP-340 x-only pubkey (64 lowercase hex; repeatable/comma-separated)",
    )
    parser.add_argument(
        "--expected-verifier-pqc-pubkey",
        action="append",
        default=None,
        help="Pin allowlisted external verifier/challenger SLH-DSA-SHA2-128s pubkey (64 lowercase hex; repeatable/comma-separated; implies v2)",
    )
    args = parser.parse_args(argv)

    bundle = Path(args.bundle)
    content = Path(args.content)
    if not bundle.is_file():
        print(_BANNER_FAIL)
        print(f" - bundle not found: {bundle}")
        return 2
    if not content.is_file():
        print(_BANNER_FAIL)
        print(f" - content not found: {content}")
        return 2

    vargs = [str(bundle), "--content", str(content)]
    if args.require_signature:
        vargs.append("--require-signature")
    if args.require_envelope_signature:
        vargs.append("--require-envelope-signature")
    if args.require_canonical_mass:
        vargs.append("--require-canonical-mass")
    if args.require_pqc:
        vargs.append("--require-pqc")
    if args.expected_pubkey is not None:
        vargs.extend(["--expected-pubkey", args.expected_pubkey])
    if args.expected_pqc_pubkey is not None:
        vargs.extend(["--expected-pqc-pubkey", args.expected_pqc_pubkey])
    for pk in args.expected_verifier_pubkey or ():
        vargs.extend(["--expected-verifier-pubkey", pk])
    for pqc_pk in args.expected_verifier_pqc_pubkey or ():
        vargs.extend(["--expected-verifier-pqc-pubkey", pqc_pk])

    code = verify_main(vargs)
    if code == 0:
        print(_BANNER_OK)
        return 0
    print(_BANNER_FAIL)
    return code if code else 1


if __name__ == "__main__":
    sys.exit(main())
