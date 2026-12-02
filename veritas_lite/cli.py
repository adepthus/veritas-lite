# -*- coding: utf-8 -*-
"""Unified headless CLI for `veritas-lite` v1.1.0.

License: Apache-2.0 (see LICENSE and NOTICE).

Subcommands:
  - step          : Seal a causal agent step (in-memory or appended to --chain JSONL)
  - verify-chain  : Fail-closed audit of an Agent Flight Recorder JSONL chain
  - manifest      : Freeze or verify a directory tree (veritas_manifest_v1)
  - bundle        : Create a veritas_ai_bundle_v1 provenance bundle
  - verify        : Fail-closed bundle verification (OK / FAIL)
  - check         : Frozen offline CHECK-V1 auditor (OK / FAIL; optional --legacy-pl-check)
  - receipt       : One-page Markdown Human Receipt
  - gate          : CI Integrity Gate wrapper
  - op-return     : Build canonical Bitcoin Mainnet OP_RETURN script (<= 80 B data)
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .crypto_core import BIP86_RECEIVE_PATH, xonly_pubkey_from_privkey
from .veritas_ai_bundle import build_ai_bundle, write_ai_bundle
from .veritas_ai_receipt import main as receipt_main
from .veritas_ai_verify import main as verify_main
from .veritas_check import main as check_main
from .veritas_engine import build_op_return_script
from .veritas_integrity_gate import main as gate_main
from .veritas_iteration_loop import (
    IterationLoopError,
    advance,
    append_step_jsonl,
    sha256_hex,
    verify_chain,
    verify_chain_jsonl,
)
from .veritas_manifest import main as manifest_main


def _cmd_step(args) -> int:
    input_hex = args.input_sha256 or (sha256_hex(args.input_text) if args.input_text is not None else None)
    proc_hex = args.procedure_sha256 or (sha256_hex(args.procedure_text) if args.procedure_text is not None else None)
    out_hex = args.output_sha256 or (sha256_hex(args.output_text) if args.output_text is not None else None)
    if not input_hex or not proc_hex or not out_hex:
        print("FAIL step: input, procedure, and output are required", file=sys.stderr)
        return 2

    privkey = bytes.fromhex(args.privkey_hex) if args.privkey_hex else None
    expected_pub = xonly_pubkey_from_privkey(privkey).hex() if privkey else None
    try:
        if args.chain:
            step = append_step_jsonl(
                args.chain,
                hypothesis=args.hypothesis,
                falsifier=args.falsifier,
                input_sha256=input_hex,
                procedure_sha256=proc_hex,
                output_sha256=out_hex,
                privkey=privkey,
                require_signatures=bool(privkey),
                expected_pubkey=expected_pub,
            )
            print(f"OK step #{step.index} [{step.verifiability}] rolling_hash={step.rolling_hash} -> {args.chain}")
            return 0
        step = advance(
            [],
            hypothesis=args.hypothesis,
            falsifier=args.falsifier,
            input_sha256=input_hex,
            procedure_sha256=proc_hex,
            output_sha256=out_hex,
            privkey=privkey,
        )
        ok = verify_chain([step], require_signatures=bool(privkey))
        print(f"OK step #{step.index} [{step.verifiability}] verified={ok} rolling_hash={step.rolling_hash}")
        return 0 if ok else 1
    except (IterationLoopError, ValueError) as exc:
        print(f"FAIL step: {exc}", file=sys.stderr)
        return 1


def _cmd_verify_chain(args) -> int:
    ok, count, msg = verify_chain_jsonl(
        args.chain,
        require_signatures=args.require_signatures,
        expected_pubkey=args.expected_pubkey,
    )
    print(msg)
    return 0 if ok else 1


def _cmd_manifest(args) -> int:
    argv = [args.directory]
    if args.output:
        argv.extend(["-o", args.output])
    if args.print_root:
        argv.append("--print-root")
    if args.check:
        argv.extend(["--check", args.check])
    for ex in args.exclude or []:
        argv.extend(["--exclude", ex])
    return manifest_main(argv)


def _cmd_bundle(args) -> int:
    privkey = bytes.fromhex(args.privkey_hex) if args.privkey_hex else None
    bundle = build_ai_bundle(
        content_path=args.content,
        ai_claim=args.claim or "",
        sign_privkey=privkey,
    )
    out = write_ai_bundle(bundle, args.out)
    print(f"OK bundle -> {out}")
    return 0


def _cmd_verify(args) -> int:
    argv = [args.bundle]
    if args.content:
        argv.extend(["--content", args.content])
    if args.require_signature:
        argv.append("--require-signature")
    if args.require_envelope_signature:
        argv.append("--require-envelope-signature")
    if args.require_canonical_mass:
        argv.append("--require-canonical-mass")
    return verify_main(argv)


def _cmd_check(args) -> int:
    argv = [args.path]
    if args.legacy_pl_check:
        argv.append("--legacy-pl-check")
    return check_main(argv)


def _cmd_receipt(args) -> int:
    argv = [args.bundle]
    if args.content:
        argv.extend(["--content", args.content])
    if args.output:
        argv.extend(["--output", args.output])
    return receipt_main(argv)


def _cmd_gate(args) -> int:
    argv = ["--bundle", args.bundle, "--content", args.content]
    if args.require_signature:
        argv.append("--require-signature")
    if args.require_envelope_signature:
        argv.append("--require-envelope-signature")
    if args.require_canonical_mass:
        argv.append("--require-canonical-mass")
    return gate_main(argv)


def _cmd_op_return(args) -> int:
    raw = args.payload
    if raw.startswith("0x"):
        payload = bytes.fromhex(raw[2:])
    elif len(raw) % 2 == 0 and all(ch in "0123456789abcdefABCDEF" for ch in raw):
        payload = bytes.fromhex(raw)
    else:
        payload = raw.encode("utf-8")
    try:
        script = build_op_return_script(payload)
    except ValueError as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        return 1
    print(script.hex())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veritas-lite",
        description=(
            f"Veritas Lite v{__version__} — Truth for AI, not AI as truth. "
            f"Fail-closed cryptographic provenance & anti-branching agent flight recorder "
            f"(BIP-86 path {BIP86_RECEIVE_PATH})."
        ),
    )
    parser.add_argument("--version", action="version", version=f"veritas-lite {__version__}")
    sub = parser.add_subparsers(dest="command")

    step = sub.add_parser("step", help="Seal a causal agent step (optionally persist to --chain JSONL)")
    step.add_argument("--chain", help="Append-only JSONL flight recorder file")
    step.add_argument("--hypothesis", required=True)
    step.add_argument("--falsifier", required=True)
    step.add_argument("--input-sha256")
    step.add_argument("--procedure-sha256")
    step.add_argument("--output-sha256")
    step.add_argument("--input-text")
    step.add_argument("--procedure-text")
    step.add_argument("--output-text")
    step.add_argument("--privkey-hex", help="Optional 32-byte hex secret for BIP-340 Schnorr signing")
    step.set_defaults(func=_cmd_step)

    vchain = sub.add_parser("verify-chain", help="Fail-closed audit of an Agent Flight Recorder JSONL chain")
    vchain.add_argument("chain", help="Path to flight recorder JSONL file")
    vchain.add_argument("--require-signatures", action="store_true")
    vchain.add_argument("--expected-pubkey", help="Optional expected 64-hex x-only signer pubkey")
    vchain.set_defaults(func=_cmd_verify_chain)

    man = sub.add_parser("manifest", help="Freeze or verify a directory tree (veritas_manifest_v1)")
    man.add_argument("directory")
    man.add_argument("-o", "--output")
    man.add_argument("--print-root", action="store_true")
    man.add_argument("--check", metavar="MANIFEST")
    man.add_argument("--exclude", action="append", default=[])
    man.set_defaults(func=_cmd_manifest)

    bundle = sub.add_parser("bundle", help="Write veritas_ai_bundle_v1 JSON")
    bundle.add_argument("--content", required=True)
    bundle.add_argument("--out", required=True)
    bundle.add_argument("--claim", default="")
    bundle.add_argument("--privkey-hex", help="Optional 32-byte hex secret for BIP-340 Schnorr signing")
    bundle.set_defaults(func=_cmd_bundle)

    verify = sub.add_parser("verify", help="Fail-closed bundle verification (OK / FAIL)")
    verify.add_argument("bundle")
    verify.add_argument("--content")
    verify.add_argument("--require-signature", action="store_true")
    verify.add_argument("--require-envelope-signature", action="store_true")
    verify.add_argument("--require-canonical-mass", action="store_true")
    verify.set_defaults(func=_cmd_verify)

    check = sub.add_parser("check", help="Offline CHECK-V1 auditor (OK / FAIL)")
    check.add_argument("path")
    check.add_argument("--legacy-pl-check", action="store_true", help="Output legacy zgodne/niezgodne tokens")
    check.set_defaults(func=_cmd_check)

    receipt = sub.add_parser("receipt", help="Generate one-page Markdown Human Receipt")
    receipt.add_argument("bundle")
    receipt.add_argument("--content")
    receipt.add_argument("-o", "--output")
    receipt.set_defaults(func=_cmd_receipt)

    gate = sub.add_parser("gate", help="CI Integrity Gate wrapper")
    gate.add_argument("--bundle", required=True)
    gate.add_argument("--content", required=True)
    gate.add_argument("--require-signature", action="store_true")
    gate.add_argument("--require-envelope-signature", action="store_true")
    gate.add_argument("--require-canonical-mass", action="store_true")
    gate.set_defaults(func=_cmd_gate)

    opreturn = sub.add_parser("op-return", help="Build canonical Bitcoin Mainnet OP_RETURN script (<= 80 B)")
    opreturn.add_argument("payload")
    opreturn.set_defaults(func=_cmd_op_return)

    parser.set_defaults(func=None)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.func is None:
        parser.print_help()
        return 2
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
