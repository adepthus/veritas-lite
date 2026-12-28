# -*- coding: utf-8 -*-
"""Unified headless CLI for `veritas-lite` v1.2.2.

License: Apache-2.0 (see LICENSE and NOTICE).

Subcommands:
  - keygen        : Generate or derive (m/8374') a raw untweaked BIP-340 signing keypair
  - step          : Seal a causal agent step (in-memory or appended to --chain JSONL)
  - verify-chain  : Fail-closed audit of an Agent Flight Recorder JSONL chain
  - manifest      : Freeze or verify a directory tree (veritas_manifest_v1)
  - bundle        : Create a veritas_ai_bundle_v1 provenance bundle
  - verify        : Fail-closed bundle verification (OK / FAIL)
  - check         : Frozen offline CHECK-V1 auditor (OK / FAIL; optional --legacy-pl-check)
  - receipt       : One-page Markdown Human Receipt
  - gate          : CI Integrity Gate wrapper
  - batch         : Batch chain steps, bundles, or digests into a single RFC 6962 Merkle epoch
  - verify-batch  : Fail-closed verification of a veritas_epoch_batch_v1 JSON file
  - op-return     : Build canonical Bitcoin Mainnet OP_RETURN script (<= 80 B data or 37 B VRT1 epoch)
  - stream        : Audit VERITAS-STREAM-V1 streams & detect/verify curator EQUIVOCATION_PROOF
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import stat
import sys
from typing import Optional

from . import __version__
from ._file_lock import fsync_parent_dir, reject_symlink_path
from ._json_strict import strict_json_load_file, strict_json_loads
from .crypto_core import (
    derive_veritas_signing_key,
    generate_signing_keypair,
    xonly_pubkey_from_privkey,
)
from .timestamp_engine import build_epoch_batch, verify_epoch_batch
from .veritas_ai_bundle import build_ai_bundle, write_ai_bundle
from .veritas_ai_receipt import main as receipt_main
from .veritas_ai_verify import main as verify_main
from .veritas_check import main as check_main
from .veritas_engine import build_epoch_op_return_script, build_op_return_script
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


_MAX_CLI_KEY_FILE_BYTES = 4096


def _parse_secret_hex_material(
    raw_text: str,
    *,
    expected_bytes: Optional[int] = None,
    min_bytes: Optional[int] = None,
    max_bytes: Optional[int] = None,
    json_field: str,
    label: str,
) -> bytes:
    text = raw_text.strip()
    if not text:
        raise ValueError(f"{label} is empty")
    if text.startswith("{"):
        doc = strict_json_loads(text, max_bytes=_MAX_CLI_KEY_FILE_BYTES)
        if not isinstance(doc, dict) or not isinstance(doc.get(json_field), str):
            raise ValueError(f"{label} JSON missing string field {json_field!r}")
        text = doc[json_field].strip()
    if text.startswith("0x") or text.startswith("0X"):
        text = text[2:]
    if expected_bytes is not None and len(text) != expected_bytes * 2:
        raise ValueError(f"{label} must be {expected_bytes * 2} hex chars ({expected_bytes} bytes)")
    raw = bytes.fromhex(text)
    if min_bytes is not None and len(raw) < min_bytes:
        raise ValueError(f"{label} must be at least {min_bytes} bytes (got {len(raw)})")
    if max_bytes is not None and len(raw) > max_bytes:
        raise ValueError(f"{label} must be at most {max_bytes} bytes (got {len(raw)})")
    return raw


def _load_cli_secret(
    hex_val: Optional[str],
    file_path: Optional[str],
    env_name: Optional[str],
    *,
    expected_bytes: Optional[int] = None,
    min_bytes: Optional[int] = None,
    max_bytes: Optional[int] = None,
    json_field: str,
    label: str,
) -> Optional[bytes]:
    sources = [s for s in (hex_val is not None, file_path is not None, env_name is not None) if s]
    if not sources:
        return None
    if len(sources) > 1:
        raise ValueError(f"Conflicting {label} sources: pass at most one of --*-hex, --*-file, or --*-env")
    if hex_val is not None:
        print(
            f"WARNING: passing {label} via CLI --*-hex exposes secrets in shell history and process listings; "
            "prefer --*-file (0600 or '-' stdin) or --*-env.",
            file=sys.stderr,
        )
        return _parse_secret_hex_material(
            hex_val,
            expected_bytes=expected_bytes,
            min_bytes=min_bytes,
            max_bytes=max_bytes,
            json_field=json_field,
            label=label,
        )
    if env_name is not None:
        var = env_name.strip()
        if not var:
            raise ValueError(f"{label} env var name cannot be empty")
        val = os.environ.get(var)
        if val is None or not val.strip():
            raise ValueError(f"{label} environment variable {var!r} is unset or empty")
        return _parse_secret_hex_material(
            val,
            expected_bytes=expected_bytes,
            min_bytes=min_bytes,
            max_bytes=max_bytes,
            json_field=json_field,
            label=label,
        )
    assert file_path is not None
    if file_path == "-":
        raw_text = sys.stdin.read(_MAX_CLI_KEY_FILE_BYTES + 1)
        if len(raw_text.encode("utf-8")) > _MAX_CLI_KEY_FILE_BYTES:
            raise ValueError(f"{label} stdin exceeds {_MAX_CLI_KEY_FILE_BYTES} bytes")
        return _parse_secret_hex_material(
            raw_text,
            expected_bytes=expected_bytes,
            min_bytes=min_bytes,
            max_bytes=max_bytes,
            json_field=json_field,
            label=label,
        )
    safe_path = reject_symlink_path(file_path)
    st = os.stat(safe_path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} file must be a regular file: {safe_path!r}")
    if os.name != "nt" and (st.st_mode & 0o077) != 0:
        raise ValueError(f"{label} file permissions too open ({oct(st.st_mode & 0o777)}); expected 0600")
    if st.st_size > _MAX_CLI_KEY_FILE_BYTES:
        raise ValueError(f"{label} file exceeds {_MAX_CLI_KEY_FILE_BYTES} bytes")
    with open(safe_path, "r", encoding="utf-8") as handle:
        raw_text = handle.read(_MAX_CLI_KEY_FILE_BYTES + 1)
    return _parse_secret_hex_material(
        raw_text,
        expected_bytes=expected_bytes,
        min_bytes=min_bytes,
        max_bytes=max_bytes,
        json_field=json_field,
        label=label,
    )


def _cmd_step(args) -> int:
    input_hex = args.input_sha256 or (sha256_hex(args.input_text) if args.input_text is not None else None)
    proc_hex = args.procedure_sha256 or (sha256_hex(args.procedure_text) if args.procedure_text is not None else None)
    out_hex = args.output_sha256 or (sha256_hex(args.output_text) if args.output_text is not None else None)
    if not input_hex or not proc_hex or not out_hex:
        print("FAIL step: input, procedure, and output are required", file=sys.stderr)
        return 2

    try:
        privkey = _load_cli_secret(
            args.privkey_hex,
            getattr(args, "privkey_file", None),
            getattr(args, "privkey_env", None),
            expected_bytes=32,
            json_field="privkey_hex",
            label="privkey",
        )
        expected_pub = xonly_pubkey_from_privkey(privkey).hex() if privkey else None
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
    except (IterationLoopError, OSError, ValueError, TypeError) as exc:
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
    if getattr(args, "allow_symlinks", False):
        argv.append("--allow-symlinks")
    if getattr(args, "strict_tree", False):
        argv.append("--strict-tree")
    return manifest_main(argv)


def _cmd_bundle(args) -> int:
    try:
        privkey = _load_cli_secret(
            args.privkey_hex,
            getattr(args, "privkey_file", None),
            getattr(args, "privkey_env", None),
            expected_bytes=32,
            json_field="privkey_hex",
            label="privkey",
        )
        pqc_privkey = _load_cli_secret(
            getattr(args, "pqc_privkey_hex", None),
            getattr(args, "pqc_privkey_file", None),
            getattr(args, "pqc_privkey_env", None),
            expected_bytes=64,
            json_field="pqc_privkey_hex",
            label="pqc_privkey",
        )
        if pqc_privkey is not None and privkey is None:
            print(
                "FAIL bundle: PQC signing requires a BIP-340 private key (--privkey-file/--privkey-env/--privkey-hex) for hybrid veritas/bundle-sig/v2",
                file=sys.stderr,
            )
            return 1
        bundle = build_ai_bundle(
            content_path=args.content,
            ai_claim=args.claim or "",
            sign_privkey=privkey,
            sign_pqc_privkey=pqc_privkey,
        )
        out = write_ai_bundle(bundle, args.out)
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"FAIL bundle: {exc}", file=sys.stderr)
        return 1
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
    if getattr(args, "require_pqc", False):
        argv.append("--require-pqc")
    if getattr(args, "expected_pubkey", None) is not None:
        argv.extend(["--expected-pubkey", args.expected_pubkey])
    if getattr(args, "expected_pqc_pubkey", None) is not None:
        argv.extend(["--expected-pqc-pubkey", args.expected_pqc_pubkey])
    for pk in getattr(args, "expected_verifier_pubkey", None) or ():
        argv.extend(["--expected-verifier-pubkey", pk])
    for pqc_pk in getattr(args, "expected_verifier_pqc_pubkey", None) or ():
        argv.extend(["--expected-verifier-pqc-pubkey", pqc_pk])
    return verify_main(argv)


def _cmd_check(args) -> int:
    argv = [args.path]
    if args.legacy_pl_check:
        argv.append("--legacy-pl-check")
    if getattr(args, "require_pqc", False):
        argv.append("--require-pqc")
    if getattr(args, "expected_pubkey", None) is not None:
        argv.extend(["--expected-pubkey", args.expected_pubkey])
    if getattr(args, "expected_pqc_pubkey", None) is not None:
        argv.extend(["--expected-pqc-pubkey", args.expected_pqc_pubkey])
    for pk in getattr(args, "expected_verifier_pubkey", None) or ():
        argv.extend(["--expected-verifier-pubkey", pk])
    for pqc_pk in getattr(args, "expected_verifier_pqc_pubkey", None) or ():
        argv.extend(["--expected-verifier-pqc-pubkey", pqc_pk])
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
    if getattr(args, "require_pqc", False):
        argv.append("--require-pqc")
    if getattr(args, "expected_pubkey", None) is not None:
        argv.extend(["--expected-pubkey", args.expected_pubkey])
    if getattr(args, "expected_pqc_pubkey", None) is not None:
        argv.extend(["--expected-pqc-pubkey", args.expected_pqc_pubkey])
    for pk in getattr(args, "expected_verifier_pubkey", None) or ():
        argv.extend(["--expected-verifier-pubkey", pk])
    for pqc_pk in getattr(args, "expected_verifier_pqc_pubkey", None) or ():
        argv.extend(["--expected-verifier-pqc-pubkey", pqc_pk])
    return gate_main(argv)


def _cmd_op_return(args) -> int:
    if args.epoch_root is not None and args.payload is not None:
        print("FAIL op-return: supply either positional payload OR --epoch-root, not both", file=sys.stderr)
        return 2
    if args.epoch_root is None and args.payload is None:
        print("FAIL op-return: positional payload or --epoch-root <64hex> is required", file=sys.stderr)
        return 2

    if args.epoch_root is not None:
        if getattr(args, "hex", False) or getattr(args, "utf8", False):
            print("FAIL op-return: --hex/--utf8 cannot be combined with --epoch-root", file=sys.stderr)
            return 2
        try:
            script = build_epoch_op_return_script(args.epoch_root, dual_combiner=bool(args.dual_combiner))
        except (ValueError, TypeError) as exc:
            print(f"FAIL {exc}", file=sys.stderr)
            return 1
        print(script.hex())
        return 0

    if args.dual_combiner:
        print("FAIL op-return: --dual-combiner requires --epoch-root", file=sys.stderr)
        return 2

    raw = args.payload
    try:
        if getattr(args, "hex", False):
            hex_text = raw[2:] if raw.startswith("0x") else raw
            payload = bytes.fromhex(hex_text)
        elif getattr(args, "utf8", False):
            payload = raw.encode("utf-8")
        elif raw.startswith("0x"):
            payload = bytes.fromhex(raw[2:])
        elif len(raw) % 2 == 0 and all(ch in "0123456789abcdefABCDEF" for ch in raw):
            print(
                "NOTE op-return: ambiguous hex-like payload interpreted as hex bytes; "
                "pass --hex or --utf8 explicitly (required in v2.0).",
                file=sys.stderr,
            )
            payload = bytes.fromhex(raw)
        else:
            payload = raw.encode("utf-8")
        script = build_op_return_script(payload)
    except (ValueError, TypeError) as exc:
        print(f"FAIL op-return: {exc}", file=sys.stderr)
        return 1
    print(script.hex())
    return 0


def _cmd_keygen(args) -> int:
    try:
        seed_bytes = _load_cli_secret(
            args.derive_from_seed_hex,
            getattr(args, "derive_from_seed_file", None),
            getattr(args, "derive_from_seed_env", None),
            min_bytes=16,
            max_bytes=64,
            json_field="seed_hex",
            label="seed",
        )
        if seed_bytes is not None:
            key_doc = derive_veritas_signing_key(
                seed_bytes,
                account=args.account,
                role=args.role,
                index=args.index,
                include_secret=True,
            )
        else:
            key_doc = generate_signing_keypair()
        if getattr(args, "pqc", False):
            from .pqc_core import generate_pqc_keypair

            pqc_doc = generate_pqc_keypair()
            key_doc["pqc_alg"] = pqc_doc["pqc_alg"]
            key_doc["pqc_pubkey"] = pqc_doc["pqc_pubkey"]
            key_doc["pqc_privkey_hex"] = pqc_doc["pqc_privkey_hex"]
    except (OSError, ValueError, TypeError, RuntimeError) as exc:
        print(f"FAIL keygen: {exc}", file=sys.stderr)
        return 1

    if args.out:
        try:
            reject_symlink_path(args.out)
        except OSError as exc:
            print(f"FAIL keygen: {exc}", file=sys.stderr)
            return 1
        out_abs = os.path.abspath(args.out)
        parent = os.path.dirname(out_abs)
        tmp_path: Optional[str] = None
        try:
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp_path = os.path.join(
                parent or ".", f".{os.path.basename(out_abs)}.{secrets.token_hex(8)}.tmp"
            )
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            fd = os.open(tmp_path, flags, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(key_doc, handle, ensure_ascii=False, indent=2, allow_nan=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
            os.replace(tmp_path, out_abs)
            fsync_parent_dir(out_abs)
        except OSError as exc:
            if tmp_path:
                try:
                    if os.path.exists(tmp_path):
                        os.unlink(tmp_path)
                except OSError:
                    pass
            print(f"FAIL keygen: {exc}", file=sys.stderr)
            return 1
        except Exception:
            if tmp_path:
                try:
                    if os.path.exists(tmp_path):
                        os.unlink(tmp_path)
                except OSError:
                    pass
            raise
        public_view = {
            k: v for k, v in key_doc.items() if k not in ("privkey_hex", "pqc_privkey_hex")
        }
        public_view["out"] = args.out
        if args.json:
            print(json.dumps(public_view, ensure_ascii=False, indent=2, allow_nan=False))
        else:
            path_part = f" path={key_doc['path']}" if "path" in key_doc else ""
            pqc_part = f" pqc_pubkey={key_doc['pqc_pubkey']}" if "pqc_pubkey" in key_doc else ""
            print(
                f"OK keygen -> {args.out} pubkey_xonly={key_doc['pubkey_xonly']} "
                f"key_type={key_doc['key_type']}{path_part}{pqc_part}"
            )
        return 0

    if args.json:
        print(json.dumps(key_doc, ensure_ascii=False, indent=2, allow_nan=False))
    else:
        if "path" in key_doc:
            print(f"path={key_doc['path']}")
        print(f"key_type={key_doc['key_type']}")
        print(f"pubkey_xonly={key_doc['pubkey_xonly']}")
        print(f"privkey_hex={key_doc['privkey_hex']}")
        if "pqc_pubkey" in key_doc:
            print(f"pqc_alg={key_doc['pqc_alg']}")
            print(f"pqc_pubkey={key_doc['pqc_pubkey']}")
            print(f"pqc_privkey_hex={key_doc['pqc_privkey_hex']}")
    return 0


def _cmd_batch(args) -> int:
    try:
        batch_doc = build_epoch_batch(
            chain_path=args.chain,
            bundle_paths=args.bundle or (),
            leaf_digests=args.digest or (),
            epoch_label=args.label or "",
            require_signatures=args.require_signatures,
            require_envelope_signature=args.require_envelope_signature,
            require_canonical_mass=args.require_canonical_mass,
            require_pqc=args.require_pqc,
        )
    except (ValueError, TypeError, OSError, json.JSONDecodeError) as exc:
        print(f"FAIL batch: {exc}", file=sys.stderr)
        return 1

    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            json.dump(batch_doc, handle, ensure_ascii=False, indent=2, allow_nan=False)
            handle.write("\n")
        print(
            f"OK batch leaf_count={batch_doc['leaf_count']} "
            f"merkle_root={batch_doc['merkle_root_sha256']} -> {args.out}"
        )
    else:
        print(json.dumps(batch_doc, ensure_ascii=False, indent=2, allow_nan=False))
    return 0


def _cmd_verify_batch(args) -> int:
    try:
        batch_doc = strict_json_load_file(args.batch_json)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"FAIL verify-batch: cannot load batch JSON: {exc}", file=sys.stderr)
        return 1

    ok, errs = verify_epoch_batch(batch_doc, expected_leaf_sha256=args.leaf)
    if ok:
        print(
            f"OK epoch_batch leaf_count={batch_doc['leaf_count']} "
            f"merkle_root={batch_doc['merkle_root_sha256']}"
        )
        return 0
    print("FAIL epoch_batch")
    for err in errs:
        print(" -", err)
    return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veritas-lite",
        description=(
            f"Veritas Lite v{__version__} — Truth for AI, not AI as truth. "
            "Fail-closed cryptographic provenance & anti-branching agent flight recorder "
            "(raw BIP-340 Schnorr + SHA-256 provenance)."
        ),
    )
    parser.add_argument("--version", action="version", version=f"veritas-lite {__version__}")
    sub = parser.add_subparsers(dest="command")

    keygen = sub.add_parser(
        "keygen",
        help="Generate or derive (m/8374') a raw untweaked BIP-340 Schnorr signing keypair",
    )
    keygen.add_argument("--out", help="Write keypair JSON to file (chmod 0600; omits secret from stdout)")
    keygen.add_argument("--derive-from-seed-hex", help="Derive m/8374'/0'/<account>'/<role>/<index> from BIP-39 seed hex (deprecated: prefer --derive-from-seed-file/--derive-from-seed-env)")
    keygen.add_argument("--derive-from-seed-file", help="Path to 0600 seed file (raw hex or JSON {'seed_hex': ...}), or '-' for stdin")
    keygen.add_argument("--derive-from-seed-env", help="Environment variable name holding BIP-39 hex seed")
    keygen.add_argument("--account", type=int, default=0, help="Account index for m/8374' derivation (default: 0)")
    keygen.add_argument("--role", type=int, default=0, help="Role (0=author, 1=verifier, 2=challenger; default: 0)")
    keygen.add_argument("--index", type=int, default=0, help="Address/key index for m/8374' derivation (default: 0)")
    keygen.add_argument("--pqc", action="store_true", help="Also generate optional FIPS 205 SLH-DSA-SHA2-128s keys (requires [pqc])")
    keygen.add_argument("--json", action="store_true", help="Output JSON to stdout (omits privkey_hex/pqc_privkey_hex when --out is set)")
    keygen.set_defaults(func=_cmd_keygen)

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
    step.add_argument("--privkey-hex", help="Optional 32-byte hex secret for BIP-340 signing (deprecated: prefer --privkey-file/--privkey-env)")
    step.add_argument("--privkey-file", help="Path to 0600 keygen JSON or 64-hex key file, or '-' for stdin")
    step.add_argument("--privkey-env", help="Environment variable name holding 64-hex BIP-340 secret")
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
    man.add_argument("--allow-symlinks", action="store_true", help="Skip symlinks instead of failing closed")
    man.add_argument("--strict-tree", action="store_true", help="Also fail closed on .pyc/.pyo files and __pycache__ dirs")
    man.set_defaults(func=_cmd_manifest)

    bundle = sub.add_parser("bundle", help="Write veritas_ai_bundle_v1 JSON")
    bundle.add_argument("--content", required=True)
    bundle.add_argument("--out", required=True)
    bundle.add_argument("--claim", default="")
    bundle.add_argument("--privkey-hex", help="Optional 32-byte hex secret for BIP-340 signing (deprecated: prefer --privkey-file/--privkey-env)")
    bundle.add_argument("--privkey-file", help="Path to 0600 keygen JSON or 64-hex BIP-340 key file, or '-' for stdin")
    bundle.add_argument("--privkey-env", help="Environment variable name holding 64-hex BIP-340 secret")
    bundle.add_argument("--pqc-privkey-hex", help="Optional 64-byte hex SLH-DSA-SHA2-128s secret (deprecated: prefer --pqc-privkey-file/--pqc-privkey-env)")
    bundle.add_argument("--pqc-privkey-file", help="Path to 0600 keygen JSON or 128-hex SLH-DSA-SHA2-128s key file, or '-' for stdin")
    bundle.add_argument("--pqc-privkey-env", help="Environment variable name holding 128-hex SLH-DSA-SHA2-128s secret")
    bundle.set_defaults(func=_cmd_bundle)

    verify = sub.add_parser("verify", help="Fail-closed bundle verification (OK / FAIL)")
    verify.add_argument("bundle")
    verify.add_argument("--content")
    verify.add_argument("--require-signature", action="store_true")
    verify.add_argument("--require-envelope-signature", action="store_true")
    verify.add_argument("--require-canonical-mass", action="store_true")
    verify.add_argument("--require-pqc", action="store_true")
    verify.add_argument("--expected-pubkey", default=None, help="Pin publisher BIP-340 x-only pubkey (64 hex chars)")
    verify.add_argument("--expected-pqc-pubkey", default=None, help="Pin publisher SLH-DSA-SHA2-128s pubkey (64 lowercase hex chars)")
    verify.add_argument("--expected-verifier-pubkey", action="append", default=None, help="Pin allowlisted external verifier/challenger BIP-340 x-only pubkey (64 lowercase hex; repeatable/comma-separated)")
    verify.add_argument("--expected-verifier-pqc-pubkey", action="append", default=None, help="Pin allowlisted external verifier/challenger SLH-DSA-SHA2-128s pubkey (64 lowercase hex; repeatable/comma-separated)")
    verify.set_defaults(func=_cmd_verify)

    check = sub.add_parser("check", help="Offline CHECK-V1 auditor (OK / FAIL)")
    check.add_argument("path")
    check.add_argument("--legacy-pl-check", action="store_true", help="Output legacy zgodne/niezgodne tokens")
    check.add_argument("--require-pqc", action="store_true", help="Require hybrid veritas/bundle-sig/v2")
    check.add_argument("--expected-pubkey", default=None, help="Pin publisher BIP-340 x-only pubkey (64 hex chars)")
    check.add_argument("--expected-pqc-pubkey", default=None, help="Pin publisher SLH-DSA-SHA2-128s pubkey (64 lowercase hex chars)")
    check.add_argument("--expected-verifier-pubkey", action="append", default=None, help="Pin allowlisted external verifier/challenger BIP-340 x-only pubkey (64 lowercase hex; repeatable/comma-separated)")
    check.add_argument("--expected-verifier-pqc-pubkey", action="append", default=None, help="Pin allowlisted external verifier/challenger SLH-DSA-SHA2-128s pubkey (64 lowercase hex; repeatable/comma-separated)")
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
    gate.add_argument("--require-pqc", action="store_true")
    gate.add_argument("--expected-pubkey", default=None, help="Pin publisher BIP-340 x-only pubkey (64 hex chars)")
    gate.add_argument("--expected-pqc-pubkey", default=None, help="Pin publisher SLH-DSA-SHA2-128s pubkey (64 lowercase hex chars)")
    gate.add_argument("--expected-verifier-pubkey", action="append", default=None, help="Pin allowlisted external verifier/challenger BIP-340 x-only pubkey (64 lowercase hex; repeatable/comma-separated)")
    gate.add_argument("--expected-verifier-pqc-pubkey", action="append", default=None, help="Pin allowlisted external verifier/challenger SLH-DSA-SHA2-128s pubkey (64 lowercase hex; repeatable/comma-separated)")
    gate.set_defaults(func=_cmd_gate)

    batch = sub.add_parser("batch", help="Batch chain steps, bundles, or digests into a single RFC 6962 Merkle epoch")
    batch.add_argument("--chain", help="Flight-recorder JSONL chain to verify and batch")
    batch.add_argument("--bundle", action="append", default=[], help="Signed/verified veritas_ai_bundle_v1 JSON (repeatable)")
    batch.add_argument("--digest", action="append", default=[], help="Raw 64-hex SHA-256 leaf digest (repeatable)")
    batch.add_argument("--label", default="", help="Optional epoch label")
    batch.add_argument("--require-signatures", action="store_true", help="Require BIP-340 signatures on batched chain steps and bundles")
    batch.add_argument("--require-envelope-signature", action="store_true", help="Require veritas/bundle-sig/v1 envelope signatures on batched bundles")
    batch.add_argument("--require-canonical-mass", action="store_true", help="Require canonical epistemic_mass recomputation on batched bundles")
    batch.add_argument("--require-pqc", action="store_true", help="Require hybrid veritas/bundle-sig/v2 PQC attestations on batched bundles")
    batch.add_argument("-o", "--out", help="Write veritas_epoch_batch_v1 JSON to file")
    batch.set_defaults(func=_cmd_batch)

    vbatch = sub.add_parser("verify-batch", help="Fail-closed verification of a veritas_epoch_batch_v1 JSON file")
    vbatch.add_argument("batch_json", help="Path to veritas_epoch_batch_v1 JSON")
    vbatch.add_argument("--leaf", help="Optional 64-hex leaf SHA-256 required to be included in the batch")
    vbatch.set_defaults(func=_cmd_verify_batch)

    opreturn = sub.add_parser("op-return", help="Build canonical Bitcoin Mainnet OP_RETURN script (<= 80 B or 37 B VRT1)")
    opreturn.add_argument("payload", nargs="?", default=None, help="Raw UTF-8 or hex payload (mutually exclusive with --epoch-root)")
    op_enc = opreturn.add_mutually_exclusive_group()
    op_enc.add_argument("--hex", action="store_true", help="Force interpreting positional payload as hexadecimal bytes")
    op_enc.add_argument("--utf8", action="store_true", help="Force interpreting positional payload as UTF-8 text")
    opreturn.add_argument("--epoch-root", default=None, help="32-byte (64-hex) epoch Merkle root for 37 B VRT1 OP_RETURN")
    opreturn.add_argument("--dual-combiner", action="store_true", help="Set VRT1 flag 0x02 (SHA-256 + BLAKE2b dual combiner)")
    opreturn.set_defaults(func=_cmd_op_return)

    stream = sub.add_parser("stream", help="Audit VERITAS-STREAM-V1 logs and detect/verify EQUIVOCATION_PROOF")
    stream.add_argument("stream_args", nargs=argparse.REMAINDER, help="Arguments forwarded to veritas-stream")
    stream.set_defaults(func=_cmd_stream)

    parser.set_defaults(func=None)
    return parser


def _cmd_stream(args) -> int:
    from .stream import main as stream_main

    return stream_main(list(args.stream_args or []))


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.func is None:
        parser.print_help()
        return 2
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
