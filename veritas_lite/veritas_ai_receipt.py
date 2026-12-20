# -*- coding: utf-8 -*-
"""Human Receipt — one-page Markdown audit receipt from a `veritas_ai_bundle_v1`.

License: Apache-2.0 (see LICENSE and NOTICE).

Integrity and provenance wording only. Not a regulatory compliance certificate
and not a judgment of semantic truth.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from ._json_strict import strict_json_load_file
from .veritas_engine import UNVERIFIED_CONTENT_NOTICE


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _fmt(v: Any) -> str:
    if v is None or v == "":
        return "—(not present)"
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, indent=2, allow_nan=False)
    return str(v)


def _pick(d: Dict[str, Any], *keys: str) -> Dict[str, Any]:
    return {k: d[k] for k in keys if k in d and d[k] not in (None, "")}


def build_receipt_markdown(
    bundle: Dict[str, Any],
    *,
    bundle_path: str,
    content_path: Optional[str] = None,
    content_sha256_live: Optional[str] = None,
) -> str:
    seal = bundle.get("seal") if isinstance(bundle.get("seal"), dict) else {}
    identity = bundle.get("identity") if isinstance(bundle.get("identity"), dict) else {}
    l1 = bundle.get("l1") if isinstance(bundle.get("l1"), dict) else {}
    l2 = bundle.get("l2") if isinstance(bundle.get("l2"), dict) else {}

    seal_id = seal.get("seal_id") or seal.get("id") or ""
    content_name = bundle.get("content_name") or (Path(content_path).name if content_path else "")
    claimed = str(bundle.get("content_sha256") or "")

    match_line = "—(content not checked this run)"
    if content_path and content_sha256_live is not None:
        if content_sha256_live.lower() == claimed.lower() and claimed:
            match_line = "MATCH — live SHA-256 of content equals bundle content_sha256"
        else:
            match_line = "MISMATCH — live content hash differs from bundle (audit trail FAIL)"

    id_fields = _pick(
        identity,
        "name",
        "release",
        "release_id",
        "pubkey_xonly",
        "key_type",
        "taproot_xonly",
        "org",
        "publisher",
    )
    if not id_fields and identity:
        id_fields = {k: v for k, v in identity.items() if v not in (None, "")}
    id_block = "\n".join(f"- **{k}:** `{_fmt(v)}`" for k, v in id_fields.items()) or "- _(no identity fields)_"

    claim = (bundle.get("ai_claim") or "").strip()
    claim_block = f"> {claim}" if claim else "> _(no declared claim text in bundle)_"

    re_verify = f'veritas-lite verify "{bundle_path}"'
    if content_path:
        re_verify += f' --content "{content_path}"'
        gate = f'veritas-lite gate --bundle "{bundle_path}" --content "{content_path}"'
    else:
        gate = f'veritas-lite gate --bundle "{bundle_path}" --content "<path-to-content>"'

    em = bundle.get("epistemic_mass") if isinstance(bundle.get("epistemic_mass"), dict) else {}
    irrev = em.get("m_irreversibility") if isinstance(em.get("m_irreversibility"), dict) else {}
    verif = em.get("m_verifiability") if isinstance(em.get("m_verifiability"), dict) else {}
    mass_score = irrev.get("score")
    mass_state = str(verif.get("state") or "")
    mass_notice = str(verif.get("notice") or "")
    if mass_state == "UNVERIFIED" and UNVERIFIED_CONTENT_NOTICE not in mass_notice:
        mass_notice = UNVERIFIED_CONTENT_NOTICE if not mass_notice else f"{mass_notice} {UNVERIFIED_CONTENT_NOTICE}"

    lines: List[str] = [
        "# Veritas Human Receipt",
        "",
        "**What this is:** a one-page **integrity and provenance** receipt for a human auditor.",
        "**What this is not:** a regulatory compliance certificate (e.g. EU AI Act), and not a judgment of semantic truth.",
        "",
        "---",
        "",
        "## Artifact",
        f"- **Bundle file:** `{bundle_path}`",
        f"- **Schema:** `{_fmt(bundle.get('schema'))}`",
        f"- **Created:** `{_fmt(bundle.get('created_at'))}`",
        f"- **Content name:** `{_fmt(content_name)}`",
        "",
        "## Cryptographic Digests",
        f"- **content_sha256:** `{_fmt(claimed)}`",
        f"- **content_blake2b:** `{_fmt(bundle.get('content_blake2b'))}`",
    ]
    if content_path:
        lines.extend([
            f"- **Content checked:** `{content_path}`",
            f"- **Live SHA-256:** `{content_sha256_live}`",
            f"- **Integrity status:** {match_line}",
        ])
    else:
        lines.append("- **Content checked:** _(not supplied — receipt records bundle digest only)_")

    lines.extend([
        "",
        "## Seal & Anchoring",
        f"- **seal_id:** `{_fmt(seal_id)}`",
        f"- **l1 (Bitcoin Mainnet anchor):** `{_fmt(l1) if l1 else '—(none)'}`",
        f"- **l2 (OpenTimestamps / RFC 3161):** `{_fmt(l2) if l2 else '—(none)'}`",
        "",
        "## Signer / Identity Fields",
        id_block,
        "",
        "## Declared Claim (not evaluated for semantic truth)",
        claim_block,
        "",
        "## Orthogonal Epistemic Mass `M_E = (M_irreversibility, M_verifiability)`",
        f"- **m_irreversibility.score:** `{_fmt(mass_score)}` _(revision-cost index only)_",
        f"- **m_verifiability.state:** `{_fmt(mass_state)}`",
        f"- **m_verifiability.notice:** `{_fmt(mass_notice)}`",
        "",
        "## Independent Re-Verification",
        "",
        "```bash",
        re_verify,
        gate,
        "```",
        "",
        "Expected outcome: `OK` (exit code `0`) iff content bytes and bundle invariants match.",
        "",
        "---",
        "",
        "_Generated by `veritas-lite` (Apache-2.0). Audit surface: hash | provenance | seal | fail-closed OK/FAIL._",
        "",
    ])
    return "\n".join(lines)


def write_receipt(
    bundle: Dict[str, Any],
    out_path: str,
    *,
    bundle_path: str = "",
    content_path: Optional[str] = None,
    content_sha256_live: Optional[str] = None,
) -> str:
    """Build and write a one-page Markdown Human Receipt to ``out_path``."""
    md = build_receipt_markdown(
        bundle,
        bundle_path=bundle_path or str(out_path),
        content_path=content_path,
        content_sha256_live=content_sha256_live,
    )
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(md, encoding="utf-8")
    return str(out)


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        description="Build a one-page Markdown audit receipt from a veritas_ai_bundle_v1 JSON."
    )
    p.add_argument("bundle", help="Path to veritas_ai_bundle_v1 JSON")
    p.add_argument("--content", help="Optional content file to hash-check", default=None)
    p.add_argument("-o", "--output", help="Write receipt Markdown here (default: stdout)")
    args = p.parse_args(argv)

    bpath = Path(args.bundle)
    if not bpath.is_file():
        print(f"FAIL receipt: bundle not found: {bpath}", file=sys.stderr)
        return 2
    try:
        bundle = strict_json_load_file(bpath)
    except Exception as exc:
        print(f"FAIL receipt: cannot parse JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(bundle, dict):
        print("FAIL receipt: bundle is not a JSON object", file=sys.stderr)
        return 2

    live = None
    cpath = args.content
    if cpath:
        cp = Path(cpath)
        if not cp.is_file():
            print(f"FAIL receipt: content not found: {cp}", file=sys.stderr)
            return 2
        live = _sha256_file(cp)

    md = build_receipt_markdown(
        bundle, bundle_path=str(bpath), content_path=cpath, content_sha256_live=live
    )
    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
        print(f"OK receipt -> {out}")
    else:
        sys.stdout.write(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
