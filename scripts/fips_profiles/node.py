#!/usr/bin/env python3
"""
fips_profiles/node.py - JavaScript / TypeScript Source Lexical Scanner Profile
==============================================================================

Scans JavaScript and TypeScript (`.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`) source
files for Node.js `crypto` module calls (`createHash`, `createHmac`,
`createCipher`, `createCipheriv`, `setFips`), `CryptoJS` primitives, TLS
verification bypasses, and `Math.random()` usage in security contexts.

Zero External Dependencies: 100% Python 3.9+ Standard Library.
Zero Disk I/O at Import Time.
"""

import re
from pathlib import Path
from typing import Any, Dict, FrozenSet, Sequence, Tuple

from .base import (
    _SECURITY_VAR_RE,
    CryptoAssetRecord,
    EvaluationAPI,
    LanguageProfile,
    ScanContext,
    SignalKind,
    _redact_snippet,
    _strip_c_style_comments,
    run_asset_patterns,
)


def _node_detector_rank(api: str) -> int:
    if api == "crypto.createHash":
        return 1
    if api == "crypto.createHmac":
        return 2
    if api == "crypto.createCipher":
        return 3
    if api == "crypto.createCipheriv":
        return 4
    if api.startswith("CryptoJS."):
        return 5
    if api == "rejectUnauthorized: false":
        return 6
    if api == "Math.random":
        return 7
    return 10


class NodeProfile(LanguageProfile):
    """Language profile for Node.js / JavaScript / TypeScript source lexical analysis."""

    name: str = "node"
    extensions: Tuple[str, ...] = (".js", ".mjs", ".cjs", ".ts", ".tsx")
    ecosystem: str = "npm"
    surface: str = "polyglot_source"
    signal_kinds: FrozenSet[str] = frozenset({
        SignalKind.NODE_FIPS_ENABLED,
        SignalKind.NODE_FIPS_DISABLED,
    })

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        clean_lines = _strip_c_style_comments(text)
        start_idx = len(ctx.assets)
        pack = ctx.get_profile_pack("node")
        run_asset_patterns(pack, "javascript", rel, raw_lines, clean_lines, ctx)

        for idx, line in enumerate(clean_lines, start=1):
            raw = raw_lines[idx - 1]
            m_hash = re.search(r"""createHash\s*\(\s*['"]([^'"]+)['"]""", line)
            if m_hash:
                alg = m_hash.group(1).lower().replace("-", "")
                alg = {"sha3256": "sha3-256", "sha3384": "sha3-384", "sha3512": "sha3-512"}.get(alg, alg)
                ctx.assets.append(CryptoAssetRecord("algorithm", alg, "javascript", rel, idx, "crypto.createHash", "lexical", "HIGH", purpose="hashing", snippet=raw))

            m_hmac = re.search(r"""createHmac\s*\(\s*['"]([^'"]+)['"]""", line)
            if m_hmac:
                h_alg = m_hmac.group(1).lower().replace("-", "")
                ctx.assets.append(CryptoAssetRecord("algorithm", f"hmac-{h_alg}", "javascript", rel, idx, "crypto.createHmac", "lexical", "HIGH", purpose="hmac", snippet=raw))

            m_civ = re.search(r"""createCipheriv\s*\(\s*['"]([^'"]+)['"]""", line)
            if m_civ:
                spec = m_civ.group(1).lower()
                if "ecb" in spec:
                    ctx.assets.append(CryptoAssetRecord("algorithm", "aes", "javascript", rel, idx, "crypto.createCipheriv", "lexical", "HIGH", mode="ECB", purpose="encryption", snippet=raw))
                elif spec.startswith(("des-ede", "des3")):
                    ctx.assets.append(CryptoAssetRecord("algorithm", "3des", "javascript", rel, idx, "crypto.createCipheriv", "lexical", "HIGH", purpose="encryption", snippet=raw))
                elif spec.startswith("des"):
                    ctx.assets.append(CryptoAssetRecord("algorithm", "des", "javascript", rel, idx, "crypto.createCipheriv", "lexical", "HIGH", purpose="encryption", snippet=raw))
                elif "rc4" in spec:
                    ctx.assets.append(CryptoAssetRecord("algorithm", "rc4", "javascript", rel, idx, "crypto.createCipheriv", "lexical", "HIGH", purpose="encryption", snippet=raw))
                elif spec.startswith("bf"):
                    ctx.assets.append(CryptoAssetRecord("algorithm", "blowfish", "javascript", rel, idx, "crypto.createCipheriv", "lexical", "HIGH", purpose="encryption", snippet=raw))
                elif "chacha20" in spec:
                    ctx.assets.append(CryptoAssetRecord("algorithm", "chacha20", "javascript", rel, idx, "crypto.createCipheriv", "lexical", "HIGH", purpose="encryption", snippet=raw))
                elif spec.startswith("aes") and "gcm" in spec:
                    ctx.assets.append(CryptoAssetRecord("algorithm", "aes", "javascript", rel, idx, "crypto.createCipheriv", "lexical", "HIGH", mode="GCM", purpose="encryption", snippet=raw))

            m_set_fips = re.search(r'\bcrypto\.setFips\s*\(\s*(true|false|1|0)\s*\)', line)
            if m_set_fips:
                enabled = m_set_fips.group(1) in ("true", "1")
                ctx.config_signals.append({
                    "kind": SignalKind.NODE_FIPS_ENABLED if enabled else SignalKind.NODE_FIPS_DISABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": raw.strip(),
                })

            if "Math.random()" in line and _SECURITY_VAR_RE.search(line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "unapproved-prng", "javascript", rel, idx, "Math.random", "lexical", "MEDIUM", purpose="rng", snippet=raw))

        if len(ctx.assets) > start_idx + 1:
            ctx.assets[start_idx:] = sorted(
                ctx.assets[start_idx:],
                key=lambda a: (a.line_start or 0, _node_detector_rank(a.api)),
            )

    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        if file_kind != "dockerfile":
            return
        for idx, line in logical_lines:
            if "--enable-fips" in line or "--force-fips" in line:
                ctx.config_signals.append({
                    "kind": SignalKind.NODE_FIPS_ENABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": line,
                })

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        kind = sig["kind"]
        path = sig["path"]
        line = sig.get("line", 1)
        snippet = _redact_snippet(sig.get("snippet", ""))
        tag = sig.get("evidence_tag", f"{path}:{line}")

        if kind == SignalKind.NODE_FIPS_ENABLED:
            api.record_mode_flag("node_fips_enabled", tag, path=path)
            api.add_finding(
                rule_id="fips-cfg:node-fips-enabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="PASS",
                determination_detail="CONFORMANT_INDICATOR",
                subject={"kind": "config_setting", "name": "node:fips"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title="Node.js FIPS mode flag enabled",
                message=f"Node.js FIPS configuration detected in '{path}'.",
                snippet=snippet,
                fips_ext={"approved_mode_evidence": [tag]},
            )
        elif kind == SignalKind.NODE_FIPS_DISABLED:
            api.add_finding(
                rule_id="fips-cfg:node-fips-disabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_DISABLED",
                severity="HIGH",
                subject={"kind": "config_setting", "name": "node:fips"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "lexical", "confidence": "HIGH"},
                title="Node.js FIPS mode explicitly disabled",
                message=f"crypto.setFips(false/0) disables OpenSSL FIPS mode in '{path}'.",
                remediation="Start Node.js with --force-fips against a validated OpenSSL 3 FIPS provider.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13"],
            )
        else:
            raise ValueError(f"NodeProfile does not own signal kind: {kind!r}")
