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
from typing import Sequence, Tuple

from .base import (
    _SECURITY_VAR_RE,
    CryptoAssetRecord,
    LanguageProfile,
    ScanContext,
    SignalKind,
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
