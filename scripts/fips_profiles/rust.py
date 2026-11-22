#!/usr/bin/env python3
"""
fips_profiles/rust.py - Rust Source Lexical Scanner Profile
===========================================================

Scans Rust (`.rs`) source files for RustCrypto crate usage (`md5`, `sha1`,
`sha2`, `chacha20poly1305`, `des`) and TLS certificate verification bypasses
(`danger_accept_invalid_certs`).

Zero External Dependencies: 100% Python 3.9+ Standard Library.
Zero Disk I/O at Import Time.
"""

import re
from pathlib import Path
from typing import Tuple

from .base import (
    CryptoAssetRecord,
    LanguageProfile,
    ScanContext,
    _strip_c_style_comments,
)


class RustProfile(LanguageProfile):
    """Language profile for Rust (`.rs`) source lexical analysis."""

    name: str = "rust"
    extensions: Tuple[str, ...] = (".rs",)
    ecosystem: str = "cargo"
    surface: str = "polyglot_source"

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        clean_lines = _strip_c_style_comments(text)
        for idx, line in enumerate(clean_lines, start=1):
            raw = raw_lines[idx - 1]
            if re.search(r'\bmd5::(Md5|compute)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "md5", "rust", rel, idx, "md5::Md5", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bsha1::Sha1\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "sha1", "rust", rel, idx, "sha1::Sha1", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bsha2::Sha(256|384|512)\b', line):
                m = re.search(r'Sha(256|384|512)', line)
                if m:
                    ctx.assets.append(CryptoAssetRecord("algorithm", f"sha{m.group(1)}", "rust", rel, idx, f"sha2::Sha{m.group(1)}", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bchacha20poly1305::ChaCha20Poly1305\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "chacha20", "rust", rel, idx, "chacha20poly1305", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'\bdes::(Des|TdesEde3)\b', line):
                is_3 = "Tdes" in line
                ctx.assets.append(CryptoAssetRecord("algorithm", "3des" if is_3 else "des", "rust", rel, idx, "des crate", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if "danger_accept_invalid_certs" in line:
                ctx.assets.append(CryptoAssetRecord("protocol", "tls-cert-verification-disabled", "rust", rel, idx, "danger_accept_invalid_certs", "lexical", "HIGH", snippet=raw, extra={"tls_check": "cert_verification_disabled"}))
