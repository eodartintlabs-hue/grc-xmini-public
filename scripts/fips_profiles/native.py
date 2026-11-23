#!/usr/bin/env python3
"""
fips_profiles/native.py - C / C++ Source Lexical Scanner Profile
================================================================

Scans C and C++ (`.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hpp`) source files for
OpenSSL EVP / low-level primitive calls (`EVP_md5`, `EVP_sha*`, `EVP_des*`,
`EVP_rc4`, `EVP_aes_*_ecb`, `EVP_aes_*_gcm`) and OpenSSL FIPS provider /
legacy `FIPS_mode_set` configuration calls.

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
    SignalKind,
    _strip_c_style_comments,
)


class NativeProfile(LanguageProfile):
    """Language profile for C / C++ source lexical analysis."""

    name: str = "native"
    extensions: Tuple[str, ...] = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp")
    ecosystem: str = "system"
    surface: str = "polyglot_source"

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        clean_lines = _strip_c_style_comments(text)
        for idx, line in enumerate(clean_lines, start=1):
            raw = raw_lines[idx - 1]
            if re.search(r'\b(EVP_md5|MD5_Init|MD5)\s*\(', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "md5", "c_cpp", rel, idx, "OpenSSL MD5", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\b(EVP_sha1|SHA1_Init|SHA1)\s*\(', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "sha1", "c_cpp", rel, idx, "OpenSSL SHA1", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bEVP_sha(256|384|512)\s*\(', line):
                m = re.search(r'EVP_sha(256|384|512)', line)
                if m:
                    ctx.assets.append(CryptoAssetRecord("algorithm", f"sha{m.group(1)}", "c_cpp", rel, idx, f"EVP_sha{m.group(1)}", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bEVP_des_ede3', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "3des", "c_cpp", rel, idx, "EVP_des_ede3", "lexical", "HIGH", purpose="encryption", snippet=raw))
            elif re.search(r'\b(EVP_des_|DES_set_key|DES_ecb_encrypt)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "des", "c_cpp", rel, idx, "OpenSSL DES", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'\b(EVP_rc4|RC4_set_key)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "rc4", "c_cpp", rel, idx, "OpenSSL RC4", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'\bEVP_aes_(128|192|256)_ecb\s*\(', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "aes", "c_cpp", rel, idx, "EVP_aes_*_ecb", "lexical", "HIGH", mode="ECB", purpose="encryption", snippet=raw))
            if re.search(r'\bEVP_aes_(128|192|256)_gcm\s*\(', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "aes", "c_cpp", rel, idx, "EVP_aes_*_gcm", "lexical", "HIGH", mode="GCM", purpose="encryption", snippet=raw))
            if re.search(r'OSSL_PROVIDER_load\s*\([^,]+,\s*"fips"\s*\)', line) or re.search(r'EVP_default_properties_enable_fips\s*\([^,]+,\s*1\s*\)', line):
                ctx.config_signals.append({"kind": SignalKind.OPENSSL_FIPS_ENABLED, "path": rel, "line": idx, "snippet": raw.strip()})
            if re.search(r'FIPS_mode_set\s*\(\s*0\s*\)', line) or re.search(r'EVP_default_properties_enable_fips\s*\([^,]+,\s*0\s*\)', line):
                ctx.config_signals.append({"kind": SignalKind.OPENSSL_FIPS_DISABLED, "path": rel, "line": idx, "snippet": raw.strip()})
            elif re.search(r'FIPS_mode_set\s*\(\s*1\s*\)', line):
                ctx.config_signals.append({"kind": SignalKind.OPENSSL_1X_FIPS_API, "path": rel, "line": idx, "snippet": raw.strip()})
