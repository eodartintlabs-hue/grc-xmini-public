#!/usr/bin/env python3
"""
fips_profiles/dotnet.py - .NET / C# Source Lexical Scanner Profile
==================================================================

Scans C# (`.cs`) source files for `System.Security.Cryptography` algorithm
instantiations (`MD5`, `SHA1`, `SHA256`/`384`/`512`, `TripleDES`, `DES`, `RC2`,
`CipherMode.ECB`, `AesGcm`, `RSA.Create`) and TLS certificate validation bypasses.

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


class DotNetProfile(LanguageProfile):
    """Language profile for .NET / C# (`.cs`) source lexical analysis."""

    name: str = "dotnet"
    extensions: Tuple[str, ...] = (".cs",)
    ecosystem: str = "nuget"
    surface: str = "polyglot_source"

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        clean_lines = _strip_c_style_comments(text)
        for idx, line in enumerate(clean_lines, start=1):
            raw = raw_lines[idx - 1]
            if re.search(r'\b(MD5\.Create|new\s+MD5CryptoServiceProvider)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "md5", "csharp", rel, idx, "System.Security.Cryptography.MD5", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\b(SHA1\.Create|new\s+SHA1Managed|new\s+SHA1CryptoServiceProvider)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "sha1", "csharp", rel, idx, "System.Security.Cryptography.SHA1", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\bSHA(256|384|512)\.Create\b', line):
                m = re.search(r'SHA(256|384|512)', line)
                if m:
                    ctx.assets.append(CryptoAssetRecord("algorithm", f"sha{m.group(1)}", "csharp", rel, idx, f"SHA{m.group(1)}.Create", "lexical", "HIGH", purpose="hashing", snippet=raw))
            if re.search(r'\b(TripleDES\.Create|new\s+TripleDESCryptoServiceProvider)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "3des", "csharp", rel, idx, "TripleDES", "lexical", "HIGH", purpose="encryption", snippet=raw))
            elif re.search(r'\b(DES\.Create|new\s+DESCryptoServiceProvider)\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "des", "csharp", rel, idx, "DES", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if re.search(r'\bRC2\.Create\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "rc2", "csharp", rel, idx, "RC2.Create", "lexical", "HIGH", purpose="encryption", snippet=raw))
            if "CipherMode.ECB" in line:
                ctx.assets.append(CryptoAssetRecord("algorithm", "aes", "csharp", rel, idx, "CipherMode.ECB", "lexical", "HIGH", mode="ECB", purpose="encryption", snippet=raw))
            if re.search(r'\bnew\s+AesGcm\b', line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "aes", "csharp", rel, idx, "AesGcm", "lexical", "HIGH", mode="GCM", purpose="encryption", snippet=raw))
            m_rsa = re.search(r'\bRSA\.Create\s*\(\s*(\d{3,4})\s*\)', line)
            if m_rsa:
                ctx.assets.append(CryptoAssetRecord("algorithm", "rsa", "csharp", rel, idx, "RSA.Create", "lexical", "HIGH", key_bits=int(m_rsa.group(1)), purpose="signature", snippet=raw))
            if re.search(r'ServerCertificateCustomValidationCallback\s*=.*=>\s*true\b', line):
                ctx.assets.append(CryptoAssetRecord("protocol", "tls-cert-verification-disabled", "csharp", rel, idx, "ServerCertificateCustomValidationCallback", "lexical", "HIGH", snippet=raw, extra={"tls_check": "cert_verification_disabled"}))
