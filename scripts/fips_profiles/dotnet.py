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
from typing import Any, Dict, FrozenSet, Tuple

from .base import (
    CryptoAssetRecord,
    EvaluationAPI,
    LanguageProfile,
    ScanContext,
    SignalKind,
    _redact_snippet,
    _strip_c_style_comments,
)


class DotNetProfile(LanguageProfile):
    """Language profile for .NET / C# (`.cs`) source lexical analysis."""

    name: str = "dotnet"
    extensions: Tuple[str, ...] = (".cs",)
    ecosystem: str = "nuget"
    surface: str = "polyglot_source"
    signal_kinds: FrozenSet[str] = frozenset({
        SignalKind.DOTNET_FIPS_DISABLED,
        SignalKind.DOTNET_FIPS_ENABLED,
    })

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

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        kind = sig["kind"]
        path = sig["path"]
        line = sig.get("line", 1)
        snippet = _redact_snippet(sig.get("snippet", ""))
        tag = sig.get("evidence_tag", f"{path}:{line}")

        if kind == SignalKind.DOTNET_FIPS_DISABLED:
            api.add_finding(
                rule_id="fips-cfg:dotnet-fips-disabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13", "CM-6"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_DISABLED",
                severity="HIGH",
                subject={"kind": "config_setting", "name": "dotnet:enforceFIPSPolicy"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title=".NET enforceFIPSPolicy explicitly disabled",
                message=f"Configuration in '{path}' sets enforceFIPSPolicy enabled=\"false\".",
                remediation="Set <enforceFIPSPolicy enabled=\"true\"/> and enable OS FIPS mode.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13"],
            )
        elif kind == SignalKind.DOTNET_FIPS_ENABLED:
            api.record_mode_flag("dotnet_fips_enabled", tag, path=path)
            api.add_finding(
                rule_id="fips-cfg:dotnet-fips-enabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13", "CM-6"],
                determination="PASS",
                determination_detail="CONFORMANT_INDICATOR",
                subject={"kind": "config_setting", "name": "dotnet:enforceFIPSPolicy"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title=".NET enforceFIPSPolicy enabled",
                message=f"Configuration in '{path}' enables enforceFIPSPolicy.",
                snippet=snippet,
                fips_ext={"approved_mode_evidence": [tag]},
            )
        else:
            raise ValueError(f"DotNetProfile does not own signal kind: {kind!r}")
