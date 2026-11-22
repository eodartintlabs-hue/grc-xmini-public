#!/usr/bin/env python3
"""
fips_profiles/go.py - Go Source Lexical Scanner Profile
=======================================================

Scans Go (`.go`) source files for standard library `crypto/*`, `golang.org/x/crypto/*`,
TLS configuration, PRNG usage, and `//go:debug fips140=...` directives.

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


def _go_detector_rank(api: str) -> int:
    if api == "crypto/md5":
        return 1
    if api == "crypto/sha1":
        return 2
    if api == "crypto/sha256":
        return 3
    if api == "crypto/sha512":
        return 4
    if api in ("crypto/des.NewTripleDESCipher", "crypto/des"):
        return 5
    if api == "math/rand":
        return 99
    return 10


class GoProfile(LanguageProfile):
    """Language profile for Go (`.go`) source lexical analysis."""

    name: str = "go"
    extensions: Tuple[str, ...] = (".go",)
    ecosystem: str = "go"
    surface: str = "polyglot_source"
    signal_kinds: FrozenSet[str] = frozenset({
        SignalKind.GO_FIPS_ENABLED,
        SignalKind.GO_BORINGCRYPTO_ENABLED,
        SignalKind.GO_FIPS_DISABLED,
    })

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        # Check //go:debug directives before stripping comments
        for idx, rline in enumerate(raw_lines, start=1):
            m_dbg = re.search(r"//go:debug\s+fips140=(on|only|off)", rline)
            if m_dbg:
                mode_val = m_dbg.group(1)
                ctx.config_signals.append({
                    "kind": SignalKind.GO_FIPS_ENABLED if mode_val in ("on", "only") else SignalKind.GO_FIPS_DISABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": rline.strip(),
                    "detail": f"fips140={mode_val}",
                })

        clean_lines = _strip_c_style_comments(text)
        start_idx = len(ctx.assets)
        pack = ctx.get_profile_pack("go")
        run_asset_patterns(pack, "go", rel, raw_lines, clean_lines, ctx)

        has_crypto_rand = "crypto/rand" in text
        for idx, line in enumerate(clean_lines, start=1):
            raw = raw_lines[idx - 1]
            # Conditional detectors kept in Python:
            # 1. sha1 with hmac.New context check
            if re.search(r'\bsha1\.(New|Sum)\b|"crypto/sha1"', line):
                purpose = "hmac" if "hmac.New" in line else "hashing"
                ctx.assets.append(
                    CryptoAssetRecord(
                        "algorithm",
                        "hmac-sha1" if purpose == "hmac" else "sha1",
                        "go",
                        rel,
                        idx,
                        "crypto/sha1",
                        "lexical",
                        "HIGH",
                        purpose=purpose,
                        snippet=raw,
                    )
                )
            # 2. des.NewTripleDESCipher vs des.NewCipher / "crypto/des" exclusion
            if re.search(r'\bdes\.NewTripleDESCipher\b', line):
                ctx.assets.append(
                    CryptoAssetRecord(
                        "algorithm",
                        "3des",
                        "go",
                        rel,
                        idx,
                        "crypto/des.NewTripleDESCipher",
                        "lexical",
                        "HIGH",
                        purpose="encryption",
                        snippet=raw,
                    )
                )
            elif re.search(r'\bdes\.NewCipher\b|"crypto/des"', line):
                ctx.assets.append(
                    CryptoAssetRecord(
                        "algorithm",
                        "des",
                        "go",
                        rel,
                        idx,
                        "crypto/des",
                        "lexical",
                        "HIGH",
                        purpose="encryption",
                        snippet=raw,
                    )
                )
            # 3. math/rand with security variable & file-wide crypto/rand guard
            if (
                not has_crypto_rand
                and re.search(r'\brand\.(Int|Intn|Read|Uint64|Uint32)\b', line)
                and _SECURITY_VAR_RE.search(line)
            ):
                ctx.assets.append(
                    CryptoAssetRecord(
                        "algorithm",
                        "unapproved-prng",
                        "go",
                        rel,
                        idx,
                        "math/rand",
                        "lexical",
                        "MEDIUM",
                        purpose="rng",
                        snippet=raw,
                    )
                )

        if len(ctx.assets) > start_idx + 1:
            ctx.assets[start_idx:] = sorted(
                ctx.assets[start_idx:],
                key=lambda a: (a.line_start or 0, _go_detector_rank(a.api)),
            )

    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        if file_kind == "dockerfile":
            for idx, line in logical_lines:
                if re.search(r'GODEBUG\s*=\s*["\']?[^"\']*fips140=(on|only)', line):
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_FIPS_ENABLED,
                        "path": rel,
                        "line": idx,
                        "snippet": line,
                    })
                elif re.search(r'GODEBUG\s*=\s*["\']?[^"\']*fips140=off', line):
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_FIPS_DISABLED,
                        "path": rel,
                        "line": idx,
                        "snippet": line,
                    })
                if "GOEXPERIMENT=boringcrypto" in line:
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_BORINGCRYPTO_ENABLED,
                        "path": rel,
                        "line": idx,
                        "snippet": line,
                    })
        elif file_kind == "yaml":
            for idx, raw_line in logical_lines:
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                if re.search(r'GODEBUG.*fips140=(on|only)', line):
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_FIPS_ENABLED,
                        "path": rel,
                        "line": idx,
                        "snippet": raw_line.strip(),
                    })

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        kind = sig["kind"]
        path = sig["path"]
        line = sig.get("line", 1)
        snippet = _redact_snippet(sig.get("snippet", ""))
        tag = sig.get("evidence_tag", f"{path}:{line}")

        if kind in (SignalKind.GO_FIPS_ENABLED, SignalKind.GO_BORINGCRYPTO_ENABLED):
            api.record_mode_flag(kind, tag, path=path)
            api.add_finding(
                rule_id="fips-cfg:go-fips-enabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="PASS",
                determination_detail="CONFORMANT_INDICATOR",
                subject={"kind": "config_setting", "name": "go:fips140"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title="Go FIPS 140 cryptographic module mode indicator enabled",
                message=f"Go FIPS mode configuration detected in '{path}'.",
                snippet=snippet,
                fips_ext={"approved_mode_evidence": [tag]},
            )
        elif kind == SignalKind.GO_FIPS_DISABLED:
            api.add_finding(
                rule_id="fips-cfg:go-fips-disabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_DISABLED",
                severity="HIGH",
                subject={"kind": "config_setting", "name": "go:fips140"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title="Go FIPS 140 module explicitly disabled (fips140=off)",
                message=f"Configuration in '{path}' disables the Go FIPS 140 module.",
                remediation="Set GODEBUG=fips140=only (or fips140=on) for Go >= 1.24.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13"],
                fips_ext={"approved_mode_evidence": [tag]},
            )
        else:
            raise ValueError(f"GoProfile does not own signal kind: {kind!r}")
