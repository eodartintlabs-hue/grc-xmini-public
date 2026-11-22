#!/usr/bin/env python3
"""
fips_profiles/java.py - Java / Kotlin Source Lexical Scanner Profile
====================================================================

Scans Java (`.java`) and Kotlin (`.kt`) source files for JCA/JCE cryptographic
APIs (`MessageDigest`, `Cipher`, `Mac`, `KeyPairGenerator`, `ECGenParameterSpec`,
`SSLContext`), Apache Commons `DigestUtils`, `java.util.Random`, and Bouncy Castle
FIPS approved-mode registration calls.

Zero External Dependencies: 100% Python 3.9+ Standard Library.
Zero Disk I/O at Import Time.
"""

import re
from pathlib import Path
from typing import Any, Dict, FrozenSet, Tuple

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


def _java_detector_rank(api: str) -> int:
    if api == "MessageDigest.getInstance":
        return 1
    if api == "DigestUtils.md5":
        return 2
    if api == "DigestUtils.sha1":
        return 3
    if api.startswith("Cipher.getInstance"):
        return 4
    if api == "Mac.getInstance":
        return 5
    if api == "KeyPairGenerator.initialize":
        return 6
    if api == "ECGenParameterSpec":
        return 7
    if api.startswith("SSLContext.getInstance"):
        return 8
    if api == "java.util.Random":
        return 9
    return 10


class JavaProfile(LanguageProfile):
    """Language profile for Java (`.java`) and Kotlin (`.kt`) source lexical analysis."""

    name: str = "java"
    extensions: Tuple[str, ...] = (".java", ".kt")
    ecosystem: str = "maven"
    surface: str = "polyglot_source"
    signal_kinds: FrozenSet[str] = frozenset({
        SignalKind.JAVA_FIPS_DISABLED,
        SignalKind.JAVA_FIPS_ENABLED,
    })

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        clean_lines = _strip_c_style_comments(text)
        start_idx = len(ctx.assets)
        pack = ctx.get_profile_pack("java")
        run_asset_patterns(pack, "java", rel, raw_lines, clean_lines, ctx)

        has_rsa_or_kpg = "RSA" in text or "KeyPairGenerator" in text
        for idx, line in enumerate(clean_lines, start=1):
            raw = raw_lines[idx - 1]
            # MessageDigest.getInstance("...")
            m_md = re.search(r'MessageDigest\.getInstance\s*\(\s*"([^"]+)"', line)
            if m_md:
                alg = m_md.group(1).lower().replace("-", "")
                alg = {"sha3256": "sha3-256", "sha3384": "sha3-384", "sha3512": "sha3-512"}.get(alg, alg)
                ctx.assets.append(CryptoAssetRecord("algorithm", alg, "java", rel, idx, "MessageDigest.getInstance", "lexical", "HIGH", purpose="hashing", snippet=raw))

            # Cipher.getInstance("...")
            m_cip = re.search(r'Cipher\.getInstance\s*\(\s*"([^"]+)"', line)
            if m_cip:
                spec = m_cip.group(1)
                parts = spec.split("/")
                base_alg = parts[0].strip().lower()
                mode = parts[1].strip().upper() if len(parts) >= 2 else ("ECB" if base_alg == "aes" else None)
                alg_map = {"desede": "3des", "tripledes": "3des", "arcfour": "rc4", "chacha20-poly1305": "chacha20"}
                canon_alg = alg_map.get(base_alg, base_alg)
                ctx.assets.append(CryptoAssetRecord("algorithm", canon_alg, "java", rel, idx, f'Cipher.getInstance("{spec}")', "lexical", "HIGH", mode=mode, purpose="encryption", snippet=raw))

            # Mac.getInstance("...")
            m_mac = re.search(r'Mac\.getInstance\s*\(\s*"([^"]+)"', line)
            if m_mac:
                raw_m = m_mac.group(1).lower().replace("-", "")
                if raw_m.startswith("hmac"):
                    mac_alg = f"hmac-{raw_m[4:]}"
                    ctx.assets.append(CryptoAssetRecord("algorithm", mac_alg, "java", rel, idx, "Mac.getInstance", "lexical", "HIGH", purpose="hmac", snippet=raw))

            # KeyPairGenerator + .initialize(bits)
            m_kpg = re.search(r'\.initialize\s*\(\s*(\d{3,4})\b', line)
            if m_kpg and has_rsa_or_kpg:
                ctx.assets.append(CryptoAssetRecord("algorithm", "rsa", "java", rel, idx, "KeyPairGenerator.initialize", "lexical", "MEDIUM", key_bits=int(m_kpg.group(1)), purpose="signature", snippet=raw))

            if re.search(r'\bnew\s+Random\s*\(', line) and _SECURITY_VAR_RE.search(line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "unapproved-prng", "java", rel, idx, "java.util.Random", "lexical", "MEDIUM", purpose="rng", snippet=raw))

            if "CryptoServicesRegistrar.setApprovedOnlyMode(true)" in line or "BouncyCastleFipsProvider" in line:
                ctx.config_signals.append({
                    "kind": SignalKind.JAVA_FIPS_ENABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": raw.strip(),
                })

        if len(ctx.assets) > start_idx + 1:
            ctx.assets[start_idx:] = sorted(
                ctx.assets[start_idx:],
                key=lambda a: (a.line_start or 0, _java_detector_rank(a.api)),
            )

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        kind = sig["kind"]
        path = sig["path"]
        line = sig.get("line", 1)
        snippet = _redact_snippet(sig.get("snippet", ""))
        tag = sig.get("evidence_tag", f"{path}:{line}")

        if kind == SignalKind.JAVA_FIPS_DISABLED:
            prov = sig.get("provider", "sun.security.provider.Sun")
            api.record_mode_flag("java_fips_disabled", tag, path=path)
            api.add_finding(
                rule_id="fips-cfg:java-security-non-fips-provider",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13", "CM-6"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_DISABLED",
                severity="HIGH",
                subject={"kind": "config_setting", "name": "java.security:security.provider.1"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title=f"Java security.provider.1 configured to non-FIPS provider ({prov})",
                message=f"Java security configuration in '{path}' registers unvalidated provider '{prov}' at highest priority without a validated FIPS provider.",
                remediation="Configure a CMVP-validated JCA/JCE provider (e.g., BouncyCastleFipsProvider 2.0.x or SunPKCS11-NSS-FIPS) as security.provider.1 in approved-only mode.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13", "NIST FIPS 140-3"],
                fips_ext={"approved_mode_evidence": [tag]},
            )
        elif kind == SignalKind.JAVA_FIPS_ENABLED:
            api.record_mode_flag("java_fips_enabled", tag, path=path)
            api.add_finding(
                rule_id="fips-cfg:java-security-fips-provider",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13", "CM-6"],
                determination="PASS",
                determination_detail="CONFORMANT_INDICATOR",
                subject={"kind": "config_setting", "name": "java.security:security.provider.1"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title="Java FIPS cryptographic provider configuration indicator detected",
                message=f"FIPS provider or approved-only mode registration found in '{path}'.",
                snippet=snippet,
                fips_ext={"approved_mode_evidence": [tag]},
            )
        else:
            raise ValueError(f"JavaProfile does not own signal kind: {kind!r}")
