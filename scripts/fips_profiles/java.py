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
from typing import Any, Dict, FrozenSet, Mapping, Sequence, Tuple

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

_JAVA_SET_APPROVED_ONLY_RE = re.compile(
    r'\bCryptoServicesRegistrar\s*\.\s*setApprovedOnlyMode\s*\(\s*true\s*\)'
)
_JAVA_SYSTEM_SET_APPROVED_ONLY_RE = re.compile(
    r'\bSystem\s*\.\s*setProperty\s*\(\s*["\']org\.bouncycastle\.fips\.approved_only["\']\s*,\s*["\']true["\']\s*\)',
    re.IGNORECASE,
)
_JAVA_DEPLOY_APPROVED_ONLY_RE = re.compile(
    r'(?:(?<!\w)-D|\b)org\.bouncycastle\.fips\.approved_only\s*[=:]\s*["\']?true\b',
    re.IGNORECASE,
)


def _bcfips_cert_ext(api: EvaluationAPI, tag: str) -> Dict[str, Any]:
    fips_ext: Dict[str, Any] = {"approved_mode_evidence": [tag]}
    cert_4743 = api.cmvp_catalog.get("certificates", {}).get("4743")
    if isinstance(cert_4743, Mapping):
        fips_ext["cmvp_cert"] = str(cert_4743.get("cert_number", "4743"))
        fips_ext["cert_standard"] = str(cert_4743.get("standard", "FIPS 140-3"))
        fips_ext["cert_status"] = str(cert_4743.get("status", "Active"))
        fips_ext["module_name"] = str(
            cert_4743.get("module_name", "BC-FJA (Bouncy Castle FIPS Java API)")
        )
    return fips_ext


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
        SignalKind.JAVA_APPROVED_ONLY_ENABLED,
        SignalKind.JAVA_FIPS_PROVIDER_NOT_FIRST,
        SignalKind.JAVA_NON_FIPS_BC_COREGISTERED,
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

            if _JAVA_SET_APPROVED_ONLY_RE.search(line) or _JAVA_SYSTEM_SET_APPROVED_ONLY_RE.search(line):
                ctx.config_signals.append({
                    "kind": SignalKind.JAVA_APPROVED_ONLY_ENABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": raw.strip(),
                    "source": "code",
                })
            elif "BouncyCastleFipsProvider" in line:
                ctx.config_signals.append({
                    "kind": SignalKind.JAVA_FIPS_ENABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": raw.strip(),
                    "provider": "BouncyCastleFipsProvider",
                    "provider_type": "bcfips",
                    "source": "code",
                })

        if len(ctx.assets) > start_idx + 1:
            ctx.assets[start_idx:] = sorted(
                ctx.assets[start_idx:],
                key=lambda a: (a.line_start or 0, _java_detector_rank(a.api)),
            )

    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        if file_kind not in ("dockerfile", "yaml"):
            return
        for idx, line in logical_lines:
            check_line = line.split("#", 1)[0] if file_kind == "yaml" else line
            if not check_line.strip():
                continue
            if _JAVA_DEPLOY_APPROVED_ONLY_RE.search(check_line):
                ctx.config_signals.append({
                    "kind": SignalKind.JAVA_APPROVED_ONLY_ENABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": line,
                    "source": file_kind,
                })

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
        elif kind == SignalKind.JAVA_FIPS_PROVIDER_NOT_FIRST:
            top_prov = sig.get("top_provider", "sun.security.provider.Sun")
            top_prio = int(sig.get("top_priority", 1))
            fips_prov = sig.get("fips_provider", sig.get("provider", "BouncyCastleFipsProvider"))
            bcfips_pos = int(sig.get("bcfips_position", 2))
            api.record_mode_flag("java_fips_disabled", tag, path=path)
            if top_prio < bcfips_pos:
                msg = (
                    f"Java security configuration in '{path}' registers FIPS provider '{fips_prov}' at priority "
                    f"{bcfips_pos} (security.provider.{bcfips_pos}), below non-FIPS top provider '{top_prov}' at "
                    f"security.provider.{top_prio}. Default JCA/JCE calls without an explicit provider argument "
                    f"will resolve to the unvalidated provider first."
                )
            else:
                msg = (
                    f"Java security configuration in '{path}' registers FIPS provider '{fips_prov}' at priority "
                    f"{bcfips_pos} (security.provider.{bcfips_pos}) rather than security.provider.1. Higher-priority "
                    f"default JVM providers will precede the FIPS provider."
                )
            api.add_finding(
                rule_id="fips-cfg:java-fips-provider-not-first",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13", "CM-6"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_DISABLED",
                severity="HIGH",
                subject={"kind": "config_setting", "name": f"java.security:security.provider.{bcfips_pos}"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title=f"Java FIPS provider registered at priority {bcfips_pos} instead of security.provider.1",
                message=msg,
                remediation="Move the CMVP-validated FIPS provider (e.g., BouncyCastleFipsProvider 2.0.x or SunPKCS11-NSS-FIPS) to security.provider.1 and enable approved-only mode.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13", "NIST FIPS 140-3"],
                fips_ext={"approved_mode_evidence": [tag]},
            )
        elif kind == SignalKind.JAVA_NON_FIPS_BC_COREGISTERED:
            bc_prov = sig.get("provider", "org.bouncycastle.jce.provider.BouncyCastleProvider")
            bc_prio = int(sig.get("priority", 2))
            fips_prov = sig.get("fips_provider", "BouncyCastleFipsProvider")
            api.record_mode_flag("java_fips_disabled", tag, path=path)
            api.add_finding(
                rule_id="fips-cfg:java-non-fips-bc-coregistered",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13", "CM-6"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_DISABLED",
                severity="HIGH",
                subject={"kind": "config_setting", "name": f"java.security:security.provider.{bc_prio}"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title=f"Standard non-FIPS Bouncy Castle provider co-registered alongside FIPS provider ({bc_prov})",
                message=(
                    f"Java security configuration in '{path}' co-registers standard non-FIPS Bouncy Castle provider "
                    f"'{bc_prov}' at security.provider.{bc_prio} alongside FIPS provider '{fips_prov}'. "
                    f"Co-registering non-FIPS Bouncy Castle ('BC' / bcprov) with BCFIPS violates FIPS module "
                    f"boundary isolation and allows unvalidated algorithms to bypass approved-only enforcement."
                ),
                remediation=(
                    "Remove standard non-FIPS Bouncy Castle (BouncyCastleProvider / bcprov) from java.security "
                    "and application classpaths; register only the validated BouncyCastleFipsProvider "
                    "(bc-fips 2.x, CMVP #4743) at security.provider.1 in approved-only mode."
                ),
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13", "NIST FIPS 140-3", "NIST CMVP #4743"],
                fips_ext={"approved_mode_evidence": [tag]},
            )
        elif kind == SignalKind.JAVA_APPROVED_ONLY_ENABLED:
            if api.has_any_signal(
                (
                    SignalKind.JAVA_NON_FIPS_BC_COREGISTERED,
                    SignalKind.JAVA_FIPS_PROVIDER_NOT_FIRST,
                    SignalKind.JAVA_FIPS_DISABLED,
                ),
                path=path,
            ):
                # Conflicted/non-FIPS provider configuration emits HIGH FAIL;
                # do not emit a contradictory PASS or record java_fips_enabled.
                return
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
                title="Java BC-FIPS approved-only mode enabled",
                message=(
                    f"BC-FJA approved-only mode enforcement detected in '{path}', aligning with Active "
                    f"NIST FIPS 140-3 Certificate #4743 (BC-FJA 2.x). Verify runtime Operational Environment "
                    f"(OE) and JVM security provider precedence."
                ),
                snippet=snippet,
                fips_ext=_bcfips_cert_ext(api, tag),
            )
        elif kind == SignalKind.JAVA_FIPS_ENABLED:
            provider_type = str(sig.get("provider_type") or "bcfips")
            provider = str(sig.get("provider") or "BouncyCastleFipsProvider")
            has_provider_conflict = bool(sig.get("co_registered_non_fips_bc")) or api.has_any_signal(
                (
                    SignalKind.JAVA_NON_FIPS_BC_COREGISTERED,
                    SignalKind.JAVA_FIPS_PROVIDER_NOT_FIRST,
                    SignalKind.JAVA_FIPS_DISABLED,
                ),
                path=path,
            )
            if has_provider_conflict:
                # Conflicted/non-FIPS provider configuration emits HIGH FAIL;
                # do not emit a contradictory PASS or record java_fips_enabled.
                return

            if provider_type == "bcfips":
                has_approved_only = api.has_any_signal(
                    (SignalKind.JAVA_APPROVED_ONLY_ENABLED,),
                    path=path,
                )
                if has_approved_only:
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
                        title="Java FIPS cryptographic provider configuration indicator detected (BC-FIPS approved-only coupled)",
                        message=(
                            f"Bouncy Castle FIPS provider '{provider}' in '{path}' is paired with approved-only "
                            f"mode evidence in scope, aligning with Active NIST FIPS 140-3 Certificate #4743 "
                            f"(BC-FJA 2.x). Verify runtime Operational Environment (OE) alignment."
                        ),
                        snippet=snippet,
                        fips_ext=_bcfips_cert_ext(api, tag),
                    )
                else:
                    # Must-Fix False-PASS #2: uncoupled BCFIPS runs in general non-approved mode
                    api.add_finding(
                        rule_id="fips-cfg:java-bcfips-approved-only-unverified",
                        aoc_str="AOC-12: Lack of FIPS Mode",
                        controls=["SC-13", "CM-6"],
                        determination="NEEDS_REVIEW",
                        determination_detail="NEEDS_CONTEXT_REVIEW",
                        severity="INFO",
                        subject={"kind": "config_setting", "name": "java.security:security.provider.1"},
                        location={"kind": "file", "path": path, "line_start": line},
                        detection={"method": "config", "confidence": "HIGH"},
                        title="Java BouncyCastleFipsProvider detected without static approved-only mode evidence",
                        message=(
                            f"Bouncy Castle FIPS provider '{provider}' is configured in '{path}', but no static "
                            f"approved-only mode enforcement (org.bouncycastle.fips.approved_only=true or "
                            f"CryptoServicesRegistrar.setApprovedOnlyMode(true)) was detected in scope. Under "
                            f"the BC-FJA v2 (NIST CMVP #4743) security policy, BouncyCastleFipsProvider operates "
                            f"in general non-approved mode unless approved-only mode is explicitly enabled."
                        ),
                        remediation=(
                            "Enable BC-FIPS approved-only mode via JVM property "
                            "'-Dorg.bouncycastle.fips.approved_only=true' (Dockerfile/YAML/JVM args) or "
                            "'CryptoServicesRegistrar.setApprovedOnlyMode(true)' at application startup."
                        ),
                        snippet=snippet,
                        references=["NIST SP 800-53 Rev. 5 SC-13", "NIST FIPS 140-3", "NIST CMVP #4743"],
                        fips_ext={"approved_mode_evidence": [tag]},
                    )
            elif provider_type == "sunpkcs11-nss-fips":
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
                    title="Java SunPKCS11-NSS-FIPS cryptographic provider configured at security.provider.1",
                    message=(
                        f"SunPKCS11-NSS-FIPS provider ('{provider}') is registered at security.provider.1 in "
                        f"'{path}'. Runtime caveat: static configuration cannot verify that the underlying NSS "
                        f"database is initialized in FIPS mode (verify with 'modutil -chkfips' on the deployed host)."
                    ),
                    snippet=snippet,
                    fips_ext={"approved_mode_evidence": [tag]},
                )
            else:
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
                    message=(
                        f"FIPS provider '{provider}' configured at security.provider.1 in '{path}'. "
                        f"Verify runtime approved-mode enforcement and Operational Environment (OE) alignment."
                    ),
                    snippet=snippet,
                    fips_ext={"approved_mode_evidence": [tag]},
                )
        else:
            raise ValueError(f"JavaProfile does not own signal kind: {kind!r}")
