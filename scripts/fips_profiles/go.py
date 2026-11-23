#!/usr/bin/env python3
"""
fips_profiles/go.py - Go Source Lexical, Manifest & Deploy Scanner Profile
==========================================================================

Scans Go (`.go`) source files for standard library `crypto/*`, `golang.org/x/crypto/*`,
TLS configuration, PRNG usage, and `//go:debug fips140=...` directives; inspects
`go.mod` for the Go >= 1.24 minimum version required by the native Go Cryptographic
Module (Active NIST FIPS 140-3 Certificate #5247); and evaluates Dockerfile / YAML
deploy settings (`GODEBUG=fips140=only|on|off`, `GOFIPS140=<ver>`, `GOEXPERIMENT=boringcrypto`,
and `CGO_ENABLED=0` + `GOEXPERIMENT=boringcrypto` conflicts).

Zero External Dependencies: 100% Python 3.9+ Standard Library.
Zero Disk I/O at Import Time.
"""

import re
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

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

_GO_NATIVE_FIPS_ACTIVATE_KINDS: FrozenSet[str] = frozenset({
    SignalKind.GO_FIPS_ENABLED,
    SignalKind.GO_FIPS_PERMISSIVE_ON,
    SignalKind.GO_FIPS140_BUILD_VALIDATED,
    SignalKind.GO_FIPS140_BUILD_UNVALIDATED,
})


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
    """Language profile for Go (`.go`) source, `go.mod`, and deploy/build FIPS analysis."""

    name: str = "go"
    extensions: Tuple[str, ...] = (".go",)
    ecosystem: str = "go"
    surface: str = "polyglot_source"
    manifest_names: Tuple[str, ...] = ("go.mod",)
    signal_kinds: FrozenSet[str] = frozenset({
        SignalKind.GO_FIPS_ENABLED,
        SignalKind.GO_FIPS_PERMISSIVE_ON,
        SignalKind.GO_FIPS_DISABLED,
        SignalKind.GO_BORINGCRYPTO_ENABLED,
        SignalKind.GO_MOD_VERSION_LEGACY,
        SignalKind.GO_FIPS140_BUILD_VALIDATED,
        SignalKind.GO_FIPS140_BUILD_UNVALIDATED,
        SignalKind.GO_BORINGCRYPTO_CGO_DISABLED,
    })

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        text = ctx.read_text(fpath)
        if text is None:
            return
        raw_lines = text.splitlines()
        # Check //go:debug directives before stripping comments
        for idx, rline in enumerate(raw_lines, start=1):
            m_dbg = re.search(r"//go:debug\s+[^\n]*\bfips140=(only|on|off)\b", rline)
            if m_dbg:
                mode_val = m_dbg.group(1)
                if mode_val == "only":
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_FIPS_ENABLED,
                        "path": rel,
                        "line": idx,
                        "snippet": rline.strip(),
                        "detail": "fips140=only",
                    })
                elif mode_val == "on":
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_FIPS_PERMISSIVE_ON,
                        "path": rel,
                        "line": idx,
                        "snippet": rline.strip(),
                        "detail": "fips140=on",
                    })
                else:
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_FIPS_DISABLED,
                        "path": rel,
                        "line": idx,
                        "snippet": rline.strip(),
                        "detail": "fips140=off",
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

    def scan_manifest_file(
        self,
        ctx: ScanContext,
        fpath: Path,
        rel: str,
        fname: str,
    ) -> None:
        if fname.lower() != "go.mod":
            return
        text = ctx.read_text(fpath)
        if text is None:
            return
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("//", 1)[0].strip()
            m_go = re.match(r"^go\s+(\d+)\.(\d+)(?:\.(\d+))?\b", line)
            if m_go:
                major, minor = int(m_go.group(1)), int(m_go.group(2))
                ver_str = m_go.group(0).split(None, 1)[1].strip()
                if (major, minor) < (1, 24):
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_MOD_VERSION_LEGACY,
                        "path": rel,
                        "line": idx,
                        "snippet": raw_line.strip(),
                        "go_version": ver_str,
                        "evidence_tag": f"{rel}:go {ver_str}",
                    })
                break

    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        if file_kind == "dockerfile":
            stage_cgo_disabled: Optional[Tuple[int, str]] = None
            stage_boringcrypto_hits: List[Tuple[int, str]] = []

            def _flush_docker_stage() -> None:
                if stage_cgo_disabled is not None and stage_boringcrypto_hits:
                    b_idx, b_snip = stage_boringcrypto_hits[-1]
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_BORINGCRYPTO_CGO_DISABLED,
                        "path": rel,
                        "line": b_idx,
                        "snippet": b_snip,
                        "cgo_line": stage_cgo_disabled[0],
                    })
                else:
                    for b_idx, b_snip in stage_boringcrypto_hits:
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_BORINGCRYPTO_ENABLED,
                            "path": rel,
                            "line": b_idx,
                            "snippet": b_snip,
                        })

            for idx, line in logical_lines:
                if re.match(r"^FROM\s+", line, re.IGNORECASE):
                    _flush_docker_stage()
                    stage_cgo_disabled = None
                    stage_boringcrypto_hits = []

                m_godebug = re.search(r'GODEBUG\s*=\s*["\']?[^"\']*\bfips140=(only|on|off)\b', line)
                if m_godebug:
                    mode_val = m_godebug.group(1)
                    if mode_val == "only":
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS_ENABLED,
                            "path": rel,
                            "line": idx,
                            "snippet": line,
                        })
                    elif mode_val == "on":
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS_PERMISSIVE_ON,
                            "path": rel,
                            "line": idx,
                            "snippet": line,
                        })
                    else:
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS_DISABLED,
                            "path": rel,
                            "line": idx,
                            "snippet": line,
                        })

                m_gofips = re.search(r'\bGOFIPS140\s*=\s*["\']?([A-Za-z0-9._\-]+)["\']?', line)
                if m_gofips:
                    ver = m_gofips.group(1)
                    ver_lc = ver.lower()
                    if ver_lc == "off":
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS_DISABLED,
                            "path": rel,
                            "line": idx,
                            "snippet": line,
                            "detail": "GOFIPS140=off",
                        })
                    elif ver_lc in ("v1.0.0", "certified"):
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS140_BUILD_VALIDATED,
                            "path": rel,
                            "line": idx,
                            "snippet": line,
                            "gofips140_version": ver,
                        })
                    else:
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS140_BUILD_UNVALIDATED,
                            "path": rel,
                            "line": idx,
                            "snippet": line,
                            "gofips140_version": ver,
                        })

                if re.search(r'\bCGO_ENABLED\s*=\s*["\']?0\b', line):
                    stage_cgo_disabled = (idx, line)
                elif re.search(r'\bCGO_ENABLED\s*=\s*["\']?1\b', line):
                    stage_cgo_disabled = None

                if "GOEXPERIMENT=boringcrypto" in line:
                    stage_boringcrypto_hits.append((idx, line))

            _flush_docker_stage()

        elif file_kind == "yaml":
            doc_cgo_disabled: Optional[Tuple[int, str]] = None
            doc_boringcrypto_hits: List[Tuple[int, str]] = []

            def _flush_yaml_doc() -> None:
                if doc_cgo_disabled is not None and doc_boringcrypto_hits:
                    b_idx, b_snip = doc_boringcrypto_hits[-1]
                    ctx.config_signals.append({
                        "kind": SignalKind.GO_BORINGCRYPTO_CGO_DISABLED,
                        "path": rel,
                        "line": b_idx,
                        "snippet": b_snip,
                        "cgo_line": doc_cgo_disabled[0],
                    })
                else:
                    for b_idx, b_snip in doc_boringcrypto_hits:
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_BORINGCRYPTO_ENABLED,
                            "path": rel,
                            "line": b_idx,
                            "snippet": b_snip,
                        })

            for idx, raw_line in logical_lines:
                line = raw_line.split("#", 1)[0].strip()
                if not line:
                    continue
                if line == "---":
                    _flush_yaml_doc()
                    doc_cgo_disabled = None
                    doc_boringcrypto_hits = []
                    continue

                m_godebug = re.search(r'GODEBUG.*\bfips140=(only|on|off)\b', line)
                if m_godebug:
                    mode_val = m_godebug.group(1)
                    if mode_val == "only":
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS_ENABLED,
                            "path": rel,
                            "line": idx,
                            "snippet": raw_line.strip(),
                        })
                    elif mode_val == "on":
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS_PERMISSIVE_ON,
                            "path": rel,
                            "line": idx,
                            "snippet": raw_line.strip(),
                        })
                    else:
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS_DISABLED,
                            "path": rel,
                            "line": idx,
                            "snippet": raw_line.strip(),
                        })

                m_gofips = re.search(r'\bGOFIPS140\s*[:=]\s*["\']?([A-Za-z0-9._\-]+)["\']?', line)
                if m_gofips:
                    ver = m_gofips.group(1)
                    ver_lc = ver.lower()
                    if ver_lc == "off":
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS_DISABLED,
                            "path": rel,
                            "line": idx,
                            "snippet": raw_line.strip(),
                            "detail": "GOFIPS140=off",
                        })
                    elif ver_lc in ("v1.0.0", "certified"):
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS140_BUILD_VALIDATED,
                            "path": rel,
                            "line": idx,
                            "snippet": raw_line.strip(),
                            "gofips140_version": ver,
                        })
                    else:
                        ctx.config_signals.append({
                            "kind": SignalKind.GO_FIPS140_BUILD_UNVALIDATED,
                            "path": rel,
                            "line": idx,
                            "snippet": raw_line.strip(),
                            "gofips140_version": ver,
                        })

                if re.search(r'\bCGO_ENABLED\s*[:=]\s*["\']?0\b', line):
                    doc_cgo_disabled = (idx, raw_line.strip())
                elif re.search(r'\bCGO_ENABLED\s*[:=]\s*["\']?1\b', line):
                    doc_cgo_disabled = None

                if "GOEXPERIMENT=boringcrypto" in line:
                    doc_boringcrypto_hits.append((idx, raw_line.strip()))

            _flush_yaml_doc()

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        kind = sig["kind"]
        path = sig["path"]
        line = sig.get("line", 1)
        snippet = _redact_snippet(sig.get("snippet", ""))
        tag = sig.get("evidence_tag", f"{path}:{line}")
        certs_db = api.cmvp_catalog.get("certificates", {})

        if kind == SignalKind.GO_FIPS_ENABLED:
            if api.has_any_signal((SignalKind.GO_MOD_VERSION_LEGACY,), path=path):
                # go.mod < 1.24 emits HIGH FAIL (go-mod-below-1-24); suppress
                # contradictory #5247 PASS and mode flag.
                return
            api.record_mode_flag(kind, tag, path=path)
            cert_5247 = certs_db.get("5247", {})
            has_pinned_5247 = api.has_any_signal((SignalKind.GO_FIPS140_BUILD_VALIDATED,), path=path)
            fips_ext: Dict[str, Any] = {"approved_mode_evidence": [tag]}
            if cert_5247:
                fips_ext["cmvp_cert"] = str(cert_5247.get("cert_number", "5247"))
                fips_ext["cert_standard"] = str(cert_5247.get("standard", "FIPS 140-3"))
                fips_ext["cert_status"] = str(cert_5247.get("status", "Active"))
                fips_ext["module_name"] = str(cert_5247.get("module_name", "Go Cryptographic Module"))
            if has_pinned_5247:
                msg = (
                    f"Strict Go FIPS 140-3 mode (fips140=only) configured in '{path}', aligning with "
                    "Active NIST FIPS 140-3 Certificate #5247 (Go Cryptographic Module v1.0.0, Geomys LLC, "
                    "sunset 2031-04-26). Runtime Operational Environment (OE) verification remains required."
                )
            else:
                msg = (
                    f"Strict Go FIPS 140-3 mode (fips140=only) configured in '{path}', targeting "
                    "Active NIST FIPS 140-3 Certificate #5247 (Go Cryptographic Module v1.0.0). "
                    "GOFIPS140=v1.0.0 (or certified) is not statically pinned; verify compiled module "
                    "version and runtime Operational Environment (OE) alignment."
                )
            api.add_finding(
                rule_id="fips-cfg:go-fips-enabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="PASS",
                determination_detail="CONFORMANT_INDICATOR",
                subject={"kind": "config_setting", "name": "go:fips140"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title="Go FIPS 140 cryptographic module strict mode enabled (fips140=only)",
                message=msg,
                snippet=snippet,
                fips_ext=fips_ext,
            )

        elif kind == SignalKind.GO_BORINGCRYPTO_ENABLED:
            api.record_mode_flag(kind, tag, path=path)
            cert_4735 = certs_db.get("4735", {})
            bc_ext: Dict[str, Any] = {"approved_mode_evidence": [tag]}
            if cert_4735:
                bc_ext["cmvp_cert"] = str(cert_4735.get("cert_number", "4735"))
                bc_ext["cert_standard"] = str(cert_4735.get("standard", "FIPS 140-3"))
                bc_ext["cert_status"] = str(cert_4735.get("status", "Active"))
                bc_ext["module_name"] = str(cert_4735.get("module_name", "BoringCrypto"))
            api.add_finding(
                rule_id="fips-cfg:go-fips-enabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="PASS",
                determination_detail="CONFORMANT_INDICATOR",
                subject={"kind": "config_setting", "name": "go:fips140"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title="Go BoringCrypto FIPS build experiment enabled (GOEXPERIMENT=boringcrypto)",
                message=f"Go BoringCrypto FIPS build configuration detected in '{path}' (requires cgo on Linux; verify BoringCrypto #4735 OE alignment).",
                snippet=snippet,
                fips_ext=bc_ext,
            )

        elif kind == SignalKind.GO_FIPS_PERMISSIVE_ON:
            api.add_finding(
                rule_id="fips-cfg:go-fips-permissive-on",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="NEEDS_REVIEW",
                determination_detail="NEEDS_CONTEXT_REVIEW",
                severity="INFO",
                subject={"kind": "config_setting", "name": "go:fips140"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title="Go FIPS 140 permissive mode (fips140=on) allows non-approved algorithms",
                message=(
                    f"Configuration in '{path}' sets fips140=on, which routes supported primitives through "
                    "the Go Cryptographic Module but still permits non-approved algorithms (MD5, ChaCha20, "
                    "RC4, non-approved TLS ciphers) to execute silently."
                ),
                remediation="Switch to strict approved-only enforcement via GODEBUG=fips140=only (or //go:debug fips140=only) with Go >= 1.24 and GOFIPS140=v1.0.0.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13", "NIST CMVP FIPS 140-3 #5247"],
                fips_ext={"approved_mode_evidence": [tag]},
            )

        elif kind == SignalKind.GO_FIPS_DISABLED:
            detail_lbl = str(sig.get("detail") or "fips140=off")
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
                title=f"Go FIPS 140 module explicitly disabled ({detail_lbl})",
                message=f"Configuration in '{path}' disables the Go FIPS 140 module.",
                remediation="Set GODEBUG=fips140=only and GOFIPS140=v1.0.0 (or certified) for Go >= 1.24.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13"],
                fips_ext={"approved_mode_evidence": [tag]},
            )

        elif kind == SignalKind.GO_MOD_VERSION_LEGACY:
            if not api.has_any_signal(_GO_NATIVE_FIPS_ACTIVATE_KINDS, path=path):
                return
            go_ver = str(sig.get("go_version") or "< 1.24")
            api.add_finding(
                rule_id="fips-cfg:go-mod-below-1-24",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_MISSING",
                severity="HIGH",
                subject={"kind": "config_setting", "name": "go:go.mod"},
                location={"kind": "manifest", "path": path, "line_start": line},
                detection={"method": "manifest", "confidence": "HIGH"},
                title=f"Go module version ({go_ver}) is below Go 1.24 required for native FIPS 140-3",
                message=(
                    f"Manifest '{path}' declares 'go {go_ver}', which predates Go 1.24 where the native "
                    "Go Cryptographic Module (FIPS 140-3 cert #5247) was introduced; fips140/GOFIPS140 "
                    "settings in this component will not activate a validated module."
                ),
                remediation="Upgrade the Go toolchain and go.mod directive to Go >= 1.24 with GOFIPS140=v1.0.0 (or certified) and GODEBUG=fips140=only.",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13", "NIST CMVP FIPS 140-3 #5247"],
                fips_ext={"approved_mode_evidence": [tag]},
            )

        elif kind in (SignalKind.GO_FIPS140_BUILD_VALIDATED, SignalKind.GO_FIPS140_BUILD_UNVALIDATED):
            ver = str(sig.get("gofips140_version") or "unknown")
            ver_lc = ver.lower()
            cert_5247 = certs_db.get("5247", {})
            validated_versions = {
                str(v).lower() for v in cert_5247.get("module_versions", ("v1.0.0",))
            }
            is_validated = ver_lc == "certified" or ver_lc in validated_versions

            if is_validated:
                if api.has_any_signal((SignalKind.GO_MOD_VERSION_LEGACY,), path=path):
                    # go.mod < 1.24 emits HIGH FAIL (go-mod-below-1-24); suppress
                    # contradictory #5247 PASS and mode flag.
                    return
                fips_ext = {"approved_mode_evidence": [tag]}
                if cert_5247:
                    fips_ext["cmvp_cert"] = str(cert_5247.get("cert_number", "5247"))
                    fips_ext["cert_standard"] = str(cert_5247.get("standard", "FIPS 140-3"))
                    fips_ext["cert_status"] = str(cert_5247.get("status", "Active"))
                    fips_ext["module_name"] = str(cert_5247.get("module_name", "Go Cryptographic Module"))

                if api.has_any_signal((SignalKind.GO_FIPS_ENABLED,), path=path):
                    api.record_mode_flag(SignalKind.GO_FIPS140_BUILD_VALIDATED, tag, path=path)
                    api.add_finding(
                        rule_id="fips-cfg:go-fips140-build-validated",
                        aoc_str="AOC-12: Lack of FIPS Mode",
                        controls=["SC-13"],
                        determination="PASS",
                        determination_detail="CONFORMANT_INDICATOR",
                        subject={"kind": "config_setting", "name": "go:gofips140"},
                        location={"kind": "file", "path": path, "line_start": line},
                        detection={"method": "config", "confidence": "HIGH"},
                        title=f"Go build pins validated FIPS 140-3 module (GOFIPS140={ver}, CMVP #5247)",
                        message=(
                            f"Build configuration in '{path}' pins GOFIPS140={ver} alongside strict "
                            "fips140=only mode, matching Active NIST FIPS 140-3 Certificate #5247 "
                            "(Go Cryptographic Module v1.0.0). Runtime OE alignment verification remains required."
                        ),
                        snippet=snippet,
                        references=["NIST SP 800-53 Rev. 5 SC-13", "NIST CMVP FIPS 140-3 #5247"],
                        fips_ext=fips_ext,
                    )
                else:
                    api.add_finding(
                        rule_id="fips-cfg:go-fips140-without-only",
                        aoc_str="AOC-12: Lack of FIPS Mode",
                        controls=["SC-13"],
                        determination="NEEDS_REVIEW",
                        determination_detail="NEEDS_CONTEXT_REVIEW",
                        severity="INFO",
                        subject={"kind": "config_setting", "name": "go:gofips140"},
                        location={"kind": "file", "path": path, "line_start": line},
                        detection={"method": "config", "confidence": "HIGH"},
                        title=f"Go build selects GOFIPS140={ver} without strict runtime fips140=only",
                        message=(
                            f"Build configuration in '{path}' sets GOFIPS140={ver} (build-time intent only), "
                            "but strict runtime enforcement (GODEBUG=fips140=only or //go:debug fips140=only) "
                            "was not detected in scope."
                        ),
                        remediation="Pair GOFIPS140=v1.0.0 (or certified) with GODEBUG=fips140=only (or //go:debug fips140=only) to reject non-approved algorithms at runtime.",
                        snippet=snippet,
                        references=["NIST SP 800-53 Rev. 5 SC-13", "NIST CMVP FIPS 140-3 #5247"],
                        fips_ext=fips_ext,
                    )
            else:
                val_list = ", ".join(sorted(validated_versions)) or "v1.0.0"
                api.add_finding(
                    rule_id="fips-cfg:go-fips140-build-unvalidated",
                    aoc_str="AOC-12: Lack of FIPS Mode",
                    controls=["SC-13"],
                    determination="NEEDS_REVIEW",
                    determination_detail="NEEDS_CONTEXT_REVIEW",
                    severity="INFO",
                    subject={"kind": "config_setting", "name": "go:gofips140"},
                    location={"kind": "file", "path": path, "line_start": line},
                    detection={"method": "config", "confidence": "HIGH"},
                    title=f"Go build selects unvalidated/unpinned module snapshot (GOFIPS140={ver})",
                    message=(
                        f"Configuration in '{path}' sets GOFIPS140={ver}, which is not listed among the "
                        f"validated module versions ({val_list}) under Active NIST FIPS 140-3 Certificate #5247."
                    ),
                    remediation="Pin GOFIPS140=v1.0.0 (or GOFIPS140=certified) and enforce GODEBUG=fips140=only.",
                    snippet=snippet,
                    references=["NIST SP 800-53 Rev. 5 SC-13", "NIST CMVP FIPS 140-3 #5247"],
                    fips_ext={"approved_mode_evidence": [tag]},
                )

        elif kind == SignalKind.GO_BORINGCRYPTO_CGO_DISABLED:
            api.add_finding(
                rule_id="fips-cfg:go-boringcrypto-cgo-disabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="FAIL",
                determination_detail="APPROVED_MODE_DISABLED",
                severity="HIGH",
                subject={"kind": "config_setting", "name": "go:boringcrypto-cgo"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": "config", "confidence": "HIGH"},
                title="GOEXPERIMENT=boringcrypto paired with CGO_ENABLED=0 (cgo required)",
                message=(
                    f"Build configuration in '{path}' combines CGO_ENABLED=0 with GOEXPERIMENT=boringcrypto; "
                    "Google BoringCrypto (FIPS 140-3 cert #4735) requires cgo on Linux and cannot link when CGO_ENABLED=0."
                ),
                remediation="Set CGO_ENABLED=1 when building with GOEXPERIMENT=boringcrypto on Linux, or migrate to Go >= 1.24 native FIPS 140-3 (GOFIPS140=v1.0.0 + GODEBUG=fips140=only, cert #5247).",
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13", "NIST CMVP FIPS 140-3 #4735"],
                fips_ext={"approved_mode_evidence": [tag]},
            )

        else:
            raise ValueError(f"GoProfile does not own signal kind: {kind!r}")
