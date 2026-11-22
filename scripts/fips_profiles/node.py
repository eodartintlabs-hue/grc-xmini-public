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

import json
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

_NODE_FORCE_FIPS_RE = re.compile(r'(?<![A-Za-z0-9_-])--force-fips(?![A-Za-z0-9_-])')
_NODE_ENABLE_FIPS_RE = re.compile(r'(?<![A-Za-z0-9_-])--enable-fips(?![A-Za-z0-9_-])')
_OPENSSL_CONF_ASSIGN_RE = re.compile(r'\bOPENSSL_CONF\s*[=:]\s*["\']?([^\s"\',;]+)["\']?')
_OPENSSL_CONF_ENV_SPACE_RE = re.compile(
    r'^ENV\s+OPENSSL_CONF\s+["\']?([^\s"\',;]+)["\']?',
    re.IGNORECASE,
)
_YAML_OPENSSL_CONF_NAME_RE = re.compile(r'^-?\s*name\s*:\s*["\']?OPENSSL_CONF["\']?\s*$')
_YAML_VALUE_RE = re.compile(r'^value\s*:\s*["\']?([^\s"\']+)["\']?')


def _find_json_script_line(raw_lines: Sequence[str], script_name: str, flag_str: str) -> Tuple[int, str]:
    quoted_key = json.dumps(script_name)
    for idx, raw in enumerate(raw_lines, start=1):
        if quoted_key in raw and flag_str in raw:
            return idx, raw.strip()
    in_scripts = False
    for idx, raw in enumerate(raw_lines, start=1):
        if '"scripts"' in raw:
            in_scripts = True
        if in_scripts and flag_str in raw:
            return idx, raw.strip()
    for idx, raw in enumerate(raw_lines, start=1):
        if flag_str in raw:
            return idx, raw.strip()
    return 1, f'{quoted_key}: {flag_str}'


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
    manifest_names: Tuple[str, ...] = ("package.json",)
    signal_kinds: FrozenSet[str] = frozenset({
        SignalKind.NODE_FIPS_ENABLED,
        SignalKind.NODE_FIPS_MUTABLE_ENABLED,
        SignalKind.NODE_FIPS_DISABLED,
        SignalKind.NODE_OPENSSL_CONF,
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
                    "kind": SignalKind.NODE_FIPS_MUTABLE_ENABLED if enabled else SignalKind.NODE_FIPS_DISABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": raw.strip(),
                    "source": "code",
                })

            if "Math.random()" in line and _SECURITY_VAR_RE.search(line):
                ctx.assets.append(CryptoAssetRecord("algorithm", "unapproved-prng", "javascript", rel, idx, "Math.random", "lexical", "MEDIUM", purpose="rng", snippet=raw))

        if len(ctx.assets) > start_idx + 1:
            ctx.assets[start_idx:] = sorted(
                ctx.assets[start_idx:],
                key=lambda a: (a.line_start or 0, _node_detector_rank(a.api)),
            )

    def scan_manifest_file(
        self,
        ctx: ScanContext,
        fpath: Path,
        rel: str,
        fname: str,
    ) -> None:
        if fname.lower() != "package.json":
            return
        text = ctx.read_text(fpath)
        if text is None:
            return
        try:
            data = json.loads(text)
        except (ValueError, TypeError):
            return
        if not isinstance(data, dict):
            return
        scripts = data.get("scripts")
        if not isinstance(scripts, dict):
            return
        raw_lines = text.splitlines()
        for script_name, script_cmd in scripts.items():
            if not isinstance(script_name, str) or not isinstance(script_cmd, str):
                continue
            if _NODE_FORCE_FIPS_RE.search(script_cmd):
                ln, snip = _find_json_script_line(raw_lines, script_name, "--force-fips")
                ctx.config_signals.append({
                    "kind": SignalKind.NODE_FIPS_ENABLED,
                    "path": rel,
                    "line": ln,
                    "snippet": snip,
                    "source": "package.json",
                    "script_name": script_name,
                })
            elif _NODE_ENABLE_FIPS_RE.search(script_cmd):
                ln, snip = _find_json_script_line(raw_lines, script_name, "--enable-fips")
                ctx.config_signals.append({
                    "kind": SignalKind.NODE_FIPS_MUTABLE_ENABLED,
                    "path": rel,
                    "line": ln,
                    "snippet": snip,
                    "source": "package.json",
                    "script_name": script_name,
                })

    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        if file_kind not in ("dockerfile", "yaml"):
            return
        pending_yaml_openssl_conf = False
        for idx, line in logical_lines:
            check_line = line.split("#", 1)[0].strip() if file_kind == "yaml" else line.strip()
            if not check_line:
                continue

            if file_kind == "yaml":
                if check_line == "---":
                    pending_yaml_openssl_conf = False
                    continue
                if _YAML_OPENSSL_CONF_NAME_RE.match(check_line):
                    pending_yaml_openssl_conf = True
                    continue
                if pending_yaml_openssl_conf:
                    m_val = _YAML_VALUE_RE.match(check_line)
                    if m_val:
                        conf_val = m_val.group(1).strip()
                        if conf_val:
                            ctx.config_signals.append({
                                "kind": SignalKind.NODE_OPENSSL_CONF,
                                "path": rel,
                                "line": idx,
                                "snippet": line,
                                "openssl_conf": conf_val,
                                "source": file_kind,
                            })
                        pending_yaml_openssl_conf = False
                        continue
                    if check_line.startswith("-") or re.match(r'^name\s*:', check_line):
                        pending_yaml_openssl_conf = False

            if _NODE_FORCE_FIPS_RE.search(check_line):
                ctx.config_signals.append({
                    "kind": SignalKind.NODE_FIPS_ENABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": line,
                    "source": file_kind,
                })
            elif _NODE_ENABLE_FIPS_RE.search(check_line):
                ctx.config_signals.append({
                    "kind": SignalKind.NODE_FIPS_MUTABLE_ENABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": line,
                    "source": file_kind,
                })

            m_oc = _OPENSSL_CONF_ASSIGN_RE.search(check_line)
            if not m_oc and file_kind == "dockerfile":
                m_oc = _OPENSSL_CONF_ENV_SPACE_RE.match(check_line)
            if m_oc:
                conf_val = m_oc.group(1).strip()
                if conf_val:
                    ctx.config_signals.append({
                        "kind": SignalKind.NODE_OPENSSL_CONF,
                        "path": rel,
                        "line": idx,
                        "snippet": line,
                        "openssl_conf": conf_val,
                        "source": file_kind,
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
                title="Node.js immutable FIPS mode flag enabled (--force-fips)",
                message=(
                    f"Node.js --force-fips enforcement configured in '{path}'. Runtime caveat: upstream "
                    f"Node.js statically links a non-FIPS OpenSSL build unless backed by a shared-OpenSSL "
                    f"OS package (e.g., RHEL/UBI 9 Node RPM) with an active OpenSSL FIPS provider; verify "
                    f"dynamic linkage and FIPS self-tests at runtime."
                ),
                snippet=snippet,
                fips_ext={"approved_mode_evidence": [tag]},
            )
        elif kind == SignalKind.NODE_FIPS_MUTABLE_ENABLED:
            # Must-Fix False-PASS #3: --enable-fips / crypto.setFips(true/1) can be downgraded at runtime
            det_method = "lexical" if sig.get("source") == "code" else "config"
            api.add_finding(
                rule_id="fips-cfg:node-fips-mutable-enabled",
                aoc_str="AOC-12: Lack of FIPS Mode",
                controls=["SC-13"],
                determination="NEEDS_REVIEW",
                determination_detail="NEEDS_CONTEXT_REVIEW",
                severity="INFO",
                subject={"kind": "config_setting", "name": "node:fips"},
                location={"kind": "file", "path": path, "line_start": line},
                detection={"method": det_method, "confidence": "HIGH"},
                title="Node.js mutable FIPS mode enabled (--enable-fips or crypto.setFips(true))",
                message=(
                    f"Mutable Node.js FIPS activation detected in '{path}'. Both --enable-fips and runtime "
                    f"crypto.setFips(true/1) allow application or dependency code to disable FIPS mode at "
                    f"runtime via crypto.setFips(false), and upstream Node.js statically links a non-FIPS "
                    f"OpenSSL build unless backed by a shared-OpenSSL OS package."
                ),
                remediation=(
                    "Start Node.js with --force-fips (via CLI entrypoint or NODE_OPTIONS=--force-fips) "
                    "against a shared-OpenSSL OS package with an active OpenSSL 3 FIPS provider, and avoid "
                    "relying on mutable --enable-fips or runtime crypto.setFips(true)."
                ),
                snippet=snippet,
                references=["NIST SP 800-53 Rev. 5 SC-13", "NIST FIPS 140-3"],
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
        elif kind == SignalKind.NODE_OPENSSL_CONF:
            conf_path = str(sig.get("openssl_conf") or "").strip()
            if api.has_any_signal((SignalKind.OPENSSL_FIPS_DISABLED,), path=path):
                api.add_finding(
                    rule_id="fips-cfg:node-openssl-conf-non-fips",
                    aoc_str="AOC-12: Lack of FIPS Mode",
                    controls=["SC-13"],
                    determination="FAIL",
                    determination_detail="APPROVED_MODE_DISABLED",
                    severity="HIGH",
                    subject={"kind": "config_setting", "name": "node:OPENSSL_CONF"},
                    location={"kind": "file", "path": path, "line_start": line},
                    detection={"method": "config", "confidence": "HIGH"},
                    title="OPENSSL_CONF points to non-FIPS OpenSSL configuration",
                    message=(
                        f"OPENSSL_CONF='{conf_path}' configured in '{path}', but inspected OpenSSL "
                        f"configuration in scope disables or omits active [fips_sect] activation."
                    ),
                    remediation=(
                        "Configure OPENSSL_CONF to reference an OpenSSL 3 configuration file with "
                        "[fips_sect] activate = 1 and default_properties = fips=yes, paired with a "
                        "shared-OpenSSL OS Node.js package and --force-fips."
                    ),
                    snippet=snippet,
                    references=["NIST SP 800-53 Rev. 5 SC-13", "NIST FIPS 140-3"],
                    fips_ext={"approved_mode_evidence": [tag]},
                )
            elif api.has_any_signal((SignalKind.OPENSSL_FIPS_ENABLED,), path=path):
                api.add_finding(
                    rule_id="fips-cfg:node-openssl-conf-fips",
                    aoc_str="AOC-12: Lack of FIPS Mode",
                    controls=["SC-13"],
                    determination="PASS",
                    determination_detail="CONFORMANT_INDICATOR",
                    subject={"kind": "config_setting", "name": "node:OPENSSL_CONF"},
                    location={"kind": "file", "path": path, "line_start": line},
                    detection={"method": "config", "confidence": "HIGH"},
                    title="OPENSSL_CONF correlated with active OpenSSL FIPS configuration",
                    message=(
                        f"OPENSSL_CONF='{conf_path}' in '{path}' correlates with an inspected OpenSSL "
                        f"configuration in scope activating [fips_sect]. Runtime caveat: upstream Node.js "
                        f"statically links a non-FIPS OpenSSL build unless backed by a shared-OpenSSL OS "
                        f"package; verify dynamic linkage and FIPS self-tests at runtime."
                    ),
                    snippet=snippet,
                    fips_ext={"approved_mode_evidence": [tag]},
                )
            else:
                api.add_finding(
                    rule_id="fips-cfg:node-openssl-conf-unverified",
                    aoc_str="AOC-12: Lack of FIPS Mode",
                    controls=["SC-13"],
                    determination="NEEDS_REVIEW",
                    determination_detail="NEEDS_CONTEXT_REVIEW",
                    severity="INFO",
                    subject={"kind": "config_setting", "name": "node:OPENSSL_CONF"},
                    location={"kind": "file", "path": path, "line_start": line},
                    detection={"method": "config", "confidence": "HIGH"},
                    title="OPENSSL_CONF set without statically verified FIPS openssl.cnf in scope",
                    message=(
                        f"OPENSSL_CONF='{conf_path}' is configured in '{path}', but no inspected "
                        f"openssl.cnf in scope proves [fips_sect] activate = 1. Verify the target OpenSSL "
                        f"configuration file and shared-OpenSSL Node.js runtime linkage on the deployed host."
                    ),
                    remediation=(
                        "Audit the referenced openssl.cnf file to confirm [fips_sect] activate = 1 and "
                        "default_properties = fips=yes, and verify runtime linkage against a shared-OpenSSL "
                        "OS Node.js build."
                    ),
                    snippet=snippet,
                    references=["NIST SP 800-53 Rev. 5 SC-13", "NIST FIPS 140-3"],
                    fips_ext={"approved_mode_evidence": [tag]},
                )
        else:
            raise ValueError(f"NodeProfile does not own signal kind: {kind!r}")
