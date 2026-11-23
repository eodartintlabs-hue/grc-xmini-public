#!/usr/bin/env python3
"""
fips_workspace.py - Workspace Walker, File Dispatcher & Platform Config Scanners
================================================================================

Provides `WorkspaceCryptoScanner`, responsible for deterministic workspace
traversal, single-pass file dispatch across host/OS configurations, container/IaC
templates, manifests, and registered `fips_profiles` language profiles.

Design Invariants:
  - 100% Python 3.9+ Standard Library only; zero third-party dependencies.
  - Zero disk I/O at import time.
  - Acyclic imports: imports `{fips_profiles, crypto_lib_scan, grc_common}` and
    never imports `fips_discovery`.
"""

import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Set, Tuple

try:
    from crypto_lib_scan import SKIP_DIRS, DependencyExtractor
    from fips_profiles import (
        PROFILES,
        dispatch_deploy_file,
        dispatch_manifest_file,
        profile_for_file,
    )
    from fips_profiles.base import (
        MAX_TEXT_READ_BYTES,
        CryptoAssetRecord,
        LoadedProfilePack,
        ScanContext,
        SignalKind,
    )
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from crypto_lib_scan import SKIP_DIRS, DependencyExtractor
    from fips_profiles import (
        PROFILES,
        dispatch_deploy_file,
        dispatch_manifest_file,
        profile_for_file,
    )
    from fips_profiles.base import (
        MAX_TEXT_READ_BYTES,
        CryptoAssetRecord,
        LoadedProfilePack,
        ScanContext,
        SignalKind,
    )

PROVENANCE_FILENAMES = frozenset({"bundle_provenance.json", "ami_provenance.json", "fips_provenance.json"})


# ==============================================================================
# CONFIG & INFRASTRUCTURE WORKSPACE SCANNER
# ==============================================================================

class WorkspaceCryptoScanner:
    """Scans source and infrastructure/configuration files across all target ecosystems."""

    def __init__(
        self,
        workspace_root: Path,
        profile_packs: Optional[Mapping[str, LoadedProfilePack]] = None,
    ):
        self.workspace_root = Path(workspace_root).resolve()
        self.assets: List[CryptoAssetRecord] = []
        self.config_signals: List[Dict[str, Any]] = []
        self.ecosystems_seen: Set[str] = set()
        self.surface_counts: Dict[str, int] = {
            "python": 0,
            "polyglot_source": 0,
            "manifests": 0,
            "deploy_iac": 0,
            "os_config": 0,
        }
        self.profile_file_counts: Dict[str, int] = {p.name: 0 for p in PROFILES}
        self.workspace_files_total: int = 0
        self._scan_ctx = ScanContext(
            self.workspace_root,
            assets=self.assets,
            config_signals=self.config_signals,
            read_text_fn=self._read_text,
            profile_packs=profile_packs,
        )

    def scan(self) -> None:
        for root, dirs, files in os.walk(self.workspace_root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            r_path = Path(root)
            for fname in sorted(files):
                if fname in PROVENANCE_FILENAMES:
                    continue
                fpath = r_path / fname
                if fpath.is_symlink():
                    continue
                self.workspace_files_total += 1
                rel = str(fpath.relative_to(self.workspace_root)).replace("\\", "/")
                self._dispatch_file(fpath, rel, fname)

    def _dispatch_file(self, fpath: Path, rel: str, fname: str) -> None:
        flc = fname.lower()
        rel_lc = rel.lower()
        is_manifest = (
            DependencyExtractor.resolve_parser(fname) is not None
            or fname.startswith("libcrypto.")
            or fname.startswith("libssl.")
            or fname == "openssl"
        )
        if is_manifest:
            self.surface_counts["manifests"] += 1
            dispatch_manifest_file(self._scan_ctx, fpath, rel, fname)
        elif flc == "pip.conf":
            self.surface_counts["os_config"] += 1
            dispatch_manifest_file(self._scan_ctx, fpath, rel, fname)
            return

        # Config / Host / IaC checks first
        if rel_lc.endswith("etc/default/grub") or flc == "grub":
            if not is_manifest:
                self.surface_counts["os_config"] += 1
            self._scan_grub(fpath, rel)
            return
        if rel_lc.endswith("etc/crypto-policies/config"):
            if not is_manifest:
                self.surface_counts["os_config"] += 1
            self._scan_crypto_policy(fpath, rel)
            return
        if flc.endswith(".cnf") or ("openssl" in flc and flc.endswith(".conf")):
            if not is_manifest:
                self.surface_counts["os_config"] += 1
            self._scan_openssl_cnf(fpath, rel)
            return
        if flc == "java.security" or flc.endswith(".security"):
            if not is_manifest:
                self.surface_counts["os_config"] += 1
            self._scan_java_security(fpath, rel)
            return
        if flc == "dockerfile" or flc.startswith("dockerfile.") or flc == "containerfile":
            if not is_manifest:
                self.surface_counts["deploy_iac"] += 1
            self._scan_dockerfile(fpath, rel)
            return
        if flc.endswith(".pkr.hcl") or flc.endswith(".tf"):
            if not is_manifest:
                self.surface_counts["deploy_iac"] += 1
            self._scan_iac_hcl(fpath, rel)
            return
        counted_deploy = False
        if flc in ("app.config", "web.config") or flc.endswith(".config"):
            if not is_manifest and not counted_deploy:
                self.surface_counts["deploy_iac"] += 1
                counted_deploy = True
            self._scan_dotnet_config(fpath, rel)
        if flc == "nginx.conf" or ("nginx" in rel_lc and flc.endswith(".conf")):
            if not is_manifest and not counted_deploy:
                self.surface_counts["deploy_iac"] += 1
                counted_deploy = True
            self._scan_nginx_conf(fpath, rel)
            return
        if flc.endswith((".yaml", ".yml")):
            if not is_manifest and not counted_deploy:
                self.surface_counts["deploy_iac"] += 1
                counted_deploy = True
            self._scan_yaml_config(fpath, rel)

        # Source code analyzers (profile registry dispatch)
        prof = profile_for_file(fname)
        if prof is not None:
            if not is_manifest:
                self.surface_counts[prof.surface] += 1
            self.profile_file_counts[prof.name] = self.profile_file_counts.get(prof.name, 0) + 1
            self.ecosystems_seen.add(prof.ecosystem)
            prof.scan_file(self._scan_ctx, fpath, rel)
        elif flc.endswith(".sh"):
            if not is_manifest and not counted_deploy:
                self.surface_counts["deploy_iac"] += 1
            self._scan_shell(fpath, rel)

    def _read_text(self, fpath: Path) -> Optional[str]:
        try:
            if fpath.stat().st_size > MAX_TEXT_READ_BYTES:
                return None
            return fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None

    # ------------------------------------------------------------------
    # Config & Infrastructure Detectors (AOC-12 & AOC-05)
    # ------------------------------------------------------------------
    def _scan_grub(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        found_cmdline = False
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line or "GRUB_CMDLINE_LINUX" not in line:
                continue
            found_cmdline = True
            if re.search(r'\bfips=0\b', line):
                self.config_signals.append({
                    "kind": "kernel_fips_disabled",
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                    "evidence_tag": f"{rel}:fips=0",
                })
            elif re.search(r'\bfips=1\b', line):
                self.config_signals.append({
                    "kind": "kernel_fips_enabled",
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                    "evidence_tag": f"{rel}:fips=1",
                })
            else:
                self.config_signals.append({
                    "kind": "kernel_fips_missing",
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                    "evidence_tag": f"{rel}:missing_fips=1",
                })
        if not found_cmdline and text.strip():
            self.config_signals.append({
                "kind": "kernel_fips_missing",
                "path": rel,
                "line": 1,
                "snippet": text.splitlines()[0].strip(),
                "evidence_tag": f"{rel}:missing_fips=1",
            })

    def _scan_crypto_policy(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            upper = line.upper()
            if upper == "FIPS" or upper.startswith("FIPS:"):
                self.config_signals.append({
                    "kind": "crypto_policy_fips",
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                    "policy": upper,
                    "evidence_tag": f"{rel}:{upper}",
                })
            else:
                self.config_signals.append({
                    "kind": "crypto_policy_non_fips",
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                    "policy": upper,
                    "evidence_tag": f"{rel}:{upper}",
                })

    def _scan_openssl_cnf(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        # Only inspect actual OpenSSL config files (having openssl_conf, providers, fips_sect, or default_properties)
        if not re.search(r'(openssl_conf|provider_sect|fips_sect|default_properties|fipsmodule\.cnf)', text):
            return
        section = ""
        fips_sect_line: Optional[int] = None
        fips_activated = False
        default_props_fips = False
        first_active_line = 1

        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if first_active_line == 1:
                first_active_line = idx
            if line.startswith("[") and line.endswith("]"):
                section = line[1:-1].strip().lower()
                if section == "fips_sect":
                    fips_sect_line = idx
                continue
            if section == "fips_sect" and re.match(r'^activate\s*=\s*(1|yes|true)\b', line, re.IGNORECASE):
                fips_activated = True
                fips_sect_line = fips_sect_line or idx
            if re.search(r'default_properties\s*=\s*["\']?[^"\']*fips\s*=\s*yes', line, re.IGNORECASE):
                default_props_fips = True
                fips_sect_line = fips_sect_line or idx

        if fips_activated or default_props_fips:
            self.config_signals.append({
                "kind": "openssl_fips_enabled",
                "path": rel,
                "line": fips_sect_line or first_active_line,
                "snippet": "[fips_sect] activate = 1" if fips_activated else "default_properties = fips=yes",
                "evidence_tag": f"{rel}:fips_activated",
            })
        else:
            self.config_signals.append({
                "kind": "openssl_fips_disabled",
                "path": rel,
                "line": first_active_line,
                "snippet": text.splitlines()[first_active_line - 1].strip(),
                "evidence_tag": f"{rel}:missing_fips_activation",
            })

    @staticmethod
    def _classify_java_fips_provider(provider: str) -> Optional[str]:
        p_lc = provider.lower()
        if "bouncycastlefipsprovider" in p_lc or re.search(r'\bbcfips\b', p_lc):
            return "bcfips"
        if "sunpkcs11-nss-fips" in p_lc or ("sunpkcs11" in p_lc and "fips" in p_lc):
            return "sunpkcs11-nss-fips"
        if any(k in p_lc for k in ("openjceplusfips", "ibmjcefips")):
            return "other_fips"
        return None

    @staticmethod
    def _is_non_fips_bc_provider(provider: str) -> bool:
        p_lc = provider.lower()
        if ("bouncycastle" in p_lc and "fips" not in p_lc) or re.search(r'\bbcprov\b', p_lc):
            return True
        return False

    def _scan_java_security(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        text_lc = text.lower()
        if "security.provider." not in text_lc and "org.bouncycastle.fips.approved_only" not in text_lc:
            return
        providers: List[Tuple[int, str, int, str]] = []
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if re.match(r'^org\.bouncycastle\.fips\.approved_only\s*=\s*true\b', line, re.IGNORECASE):
                self.config_signals.append({
                    "kind": SignalKind.JAVA_APPROVED_ONLY_ENABLED,
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                    "source": "java.security",
                    "evidence_tag": f"{rel}:org.bouncycastle.fips.approved_only=true",
                })
                continue
            m = re.match(r'^security\.provider\.(\d+)\s*=\s*(.+)$', line)
            if m:
                providers.append((int(m.group(1)), m.group(2).strip(), idx, raw_line.strip()))
        if not providers:
            return
        providers.sort(key=lambda x: (x[0], x[2]))
        ordered_providers = [
            {"priority": prio, "provider": prov, "line": ln}
            for prio, prov, ln, _ in providers
        ]
        top_prio, top_prov, top_line, top_raw = providers[0]
        top_fips_type = self._classify_java_fips_provider(top_prov)

        fips_entries: List[Tuple[int, str, int, str, str]] = []
        non_fips_bc_entries: List[Tuple[int, str, int, str]] = []
        for prio, prov, ln, raw in providers:
            ftype = self._classify_java_fips_provider(prov)
            if ftype is not None:
                fips_entries.append((prio, prov, ln, raw, ftype))
            if self._is_non_fips_bc_provider(prov):
                non_fips_bc_entries.append((prio, prov, ln, raw))

        first_fips = fips_entries[0] if fips_entries else None
        co_reg_non_fips_bc = bool(non_fips_bc_entries) and bool(fips_entries)

        if top_prio == 1 and top_fips_type is not None:
            self.config_signals.append({
                "kind": SignalKind.JAVA_FIPS_ENABLED,
                "path": rel,
                "line": top_line,
                "snippet": top_raw,
                "provider": top_prov,
                "top_provider": top_prov,
                "top_priority": top_prio,
                "bcfips_position": top_prio,
                "provider_type": top_fips_type,
                "co_registered_non_fips_bc": co_reg_non_fips_bc,
                "providers": ordered_providers,
                "source": "java.security",
                "evidence_tag": f"{rel}:security.provider.{top_prio}={top_prov}",
            })
            if co_reg_non_fips_bc:
                for bc_prio, bc_prov, bc_line, bc_raw in non_fips_bc_entries:
                    self.config_signals.append({
                        "kind": SignalKind.JAVA_NON_FIPS_BC_COREGISTERED,
                        "path": rel,
                        "line": bc_line,
                        "snippet": bc_raw,
                        "provider": bc_prov,
                        "priority": bc_prio,
                        "fips_provider": top_prov,
                        "top_provider": top_prov,
                        "top_priority": top_prio,
                        "evidence_tag": f"{rel}:security.provider.{bc_prio}={bc_prov}",
                    })
        elif first_fips is not None:
            fips_prio, fips_prov, fips_line, fips_raw, fips_type = first_fips
            self.config_signals.append({
                "kind": SignalKind.JAVA_FIPS_PROVIDER_NOT_FIRST,
                "path": rel,
                "line": fips_line,
                "snippet": fips_raw,
                "provider": fips_prov,
                "fips_provider": fips_prov,
                "top_provider": top_prov,
                "top_priority": top_prio,
                "bcfips_position": fips_prio,
                "provider_type": fips_type,
                "co_registered_non_fips_bc": co_reg_non_fips_bc,
                "providers": ordered_providers,
                "evidence_tag": f"{rel}:security.provider.{fips_prio}={fips_prov}",
            })
            if co_reg_non_fips_bc:
                for bc_prio, bc_prov, bc_line, bc_raw in non_fips_bc_entries:
                    self.config_signals.append({
                        "kind": SignalKind.JAVA_NON_FIPS_BC_COREGISTERED,
                        "path": rel,
                        "line": bc_line,
                        "snippet": bc_raw,
                        "provider": bc_prov,
                        "priority": bc_prio,
                        "fips_provider": fips_prov,
                        "top_provider": top_prov,
                        "top_priority": top_prio,
                        "evidence_tag": f"{rel}:security.provider.{bc_prio}={bc_prov}",
                    })
        else:
            self.config_signals.append({
                "kind": SignalKind.JAVA_FIPS_DISABLED,
                "path": rel,
                "line": top_line,
                "snippet": top_raw,
                "provider": top_prov,
                "top_provider": top_prov,
                "top_priority": top_prio,
                "bcfips_position": None,
                "provider_type": None,
                "co_registered_non_fips_bc": False,
                "providers": ordered_providers,
                "evidence_tag": f"{rel}:security.provider.{top_prio}={top_prov}",
            })

    def _scan_dockerfile(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return

        # Reconstruct logical backslash-continued commands alongside raw per-line directives
        logical_cmds: List[Tuple[int, str]] = []
        buf_parts: List[str] = []
        buf_start = 1
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            stripped_comment = raw_line.split("#", 1)[0].strip()
            if not stripped_comment:
                if buf_parts:
                    logical_cmds.append((buf_start, " ".join(buf_parts)))
                    buf_parts = []
                continue
            if not buf_parts:
                buf_start = idx
            if stripped_comment.endswith("\\"):
                buf_parts.append(stripped_comment[:-1].strip())
            else:
                buf_parts.append(stripped_comment)
                logical_cmds.append((buf_start, " ".join(buf_parts)))
                buf_parts = []
        if buf_parts:
            logical_cmds.append((buf_start, " ".join(buf_parts)))

        for idx, line in logical_cmds:
            m_from = re.match(r'^FROM\s+(?:--platform=[^\s]+\s+)?([^\s]+)', line, re.IGNORECASE)
            if m_from:
                self.config_signals.append({
                    "kind": "dockerfile_base_image",
                    "path": rel,
                    "line": idx,
                    "image": m_from.group(1),
                    "snippet": line,
                })

        dispatch_deploy_file(self._scan_ctx, "dockerfile", rel, logical_cmds)

    def _scan_iac_hcl(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if re.search(r'\bfips=0\b', line):
                self.config_signals.append({
                    "kind": "kernel_fips_disabled",
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                    "evidence_tag": f"{rel}:fips=0",
                })
            if re.search(r'update-crypto-policies\s+--set\s+(DEFAULT|LEGACY|FUTURE)\b', line):
                m = re.search(r'--set\s+(DEFAULT|LEGACY|FUTURE)', line)
                pol = m.group(1) if m else "DEFAULT"
                self.config_signals.append({
                    "kind": "crypto_policy_non_fips",
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                    "policy": pol,
                    "evidence_tag": f"{rel}:{pol}",
                })
            if re.search(r'TLSv1_(0|1)|TLS-1-(0|1)|SSLv3', line):
                self.assets.append(CryptoAssetRecord("protocol", "tls1.0", "hcl", rel, idx, "IaC TLS Policy", "config", "HIGH", snippet=raw_line))

    def _scan_shell(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if re.search(r'grubby\b.*\bfips=0\b', line):
                self.config_signals.append({"kind": "kernel_fips_disabled", "path": rel, "line": idx, "snippet": raw_line.strip(), "evidence_tag": f"{rel}:fips=0"})
            if re.search(r'update-crypto-policies\s+--set\s+(DEFAULT|LEGACY)\b', line):
                self.config_signals.append({"kind": "crypto_policy_non_fips", "path": rel, "line": idx, "snippet": raw_line.strip(), "policy": "DEFAULT", "evidence_tag": f"{rel}:DEFAULT"})

    def _scan_dotnet_config(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            m = re.search(r'<enforceFIPSPolicy\s+enabled\s*=\s*"(true|false)"', raw_line, re.IGNORECASE)
            if m:
                enabled = m.group(1).lower() == "true"
                self.config_signals.append({
                    "kind": "dotnet_fips_enabled" if enabled else "dotnet_fips_disabled",
                    "path": rel,
                    "line": idx,
                    "snippet": raw_line.strip(),
                })

    def _scan_nginx_conf(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if line.startswith("ssl_protocols"):
                if re.search(r'\b(SSLv2|SSLv3|TLSv1|TLSv1\.1)(?=\s|;)', line):
                    self.assets.append(CryptoAssetRecord("protocol", "tls1.0", "nginx", rel, idx, "ssl_protocols", "config", "HIGH", snippet=raw_line))
                elif re.search(r'\bTLSv1\.(2|3)\b', line):
                    self.assets.append(CryptoAssetRecord("protocol", "tls1.2", "nginx", rel, idx, "ssl_protocols", "config", "HIGH", snippet=raw_line))
            if line.startswith("ssl_ciphers"):
                if re.search(r'(^|[:\s!])(?!\!)(RC4|3DES|DES|MD5|aNULL|eNULL|EXPORT)\b', line, re.IGNORECASE):
                    self.assets.append(CryptoAssetRecord("protocol", "tls-unapproved-ciphersuite", "nginx", rel, idx, "ssl_ciphers", "config", "HIGH", snippet=raw_line, extra={"tls_check": "non_approved_cipher_suite"}))

    def _scan_yaml_config(self, fpath: Path, rel: str) -> None:
        text = self._read_text(fpath)
        if text is None:
            return
        yaml_lines: List[Tuple[int, str]] = []
        for idx, raw_line in enumerate(text.splitlines(), start=1):
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            yaml_lines.append((idx, raw_line.strip()))
            if re.search(r'minVersion\s*:\s*["\']?VersionTLS1[01]["\']?', line) or re.search(r'tlsMinimumProtocolVersion\s*:\s*["\']?TLSv1_[01]["\']?', line):
                self.assets.append(CryptoAssetRecord("protocol", "tls1.0", "yaml", rel, idx, "K8s TLS minVersion", "config", "HIGH", snippet=raw_line))
        dispatch_deploy_file(self._scan_ctx, "yaml", rel, yaml_lines)


__all__ = [
    "PROVENANCE_FILENAMES",
    "WorkspaceCryptoScanner",
]
