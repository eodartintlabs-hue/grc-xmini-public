#!/usr/bin/env python3
"""
fips_profiles - Language Profile Registry for FIPSDiscovery
===========================================================

Organizes static FIPS 140-3 source, deploy, manifest, and signal assessment
by language family (`python`, `go`, `java`, `node`, `native`, `rust`, `dotnet`)
while keeping `FIPSDiscovery` as a single assessment engine.

Zero External Dependencies: 100% Python 3.9+ Standard Library.
Zero Disk I/O at Import Time.
"""

from pathlib import Path
from typing import Optional, Tuple

from .base import (
    CONFLICTING_MODE_FLAGS,
    CORE_SIGNAL_KINDS,
    MAX_TEXT_READ_BYTES,
    _NONSEC_HINT_RE,
    _SECRET_ASSIGN_REDACT_RE,
    _SECURITY_VAR_RE,
    CryptoAssetRecord,
    EvaluationAPI,
    LanguageProfile,
    ScanContext,
    SignalKind,
    _redact_snippet,
    _strip_c_style_comments,
)


class _LegacyScannerAdapter(LanguageProfile):
    """
    Temporary Phase A2 thin adapter delegating to `WorkspaceCryptoScanner._scan_*`.

    Replaced one profile at a time during Phase A Steps A3-A7 as each scanner
    moves into its dedicated `scripts/fips_profiles/<lang>.py` module.
    """

    def __init__(
        self,
        *,
        name: str,
        extensions: Tuple[str, ...],
        ecosystem: str,
        surface: str,
        legacy_method: str,
    ) -> None:
        self.name = name
        self.extensions = extensions
        self.ecosystem = ecosystem
        self.surface = surface
        self.legacy_method = legacy_method

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        raise NotImplementedError(
            f"Profile '{self.name}' delegates to WorkspaceCryptoScanner.{self.legacy_method} "
            "until migrated in Phase A Steps A3-A7."
        )


# Exact deterministic first-match dispatch order matching the pre-refactor
# `_dispatch_file` source chain (python, go, java, node, native, rust, dotnet).
PROFILES: Tuple[LanguageProfile, ...] = (
    _LegacyScannerAdapter(
        name="python",
        extensions=(".py",),
        ecosystem="pypi",
        surface="python",
        legacy_method="_scan_python",
    ),
    _LegacyScannerAdapter(
        name="go",
        extensions=(".go",),
        ecosystem="go",
        surface="polyglot_source",
        legacy_method="_scan_go",
    ),
    _LegacyScannerAdapter(
        name="java",
        extensions=(".java", ".kt"),
        ecosystem="maven",
        surface="polyglot_source",
        legacy_method="_scan_java",
    ),
    _LegacyScannerAdapter(
        name="node",
        extensions=(".js", ".mjs", ".cjs", ".ts", ".tsx"),
        ecosystem="npm",
        surface="polyglot_source",
        legacy_method="_scan_js_ts",
    ),
    _LegacyScannerAdapter(
        name="native",
        extensions=(".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"),
        ecosystem="system",
        surface="polyglot_source",
        legacy_method="_scan_c_cpp",
    ),
    _LegacyScannerAdapter(
        name="rust",
        extensions=(".rs",),
        ecosystem="cargo",
        surface="polyglot_source",
        legacy_method="_scan_rust",
    ),
    _LegacyScannerAdapter(
        name="dotnet",
        extensions=(".cs",),
        ecosystem="nuget",
        surface="polyglot_source",
        legacy_method="_scan_csharp",
    ),
)


def profile_for_file(fname: str) -> Optional[LanguageProfile]:
    """Returns the first registered LanguageProfile matching `fname` (case-insensitive), or None."""
    flc = fname.lower()
    for profile in PROFILES:
        if profile.extensions and flc.endswith(profile.extensions):
            return profile
    return None


__all__ = [
    "CONFLICTING_MODE_FLAGS",
    "CORE_SIGNAL_KINDS",
    "CryptoAssetRecord",
    "EvaluationAPI",
    "LanguageProfile",
    "MAX_TEXT_READ_BYTES",
    "PROFILES",
    "ScanContext",
    "SignalKind",
    "_NONSEC_HINT_RE",
    "_SECRET_ASSIGN_REDACT_RE",
    "_SECURITY_VAR_RE",
    "_redact_snippet",
    "_strip_c_style_comments",
    "profile_for_file",
]
