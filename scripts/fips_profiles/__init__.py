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

import fnmatch
from pathlib import Path
from types import MappingProxyType
from typing import Dict, Mapping, Optional, Sequence, Tuple

from .base import (
    CONFLICTING_MODE_FLAGS,
    CORE_SIGNAL_KINDS,
    DEFAULT_PROFILES_DIR,
    MAX_TEXT_READ_BYTES,
    _NONSEC_HINT_RE,
    _SECRET_ASSIGN_REDACT_RE,
    _SECURITY_VAR_RE,
    CompiledPatternRule,
    CryptoAssetRecord,
    EvaluationAPI,
    LanguageProfile,
    LoadedProfilePack,
    ProfilePackError,
    ScanContext,
    SignalKind,
    _redact_snippet,
    _strip_c_style_comments,
    get_loaded_profile_packs,
    get_profile_pack,
    load_profile_pack,
    load_profile_packs,
    reset_profile_packs_cache,
    run_asset_patterns,
    set_profile_packs,
)
from .dotnet import DotNetProfile
from .go import GoProfile
from .java import JavaProfile
from .native import NativeProfile
from .node import NodeProfile
from .python import PythonProfile, _PythonCryptoVisitor
from .rust import RustProfile

# Exact deterministic first-match dispatch order matching the pre-refactor
# `_dispatch_file` source chain (python, go, java, node, native, rust, dotnet).
PROFILES: Tuple[LanguageProfile, ...] = (
    PythonProfile(),
    GoProfile(),
    JavaProfile(),
    NodeProfile(),
    NativeProfile(),
    RustProfile(),
    DotNetProfile(),
)


def _build_signal_owner_registry(
    profiles: Sequence[LanguageProfile],
) -> Mapping[str, LanguageProfile]:
    """
    Builds a read-only mapping of profile signal kind -> owning LanguageProfile.

    Enforces at registry construction time that no profile claims a signal kind
    in `CORE_SIGNAL_KINDS` and no two profiles claim the same signal kind.
    """
    owners: Dict[str, LanguageProfile] = {}
    for profile in profiles:
        for kind in sorted(profile.signal_kinds):
            if kind in CORE_SIGNAL_KINDS:
                raise ValueError(
                    f"Profile '{profile.name}' cannot claim core signal kind {kind!r}"
                )
            if kind in owners:
                raise ValueError(
                    f"Duplicate signal owner for {kind!r}: "
                    f"'{owners[kind].name}' and '{profile.name}'"
                )
            owners[kind] = profile
    return MappingProxyType(owners)


SIGNAL_OWNER: Mapping[str, LanguageProfile] = _build_signal_owner_registry(PROFILES)


def profile_for_signal(kind: str) -> Optional[LanguageProfile]:
    """Returns the owning LanguageProfile for `kind`, or None if core/unowned."""
    return SIGNAL_OWNER.get(kind)


def profile_for_file(fname: str) -> Optional[LanguageProfile]:
    """Returns the first registered LanguageProfile matching `fname` (case-insensitive), or None."""
    flc = fname.lower()
    for profile in PROFILES:
        if profile.extensions and flc.endswith(profile.extensions):
            return profile
    return None


def _matches_manifest_name(fname: str, patterns: Tuple[str, ...]) -> bool:
    """Case-insensitive basename or glob match against a profile's `manifest_names`."""
    if not patterns:
        return False
    flc = fname.lower()
    for pat in patterns:
        pat_lc = pat.lower()
        if "*" in pat_lc or "?" in pat_lc or "[" in pat_lc:
            if fnmatch.fnmatchcase(flc, pat_lc):
                return True
        elif flc == pat_lc:
            return True
    return False


def dispatch_deploy_file(
    ctx: ScanContext,
    file_kind: str,
    rel: str,
    logical_lines: Sequence[Tuple[int, str]],
) -> None:
    """Invokes `scan_deploy_file` on every registered profile in deterministic registry order."""
    for profile in PROFILES:
        profile.scan_deploy_file(ctx, file_kind, rel, logical_lines)


def dispatch_manifest_file(
    ctx: ScanContext,
    fpath: Path,
    rel: str,
    fname: str,
) -> None:
    """Invokes `scan_manifest_file` on every registered profile whose `manifest_names` match `fname`."""
    for profile in PROFILES:
        if _matches_manifest_name(fname, profile.manifest_names):
            profile.scan_manifest_file(ctx, fpath, rel, fname)


__all__ = [
    "CONFLICTING_MODE_FLAGS",
    "CORE_SIGNAL_KINDS",
    "CompiledPatternRule",
    "CryptoAssetRecord",
    "DEFAULT_PROFILES_DIR",
    "DotNetProfile",
    "EvaluationAPI",
    "GoProfile",
    "JavaProfile",
    "LanguageProfile",
    "LoadedProfilePack",
    "MAX_TEXT_READ_BYTES",
    "NativeProfile",
    "NodeProfile",
    "PROFILES",
    "ProfilePackError",
    "PythonProfile",
    "RustProfile",
    "SIGNAL_OWNER",
    "ScanContext",
    "SignalKind",
    "_NONSEC_HINT_RE",
    "_PythonCryptoVisitor",
    "_SECRET_ASSIGN_REDACT_RE",
    "_SECURITY_VAR_RE",
    "_redact_snippet",
    "_strip_c_style_comments",
    "dispatch_deploy_file",
    "dispatch_manifest_file",
    "get_loaded_profile_packs",
    "get_profile_pack",
    "load_profile_pack",
    "load_profile_packs",
    "profile_for_file",
    "profile_for_signal",
    "reset_profile_packs_cache",
    "run_asset_patterns",
    "set_profile_packs",
]
