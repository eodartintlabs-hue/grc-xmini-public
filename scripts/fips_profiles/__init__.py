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

from typing import Optional, Tuple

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
    "ScanContext",
    "SignalKind",
    "_NONSEC_HINT_RE",
    "_PythonCryptoVisitor",
    "_SECRET_ASSIGN_REDACT_RE",
    "_SECURITY_VAR_RE",
    "_redact_snippet",
    "_strip_c_style_comments",
    "get_loaded_profile_packs",
    "get_profile_pack",
    "load_profile_pack",
    "load_profile_packs",
    "profile_for_file",
    "reset_profile_packs_cache",
    "run_asset_patterns",
    "set_profile_packs",
]
