#!/usr/bin/env python3
"""
fips_catalogs.py - FIPS Policy, CMVP, Authenticity & Profile Pack Catalog Helpers
=================================================================================

Provides zero-dependency (Python 3.9+ stdlib) catalog loaders, staleness and
signature integrity checks, CMVP dependency version-range matching, and
declarative profile rule-pack loader re-exports for `FIPSDiscovery`.

Design Invariants:
  - 100% Python 3.9+ Standard Library only; zero third-party dependencies.
  - Zero disk I/O at import time.
  - Acyclic imports: imports `{grc_common, crypto_lib_scan, fips_profiles.base}`
    and never imports `fips_discovery`.
"""

import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from crypto_lib_scan import load_crypto_catalog
    from fips_profiles.base import (
        DEFAULT_PROFILES_DIR,
        CompiledPatternRule,
        LoadedProfilePack,
        ProfilePackError,
        get_loaded_profile_packs,
        get_profile_pack,
        load_profile_pack,
        load_profile_packs,
        reset_profile_packs_cache,
        set_profile_packs,
    )
    from grc_common import (
        CMVP_CATALOG_PATH,
        ECOSYSTEM_ALIASES,
        FIPS_ALGORITHM_POLICY_PATH,
        RULES_DIR,
        sha256_file,
        utc_today,
        validate_profile_pack,
        version_lt,
    )
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from crypto_lib_scan import load_crypto_catalog
    from fips_profiles.base import (
        DEFAULT_PROFILES_DIR,
        CompiledPatternRule,
        LoadedProfilePack,
        ProfilePackError,
        get_loaded_profile_packs,
        get_profile_pack,
        load_profile_pack,
        load_profile_packs,
        reset_profile_packs_cache,
        set_profile_packs,
    )
    from grc_common import (
        CMVP_CATALOG_PATH,
        ECOSYSTEM_ALIASES,
        FIPS_ALGORITHM_POLICY_PATH,
        RULES_DIR,
        sha256_file,
        utc_today,
        validate_profile_pack,
        version_lt,
    )

CRYPTO_CATALOG_PATH = RULES_DIR / "crypto_catalog.json"


# ==============================================================================
# CATALOG LOADERS, STALENESS, SIGNATURE INTEGRITY & CMVP MATCHING
# ==============================================================================

def load_algorithm_policy(path: Optional[Path] = None) -> Dict[str, Any]:
    target = Path(path) if path else FIPS_ALGORITHM_POLICY_PATH
    if target.is_file():
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data:
            raise ValueError(f"Algorithm policy catalog must be a non-empty JSON object: {target}")
        return data
    raise FileNotFoundError(f"Algorithm policy catalog not found: {target}")


def load_cmvp_catalog(path: Optional[Path] = None) -> Dict[str, Any]:
    target = Path(path) if path else CMVP_CATALOG_PATH
    if target.is_file():
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data:
            raise ValueError(f"CMVP reference catalog must be a non-empty JSON object: {target}")
        return data
    raise FileNotFoundError(f"CMVP reference catalog not found: {target}")


def check_cmvp_staleness(
    cmvp_data: Dict[str, Any],
    threshold_days: Optional[int] = None,
    today: Optional[datetime.date] = None,
) -> Optional[str]:
    """Returns a warning string if `cmvp_catalog.json` exceeds its staleness threshold."""
    meta = cmvp_data.get("catalog_metadata", {})
    limit = threshold_days if threshold_days is not None else int(meta.get("staleness_threshold_days", 90))
    retrieved_str = str(meta.get("retrieved_at") or meta.get("last_updated") or "")
    if len(retrieved_str) < 10:
        return "CMVP catalog metadata lacks a parseable 'retrieved_at' date; refresh before formal assessment."
    try:
        retrieved_dt = datetime.date.fromisoformat(retrieved_str[:10])
    except ValueError:
        return f"CMVP catalog 'retrieved_at' ('{retrieved_str}') is invalid."
    ref_day = today or utc_today()
    age_days = (ref_day - retrieved_dt).days
    if age_days > limit:
        return (
            f"CMVP reference snapshot is {age_days} days old (retrieved {retrieved_dt.isoformat()}, "
            f"threshold {limit} days). Verify certificate statuses against NIST CMVP before relying on module mappings."
        )
    return None


def verify_catalog_authenticity(catalog_path: Path) -> Dict[str, str]:
    """
    Checks SHA-256 digest and optional detached cryptographic signature (.sig / .bundle)
    when `cosign` or `ssh-keygen` is installed on the host.
    """
    sha = sha256_file(catalog_path) if catalog_path.is_file() else ""
    sig_bundle = catalog_path.with_suffix(catalog_path.suffix + ".sigstore.json")
    ssh_sig = catalog_path.with_suffix(catalog_path.suffix + ".sshsig")
    cosign_bin = shutil.which("cosign")
    ssh_keygen_bin = shutil.which("ssh-keygen")

    if sig_bundle.is_file() and cosign_bin:
        res = subprocess.run(
            [cosign_bin, "verify-blob", "--bundle", str(sig_bundle), str(catalog_path)],
            capture_output=True,
            text=True,
        )
        status = "VERIFIED_COSIGN" if res.returncode == 0 else "FAILED_COSIGN"
        note = "Verified Sigstore bundle via cosign." if res.returncode == 0 else res.stderr.strip()
        return {"sha256": sha, "signature_status": status, "note": note}

    if ssh_sig.is_file() and ssh_keygen_bin:
        return {
            "sha256": sha,
            "signature_status": "DETACHED_SSHSIG_PRESENT",
            "note": "Detached SSH signature file present; provide trusted allowed_signers to verify publisher identity.",
        }

    return {
        "sha256": sha,
        "signature_status": "CHECKSUM_ONLY",
        "note": (
            "SHA-256 recorded for local integrity; no detached publisher signature (.sigstore.json / .sshsig) "
            "or host verifier configured."
        ),
    }


def match_cmvp_mapping(
    name: str,
    version: str,
    ecosystem: str,
    mappings: List[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Matches a dependency `(name, version, ecosystem)` against `cmvp_catalog.json` dependency mappings."""
    eco_lc = ecosystem.lower()
    eco_group = ECOSYSTEM_ALIASES.get(eco_lc, {eco_lc})
    for m in mappings:
        m_ecos = {str(x).lower() for x in m.get("ecosystems", [])}
        if m_ecos and not (eco_group & m_ecos):
            continue
        if not any(re.match(pat, name, re.IGNORECASE) for pat in m.get("patterns", [])):
            continue
        if version != "Unknown":
            min_v = m.get("min_version")
            max_v_ex = m.get("max_version_exclusive")
            if min_v and version_lt(version, min_v):
                continue
            if max_v_ex and not version_lt(version, max_v_ex):
                continue
        else:
            # If version is unknown and this rule has an upper bound (historical 1.x), skip to avoid misclassifying unpinned as 1.x
            if m.get("max_version_exclusive"):
                continue
        return m
    return None


__all__ = [
    "CMVP_CATALOG_PATH",
    "CRYPTO_CATALOG_PATH",
    "CompiledPatternRule",
    "DEFAULT_PROFILES_DIR",
    "FIPS_ALGORITHM_POLICY_PATH",
    "LoadedProfilePack",
    "ProfilePackError",
    "check_cmvp_staleness",
    "get_loaded_profile_packs",
    "get_profile_pack",
    "load_algorithm_policy",
    "load_cmvp_catalog",
    "load_crypto_catalog",
    "load_profile_pack",
    "load_profile_packs",
    "match_cmvp_mapping",
    "reset_profile_packs_cache",
    "set_profile_packs",
    "validate_profile_pack",
    "verify_catalog_authenticity",
]
