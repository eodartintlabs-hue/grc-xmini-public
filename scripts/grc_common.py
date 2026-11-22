#!/usr/bin/env python3
"""
grc_common.py - Shared Standard-Library Utilities & Policy Loaders for GRC-xMINI
================================================================================

Classification: Internal Compliance & Engineering Specification
Target Frameworks: NIST SP 800-53 Rev. 5, FedRAMP High, DISA STIG
Zero External Dependencies: 100% Python 3 Standard Library.

Provides cross-engine utilities for:
  - Cryptographic SHA-256 file hashing (`sha256_file`)
  - Canonical UTC timestamps (`utc_now_iso`, `utc_now_str`, `utc_today`)
  - Guarded workspace teardown (`safe_rmtree`) preventing accidental deletion
    of root, $HOME, repository root, or unverified directories
  - Numeric tuple version parsing & segment-safe EOL prefix matching
    (`parse_version`, `version_lt`, `version_matches_prefix`)
  - Unified FedRAMP ConMon severity & SLA policy loader (`rules/severity_policy.json`)
  - Unified DISA STIG & SRG catalog loader (`rules/stig_catalog.json`)
  - Standardized output writer (`write_output`)
"""

import datetime
import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path
from typing import Any, Collection, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple, Union

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
RULES_DIR = REPO_ROOT / "rules"
SEVERITY_POLICY_PATH = RULES_DIR / "severity_policy.json"
STIG_CATALOG_PATH = RULES_DIR / "stig_catalog.json"
FINDING_SCHEMA_PATH = RULES_DIR / "finding_schema.json"
FIPS_ALGORITHM_POLICY_PATH = RULES_DIR / "fips_algorithm_policy.json"
CMVP_CATALOG_PATH = RULES_DIR / "cmvp_catalog.json"

# Built-in fallback severity policy if rules/severity_policy.json is unavailable
_FALLBACK_SEVERITY_POLICY: Dict[str, Tuple[str, int]] = {
    "CRITICAL": ("CAT I", 30),
    "HIGH": ("CAT II", 30),
    "MEDIUM": ("CAT II", 90),
    "LOW": ("CAT III", 180),
    "INFO": ("CAT III", 180),
}

# Unified FedRAMP Continuous Monitoring (ConMon) SLA Policy (in calendar days)
_FALLBACK_SLA_DAYS_POLICY: Dict[str, int] = {
    "CRITICAL": 30,
    "CRIT": 30,
    "VERY HIGH": 30,
    "CAT I": 30,
    "CAT 1": 30,
    "CAT-I": 30,
    "HIGH": 30,
    "ERROR": 30,
    "IMPORTANT": 30,
    "CAT II": 30,
    "CAT 2": 30,
    "CAT-II": 30,
    "MEDIUM": 90,
    "MODERATE": 90,
    "MOD": 90,
    "MED": 90,
    "WARNING": 90,
    "WARN": 90,
    "UNVERIFIED": 90,
    "CAT III": 90,
    "CAT 3": 90,
    "CAT-III": 90,
    "LOW": 180,
    "MINOR": 180,
    "NEGLIGIBLE": 180,
    "INFORMATIONAL": 180,
    "INFO": 180,
    "NONE": 180,
    "UNKNOWN": 180,
}

# Numeric rank for sorting severities from highest risk (0) to lowest (5)
SEVERITY_RANK: Dict[str, int] = {
    "CRITICAL": 0,
    "CAT I": 0,
    "HIGH": 1,
    "CAT II": 1,
    "MEDIUM": 2,
    "MODERATE": 2,
    "CAT III": 2,
    "UNVERIFIED": 2,
    "LOW": 3,
    "INFORMATIONAL": 4,
    "INFO": 4,
    "UNKNOWN": 5,
}

# Canonical ecosystem alias groups shared across CryptoScan, FIPSDiscovery, and profile packs
ECOSYSTEM_ALIASES: Dict[str, Set[str]] = {
    "python": {"python", "pypi"},
    "pypi": {"python", "pypi"},
    "java": {"java", "maven", "gradle"},
    "maven": {"java", "maven", "gradle"},
    "gradle": {"java", "maven", "gradle"},
    "javascript": {"javascript", "typescript", "npm", "yarn"},
    "typescript": {"javascript", "typescript", "npm", "yarn"},
    "npm": {"javascript", "typescript", "npm", "yarn"},
    "yarn": {"javascript", "typescript", "npm", "yarn"},
    "go": {"go", "golang"},
    "golang": {"go", "golang"},
    "system": {"system", "c_cpp", "deb", "rpm", "alpine"},
    "c_cpp": {"system", "c_cpp", "deb", "rpm", "alpine"},
    "deb": {"system", "c_cpp", "deb", "rpm", "alpine"},
    "rpm": {"system", "c_cpp", "deb", "rpm", "alpine"},
    "alpine": {"system", "c_cpp", "deb", "rpm", "alpine"},
    "rust": {"rust", "cargo", "crates"},
    "cargo": {"rust", "cargo", "crates"},
    "crates": {"rust", "cargo", "crates"},
    "nuget": {"nuget", "dotnet", "csharp"},
    "dotnet": {"nuget", "dotnet", "csharp"},
    "csharp": {"nuget", "dotnet", "csharp"},
}

_SEVERITY_POLICY_CACHE: Optional[Dict[str, Tuple[str, int]]] = None
_SLA_DAYS_POLICY_CACHE: Optional[Dict[str, int]] = None


def load_severity_policy(path: Optional[Path] = None) -> Dict[str, Tuple[str, int]]:
    """
    Loads the canonical severity -> (DISA CAT level, FedRAMP SLA days) table from
    `rules/severity_policy.json` (with safe fallback to built-in policy).
    """
    target = Path(path) if path else SEVERITY_POLICY_PATH
    sla_map = globals().get("SLA_DAYS_POLICY")
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            sev_block = data.get("severities", {})
            if isinstance(sev_block, dict) and sev_block:
                policy: Dict[str, Tuple[str, int]] = {}
                for k, v in sev_block.items():
                    cat = str(v.get("cat_level", "CAT II"))
                    sla = int(v.get("sla_days", 90))
                    policy[k.upper()] = (cat, sla)
                    if isinstance(sla_map, dict):
                        for alias in v.get("aliases", []):
                            sla_map[str(alias).upper()] = sla
                return policy
        except Exception:
            pass
    return dict(_FALLBACK_SEVERITY_POLICY)


def _ensure_severity_policy_loaded() -> Tuple[Dict[str, Tuple[str, int]], Dict[str, int]]:
    """Lazily loads and caches `SEVERITY_POLICY` and `SLA_DAYS_POLICY` on first access."""
    global _SEVERITY_POLICY_CACHE, _SLA_DAYS_POLICY_CACHE
    if _SEVERITY_POLICY_CACHE is None or _SLA_DAYS_POLICY_CACHE is None:
        sla_map: Dict[str, int] = dict(_FALLBACK_SLA_DAYS_POLICY)
        globals()["SLA_DAYS_POLICY"] = sla_map
        pol = load_severity_policy()
        _SEVERITY_POLICY_CACHE = pol
        _SLA_DAYS_POLICY_CACHE = sla_map
        globals()["SEVERITY_POLICY"] = pol
    return _SEVERITY_POLICY_CACHE, _SLA_DAYS_POLICY_CACHE


def __getattr__(name: str) -> Any:
    if name in ("SEVERITY_POLICY", "SLA_DAYS_POLICY"):
        pol, sla = _ensure_severity_policy_loaded()
        return pol if name == "SEVERITY_POLICY" else sla
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def normalize_severity(raw_severity: Optional[str], default: str = "MEDIUM") -> str:
    """
    Normalizes heterogeneous scanner severity strings ('Critical', 'ERROR', 'MODERATE',
    'Negligible', 'CAT I', etc.) to canonical ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO').
    """
    if not raw_severity:
        return default
    s = str(raw_severity).strip().upper()
    if s in ("CRITICAL", "CRIT", "VERY HIGH", "CAT I", "CAT 1", "CAT-I"):
        return "CRITICAL"
    if s in ("HIGH", "ERROR", "IMPORTANT", "CAT II", "CAT 2", "CAT-II"):
        return "HIGH"
    if s in ("MEDIUM", "MODERATE", "MOD", "MED", "WARNING", "WARN", "UNVERIFIED", "CAT III", "CAT 3", "CAT-III"):
        return "MEDIUM"
    if s in ("LOW", "MINOR", "NEGLIGIBLE"):
        return "LOW"
    if s in ("INFO", "INFORMATIONAL", "NONE", "UNKNOWN"):
        return "INFO"
    return default


def get_severity_policy(raw_severity: Optional[str]) -> Tuple[str, str, int]:
    """
    Returns `(canonical_severity, cat_level, sla_days)` for any raw severity label.
    """
    canon = normalize_severity(raw_severity)
    pol, _ = _ensure_severity_policy_loaded()
    cat_level, sla_days = pol.get(canon, ("CAT II", 90))
    return canon, cat_level, sla_days


def load_stig_catalog(path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    """Loads the `catalog` section of `rules/stig_catalog.json`."""
    target = Path(path) if path else STIG_CATALOG_PATH
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            catalog = data.get("catalog", {})
            if isinstance(catalog, dict) and catalog:
                return catalog
        except Exception:
            pass
    return {}


def load_os_stig_mapping(path: Optional[Path] = None) -> Dict[str, Dict[str, str]]:
    """Loads the `os_stig_mapping` section of `rules/stig_catalog.json`."""
    target = Path(path) if path else STIG_CATALOG_PATH
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            mapping = data.get("os_stig_mapping", {})
            if isinstance(mapping, dict) and mapping:
                return mapping
        except Exception:
            pass
    return {}


def write_output(text: str, output_path: Optional[Union[Path, str]] = None) -> None:
    """
    Writes formatted output `text` to `output_path` (creating parent directories if needed),
    or prints to stdout when `output_path` is None.
    """
    if output_path:
        out = Path(output_path).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text + ("\n" if not text.endswith("\n") else ""), encoding="utf-8")
        print(f"[SUCCESS] Report written to: {out}")
    else:
        print(text)


def sha256_file(file_path: Union[Path, str], block_size: int = 65536) -> str:
    """Computes the hex-encoded SHA-256 digest of a file."""
    path = Path(file_path)
    with open(path, "rb") as f:
        if hasattr(hashlib, "file_digest"):
            return hashlib.file_digest(f, "sha256").hexdigest()
        h = hashlib.sha256()
        while chunk := f.read(block_size):
            h.update(chunk)
        return h.hexdigest()


def utc_now_iso() -> str:
    """Returns current UTC timestamp in ISO-8601 format."""
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def utc_now_str(fmt: str = "%Y-%m-%d %H:%M:%S UTC") -> str:
    """Returns current UTC timestamp formatted with `fmt`."""
    return datetime.datetime.now(datetime.timezone.utc).strftime(fmt)


def utc_today() -> datetime.date:
    """Returns current UTC calendar date."""
    return datetime.datetime.now(datetime.timezone.utc).date()


def _restore_write_and_retry(func: Any, path: str, _exc_info: Any) -> None:
    """Restores owner write permission on read-only workspace files/dirs during teardown."""
    try:
        p = Path(path)
        if not p.is_symlink():
            mode = stat.S_IRWXU if p.is_dir() else (stat.S_IRUSR | stat.S_IWUSR)
            os.chmod(path, mode)
    except OSError:
        pass
    func(path)


def safe_rmtree(
    target_path: Union[Path, str],
    marker: Optional[str] = None,
    allowed_markers: Sequence[str] = (
        "bundle_provenance.json",
        "ami_provenance.json",
        "fips_provenance.json",
    ),
) -> None:
    """
    Safely removes an ephemeral workspace directory after verifying:
      1. It is not `/`, `$HOME`, `REPO_ROOT`, `SCRIPT_DIR`, or an ancestor of `REPO_ROOT`.
      2. If `marker` is required (or `allowed_markers` provided for non-empty directories),
         at least one expected provenance/workspace marker exists inside `target_path`.
    """
    resolved = Path(target_path).resolve()
    home_dir = Path.home().resolve()

    forbidden = {
        Path("/").resolve(),
        home_dir,
        REPO_ROOT,
        SCRIPT_DIR,
        REPO_ROOT / "scripts",
        REPO_ROOT / "rules",
        REPO_ROOT / "demos",
        REPO_ROOT / "demos" / "templates",
        REPO_ROOT / "testing",
    }

    if resolved in forbidden or REPO_ROOT in resolved.parents and resolved == REPO_ROOT:
        raise ValueError(f"Refusing to delete protected directory: {resolved}")

    # Never allow deleting an ancestor of REPO_ROOT or HOME
    if resolved in REPO_ROOT.parents or resolved in home_dir.parents:
        raise ValueError(f"Refusing to delete ancestor directory: {resolved}")

    if not resolved.exists():
        return

    # If the directory is non-empty and marker enforcement is requested, verify marker presence
    if any(resolved.iterdir()):
        markers_to_check = [marker] if marker else list(allowed_markers)
        has_marker = any((resolved / m).exists() for m in markers_to_check if m)
        if not has_marker:
            raise ValueError(
                f"Refusing to delete directory '{resolved}': missing expected ephemeral workspace "
                f"marker ({', '.join(m for m in markers_to_check if m)})."
            )

    shutil.rmtree(resolved, onerror=_restore_write_and_retry)


def parse_version(version_str: str) -> Tuple[int, ...]:
    """
    Extracts numeric segments from a version string as a tuple of integers
    for accurate semantic/numeric comparison (e.g., '9.0' -> (9, 0) < '41.0.0' -> (41, 0, 0)).
    Returns an empty tuple if no numeric segments are present.
    """
    if not version_str or version_str.strip().lower() in ("unknown", "n/a", "none"):
        return ()
    parts = re.findall(r"\d+", version_str)
    return tuple(int(p) for p in parts)


def version_lt(version_a: str, version_b: str) -> bool:
    """
    Returns True if `version_a` is strictly less than `version_b` using numeric segment tuples.
    Pads shorter tuples with trailing zeros so (1, 7) == (1, 7, 0).
    Returns False if either version cannot be parsed into numbers.
    """
    ta = parse_version(version_a)
    tb = parse_version(version_b)
    if not ta or not tb:
        return False
    max_len = max(len(ta), len(tb))
    ta_pad = ta + (0,) * (max_len - len(ta))
    tb_pad = tb + (0,) * (max_len - len(tb))
    return ta_pad < tb_pad


def version_matches_prefix(version_str: str, prefix_str: str) -> bool:
    """
    Returns True if `version_str` matches `prefix_str` on segment boundaries.
    For example, prefix '1.1.1' matches '1.1.1', '1.1.1k', '1.1.1.2',
    but does NOT match '1.1.10'.
    """
    v = version_str.strip()
    p = prefix_str.strip()
    if not v or not p:
        return False
    if v == p:
        return True
    if v.startswith(p):
        next_char = v[len(p)]
        return not next_char.isdigit()
    return False


# ==============================================================================
# NORMALIZED FINDING ENVELOPE (v1.1.0) HELPERS & STDLIB VALIDATOR
# ==============================================================================

_SCHEMA_VER_RE = re.compile(r"^1\.\d+\.\d+$")
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_CONTROL_ID_RE = re.compile(r"^[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?$")
_AOC_ID_RE = re.compile(r"^AOC-\d{2,3}$")
_FINDING_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_DET_DETAIL_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_CMVP_CERT_RE = re.compile(r"^\d{1,5}$")

VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
VALID_DETERMINATIONS = {"FAIL", "WARN", "NEEDS_REVIEW", "CANNOT_DETERMINE_STATICALLY", "PASS"}
VALID_SUBJECT_KINDS = {
    "algorithm",
    "protocol",
    "package",
    "module",
    "config_setting",
    "secret",
    "vulnerability",
    "iac_resource",
    "code_pattern",
}
VALID_PURPOSES = {
    "signature",
    "hashing",
    "hmac",
    "encryption",
    "key_agreement",
    "kdf",
    "rng",
    "non_security",
    "unknown",
}
VALID_LOCATION_KINDS = {"file", "manifest", "package", "host", "image"}
VALID_DETECTION_METHODS = {"ast", "lexical", "manifest", "lockfile", "config", "binary", "external_tool"}
VALID_CONFIDENCES = {"HIGH", "MEDIUM", "LOW"}
VALID_FIPS_STATUSES = {"VALIDATED_MODULE", "CAPABLE_IF_CONFIGURED", "HISTORICAL", "NOT_VALIDATED", "UNKNOWN"}
VALID_CERT_STANDARDS = {"FIPS 140-2", "FIPS 140-3"}
VALID_CERT_STATUSES = {"Active", "Historical", "Revoked", "Unknown"}


def make_finding_id(
    engine_prefix: str,
    rule_id: str,
    location_path: str = "",
    line_start: Optional[int] = None,
    subject_name: str = "",
) -> str:
    """
    Generates a deterministic schema finding_id:
    `<prefix>-<first 16 hex of sha256(engine|rule_id|path|line_start|subject.name)>`.
    """
    prefix = re.sub(r"[^a-z0-9]", "", engine_prefix.lower()) or "finding"
    raw = f"{prefix}|{rule_id}|{location_path}|{line_start or ''}|{subject_name.lower()}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
    return f"{prefix}-{digest}"


def split_aoc(raw_aoc: str, default_id: str = "AOC-09") -> Dict[str, str]:
    """Splits 'AOC-09: Crypto Dependencies...' into {'id': 'AOC-09', 'title': '...'}."""
    text = str(raw_aoc or "").strip()
    if ":" in text:
        left, right = text.split(":", 1)
        cand = left.strip().upper().replace(" ", "-")
        if _AOC_ID_RE.match(cand):
            res: Dict[str, str] = {"id": cand}
            if right.strip():
                res["title"] = right.strip()
            return res
    m = re.search(r"AOC[-\s]?(\d{2,3})", text, re.IGNORECASE)
    if m:
        aoc_id = f"AOC-{m.group(1)}"
        return {"id": aoc_id, "title": text}
    return {"id": default_id, "title": text or "Security Policy Check"}


def get_catalog_descriptor(catalog_path: Union[Path, str], rel_label: Optional[str] = None) -> Dict[str, str]:
    """Builds an `engine.catalogs[]` descriptor with version, sha256, and last_updated."""
    p = Path(catalog_path)
    desc: Dict[str, str] = {"path": p.name, "version": "1.0.0"}
    try:
        resolved = p.resolve()
    except OSError:
        resolved = p
    if rel_label:
        desc["path"] = rel_label
    elif REPO_ROOT in resolved.parents:
        desc["path"] = str(resolved.relative_to(REPO_ROOT)).replace("\\", "/")
    else:
        desc["path"] = str(resolved if p.exists() else p).replace("\\", "/")

    if p.is_file():
        desc["sha256"] = sha256_file(p)
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            meta = data.get("catalog_metadata", {}) if isinstance(data, dict) else {}
            if isinstance(meta, dict):
                if meta.get("version"):
                    desc["version"] = str(meta["version"])
                last_upd = meta.get("last_updated") or meta.get("retrieved_at")
                if isinstance(last_upd, str) and len(last_upd) >= 10:
                    desc["last_updated"] = last_upd[:10]
        except Exception:
            pass
    return desc


def validate_finding_envelope(payload: Any) -> List[str]:
    """
    Validates a Normalized Finding Envelope dictionary against `rules/finding_schema.json`
    using 100% Python 3 stdlib. Returns a list of validation error messages (empty if valid).
    """
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["Root payload must be a JSON object."]

    allowed_top = {"schema_version", "engine", "generated_at", "target", "scope", "findings"}
    req_top = {"schema_version", "engine", "generated_at", "scope", "findings"}
    for k in req_top - set(payload.keys()):
        errors.append(f"Missing required root field: '{k}'")
    for k in set(payload.keys()) - allowed_top:
        errors.append(f"Unexpected root field: '{k}'")

    sv = payload.get("schema_version")
    if sv is not None and (not isinstance(sv, str) or not _SCHEMA_VER_RE.match(sv)):
        errors.append(f"Invalid schema_version: {sv!r}")

    eng = payload.get("engine")
    if isinstance(eng, dict):
        for rk in ("name", "version"):
            if not isinstance(eng.get(rk), str) or not eng.get(rk):
                errors.append(f"engine.{rk} must be a non-empty string")
        for uk in set(eng.keys()) - {"name", "version", "catalogs"}:
            errors.append(f"Unexpected engine field: '{uk}'")
        cats = eng.get("catalogs")
        if cats is not None:
            if not isinstance(cats, list):
                errors.append("engine.catalogs must be an array")
            else:
                for idx, c in enumerate(cats):
                    if not isinstance(c, dict):
                        errors.append(f"engine.catalogs[{idx}] must be an object")
                        continue
                    for rk in ("path", "version"):
                        if not isinstance(c.get(rk), str) or not c.get(rk):
                            errors.append(f"engine.catalogs[{idx}].{rk} required")
                    for uk in set(c.keys()) - {"path", "version", "sha256", "last_updated"}:
                        errors.append(f"Unexpected engine.catalogs[{idx}] field: '{uk}'")
                    if "sha256" in c and (not isinstance(c["sha256"], str) or not _SHA256_RE.match(c["sha256"])):
                        errors.append(f"Invalid engine.catalogs[{idx}].sha256")
    elif eng is not None:
        errors.append("engine must be an object")

    if "generated_at" in payload and not isinstance(payload.get("generated_at"), str):
        errors.append("generated_at must be an ISO-8601 string")

    tgt = payload.get("target")
    if tgt is not None:
        if not isinstance(tgt, dict):
            errors.append("target must be an object")
        else:
            for uk in set(tgt.keys()) - {"identifier", "provenance_file", "commit", "checked_out_ref"}:
                errors.append(f"Unexpected target field: '{uk}'")
            if "checked_out_ref" in tgt and not isinstance(tgt.get("checked_out_ref"), str):
                errors.append("target.checked_out_ref must be a string")

    scope = payload.get("scope")
    if isinstance(scope, dict):
        if "assessed_controls" not in scope or not isinstance(scope.get("assessed_controls"), list):
            errors.append("scope.assessed_controls must be an array")
        else:
            for ctl in scope["assessed_controls"]:
                if not isinstance(ctl, str) or not _CONTROL_ID_RE.match(ctl):
                    errors.append(f"Invalid scope.assessed_controls entry: {ctl!r}")
        for aoc_item in scope.get("assessed_aocs", []) or []:
            if not isinstance(aoc_item, str) or not _AOC_ID_RE.match(aoc_item):
                errors.append(f"Invalid scope.assessed_aocs entry: {aoc_item!r}")
        for uk in set(scope.keys()) - {"assessed_controls", "assessed_aocs", "ecosystems", "limitations", "files_inspected", "languages"}:
            errors.append(f"Unexpected scope field: '{uk}'")
        fi = scope.get("files_inspected")
        if fi is not None:
            if not isinstance(fi, dict):
                errors.append("scope.files_inspected must be an object")
            else:
                req_fi = {"total", "python", "polyglot_source", "manifests", "deploy_iac", "os_config"}
                allowed_fi = req_fi | {"workspace_files_total"}
                for rk in req_fi - set(fi.keys()):
                    errors.append(f"scope.files_inspected missing required field '{rk}'")
                for uk in set(fi.keys()) - allowed_fi:
                    errors.append(f"Unexpected scope.files_inspected field: '{uk}'")
                for k, v in fi.items():
                    if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                        errors.append(f"scope.files_inspected.{k} must be a non-negative integer")
        langs = scope.get("languages")
        if langs is not None:
            if not isinstance(langs, list):
                errors.append("scope.languages must be an array")
            else:
                req_lang = {"language", "files_inspected", "counts"}
                allowed_lang = req_lang | {"approved_mode_evidence", "cmvp_status_note"}
                req_counts = {"FAIL", "WARN", "NEEDS_REVIEW", "CANNOT_DETERMINE_STATICALLY", "PASS"}
                for idx, item in enumerate(langs):
                    lpfx = f"scope.languages[{idx}]"
                    if not isinstance(item, dict):
                        errors.append(f"{lpfx} must be an object")
                        continue
                    for rk in req_lang - set(item.keys()):
                        errors.append(f"{lpfx} missing required field '{rk}'")
                    for uk in set(item.keys()) - allowed_lang:
                        errors.append(f"Unexpected {lpfx} field: '{uk}'")
                    if "language" in item and (not isinstance(item["language"], str) or not item["language"]):
                        errors.append(f"{lpfx}.language must be a non-empty string")
                    if "files_inspected" in item:
                        lfi = item["files_inspected"]
                        if isinstance(lfi, bool) or not isinstance(lfi, int) or lfi < 0:
                            errors.append(f"{lpfx}.files_inspected must be a non-negative integer")
                    if "approved_mode_evidence" in item:
                        ame = item["approved_mode_evidence"]
                        if not isinstance(ame, list) or not all(isinstance(x, str) for x in ame):
                            errors.append(f"{lpfx}.approved_mode_evidence must be an array of strings")
                    if "cmvp_status_note" in item and not isinstance(item["cmvp_status_note"], str):
                        errors.append(f"{lpfx}.cmvp_status_note must be a string")
                    cnts = item.get("counts")
                    if cnts is not None:
                        if not isinstance(cnts, dict):
                            errors.append(f"{lpfx}.counts must be an object")
                        else:
                            for rk in req_counts - set(cnts.keys()):
                                errors.append(f"{lpfx}.counts missing required field '{rk}'")
                            for uk in set(cnts.keys()) - req_counts:
                                errors.append(f"Unexpected {lpfx}.counts field: '{uk}'")
                            for ck, cv in cnts.items():
                                if isinstance(cv, bool) or not isinstance(cv, int) or cv < 0:
                                    errors.append(f"{lpfx}.counts.{ck} must be a non-negative integer")
    elif scope is not None:
        errors.append("scope must be an object")

    findings = payload.get("findings")
    if not isinstance(findings, list):
        errors.append("findings must be an array")
        return errors

    req_finding = {
        "finding_id",
        "rule_id",
        "aoc",
        "controls",
        "determination",
        "subject",
        "location",
        "detection",
        "title",
        "message",
    }
    allowed_finding = req_finding | {
        "determination_detail",
        "severity",
        "remediation",
        "evidence",
        "extensions",
    }

    for i, f in enumerate(findings):
        pfx = f"findings[{i}]"
        if not isinstance(f, dict):
            errors.append(f"{pfx} must be an object")
            continue
        for rk in req_finding - set(f.keys()):
            errors.append(f"{pfx}: missing required field '{rk}'")
        for uk in set(f.keys()) - allowed_finding:
            errors.append(f"{pfx}: unexpected field '{uk}'")

        fid = f.get("finding_id")
        if fid is not None and (not isinstance(fid, str) or not _FINDING_ID_RE.match(fid)):
            errors.append(f"{pfx}.finding_id invalid: {fid!r}")

        aoc = f.get("aoc")
        if isinstance(aoc, dict):
            if not isinstance(aoc.get("id"), str) or not _AOC_ID_RE.match(aoc["id"]):
                errors.append(f"{pfx}.aoc.id invalid: {aoc.get('id')!r}")
            for uk in set(aoc.keys()) - {"id", "title"}:
                errors.append(f"{pfx}.aoc unexpected field '{uk}'")
        else:
            errors.append(f"{pfx}.aoc must be an object")

        ctls = f.get("controls")
        if not isinstance(ctls, list) or len(ctls) < 1:
            errors.append(f"{pfx}.controls must be a non-empty array")
        else:
            if len(ctls) != len(set(ctls)):
                errors.append(f"{pfx}.controls must have unique items")
            for c in ctls:
                if not isinstance(c, str) or not _CONTROL_ID_RE.match(c):
                    errors.append(f"{pfx}.controls invalid control_id: {c!r}")

        det = f.get("determination")
        if det not in VALID_DETERMINATIONS:
            errors.append(f"{pfx}.determination invalid: {det!r}")

        det_detail = f.get("determination_detail")
        if det_detail is not None and (not isinstance(det_detail, str) or not _DET_DETAIL_RE.match(det_detail)):
            errors.append(f"{pfx}.determination_detail invalid: {det_detail!r}")

        sev = f.get("severity")
        if sev is not None and sev not in VALID_SEVERITIES:
            errors.append(f"{pfx}.severity invalid: {sev!r}")

        if det in ("FAIL", "WARN"):
            if not sev:
                errors.append(f"{pfx}: severity is required when determination is {det}")
            if not f.get("remediation"):
                errors.append(f"{pfx}: remediation is required when determination is {det}")

        subj = f.get("subject")
        if isinstance(subj, dict):
            if subj.get("kind") not in VALID_SUBJECT_KINDS:
                errors.append(f"{pfx}.subject.kind invalid: {subj.get('kind')!r}")
            if not isinstance(subj.get("name"), str) or not subj.get("name"):
                errors.append(f"{pfx}.subject.name required")
            for uk in set(subj.keys()) - {"kind", "name", "version", "ecosystem", "parameters"}:
                errors.append(f"{pfx}.subject unexpected field '{uk}'")
            params = subj.get("parameters")
            if params is not None:
                if not isinstance(params, dict):
                    errors.append(f"{pfx}.subject.parameters must be an object")
                else:
                    for uk in set(params.keys()) - {"mode", "key_bits", "curve", "purpose"}:
                        errors.append(f"{pfx}.subject.parameters unexpected field '{uk}'")
                    if "purpose" in params and params["purpose"] not in VALID_PURPOSES:
                        errors.append(f"{pfx}.subject.parameters.purpose invalid: {params['purpose']!r}")
                    if "key_bits" in params and (not isinstance(params["key_bits"], int) or params["key_bits"] < 0):
                        errors.append(f"{pfx}.subject.parameters.key_bits invalid")
        else:
            errors.append(f"{pfx}.subject must be an object")

        loc = f.get("location")
        if isinstance(loc, dict):
            lkind = loc.get("kind")
            if lkind not in VALID_LOCATION_KINDS:
                errors.append(f"{pfx}.location.kind invalid: {lkind!r}")
            if lkind in ("file", "manifest") and (not isinstance(loc.get("path"), str) or not loc.get("path")):
                errors.append(f"{pfx}.location.path is required when location.kind is {lkind}")
            for uk in set(loc.keys()) - {"kind", "path", "line_start", "line_end", "column"}:
                errors.append(f"{pfx}.location unexpected field '{uk}'")
            for lk in ("line_start", "line_end", "column"):
                if lk in loc and (not isinstance(loc[lk], int) or loc[lk] < 1):
                    errors.append(f"{pfx}.location.{lk} must be integer >= 1")
        else:
            errors.append(f"{pfx}.location must be an object")

        det_obj = f.get("detection")
        if isinstance(det_obj, dict):
            if det_obj.get("method") not in VALID_DETECTION_METHODS:
                errors.append(f"{pfx}.detection.method invalid: {det_obj.get('method')!r}")
            if det_obj.get("confidence") not in VALID_CONFIDENCES:
                errors.append(f"{pfx}.detection.confidence invalid: {det_obj.get('confidence')!r}")
            for uk in set(det_obj.keys()) - {"method", "confidence"}:
                errors.append(f"{pfx}.detection unexpected field '{uk}'")
        else:
            errors.append(f"{pfx}.detection must be an object")

        title = f.get("title")
        if not isinstance(title, str) or not title or len(title) > 200:
            errors.append(f"{pfx}.title must be 1..200 chars")

        ev = f.get("evidence")
        if ev is not None:
            if not isinstance(ev, dict):
                errors.append(f"{pfx}.evidence must be an object")
            else:
                for uk in set(ev.keys()) - {"snippet", "references"}:
                    errors.append(f"{pfx}.evidence unexpected field '{uk}'")
                if "snippet" in ev and (not isinstance(ev["snippet"], str) or len(ev["snippet"]) > 500):
                    errors.append(f"{pfx}.evidence.snippet must be string <= 500 chars")

        ext = f.get("extensions")
        if ext is not None:
            if not isinstance(ext, dict):
                errors.append(f"{pfx}.extensions must be an object")
            else:
                fips_ext = ext.get("fips")
                if fips_ext is not None:
                    if not isinstance(fips_ext, dict):
                        errors.append(f"{pfx}.extensions.fips must be an object")
                    else:
                        allowed_fips = {
                            "fips_status",
                            "module_name",
                            "cmvp_cert",
                            "cert_standard",
                            "cert_status",
                            "operational_environment",
                            "approved_mode_evidence",
                        }
                        for uk in set(fips_ext.keys()) - allowed_fips:
                            errors.append(f"{pfx}.extensions.fips unexpected field '{uk}'")
                        if "fips_status" in fips_ext and fips_ext["fips_status"] not in VALID_FIPS_STATUSES:
                            errors.append(f"{pfx}.extensions.fips.fips_status invalid")
                        if "cmvp_cert" in fips_ext and (
                            not isinstance(fips_ext["cmvp_cert"], str) or not _CMVP_CERT_RE.match(fips_ext["cmvp_cert"])
                        ):
                            errors.append(f"{pfx}.extensions.fips.cmvp_cert invalid")
                        if "cert_standard" in fips_ext and fips_ext["cert_standard"] not in VALID_CERT_STANDARDS:
                            errors.append(f"{pfx}.extensions.fips.cert_standard invalid")
                        if "cert_status" in fips_ext and fips_ext["cert_status"] not in VALID_CERT_STATUSES:
                            errors.append(f"{pfx}.extensions.fips.cert_status invalid")

    return errors


# ==============================================================================
# DECLARATIVE LANGUAGE PROFILE RULE PACK VALIDATOR (Phase B Step B1)
# ==============================================================================

_PACK_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
_PACK_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_GROUP_PLACEHOLDER_RE = re.compile(r"\{group(\d+)\}")

VALID_PROFILE_LANGUAGES: FrozenSet[str] = frozenset({
    "python",
    "go",
    "java",
    "node",
    "native",
    "rust",
    "dotnet",
})
VALID_PACK_ASSET_KINDS: FrozenSet[str] = frozenset({"algorithm", "protocol"})
VALID_PACK_CONFIDENCES: FrozenSet[str] = frozenset({"HIGH", "MEDIUM"})
KNOWN_MANIFEST_NAMES: FrozenSet[str] = frozenset({
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "package.json",
    "package-lock.json",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "go.mod",
    "go.sum",
    "Cargo.toml",
    "Cargo.lock",
    "packages.lock.json",
})


def validate_profile_pack(
    payload: Any,
    *,
    valid_ecosystems: Optional[Collection[str]] = None,
    valid_manifests: Optional[Collection[str]] = None,
) -> List[str]:
    """
    Validates a declarative language profile rule pack (`rules/profiles/*.json`)
    using 100% Python 3.9+ stdlib. Returns a list of validation error messages
    (empty if valid).
    """
    errors: List[str] = []
    if not isinstance(payload, dict):
        return ["Root profile pack payload must be a JSON object."]

    allowed_ecosystems: Set[str] = (
        {str(e) for e in valid_ecosystems}
        if valid_ecosystems is not None
        else set(ECOSYSTEM_ALIASES.keys())
    )
    allowed_manifests: Set[str] = (
        {str(m) for m in valid_manifests}
        if valid_manifests is not None
        else set(KNOWN_MANIFEST_NAMES)
    )

    req_top = {"catalog_metadata", "asset_patterns"}
    allowed_top = {"$schema", "catalog_metadata", "manifests", "asset_patterns"}
    for rk in sorted(req_top - set(payload.keys())):
        errors.append(f"Missing required root field: '{rk}'")
    for uk in sorted(set(payload.keys()) - allowed_top):
        errors.append(f"Unexpected root field: '{uk}'")

    def _validate_manifests_list(raw_manifests: Any, field_label: str) -> None:
        if not isinstance(raw_manifests, list):
            errors.append(f"{field_label} must be an array")
            return
        for m_idx, m_name in enumerate(raw_manifests):
            if not isinstance(m_name, str) or not m_name.strip():
                errors.append(f"{field_label}[{m_idx}] must be a non-empty string")
            elif m_name not in allowed_manifests:
                errors.append(f"Unknown manifest name in {field_label}[{m_idx}]: {m_name!r}")

    if "manifests" in payload:
        _validate_manifests_list(payload["manifests"], "manifests")

    meta = payload.get("catalog_metadata")
    if not isinstance(meta, dict):
        if "catalog_metadata" in payload:
            errors.append("catalog_metadata must be an object")
    else:
        req_meta = {"title", "version", "last_updated", "language", "ecosystem"}
        allowed_meta = req_meta | {"manifests", "description"}
        for rk in sorted(req_meta - set(meta.keys())):
            errors.append(f"catalog_metadata missing required field: '{rk}'")
        for uk in sorted(set(meta.keys()) - allowed_meta):
            errors.append(f"Unexpected catalog_metadata field: '{uk}'")

        for str_key in ("title", "version", "last_updated", "language", "ecosystem"):
            if str_key in meta and (not isinstance(meta[str_key], str) or not meta[str_key].strip()):
                errors.append(f"catalog_metadata.{str_key} must be a non-empty string")

        ver = meta.get("version")
        if isinstance(ver, str) and ver.strip() and not _PACK_VERSION_RE.match(ver):
            errors.append(f"Invalid catalog_metadata.version: {ver!r}")

        last_upd = meta.get("last_updated")
        if isinstance(last_upd, str) and last_upd.strip() and not _PACK_DATE_RE.match(last_upd):
            errors.append(f"Invalid catalog_metadata.last_updated: {last_upd!r}")

        lang = meta.get("language")
        if isinstance(lang, str) and lang.strip() and lang not in VALID_PROFILE_LANGUAGES:
            errors.append(f"Invalid catalog_metadata.language: {lang!r}")

        eco = meta.get("ecosystem")
        if isinstance(eco, str) and eco.strip() and eco not in allowed_ecosystems:
            errors.append(f"Unknown catalog_metadata.ecosystem: {eco!r}")

        if "manifests" in meta:
            _validate_manifests_list(meta["manifests"], "catalog_metadata.manifests")

    patterns = payload.get("asset_patterns")
    if not isinstance(patterns, list):
        if "asset_patterns" in payload:
            errors.append("asset_patterns must be an array")
        return errors

    req_pattern = {"id", "regex", "asset_kind", "api", "detection_method", "confidence"}
    allowed_pattern = req_pattern | {
        "name",
        "name_map",
        "name_group",
        "name_prefix",
        "mode",
        "purpose",
        "key_bits_group",
        "curve_group",
        "curve_prefix",
        "extra",
        "exclude_if_matched",
        "group",
    }
    seen_ids: Set[str] = set()

    for idx, entry in enumerate(patterns):
        pfx = f"asset_patterns[{idx}]"
        if not isinstance(entry, dict):
            errors.append(f"{pfx} must be an object")
            continue

        for rk in sorted(req_pattern - set(entry.keys())):
            errors.append(f"{pfx}: missing required field '{rk}'")
        for uk in sorted(set(entry.keys()) - allowed_pattern):
            errors.append(f"{pfx}: unexpected field '{uk}'")

        pat_id = entry.get("id")
        if "id" in entry:
            if not isinstance(pat_id, str) or not pat_id.strip():
                errors.append(f"{pfx}.id must be a non-empty string")
            elif pat_id in seen_ids:
                errors.append(f"{pfx}.id duplicate pattern id: {pat_id!r}")
            else:
                seen_ids.add(pat_id)

        compiled_re: Optional[re.Pattern[str]] = None
        raw_re = entry.get("regex")
        if "regex" in entry:
            if not isinstance(raw_re, str) or not raw_re:
                errors.append(f"{pfx}.regex must be a non-empty string")
            else:
                try:
                    compiled_re = re.compile(raw_re)
                except re.error as exc:
                    errors.append(f"{pfx}.regex invalid regular expression: {exc}")

        akind = entry.get("asset_kind")
        if "asset_kind" in entry and akind not in VALID_PACK_ASSET_KINDS:
            errors.append(f"{pfx}.asset_kind invalid: {akind!r}")

        has_name = "name" in entry
        has_name_map = "name_map" in entry
        has_name_prefix = "name_prefix" in entry
        if not (has_name or has_name_map or has_name_prefix):
            errors.append(f"{pfx}: must define 'name', 'name_map', or 'name_prefix'")
        if has_name and (not isinstance(entry.get("name"), str) or not entry["name"].strip()):
            errors.append(f"{pfx}.name must be a non-empty string")
        if has_name_map:
            nm = entry.get("name_map")
            if not isinstance(nm, dict) or not nm:
                errors.append(f"{pfx}.name_map must be a non-empty object")
            else:
                for mk, mv in nm.items():
                    if not isinstance(mk, str) or not mk or not isinstance(mv, str) or not mv.strip():
                        errors.append(f"{pfx}.name_map keys and values must be non-empty strings")
                        break
        if has_name_prefix and not isinstance(entry.get("name_prefix"), str):
            errors.append(f"{pfx}.name_prefix must be a string")

        api_val = entry.get("api")
        if "api" in entry:
            if not isinstance(api_val, str) or not api_val.strip():
                errors.append(f"{pfx}.api must be a non-empty string")
            elif compiled_re is not None:
                for gm in _GROUP_PLACEHOLDER_RE.finditer(api_val):
                    g_idx = int(gm.group(1))
                    if g_idx < 1 or g_idx > compiled_re.groups:
                        errors.append(
                            f"{pfx}.api placeholder '{{group{g_idx}}}' exceeds regex group count ({compiled_re.groups})"
                        )

        d_method = entry.get("detection_method")
        if "detection_method" in entry and d_method != "lexical":
            errors.append(f"{pfx}.detection_method must be 'lexical', got {d_method!r}")

        conf = entry.get("confidence")
        if "confidence" in entry and conf not in VALID_PACK_CONFIDENCES:
            errors.append(f"{pfx}.confidence invalid: {conf!r}")

        if "mode" in entry and (not isinstance(entry.get("mode"), str) or not entry["mode"].strip()):
            errors.append(f"{pfx}.mode must be a non-empty string")

        if "purpose" in entry and entry.get("purpose") not in VALID_PURPOSES:
            errors.append(f"{pfx}.purpose invalid: {entry.get('purpose')!r}")

        for g_field in ("name_group", "key_bits_group", "curve_group"):
            if g_field in entry:
                g_val = entry.get(g_field)
                if isinstance(g_val, bool) or not isinstance(g_val, int) or g_val < 1:
                    errors.append(f"{pfx}.{g_field} must be an integer >= 1")
                elif compiled_re is not None and g_val > compiled_re.groups:
                    errors.append(
                        f"{pfx}.{g_field} ({g_val}) exceeds regex group count ({compiled_re.groups})"
                    )

        if "curve_prefix" in entry and not isinstance(entry.get("curve_prefix"), str):
            errors.append(f"{pfx}.curve_prefix must be a string")

        if "extra" in entry:
            ext_val = entry.get("extra")
            if not isinstance(ext_val, dict) or not all(isinstance(k, str) for k in ext_val.keys()):
                errors.append(f"{pfx}.extra must be a JSON object")

        if "exclude_if_matched" in entry:
            ex_re = entry.get("exclude_if_matched")
            if not isinstance(ex_re, str) or not ex_re:
                errors.append(f"{pfx}.exclude_if_matched must be a non-empty string")
            else:
                try:
                    re.compile(ex_re)
                except re.error as exc:
                    errors.append(f"{pfx}.exclude_if_matched invalid regular expression: {exc}")

        if "group" in entry and (not isinstance(entry.get("group"), str) or not entry["group"].strip()):
            errors.append(f"{pfx}.group must be a non-empty string")

    return errors
