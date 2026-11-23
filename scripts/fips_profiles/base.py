#!/usr/bin/env python3
"""
fips_profiles/base.py - Core Language Profile Contract & Shared Lexical Helpers
================================================================================

Defines the stable, zero-dependency (Python 3.9+ stdlib) contract shared across
all FIPSDiscovery language profiles (`python`, `go`, `java`, `node`, `native`,
`rust`, `dotnet`) and the core assessment engine (`fips_discovery.py`).

Design Invariants:
  - 100% Python 3.9+ Standard Library only; zero third-party dependencies.
  - Zero disk I/O at import time.
  - Acyclic imports: never imports `fips_discovery` or sibling profile modules.
  - Profiles receive bounded views (`ScanContext`, `EvaluationAPI`) rather than
    holding references to `WorkspaceCryptoScanner` or `FIPSAssessmentEngine`.
"""

import json
import re
import sys
from pathlib import Path
from types import MappingProxyType
from typing import (
    Any,
    Callable,
    Collection,
    Dict,
    FrozenSet,
    List,
    Mapping,
    Optional,
    Pattern,
    Sequence,
    Set,
    Tuple,
    Union,
)

try:
    from grc_common import (
        ECOSYSTEM_ALIASES,
        KNOWN_MANIFEST_NAMES,
        validate_profile_pack,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from grc_common import (
        ECOSYSTEM_ALIASES,
        KNOWN_MANIFEST_NAMES,
        validate_profile_pack,
    )

MAX_TEXT_READ_BYTES = 4 * 1024 * 1024
DEFAULT_PROFILES_DIR: Path = Path(__file__).resolve().parent.parent.parent / "rules" / "profiles"

# ==============================================================================
# SHARED LEXICAL & REDACTION HELPERS
# ==============================================================================

_SECURITY_VAR_RE = re.compile(
    r"(token|secret|key|apikey|api_key|nonce|iv|salt|otp|passwd|password|session|csrf|auth|seed)",
    re.IGNORECASE,
)
_NONSEC_HINT_RE = re.compile(
    r"(etag|cache_key|cachekey|checksum_nonsec|shard_key|bucket_hash|avatar_hash|color_hash)",
    re.IGNORECASE,
)
_SECRET_ASSIGN_REDACT_RE = re.compile(
    r"""((?:key|secret|password|passwd|token|api_key)\s*[:=]\s*)(['"][^'"]{6,}['"])""",
    re.IGNORECASE,
)


def _redact_snippet(line: str) -> str:
    """Redacts potential literal secret values while preserving cryptographic API syntax."""
    s = line.strip()
    s = _SECRET_ASSIGN_REDACT_RE.sub(r'\1"<REDACTED>"', s)
    return s[:500]


def _strip_c_style_comments(source: str) -> List[str]:
    """
    Strips `//` and `/* ... */` comments while preserving exact 1-based line numbers
    for Go, Java, Kotlin, JS/TS, C/C++, Rust, and C#.
    """
    out_chars: List[str] = []
    i = 0
    n = len(source)
    in_block = False
    in_str: Optional[str] = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_block:
            if ch == "*" and nxt == "/":
                in_block = False
                out_chars.append("  ")
                i += 2
            else:
                out_chars.append("\n" if ch == "\n" else " ")
                i += 1
            continue
        if in_str:
            out_chars.append(ch)
            if ch == "\\" and i + 1 < n:
                out_chars.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            out_chars.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            in_block = True
            out_chars.append("  ")
            i += 2
            continue
        out_chars.append(ch)
        i += 1
    return "".join(out_chars).splitlines()


# ==============================================================================
# INTERNAL DISCOVERY HIT & CBOM ASSET MODEL
# ==============================================================================

class CryptoAssetRecord:
    """Represents a discovered cryptographic asset for CycloneDX 1.6 CBOM & policy evaluation."""

    def __init__(
        self,
        asset_type: str,  # "algorithm" | "protocol" | "related-crypto-material" | "certificate"
        name: str,
        language: str,
        file_path: str,
        line_start: Optional[int],
        api: str,
        detection_method: str,
        confidence: str,
        mode: Optional[str] = None,
        key_bits: Optional[int] = None,
        curve: Optional[str] = None,
        purpose: str = "unknown",
        snippet: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ):
        self.asset_type = asset_type
        self.name = name.lower().strip()
        self.language = language
        self.file_path = file_path.replace("\\", "/").lstrip("./")
        self.line_start = line_start
        self.api = api
        self.detection_method = detection_method
        self.confidence = confidence
        self.mode = mode.upper() if mode else None
        self.key_bits = key_bits
        self.curve = curve
        self.purpose = purpose
        self.snippet = _redact_snippet(snippet) if snippet else ""
        self.extra = extra or {}


# ==============================================================================
# CANONICAL SIGNAL KIND CONSTANTS & DECLARATIVE CONFLICT MAP
# ==============================================================================

class SignalKind:
    """
    Canonical `config_signals[i]["kind"]` string constants emitted across
    `fips_discovery.py` (core/platform scanners) and `fips_profiles/*.py`.
    """

    # Core / platform signals (evaluated in core engine, never moved to profiles)
    KERNEL_FIPS_ENABLED: str = "kernel_fips_enabled"
    KERNEL_FIPS_DISABLED: str = "kernel_fips_disabled"
    KERNEL_FIPS_MISSING: str = "kernel_fips_missing"
    CRYPTO_POLICY_FIPS: str = "crypto_policy_fips"
    CRYPTO_POLICY_NON_FIPS: str = "crypto_policy_non_fips"
    OPENSSL_FIPS_ENABLED: str = "openssl_fips_enabled"
    OPENSSL_FIPS_DISABLED: str = "openssl_fips_disabled"
    OPENSSL_1X_FIPS_API: str = "openssl_1x_fips_api"
    DOCKERFILE_BASE_IMAGE: str = "dockerfile_base_image"

    # Java signals
    JAVA_FIPS_ENABLED: str = "java_fips_enabled"
    JAVA_APPROVED_ONLY_ENABLED: str = "java_approved_only_enabled"
    JAVA_FIPS_PROVIDER_NOT_FIRST: str = "java_fips_provider_not_first"
    JAVA_NON_FIPS_BC_COREGISTERED: str = "java_non_fips_bc_coregistered"
    JAVA_FIPS_DISABLED: str = "java_fips_disabled"

    # Python signals
    PYTHON_FIPS_MODE_UNENFORCED: str = "python_fips_mode_unenforced"
    DOCKERFILE_PYTHON_SYSTEM_OPENSSL: str = "dockerfile_python_system_openssl"
    DOCKERFILE_PYTHON_PYPI_WHEEL: str = "dockerfile_python_pypi_wheel"

    # Go signals
    GO_FIPS_ENABLED: str = "go_fips_enabled"
    GO_FIPS_PERMISSIVE_ON: str = "go_fips_permissive_on"
    GO_FIPS_DISABLED: str = "go_fips_disabled"
    GO_BORINGCRYPTO_ENABLED: str = "go_boringcrypto_enabled"
    GO_MOD_VERSION_LEGACY: str = "go_mod_version_legacy"
    GO_FIPS140_BUILD_VALIDATED: str = "go_fips140_build_validated"
    GO_FIPS140_BUILD_UNVALIDATED: str = "go_fips140_build_unvalidated"
    GO_BORINGCRYPTO_CGO_DISABLED: str = "go_boringcrypto_cgo_disabled"

    # Node.js / JS / TS signals
    NODE_FIPS_ENABLED: str = "node_fips_enabled"
    NODE_FIPS_MUTABLE_ENABLED: str = "node_fips_mutable_enabled"
    NODE_FIPS_DISABLED: str = "node_fips_disabled"
    NODE_OPENSSL_CONF: str = "node_openssl_conf"

    # Rust signals
    RUST_FIPS_FEATURE: str = "rust_fips_feature"

    # .NET / C# signals
    DOTNET_FIPS_ENABLED: str = "dotnet_fips_enabled"
    DOTNET_FIPS_DISABLED: str = "dotnet_fips_disabled"

    @classmethod
    def all_kinds(cls) -> FrozenSet[str]:
        """Returns the complete set of declared signal kind string constants."""
        return frozenset(
            v
            for k, v in cls.__dict__.items()
            if k.isupper() and isinstance(v, str)
        )


CORE_SIGNAL_KINDS: FrozenSet[str] = frozenset({
    SignalKind.KERNEL_FIPS_ENABLED,
    SignalKind.KERNEL_FIPS_DISABLED,
    SignalKind.KERNEL_FIPS_MISSING,
    SignalKind.CRYPTO_POLICY_FIPS,
    SignalKind.CRYPTO_POLICY_NON_FIPS,
    SignalKind.OPENSSL_FIPS_ENABLED,
    SignalKind.OPENSSL_FIPS_DISABLED,
    SignalKind.OPENSSL_1X_FIPS_API,
    SignalKind.DOCKERFILE_BASE_IMAGE,
})

CONFLICTING_MODE_FLAGS: Mapping[str, str] = MappingProxyType({
    SignalKind.OPENSSL_FIPS_ENABLED: SignalKind.OPENSSL_FIPS_DISABLED,
    SignalKind.JAVA_FIPS_ENABLED: SignalKind.JAVA_FIPS_DISABLED,
})


# ==============================================================================
# PROFILE INTERFACES: SCAN CONTEXT, EVALUATION API & LANGUAGE PROFILE
# ==============================================================================

class ScanContext:
    """Bounded read/write surface passed from WorkspaceCryptoScanner to profiles."""

    def __init__(
        self,
        workspace_root: Path,
        assets: Optional[List[CryptoAssetRecord]] = None,
        config_signals: Optional[List[Dict[str, Any]]] = None,
        read_text_fn: Optional[Callable[[Path], Optional[str]]] = None,
        max_bytes: int = MAX_TEXT_READ_BYTES,
        profile_packs: Optional[Mapping[str, "LoadedProfilePack"]] = None,
    ) -> None:
        self.workspace_root: Path = Path(workspace_root).resolve()
        self.assets: List[CryptoAssetRecord] = assets if assets is not None else []
        self.config_signals: List[Dict[str, Any]] = config_signals if config_signals is not None else []
        self._read_text_fn: Optional[Callable[[Path], Optional[str]]] = read_text_fn
        self._max_bytes: int = max_bytes
        self.profile_packs: Optional[Mapping[str, "LoadedProfilePack"]] = (
            MappingProxyType(dict(profile_packs)) if profile_packs is not None else None
        )

    def get_profile_pack(self, language: str) -> "LoadedProfilePack":
        """Returns the bound profile pack for `language`, falling back to the default lazy loader."""
        if self.profile_packs is not None:
            pack = self.profile_packs.get(language)
            if pack is None:
                raise ProfilePackError(f"Required profile pack for language '{language}' is not loaded")
            return pack
        return get_profile_pack(language)

    def read_text(self, fpath: Path) -> Optional[str]:
        """Reads UTF-8 text from `fpath` while enforcing the 4 MB cap and ignoring decode errors."""
        if self._read_text_fn is not None:
            return self._read_text_fn(fpath)
        try:
            if fpath.stat().st_size > self._max_bytes:
                return None
            return fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return None


class EvaluationAPI:
    """
    Razor-thin engine bridge for per-language signal evaluation (wired in Phase B3b).

    Profiles never hold a reference to `FIPSAssessmentEngine`; instead, they read
    immutable views of loaded catalogs and emit mode flags and normalized findings
    through these bounded callbacks.
    """

    def __init__(
        self,
        policy: Optional[Mapping[str, Any]] = None,
        cmvp_catalog: Optional[Mapping[str, Any]] = None,
        record_mode_flag_fn: Optional[Callable[[str, str, str], None]] = None,
        add_finding_fn: Optional[Callable[..., None]] = None,
        has_mode_flag_fn: Optional[Callable[[str, str], bool]] = None,
        has_any_signal_fn: Optional[Callable[[Collection[str], str], bool]] = None,
    ) -> None:
        self._policy: Mapping[str, Any] = (
            policy if isinstance(policy, MappingProxyType) else MappingProxyType(policy or {})
        )
        self._cmvp_catalog: Mapping[str, Any] = (
            cmvp_catalog if isinstance(cmvp_catalog, MappingProxyType) else MappingProxyType(cmvp_catalog or {})
        )
        self._record_mode_flag_fn = record_mode_flag_fn
        self._add_finding_fn = add_finding_fn
        self._has_mode_flag_fn = has_mode_flag_fn
        self._has_any_signal_fn = has_any_signal_fn

    @property
    def policy(self) -> Mapping[str, Any]:
        """Read-only view of the loaded FIPS algorithm policy catalog."""
        return self._policy

    @property
    def cmvp_catalog(self) -> Mapping[str, Any]:
        """Read-only view of the loaded CMVP reference catalog."""
        return self._cmvp_catalog

    def record_mode_flag(self, flag: str, tag: str, path: str = "") -> None:
        """Records an approved-mode configuration flag and its evidence tag."""
        if self._record_mode_flag_fn is None:
            raise NotImplementedError("EvaluationAPI.record_mode_flag is not bound")
        self._record_mode_flag_fn(flag, tag, path)

    def add_finding(self, **kwargs: Any) -> None:
        """Emits a normalized finding through the owning assessment engine."""
        if self._add_finding_fn is None:
            raise NotImplementedError("EvaluationAPI.add_finding is not bound")
        self._add_finding_fn(**kwargs)

    def has_mode_flag(self, flag: str, path: str = "") -> bool:
        """Checks whether a mode flag has been recorded (optionally scoped by path)."""
        if self._has_mode_flag_fn is None:
            raise NotImplementedError("EvaluationAPI.has_mode_flag is not bound")
        return bool(self._has_mode_flag_fn(flag, path))

    def has_any_signal(self, kinds: Collection[str], path: str = "") -> bool:
        """
        Order-independent check for whether any scanned config signal matches `kinds`
        (optionally scoped to the component subtree of `path`).
        """
        if self._has_any_signal_fn is None:
            return False
        return bool(self._has_any_signal_fn(kinds, path))


class LanguageProfile:
    """
    Base interface for FIPSDiscovery language profiles.

    Subclasses represent a single language family (`python`, `go`, `java`, `node`,
    `native`, `rust`, `dotnet`) while keeping FIPSDiscovery as a single engine.
    """

    name: str = ""
    extensions: Tuple[str, ...] = ()
    ecosystem: str = ""
    surface: str = "polyglot_source"
    signal_kinds: FrozenSet[str] = frozenset()
    manifest_names: Tuple[str, ...] = ()

    def scan_file(self, ctx: ScanContext, fpath: Path, rel: str) -> None:
        """Scans a single source file matching `self.extensions`."""
        raise NotImplementedError

    def scan_deploy_file(
        self,
        ctx: ScanContext,
        file_kind: str,  # "dockerfile" | "yaml"
        rel: str,
        logical_lines: Sequence[Tuple[int, str]],
    ) -> None:
        """File-level deploy hook (invoked on Dockerfiles and YAML configs in Phase B3+)."""
        return None

    def scan_manifest_file(
        self,
        ctx: ScanContext,
        fpath: Path,
        rel: str,
        fname: str,
    ) -> None:
        """Explicit manifest inspection hook (invoked without re-counting manifests in Phase B3+)."""
        return None

    def evaluate_signal(self, api: EvaluationAPI, sig: Dict[str, Any]) -> None:
        """Evaluates a single config signal whose `kind` is in `self.signal_kinds` (Phase B3b+)."""
        raise NotImplementedError


# ==============================================================================
# DECLARATIVE PROFILE PACK LOADER & GENERIC PATTERN RUNNER (Phase B Step B1)
# ==============================================================================

_API_GROUP_PLACEHOLDER_RE = re.compile(r"\{group(\d+)\}")


class ProfilePackError(ValueError):
    """Raised when a declarative language profile rule pack fails loading or schema validation."""


class CompiledPatternRule:
    """A validated, regex-precompiled declarative asset detection rule from a profile pack."""

    def __init__(
        self,
        rule_id: str,
        regex: str,
        compiled_regex: Pattern[str],
        asset_kind: str,
        api: str,
        detection_method: str,
        confidence: str,
        name: Optional[str] = None,
        name_map: Optional[Mapping[str, str]] = None,
        name_group: int = 1,
        name_prefix: Optional[str] = None,
        mode: Optional[str] = None,
        purpose: str = "unknown",
        key_bits_group: Optional[int] = None,
        curve_group: Optional[int] = None,
        curve_prefix: str = "",
        extra: Optional[Mapping[str, Any]] = None,
        exclude_if_matched: Optional[str] = None,
        compiled_exclude_regex: Optional[Pattern[str]] = None,
        group: Optional[str] = None,
    ) -> None:
        self.id: str = rule_id
        self.regex: str = regex
        self.compiled_regex: Pattern[str] = compiled_regex
        self.asset_kind: str = asset_kind
        self.api: str = api
        self.detection_method: str = detection_method
        self.confidence: str = confidence
        self.name: Optional[str] = name
        self.name_map: Optional[Mapping[str, str]] = (
            MappingProxyType(dict(name_map)) if name_map is not None else None
        )
        self.name_group: int = name_group
        self.name_prefix: Optional[str] = name_prefix
        self.mode: Optional[str] = mode
        self.purpose: str = purpose
        self.key_bits_group: Optional[int] = key_bits_group
        self.curve_group: Optional[int] = curve_group
        self.curve_prefix: str = curve_prefix
        self.extra: Optional[Mapping[str, Any]] = (
            MappingProxyType(dict(extra)) if extra is not None else None
        )
        self.exclude_if_matched: Optional[str] = exclude_if_matched
        self.compiled_exclude_regex: Optional[Pattern[str]] = compiled_exclude_regex
        self.group: Optional[str] = group

    def match_line(
        self,
        *,
        language: str,
        file_path: str,
        line_no: int,
        clean_line: str,
        raw_line: str,
    ) -> Optional[CryptoAssetRecord]:
        """Evaluates this compiled rule against a single comment-stripped source line."""
        m = self.compiled_regex.search(clean_line)
        if m is None:
            return None
        if self.compiled_exclude_regex is not None and self.compiled_exclude_regex.search(clean_line):
            return None

        if self.name_map is not None:
            raw_tok = m.group(self.name_group) or ""
            resolved_name = self.name_map.get(raw_tok)
            if resolved_name is None:
                resolved_name = self.name_map.get(raw_tok.lower())
            if resolved_name is None:
                return None
            asset_name = resolved_name
        elif self.name_prefix is not None:
            raw_tok = m.group(self.name_group) or ""
            asset_name = f"{self.name_prefix}{raw_tok}"
        else:
            asset_name = self.name or ""

        if "{group" in self.api:
            api_val = _API_GROUP_PLACEHOLDER_RE.sub(
                lambda gm: str(m.group(int(gm.group(1))) or ""),
                self.api,
            )
        else:
            api_val = self.api

        key_bits: Optional[int] = (
            int(m.group(self.key_bits_group))
            if self.key_bits_group is not None
            else None
        )
        curve: Optional[str] = (
            f"{self.curve_prefix}{(m.group(self.curve_group) or '').lower()}"
            if self.curve_group is not None
            else None
        )
        extra_dict: Optional[Dict[str, Any]] = (
            dict(self.extra) if self.extra is not None else None
        )

        return CryptoAssetRecord(
            self.asset_kind,
            asset_name,
            language,
            file_path,
            line_no,
            api_val,
            self.detection_method,
            self.confidence,
            mode=self.mode,
            key_bits=key_bits,
            curve=curve,
            purpose=self.purpose,
            snippet=raw_line,
            extra=extra_dict,
        )


class LoadedProfilePack:
    """Represents a validated, precompiled declarative language profile rule pack."""

    def __init__(
        self,
        path: Path,
        catalog_metadata: Mapping[str, Any],
        patterns: Sequence[CompiledPatternRule],
        manifests: Sequence[str] = (),
    ) -> None:
        self.path: Path = Path(path).resolve()
        self.catalog_metadata: Mapping[str, Any] = MappingProxyType(dict(catalog_metadata))
        self.title: str = str(catalog_metadata.get("title", ""))
        self.version: str = str(catalog_metadata.get("version", "1.0.0"))
        self.last_updated: str = str(catalog_metadata.get("last_updated", ""))
        self.language: str = str(catalog_metadata.get("language", ""))
        self.ecosystem: str = str(catalog_metadata.get("ecosystem", ""))
        self.manifests: Tuple[str, ...] = tuple(manifests)
        self.patterns: Tuple[CompiledPatternRule, ...] = tuple(patterns)
        self.asset_patterns: Tuple[CompiledPatternRule, ...] = self.patterns


def load_profile_pack(
    path: Union[Path, str],
    *,
    valid_ecosystems: Optional[Collection[str]] = None,
    valid_manifests: Optional[Collection[str]] = None,
) -> LoadedProfilePack:
    """
    Loads, validates, and precompiles a single declarative profile rule pack JSON file.
    Raises `ProfilePackError` (a `ValueError` subclass) fail-fast on missing file,
    malformed JSON, schema violation, invalid regex, or unknown ecosystem/manifest.
    """
    target = Path(path)
    if not target.is_file():
        raise ProfilePackError(f"Profile pack file not found: {target}")
    try:
        raw_text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise ProfilePackError(f"Failed to read profile pack '{target}': {exc}") from exc

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ProfilePackError(f"Malformed JSON in profile pack '{target}': {exc}") from exc

    errors = validate_profile_pack(
        payload,
        valid_ecosystems=valid_ecosystems,
        valid_manifests=valid_manifests,
    )
    if errors:
        raise ProfilePackError(f"Invalid profile pack '{target}': {'; '.join(errors)}")

    meta: Dict[str, Any] = dict(payload["catalog_metadata"])
    manifests_raw = payload.get("manifests") if "manifests" in payload else meta.get("manifests", [])
    manifests: Tuple[str, ...] = tuple(str(m) for m in (manifests_raw or []))

    compiled_rules: List[CompiledPatternRule] = []
    for entry in payload["asset_patterns"]:
        compiled_re = re.compile(entry["regex"])
        ex_str = entry.get("exclude_if_matched")
        compiled_ex = re.compile(ex_str) if ex_str else None
        compiled_rules.append(
            CompiledPatternRule(
                rule_id=entry["id"],
                regex=entry["regex"],
                compiled_regex=compiled_re,
                asset_kind=entry["asset_kind"],
                api=entry["api"],
                detection_method=entry["detection_method"],
                confidence=entry["confidence"],
                name=entry.get("name"),
                name_map=entry.get("name_map"),
                name_group=int(entry.get("name_group", 1)),
                name_prefix=entry.get("name_prefix"),
                mode=entry.get("mode"),
                purpose=str(entry.get("purpose", "unknown")),
                key_bits_group=entry.get("key_bits_group"),
                curve_group=entry.get("curve_group"),
                curve_prefix=str(entry.get("curve_prefix", "")),
                extra=entry.get("extra"),
                exclude_if_matched=ex_str,
                compiled_exclude_regex=compiled_ex,
                group=entry.get("group"),
            )
        )

    return LoadedProfilePack(
        path=target,
        catalog_metadata=meta,
        patterns=compiled_rules,
        manifests=manifests,
    )


def load_profile_packs(
    profiles_dir: Optional[Union[Path, str]] = None,
    *,
    valid_ecosystems: Optional[Collection[str]] = None,
    valid_manifests: Optional[Collection[str]] = None,
    required_languages: Collection[str] = (),
) -> Dict[str, LoadedProfilePack]:
    """
    Loads, validates, and precompiles all `*.json` profile rule packs from `profiles_dir`
    (defaulting to `rules/profiles/`). Keyed by `pack.language`.
    """
    target_dir = Path(profiles_dir).resolve() if profiles_dir is not None else DEFAULT_PROFILES_DIR
    if not target_dir.is_dir():
        raise ProfilePackError(f"Profile packs directory not found: {target_dir}")

    packs: Dict[str, LoadedProfilePack] = {}
    for json_file in sorted(target_dir.glob("*.json")):
        pack = load_profile_pack(
            json_file,
            valid_ecosystems=valid_ecosystems,
            valid_manifests=valid_manifests,
        )
        if pack.language in packs:
            raise ProfilePackError(
                f"Duplicate profile pack for language '{pack.language}': "
                f"'{packs[pack.language].path}' and '{pack.path}'"
            )
        packs[pack.language] = pack
    if required_languages:
        missing = sorted(set(required_languages) - set(packs.keys()))
        if missing:
            raise ProfilePackError(
                f"Missing required profile pack(s) in '{target_dir}': {', '.join(missing)}"
            )
    return packs


_LOADED_PROFILE_PACKS: Optional[Dict[str, LoadedProfilePack]] = None
_ACTIVE_PROFILES_DIR: Optional[Path] = None


def get_loaded_profile_packs(
    profiles_dir: Optional[Union[Path, str]] = None,
) -> Dict[str, LoadedProfilePack]:
    """Lazily loads and caches profile packs on first request (zero import-time disk I/O)."""
    global _LOADED_PROFILE_PACKS, _ACTIVE_PROFILES_DIR
    resolved_dir = Path(profiles_dir).resolve() if profiles_dir is not None else DEFAULT_PROFILES_DIR
    if _LOADED_PROFILE_PACKS is None or (profiles_dir is not None and _ACTIVE_PROFILES_DIR != resolved_dir):
        _LOADED_PROFILE_PACKS = load_profile_packs(resolved_dir)
        _ACTIVE_PROFILES_DIR = resolved_dir
    return _LOADED_PROFILE_PACKS


def get_profile_pack(
    language: str,
    profiles_dir: Optional[Union[Path, str]] = None,
) -> LoadedProfilePack:
    """Returns the lazily loaded `LoadedProfilePack` for `language`, or raises `ProfilePackError`."""
    packs = get_loaded_profile_packs(profiles_dir=profiles_dir)
    pack = packs.get(language)
    if pack is None:
        raise ProfilePackError(f"Required profile pack for language '{language}' is not loaded")
    return pack


def set_profile_packs(
    packs: Optional[Mapping[str, LoadedProfilePack]] = None,
    *,
    profiles_dir: Optional[Union[Path, str]] = None,
) -> None:
    """Explicitly injects preloaded profile packs or binds a custom `profiles_dir`."""
    global _LOADED_PROFILE_PACKS, _ACTIVE_PROFILES_DIR
    if packs is not None:
        _LOADED_PROFILE_PACKS = dict(packs)
        _ACTIVE_PROFILES_DIR = Path(profiles_dir).resolve() if profiles_dir is not None else None
    elif profiles_dir is not None:
        resolved = Path(profiles_dir).resolve()
        _LOADED_PROFILE_PACKS = load_profile_packs(resolved)
        _ACTIVE_PROFILES_DIR = resolved
    else:
        _LOADED_PROFILE_PACKS = None
        _ACTIVE_PROFILES_DIR = None


def reset_profile_packs_cache() -> None:
    """Clears the lazy profile pack cache so the next scan reloads from disk."""
    set_profile_packs(None)


def run_asset_patterns(
    pack: LoadedProfilePack,
    language: str,
    rel: str,
    raw_lines: Sequence[str],
    clean_lines: Sequence[str],
    ctx: ScanContext,
) -> None:
    """
    Executes all precompiled declarative `asset_patterns` in `pack` across
    `clean_lines`, appending discovered `CryptoAssetRecord` items to `ctx.assets`
    in deterministic `(line_number, pattern_order)` sequence.
    """
    raw_len = len(raw_lines)
    for idx, line in enumerate(clean_lines, start=1):
        raw = raw_lines[idx - 1] if idx - 1 < raw_len else line
        matched_groups: Set[str] = set()
        for rule in pack.patterns:
            if rule.group and rule.group in matched_groups:
                continue
            record = rule.match_line(
                language=language,
                file_path=rel,
                line_no=idx,
                clean_line=line,
                raw_line=raw,
            )
            if record is not None:
                if rule.group:
                    matched_groups.add(rule.group)
                ctx.assets.append(record)
